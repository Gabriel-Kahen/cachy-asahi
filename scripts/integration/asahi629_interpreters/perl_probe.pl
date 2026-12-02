#!/usr/bin/perl
# SPDX-License-Identifier: MIT
use strict;
use warnings;
use Config;
use Digest::SHA qw(sha256_hex);
use Fcntl qw(:DEFAULT :mode);
use JSON::PP ();
use POSIX ();

my $JSON = JSON::PP->new->canonical;
my $CORE = '/usr/lib/perl5/5.42/core_perl';
my $CORE_SHARE = '/usr/share/perl5/core_perl';
my $VENDOR = '/usr/share/perl5/vendor_perl';
my $GCC = '/usr/bin/gcc';
my %VERSION = (baseline => '5.42.2', candidate => '5.42.3', restored => '5.42.2');

sub insist {
    my ($condition, $message) = @_;
    die "Perl probe: $message\n" unless $condition;
}

sub read_pinned {
    my ($path) = @_;
    sysopen(my $file, $path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK) or die "open $path: $!\n";
    binmode($file) or die "binmode $path: $!\n";
    my @before = stat($file);
    insist(@before && S_ISREG($before[2]) && $before[7] <= 16 * 1024 * 1024,
        "not a bounded regular file: $path");
    my $length = read($file, my $bytes, $before[7] + 1);
    my @after = stat($file);
    insist(defined($length) && $length == $before[7] && @after &&
        join(':', @before[0, 1, 2, 7, 9, 10]) eq join(':', @after[0, 1, 2, 7, 9, 10]),
        "file changed while reading: $path");
    close($file) or die "close $path: $!\n";
    return ($bytes, {
        path => $path, device => $before[0], inode => $before[1], mode => $before[2] & 07777,
        bytes => $length, sha256 => sha256_hex($bytes),
    });
}

sub pin {
    my (undef, $record) = read_pinned(@_);
    return $record;
}

sub write_new {
    my ($path, $bytes) = @_;
    sysopen(my $file, $path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600)
        or die "create $path: $!\n";
    print {$file} $bytes or die "write $path: $!\n";
    close($file) or die "close $path: $!\n";
}

sub private_directory {
    my ($path) = @_;
    my @info = lstat($path);
    insist(@info && S_ISDIR($info[2]) && ($info[2] & 07777) == 0700 && $info[4] == $>,
        "expected a private probe directory: $path");
}

sub create_directory {
    my ($path) = @_;
    mkdir($path, 0700) or die "mkdir $path: $!\n";
    private_directory($path);
}

sub maps {
    open(my $file, '<', '/proc/self/maps') or die "open process maps: $!\n";
    my %paths;
    while (my $row = <$file>) {
        my (undef, undef, undef, undef, undef, $path) = split(' ', $row, 6);
        next unless defined($path);
        chomp($path);
        $paths{$path} = 1;
    }
    close($file) or die "close process maps: $!\n";
    return \%paths;
}

sub build_xs {
    my ($root, $name) = @_;
    require ExtUtils::CBuilder;
    require ExtUtils::ParseXS;
    create_directory($root);
    create_directory("$root/auto");
    create_directory("$root/auto/$name");
    my $source = <<'XS';
#include "EXTERN.h"
#include "perl.h"
#include "XSUB.h"

#if PERL_REVISION != 5 || PERL_VERSION != 42 || IVSIZE != 8
#error Expected Perl 5.42 headers and a 64-bit IV
#endif

MODULE = __MODULE__ PACKAGE = __MODULE__
PROTOTYPES: DISABLE

SV *
built_perl()
  CODE:
    RETVAL = newSVpvf("%d.%d.%d", PERL_REVISION, PERL_VERSION, PERL_SUBVERSION);
  OUTPUT:
    RETVAL

IV
roundtrip_iv(value)
    IV value
  CODE:
    RETVAL = value;
  OUTPUT:
    RETVAL

SV *
roundtrip_scalar(value)
    SV *value
  CODE:
    RETVAL = newSVsv(value);
  OUTPUT:
    RETVAL
XS
    $source =~ s/__MODULE__/$name/g;
    write_new("$root/$name.xs", $source);
    write_new("$root/$name.pm", "package $name;\nrequire XSLoader;\nXSLoader::load(__PACKAGE__);\n1;\n");
    ExtUtils::ParseXS::process_file(filename => "$root/$name.xs", output => "$root/$name.c");
    my $builder = ExtUtils::CBuilder->new(quiet => 1, config => {cc => $GCC, ld => $GCC});
    my $object = $builder->compile(source => "$root/$name.c");
    $builder->link(objects => $object, module_name => $name,
        lib_file => "$root/auto/$name/$name.so");
}

sub load_xs {
    my ($root, $name) = @_;
    private_directory($root);
    private_directory("$root/auto");
    private_directory("$root/auto/$name");
    my $module = "$name.pm";
    my $dso = "$root/auto/$name/$name.so";
    my $dso_pin = pin($dso);
    my $module_pin = pin("$root/$module");
    local @INC = ($root, @INC);
    require $module;
    insist($INC{$module} eq "$root/$module" && maps()->{$dso}, "unexpected mapped XS file: $name");
    my $built = $name->can('built_perl')->();
    my $integer = $name->can('roundtrip_iv');
    my $scalar = $name->can('roundtrip_scalar');
    my $bytes = "asahi\0perl\xff";
    my $unicode = "asahi\x{2603}\0perl";
    insist($integer->(9007199254740993) == 9007199254740993 &&
        $integer->(-9007199254740993) == -9007199254740993 &&
        $scalar->($bytes) eq $bytes && $scalar->($unicode) eq $unicode &&
        !defined($scalar->(undef)), "XS roundtrip failed: $name");
    insist($JSON->encode(pin($dso)) eq $JSON->encode($dso_pin) &&
        $JSON->encode(pin("$root/$module")) eq $JSON->encode($module_pin), "XS changed while loading: $name");
    return {built_perl => $built, dso => $dso_pin, module => $module_pin, roundtrip => 1};
}

sub xs_phase {
    my ($phase, $work, $version) = @_;
    my $site = "$work/site";
    my $candidate_root = "$work/candidate";
    my $record = "$work/baseline.json";
    my $sentinel_file = "$site/operator.txt";
    my $sentinel_bytes = "Asahi629 ordinary-user Perl sentinel\0preserve\n";
    if ($phase eq 'baseline') {
        build_xs($site, 'Asahi629BaselineXS');
        write_new($sentinel_file, $sentinel_bytes);
    } else {
        my ($old) = read_pinned($record);
        my $expected = $JSON->decode($old);
        for my $pair (
            ["$site/auto/Asahi629BaselineXS/Asahi629BaselineXS.so", $expected->{baseline_xs}{dso}],
            ["$site/Asahi629BaselineXS.pm", $expected->{baseline_xs}{module}],
            [$sentinel_file, $expected->{sentinel}],
        ) {
            my ($path, $file) = @$pair;
            insist($JSON->encode(pin($path)) eq $JSON->encode($file), "baseline fixture changed: $path");
        }
    }
    my $baseline = load_xs($site, 'Asahi629BaselineXS');
    my ($observed_sentinel, $sentinel) = read_pinned($sentinel_file);
    insist($observed_sentinel eq $sentinel_bytes, 'ordinary-user sentinel changed');
    my $preserved = {baseline_xs => $baseline, sentinel => $sentinel};
    if ($phase eq 'baseline') {
        insist($baseline->{built_perl} eq $version, 'baseline XS compiled against foreign headers');
        write_new($record, $JSON->encode($preserved));
    } else {
        my ($old) = read_pinned($record);
        insist($old eq $JSON->encode($preserved), 'baseline XS or sentinel changed');
    }
    my $candidate;
    if ($phase eq 'candidate') {
        build_xs($candidate_root, 'Asahi629CandidateXS');
        $candidate = load_xs($candidate_root, 'Asahi629CandidateXS');
        insist($candidate->{built_perl} eq $version && $candidate->{dso}{sha256} ne $baseline->{dso}{sha256},
            'candidate XS used foreign headers or the baseline object');
    }
    return {%$preserved, candidate_xs => $candidate};
}

sub installed_consumers {
    require Compress::Raw::Bzip2;
    require Compress::Raw::Zlib;
    require List::Util;
    require threads;
    require Date::Parse;
    require Error;
    require Git;
    require Mail::Address;

    my %core = map { $_ => $INC{$_} } qw(Compress/Raw/Bzip2.pm Compress/Raw/Zlib.pm List/Util.pm threads.pm);
    my %vendor = map { $_ => $INC{$_} } qw(Date/Parse.pm Error.pm Git.pm Mail/Address.pm);
    for my $name (sort keys %core) {
        insist($core{$name} eq "$CORE/$name" || $core{$name} eq "$CORE_SHARE/$name", "foreign core module: $name");
    }
    for my $name (sort keys %vendor) {
        insist($vendor{$name} eq "$VENDOR/$name", "foreign vendor module: $name");
    }
    my $mapped = maps();
    for my $name (qw(Compress/Raw/Bzip2/Bzip2 Compress/Raw/Zlib/Zlib List/Util/Util threads/threads)) {
        insist($mapped->{"$CORE/auto/$name.so"}, "unmapped core extension: $name");
    }
    insist(List::Util::sum0(2, -3, 7) == 6 && threads->create(sub { 629 })->join == 629 &&
        Compress::Raw::Zlib::zlib_version() ne '' && Compress::Raw::Bzip2::bzlibversion() ne '',
        'core extension checks failed');
    my ($mail) = Mail::Address->parse('Probe <asahi@example.invalid>');
    insist(Date::Parse::str2time('1970-01-02 00:00:00 GMT') == 86400 &&
        Error::Simple->new('asahi629-vendor')->text eq 'asahi629-vendor' &&
        $mail && $mail->address eq 'asahi@example.invalid' && scalar(Git::command_oneline('version') =~ /\Agit version [0-9]/),
        'installed vendor consumer checks failed');
    return (\%core, \%vendor);
}

sub main {
    my ($phase, $work) = @ARGV;
    insist(@ARGV == 2 && exists($VERSION{$phase}) && scalar($work =~ m{\A/var/tmp/interpreters-[0-9a-f]{32}/perl\z}),
        'expected PHASE and exact private interpreter workspace');
    my ($gid, @groups) = split(' ', $));
    my ($real_gid) = split(' ', $();
    insist($> > 0 && $> == $< && $gid > 0 && $gid == $real_gid && !(grep { $_ == 0 } @groups),
        'ordinary numeric credentials required');
    private_directory($work);
    my (undef, undef, undef, undef, $machine) = POSIX::uname();
    my $page_size = POSIX::sysconf(POSIX::_SC_PAGESIZE());
    my $version = $VERSION{$phase};
    insist($machine eq 'aarch64' && $page_size == 16384 && $Config{version} eq $version &&
        $Config{archlibexp} eq $CORE && $Config{privlibexp} eq $CORE_SHARE &&
        $Config{vendorlibexp} eq $VENDOR && $Config{dlext} eq 'so', 'unexpected Perl platform or configuration');
    my $interpreter = '/usr/bin/perl';
    my $libperl = "$CORE/CORE/libperl.so";
    insist(readlink('/proc/self/exe') eq $interpreter && maps()->{$libperl}, 'foreign Perl or mapped libperl');
    chdir($work) or die "chdir $work: $!\n";
    local %ENV = (PATH => '/usr/bin:/bin', HOME => $work, TMPDIR => $work, LC_ALL => 'C', TZ => 'UTC');
    umask(0077);
    my ($core, $vendor) = installed_consumers();
    my $fixture = xs_phase($phase, $work, $version);
    print $JSON->encode({
        phase => $phase, version => $version, uid => 0 + $>, gid => 0 + $gid,
        machine => $machine, page_size => 0 + $page_size, interpreter => pin($interpreter),
        libperl => pin($libperl), core => $core, vendor => $vendor, %$fixture,
    }), "\n";
}

main() unless caller;
1;
