# SPDX-License-Identifier: MIT
"""Exact Asahi629 interpreter replacement inputs and finite transaction policy."""

import re

SCOPE = "interpreters/"
KIND = "ASAHI629_INTERPRETERS_CHECKPOINT_V1"
PASS = "PASS_ASAHI629_INTERPRETERS"
HOLD = "HOLD_ASAHI629_INTERPRETERS"
UID = 63129
ALARM = "68B3537F39A313B3E574D06777193F152BDBE6A6"
CERT = "test-certificate.gpg"
PROTECTED = {"bytes": 88933, "sha256": "b4d84a4eacba5e57264bdaca91b68034e87cbd4d997975c55e1f2da3688218a7"}
REASONS = {"bytes": 11594, "sha256": "c90a04be7f211c4b237fc199b662737189a8a17f68f5393315f062e9a977f4c3"}
LOCKS = {'baseline': {'bytes': 12346, 'sha256': 'f335e8430a1d6f8463e95e16524cf78fc224c24fb31cf8717723370490bae9fa'},
 'perl': {'bytes': 12348, 'sha256': 'c951244bd6d74c77b0f49fc1403b4e76aef6da3391b48313d0f55e9b142444d1'},
 'python': {'bytes': 12373, 'sha256': '3fdb2583731e40a3719d4e1d57506a421c8816f6495ab76438fc999227681c55'}}
OPERANDS = {'perl_candidate': {'name': 'perl',
                    'version': '5.42.3-1.3',
                    'filename': 'perl-5.42.3-1.3-aarch64.pkg.tar.zst',
                    'archive': {'bytes': 22071176,
                                'sha256': '647c5f1d2c6965ec2e26b37e75d29c819fafa344f16002153493e9fc62121c22'},
                    'recipe': 'cf0df8990ac83f48a4c29978c932922108f0e01cb6d052209934da5b01af4068',
                    'payloads': {'usr/bin/perl': {'bytes': 67672,
                                                  'sha256': 'b766280befbe038fca48f4be114286498148543cd409f1b1c2604fd0a86aeebb'},
                                 'usr/lib/perl5/5.42/core_perl/CORE/libperl.so': {'bytes': 12133832,
                                                                                  'sha256': '47311bd53979dad6178765f4ce8bb4907579ae8eec4b0146a6ddf5d40bfc76d4'}}},
 'perl_restore': {'name': 'perl',
                  'version': '5.42.2-2',
                  'filename': 'perl-5.42.2-2-aarch64.pkg.tar.xz',
                  'archive': {'bytes': 16001716,
                              'sha256': '21c8efe3c10c0c12b8a9b1bb504e71a834f1685916a78da61f71d31e61125161'},
                  'recipe': 'c8eb30f67445159807c70914c492a32326e65a92146c3d406e426bec8d15df41',
                  'payloads': {'usr/bin/perl': {'bytes': 67720,
                                                'sha256': '056a9ecb8dd9192027b2849190a266aea08c3c4197e6bbac754205cf9115f7dc'},
                               'usr/lib/perl5/5.42/core_perl/CORE/libperl.so': {'bytes': 4277576,
                                                                                'sha256': '72fa37d8044eb4d8f7bcce063029df17ba98225d0ad002b755a3433c69b37933'}},
                  'signature': {'bytes': 566,
                                'sha256': '7a42e189d397bcbec6ba6d7686b603feb627d9e8927034ad7e3958d57382be62'}},
 'python_candidate': {'name': 'python',
                      'version': '3.14.8-1.1',
                      'filename': 'python-3.14.8-1.1-aarch64.pkg.tar.xz',
                      'archive': {'bytes': 12909216,
                                  'sha256': '45b1f1791eaf19412c0bb151dc23daa00318d235e5624d433ce4b32ed2209049'},
                      'recipe': '30c8d332c80dbd2b34ac950ae46a4ead14526005ba90b33cc0efcf9cb03731fd',
                      'payloads': {'usr/bin/python3.14': {'bytes': 67744,
                                                          'sha256': '3450bb01554c38183e33c23898163e2b6368ec0ff92a6aedb02c54107e6afd38'},
                                   'usr/lib/libpython3.14.so.1.0': {'bytes': 5946832,
                                                                    'sha256': '3bd9503a5f35b4007afa2227732d177020f4df43497412a4c5707f7d52597973'}}},
 'python_restore': {'name': 'python',
                    'version': '3.14.7-1',
                    'filename': 'python-3.14.7-1-aarch64.pkg.tar.xz',
                    'archive': {'bytes': 13514884,
                                'sha256': '17015e87d76198ffda880a95fb5ce46f340a68247bd2b4148a7078d1d3f1f250'},
                    'recipe': '24eb77be6752bdcb1a6459fb8177fa0d46becc18f54acf480441f4b6f3ca96b5',
                    'payloads': {'usr/bin/python3.14': {'bytes': 67720,
                                                        'sha256': 'c6bc1ef497b896b7575c546b13f9bafe52e2066f184fdd3fec6af4b5b6349947'},
                                 'usr/lib/libpython3.14.so.1.0': {'bytes': 6995416,
                                                                  'sha256': '7e88cb35da4d8fc0fd4c3f595483f98765ee59e23ef43d9eb3ebd1e1c5432c65'}},
                    'signature': {'bytes': 566,
                                  'sha256': '8a1a8b90810148532fc3c353548e0cae07df1b28f0b87e47a6bc225da3e67667'}},
 'tcl': {'name': 'tcl',
         'version': '8.6.16-1',
         'filename': 'tcl-8.6.16-1-aarch64.pkg.tar.xz',
         'archive': {'bytes': 2477844,
                     'sha256': '2918e59dfb1517de884e3287978b1b20428e9c1ac274344c17ff52ce0ef07c32'},
         'recipe': '1d6fdd7af95164433c9bb199d70568b53a53c49df9d39a1b56e2bc82d52fc056',
         'payloads': {'usr/lib/libtcl8.6.so': {'bytes': 2186160,
                                               'sha256': 'f047f775974ea6cf4d8c51663fd57bec1db68012b78aaf60320e7f8848fcb60e'}},
         'signature': {'bytes': 566,
                       'sha256': '03603caeb3d180dd1d2d1dee0e1c4bfb3115e0c874e817f35a5232680551af72'}},
 'tk': {'name': 'tk',
        'version': '8.6.16-1',
        'filename': 'tk-8.6.16-1-aarch64.pkg.tar.xz',
        'archive': {'bytes': 1879164,
                    'sha256': 'dc4a897af830da89c018edd7334ae7c819de62b3846ae1d57619b474b44dd80a'},
        'recipe': '041cb6229be83f3dacf11f56a91e35418ce2218d877c7009e949b800aae3d237',
        'payloads': {'usr/lib/libtk8.6.so': {'bytes': 1678376,
                                             'sha256': '3ab9ee7074d5412c2648db3d84c6faf72ad040a659994fa3c0fad3b9658d040b'}},
        'signature': {'bytes': 566,
                      'sha256': '997aa528ad40c158442862233a3291bfe1cb3e179fcffaeb79122b1a7e369807'}}}

PERL_VENDOR_PATHS = {'etc/profile.d/perlbin.csh': {'bytes': 468,
                               'sha256': '3834ddced7051fd6e2d189db48c9266efe21bad467d2c6700c9c232830f6bfd9'},
 'etc/profile.d/perlbin.sh': {'bytes': 464,
                              'sha256': '35491e903f0d93df995cda3c11a900a7e96df699d53f5ba49e1379150aaf0fbb'},
 'usr/lib/perl5/5.42/core_perl/.packlist': {'bytes': 161415,
                                            'sha256': '9b029c3fcbffe3831c38cef703d85cc098c4e6df54e74c396188e106f0bf63e9'},
 'usr/share/fish/vendor_conf.d/perlbin.fish': {'bytes': 337,
                                               'sha256': '9b49a13607df8966a3f86f698d25f4b577be66405cc08f98869a03295617d3d1'},
 'usr/share/libalpm/hooks/detect-old-perl-modules.hook': {'bytes': 229,
                                                          'sha256': 'c96c0b5ea4874f8ef6a1582d3389ad5ce566bc316de411e14bf2fb870510507f'},
 'usr/share/libalpm/scripts/detect-old-perl-modules.sh': {'bytes': 1346,
                                                          'sha256': 'c5db3dcd1db71724fa4df5db34586688aa8db92ac6ffcbddaaa213c71cceff20'}}
PERL_ALIASES = ('usr/bin/corelist',
 'usr/bin/cpan',
 'usr/bin/enc2xs',
 'usr/bin/encguess',
 'usr/bin/h2ph',
 'usr/bin/h2xs',
 'usr/bin/instmodsh',
 'usr/bin/json_pp',
 'usr/bin/libnetcfg',
 'usr/bin/perlbug',
 'usr/bin/perldoc',
 'usr/bin/perlivp',
 'usr/bin/perlthanks',
 'usr/bin/piconv',
 'usr/bin/pl2pm',
 'usr/bin/pod2html',
 'usr/bin/pod2man',
 'usr/bin/pod2text',
 'usr/bin/pod2usage',
 'usr/bin/podchecker',
 'usr/bin/prove',
 'usr/bin/ptar',
 'usr/bin/ptardiff',
 'usr/bin/ptargrep',
 'usr/bin/shasum',
 'usr/bin/splain',
 'usr/bin/streamzip',
 'usr/bin/xsubpp',
 'usr/bin/zipdetails')
OPERANDS["perl_restore"]["payloads"].update(PERL_VENDOR_PATHS)

PROJECT = frozenset({"perl_candidate", "python_candidate"})
PHASES = ("baseline", "candidate", "restored")
FORWARD = {"perl": ("perl_candidate",), "python": ("python_candidate", "tcl", "tk")}
INVERSE = {"perl": ("perl_restore",), "python": ("python_restore",)}
REMOVE = {"perl": (), "python": ("tk", "tcl")}
PROBES = {"perl": "perl_probe.pl", "python": "python_probe.py"}


def versions(labels):
    return {OPERANDS[label]["name"]: OPERANDS[label]["version"] for label in labels}


def review(T, record):
    T.need(type(record) is dict and record.keys() == {"certificate", "fingerprint", "not_before", "not_after", "signatures"}
           and type(record["fingerprint"]) is str and re.fullmatch(r"[A-F0-9]{40}", record["fingerprint"])
           and all(type(record[key]) is int for key in ("not_before", "not_after"))
           and 0 < record["not_before"] < record["not_after"]
           and type(record["signatures"]) is dict and record["signatures"].keys() == PROJECT,
           "Exact fresh interpreter TEST review required")
    for pin in (record["certificate"], *record["signatures"].values()):
        T.need(type(pin) is dict and pin.keys() == {"bytes", "sha256"}
               and type(pin["bytes"]) is int and 0 < pin["bytes"] <= 64 << 10
               and type(pin["sha256"]) is str and re.fullmatch(r"[a-f0-9]{64}", pin["sha256"]),
               "Invalid interpreter certificate or signature pin")
    return record


def media(record):
    files = {CERT: record["certificate"]}
    for label, spec in OPERANDS.items():
        leaf = spec["filename"]
        files[leaf] = spec["archive"]
        files[leaf + ".sig"] = record["signatures"][label] if label in PROJECT else spec["signature"]
    return {SCOPE + name: ref for name, ref in files.items()}


def project(T, baseline, lane):
    rows = dict(T.canonical_lock(baseline, 629))
    old = versions(INVERSE[lane])
    adds = versions(FORWARD[lane])
    T.need(all(rows.get(name) == version for name, version in old.items())
           and all(name not in rows for name in REMOVE[lane]), "Wrong candidate starting inventory")
    rows.update(adds)
    projected = "".join(f"{name} {version}\n" for name, version in sorted(rows.items())).encode("ascii")
    T.need(T.pin(projected) == LOCKS[lane], "Exact scoped projected lock differs")
    return projected
