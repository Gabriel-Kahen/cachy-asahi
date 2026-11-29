#!/usr/bin/env python3
"""One finite native development job; local image consumers precede cleanup."""
import argparse
import ast
import base64
from contextlib import ExitStack
import hashlib
import importlib.util
import io
import json
import math
import os
from pathlib import Path
import re
import signal
import stat
import sys
import time
import tarfile
import types

import packet
from common import command, digest, read_json, read_regular, require, save

ROOT = Path(__file__).resolve().parents[3]
STAGES = ('ksm', 'arm-c01-base', 'client', 'virtual')
PUBLIC_SELECTORS = {
    'ksm': {'adapter-status', 'recovery-status', 'public', 'public-material'},
    'arm-c01-base': {'adapter-status', 'recovery-status', 'public', 'owner/public', 'owner/public-status', 'owner/public-artifacts'},
    'client': {'adapter-status', 'owner-public'},
    'virtual': {'adapter-status', *('virtual-public/' + name for name in
                 ('result', 'events', 'minimal-frame', 'overlay-frame', 'qemu', 'tooling-launch',
                  'verify-launch', 'prepare-launch', 'runtime-launch', 'launcher'))},
}
CANCELLED = False
POLICY = None
CLOCK_ISSUER_SHA256 = '9e3271b8cb21e7be1940c2aa9f17f84357d0a438ed45a19ad34ae226ec9d4581'  # Independently reviewed pre-checkout issuer body.
VIRTUAL_NAMES = ('common.py', 'guest.py', 'prepare.py', 'run.py', 'gbm_probe.c',
                 'image_decode_probe.c', 'image_decode_report.py', 'controller.py',
                 'audit_tooling.py', 'tooling.lock.json', 'tooling-audit.json')
INSTALLER_PATH = 'scripts/install/native_preflight.py'
INSTALLER_NAME = 'native_install_preflight'
ZSH_NAMES = {'zsh_addon':'development_zsh_addon', 'zsh_session':'development_zsh_session'}


INSTALLER_RUN_STAGES = ('ENTRY', 'LIVE_OWNER', 'ACTOR_CONTRACT', 'NATIVE_HOST', 'OUTPUT_BOUNDARY', 'RECEIVER_NAMESPACE', 'OUTPUT_CREATE', 'NONCE', 'TRANSPORT_CREATE', 'TRANSPORT_GUARD', 'DAEMON_INFO', 'IMAGE_INSPECT', 'IMAGE_HANDOFF', 'TRIAL_SELECTION', 'TRIAL_WRITE', 'CONTAINER_CREATE', 'CONTAINER_ID', 'CONTAINER_INSPECT', 'CONTAINER_BINDING', 'CONTAINER_START', 'CONTAINER_REMOVE', 'CONTAINER_ABSENCE', 'TRANSPORT_CLOSE', 'RECEIVER_ACCEPT', 'FINAL_LIVE', 'RETURN')
INSTALLER_RUN_PREDICATES = ('ACTIVE_NATIVE_OWNER_REQUIRED', 'ACTOR_CONTRACT', 'BRIDGE_NAMESPACE', 'COMMAND_CLEANUP', 'COMMAND_COUNT', 'CONTAINER_BINDING', 'CONTAINER_CREATE', 'CONTAINER_ENV', 'CONTAINER_ENV_ENV_EQUALITY', 'CONTAINER_ENV_VOLUMES_FALSEY', 'CONTAINER_ENV_HEALTHCHECK_FALSEY', 'CONTAINER_ID', 'CONTAINER_INSPECT', 'CONTAINER_INSPECT_SHAPE', 'CONTAINER_MOUNTS', 'CONTAINER_NAME', 'CONTAINER_POLICY', 'CONTAINER_TMPFS', 'DEADLINE', 'IMAGE_BINDING', 'IMAGE_CONFIG', 'IMAGE_INSPECT', 'ISSUER_BUILTINS', 'ISSUER_CLASS', 'ISSUER_CODE', 'ISSUER_CONSTANT', 'ISSUER_IMPORT', 'ISSUER_PIN', 'ISSUER_WRAPPER', 'JSON_DUPLICATE', 'JSON_NONFINITE', 'LIVE_GRAPH_REQUIRED', 'LIVE_OWNER_REQUIRED', 'NATIVE_LOCAL_DAEMON', 'NATIVE_ORDINARY_HOST', 'NONCE', 'OUTPUT_BOUNDARY', 'P0_REFUSED', 'PROFILE_PIN', 'RECEIVER_PIN', 'RECEIVER_RESULT', 'REGISTRATION_REQUIRED', 'OTHER')


PREFLIGHT_OPERATIONS = ('NOT_OBSERVED','WORKER_LOAD','RUNTIME_LOAD','EVIDENCE_OPEN','HANDLERS',
    'TEMPORARY_SOURCE','TEST_LOAD','PROFILE_BINDING','BARRIER_RUN','BARRIER_REPORT','BARRIER_GATE',
    'BARRIER_BINDING','EVIDENCE_SAVE','GUARD','ABI','MATRIX','TEMPORARY_CLEANUP','ENVIRONMENT',
    'TERMINAL_WRITE','HANDLERS_EXIT','TERMINAL_CHECK','FINALIZE')
BARRIER_PREDICATES = ('NOT_OBSERVED','RESULT_UNSUCCESSFUL','TEST_COUNT','SKIPPED','CALL_COUNT','CHILD_CLEANUP','NONE')


def preflight_diagnostic(value):
    """Closed optional facts only; never an acceptance decision or error classifier."""
    if (type(value) is not dict or not all(type(key) is str for key in value) or
            set(value) != {'schema_version','operation','aggregate'}): return None
    if (type(value['schema_version']) is not int or value['schema_version'] != 1 or
            type(value['operation']) is not str or type(value['aggregate']) is not str or
            value['operation'] not in PREFLIGHT_OPERATIONS or value['aggregate'] not in BARRIER_PREDICATES): return None
    return {key:value[key] for key in ('schema_version','operation','aggregate')}


def receiver_public_record(record, public_sha256):
    """Closed receiver.public schema and canonical-byte binding; no acceptance grant."""
    keys=('schema_version','status','phase','barrier','ABI','matrix','tests','failures','errors','skips','termination','owned_child_cleanup','first_failure')
    if (type(record) is not dict or not all(type(key) is str for key in record) or set(record) not in (set(keys),set(keys)|{'preflight_diagnostic'}) or
            type(public_sha256) is not str or len(public_sha256)!=64):return None
    if not all(type(record[key]) is str for key in ('status','phase','barrier','ABI','matrix','owned_child_cleanup','first_failure')):return None
    if not (type(record['schema_version']) is int and record['schema_version']==1 and
            record['status'] in ('REFUSED','FAIL','PASS_NATIVE_PREFLIGHT_ONLY','PASS_NATIVE_FIXTURE_ONLY') and
            record['phase'] in ('inputs','preflight','ABI','matrix','complete') and
            all(record[key] in ('NOT_RUN','PASS') for key in ('barrier','ABI','matrix')) and
            record['first_failure'] in ('NONE','INPUT_REFUSED','BARRIER_FAILED','ABI_FAILED','MATRIX_FAILED','CANCELLED','SOURCE_DRIFT','CHILD_CLEANUP','IO_OR_TOOL_FAILED','PUBLICATION_FAILED','INTERNAL') and
            record['owned_child_cleanup'] in ('UNKNOWN','NOT_STARTED','PASS','FAIL') and type(record['termination']) is bool and
            all(type(record[key]) is int and 0<=record[key]<=26 for key in ('tests','failures','errors','skips'))):return None
    if record['status']=='PASS_NATIVE_PREFLIGHT_ONLY' and not (record['phase']=='complete' and record['barrier']=='PASS' and record['ABI']==record['matrix']=='NOT_RUN' and record['tests']==1 and record['owned_child_cleanup']=='PASS' and record['first_failure']=='NONE' and not any(record[key] for key in ('failures','errors','skips','termination'))):return None
    if record['status']=='PASS_NATIVE_FIXTURE_ONLY' and not (record['phase']=='complete' and record['barrier']==record['ABI']==record['matrix']=='PASS' and record['tests']==26 and record['owned_child_cleanup']=='PASS' and record['first_failure']=='NONE' and not any(record[key] for key in ('failures','errors','skips','termination'))):return None
    value={key:record[key] for key in keys}
    if 'preflight_diagnostic' in record:
        diagnostic=preflight_diagnostic(record['preflight_diagnostic'])
        if diagnostic is None or value['status'] not in ('FAIL','REFUSED'):return None
        value['preflight_diagnostic']=diagnostic
    raw=(json.dumps(value,sort_keys=True)+'\n').encode()
    if len(raw)>4096 or hashlib.sha256(raw).hexdigest()!=public_sha256:return None
    return value


def retain_installer_control(first, secondary):
    """Keep a newly delivered control distinct from an established first failure."""
    global CANCELLED
    if isinstance(secondary, Exception):return None
    CANCELLED = True
    if first is not None and first is not secondary:
        prior = first.__cause__
        if prior is not secondary:
            first.__cause__ = secondary if prior is None else BaseExceptionGroup(
                'installer secondary control', [prior, secondary])
    return ('KEYBOARD_INTERRUPT' if isinstance(secondary, KeyboardInterrupt) else
            'SYSTEM_EXIT' if isinstance(secondary, SystemExit) else 'OTHER_CONTROL')


def finite(value):
    try:return type(value) in (int,float) and math.isfinite(value)
    except (OverflowError,TypeError,ValueError):return False


def within(deadline):
    require(finite(deadline) and time.monotonic() < deadline,
            'development-deadline-exceeded')


# Insert into the authenticated controller before main_composed; no raw bodies.
OLD_FOUR_PRIVATE_PREFIX = 'CACHY_OLD_FOUR_'
OLD_FOUR_PRIVATE_ROWS = (
    ('jbigkit-2.1-8-aarch64.pkg.tar.xz', 48816,
     'ecaddb099f4a1f1bcbc1497fd0f3dc98581552b9eacaa17c5568211c38bec1db', 'JBIGKIT', 2),
    ('jbigkit-2.1-8-aarch64.pkg.tar.xz.sig', 566,
     'f00be593f9ab5855f9e450d054e6cacd319ec834ef7fc97c51bcf3be3ebfdb1f', 'JBIGKIT_SIG', 1),
    ('libtiff-4.7.2-1-aarch64.pkg.tar.xz', 354480,
     '02a5d2d74019b39befd6cf63d9bde95a2d16f91b4d0d56939498375e0e491ffd', 'LIBTIFF', 15),
    ('libtiff-4.7.2-1-aarch64.pkg.tar.xz.sig', 566,
     '8dae1efda531e3ac7db09512cfe0c619eaae6787cc16fdea1315588b4fc340fa', 'LIBTIFF_SIG', 1),
)


RETAINED_BUBBLEWRAP_PRIVATE_PREFIX = 'CACHY_RETAINED_BUBBLEWRAP_V1_'


RETAINED_BUBBLEWRAP_INPUT_SHA256 = 'beca39e04e125a0fa72dedab2dd772e048655d80c36c216a031df0a0c3852e8f'
NATIVE248_REQUIRED = 'CACHY_MAINTAINED_NATIVE248_REQUIRED'
NATIVE248_DIRECTORY = 'maintained-desktop-v2-native248-'


RETAINED_BUBBLEWRAP_PRIVATE_ROWS = (
    ('bubblewrap-0.13.0-1-aarch64.pkg.tar.xz', 40428,
     '4866e25c5a7c33c3ded9f221058b5f4136cdbd991f3dc77a2f7a740368c95a61', 'PACKAGE', (32768, 21136)),
    ('bubblewrap-0.13.0-1-aarch64.pkg.tar.xz.sig', 566,
     'dc7ad4f478d7b196b5189e670e2d80f3e68ad28aa869b0bee697d2c5309064fa', 'SIGNATURE', (756,)),
)


def capture_retained_private_environment():
    """Remove every matching variable before Source preload/seed failure paths."""
    return {name: os.environ.pop(name) for name in tuple(os.environ)
            if name.startswith(RETAINED_BUBBLEWRAP_PRIVATE_PREFIX)}


def retained_cache_identity(node):
    return (node.st_dev, node.st_ino, node.st_mode, node.st_uid, node.st_gid)


def native248_file_identity(node):
    return retained_cache_identity(node) + (node.st_nlink, node.st_size, node.st_mtime_ns, node.st_ctime_ns)


def native248_rows(root, source_packet, deadline):
    lock_path = 'scripts/ci/inputs.lock.json'
    pin = source_packet['metadata_pins'].get(lock_path)
    within(deadline)
    require(pin == packet.BASELINE_INPUTS, 'native248-input-lock-refused')
    packages = packet.pinned(root / lock_path, pin)['packages']
    rows = {}
    for item in packages:
        name = item['filename']
        require(re.fullmatch(r'[A-Za-z0-9._+@:~-]{1,240}\.pkg\.tar\.xz', name) and
                name not in rows, 'native248-input-name-refused')
        rows[name] = (item['size'], item['sha256'])
        rows[name + '.sig'] = (item['signature_size'], item['signature_sha256'])
    require(len(rows) == 496 and sum(size for size, _ in rows.values()) == 702251555 and
            all(type(size) is int and 0 < size <= 128 * 1024**2 and re.fullmatch('[0-9a-f]{64}', pin)
                for size, pin in rows.values()), 'native248-input-closure-refused')
    within(deadline)
    return rows


def unlink_retained_cache_file(directory, name, wanted, identity=retained_cache_identity):
    node = os.stat(name, dir_fd=directory, follow_symlinks=False)
    require(wanted is not None and identity(node) == wanted and stat.S_ISREG(node.st_mode) and
            stat.S_IMODE(node.st_mode) == 0o600 and node.st_nlink == 1, 'retained-cache-cleanup-owner-refused')
    os.unlink(name, dir_fd=directory)


def native248_copy(origin, target, name, size, pin, deadline, owned):
    def stat_at(parent):
        return os.stat(name, dir_fd=parent, follow_symlinks=False)

    def private_file(node):
        return stat.S_ISREG(node.st_mode) and stat.S_IMODE(node.st_mode) == 0o600 and \
               node.st_uid == os.geteuid() and node.st_nlink == 1

    within(deadline)
    before = stat_at(origin)
    require(private_file(before) and before.st_size == size, 'native248-input-custody-refused')
    flags = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(name, os.O_RDONLY | flags, dir_fd=origin), 'rb') as source:
        require(native248_file_identity(os.fstat(source.fileno())) == native248_file_identity(before),
                'native248-input-identity-drift')
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | flags, 0o600, dir_fd=target)
        owned.append((name, None))
        with os.fdopen(fd, 'wb', buffering=0) as output:
            created = os.fstat(fd)
            require(private_file(created) and created.st_size == 0, 'native248-cache-file-refused')
            try:
                hasher, total = hashlib.sha256(), 0
                while block := source.read(min(1024**2, size - total + 1)):
                    within(deadline)
                    total += len(block)
                    require(total <= size and output.write(block) == len(block), 'native248-copy-refused')
                    hasher.update(block)
                require(total == size and hasher.hexdigest() == pin, 'native248-input-pin-drift')
                require(native248_file_identity(os.fstat(source.fileno())) == native248_file_identity(stat_at(origin)) ==
                        native248_file_identity(before), 'native248-input-identity-drift')
            finally:
                # Snapshot the partial as well as a complete copy while its own fd is live.
                first = sys.exception()
                try:
                    after = os.fstat(fd)
                    require(private_file(after) and retained_cache_identity(after) == retained_cache_identity(created),
                            'native248-cache-identity-drift')
                    owned[-1] = (name, native248_file_identity(after))
                except Exception:
                    if first is None:
                        raise
                    first.add_note('native248-cache-journal-uncertain')
            require(after.st_size == size and native248_file_identity(after) == native248_file_identity(stat_at(target)),
                    'native248-cache-identity-drift')
    return native248_file_identity(before), native248_file_identity(after)


def seed_native248_cache(root, cache, source_packet, deadline, receipt=None):
    """Copy only the locked package pairs into a fresh cache, before any producer runs."""
    if receipt is None:
        receipt = {}
    receipt.update(status='FAIL', cleanup='NOT_NEEDED')
    rows = native248_rows(root, source_packet, deadline)
    run = os.environ.get('GITHUB_RUN_ID', '')
    attempt = os.environ.get('GITHUB_RUN_ATTEMPT', '')
    temp_text = os.environ.get('RUNNER_TEMP', '')
    temp = Path(temp_text)
    require(re.fullmatch('[1-9][0-9]{0,19}', run) and re.fullmatch('[1-9][0-9]{0,9}', attempt) and
            temp.is_absolute() and str(temp) == temp_text and temp != Path('/') and '..' not in temp.parts,
            'native248-stage-context-refused')
    token = run + '-' + attempt
    require(cache == temp / ('development-cache-' + token), 'native248-cache-path-refused')

    with ExitStack() as stack:
        chain = []

        def hold(name, parent=None, private=False):
            within(deadline)
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(name, flags, dir_fd=parent)

            def release(_kind, first, _traceback):
                try:
                    os.close(fd)
                except BaseException as error:
                    receipt.update(status='HOLD', cleanup='UNCERTAIN')
                    if first is None or not isinstance(error, Exception) and isinstance(first, Exception):
                        raise
                    first.add_note('native248-cache-close-uncertain')

            stack.push(release)
            node = os.fstat(fd)
            require(stat.S_ISDIR(node.st_mode) and (not private or
                    (node.st_uid == os.geteuid() and stat.S_IMODE(node.st_mode) == 0o700)),
                    'native248-directory-custody-refused')
            chain.append((name, parent, fd, retained_cache_identity(node)))
            return fd

        def names(fd):
            os.lseek(fd, 0, os.SEEK_SET)
            return set(os.listdir(fd))

        def check_chain(entries):
            for name, anchor, fd, identity in entries:
                within(deadline)
                require(retained_cache_identity(os.fstat(fd)) == identity ==
                        retained_cache_identity(os.stat(name, dir_fd=anchor, follow_symlinks=False)),
                        'native248-directory-identity-drift')

        parent = hold('/')
        for part in temp.parts[1:]:
            parent = hold(part, parent)
        info = os.fstat(parent)
        require(info.st_uid == os.geteuid() and not info.st_mode & 0o022, 'native248-runner-temp-refused')
        parent_chain = list(chain)
        stage = hold(NATIVE248_DIRECTORY + token, parent, private=True)
        origin = hold('packages', stage, private=True)
        require(names(stage) == {'packages'} and names(origin) == rows.keys(),
                'native248-input-membership-refused')
        receipt.update(status='HOLD', cleanup='UNCERTAIN')
        try:
            os.mkdir(cache.name, 0o700, dir_fd=parent)
        except FileExistsError:
            receipt.update(status='FAIL', cleanup='NOT_NEEDED')
            raise
        created = os.stat(cache.name, dir_fd=parent, follow_symlinks=False)
        target = hold(cache.name, parent, private=True)
        require(retained_cache_identity(created) == retained_cache_identity(os.fstat(target)),
                'native248-cache-identity-drift')
        target_chain = [*parent_chain, chain[-1]]
        owned = []
        try:
            require(not names(target), 'native248-cache-not-empty')
            copied = {}
            for name, pins in rows.items():
                check_chain(target_chain)
                copied[name] = native248_copy(origin, target, name, *pins, deadline, owned)
            for name, (before, after) in copied.items():
                within(deadline)
                require(before == native248_file_identity(os.stat(name, dir_fd=origin, follow_symlinks=False)) and
                        after == native248_file_identity(os.stat(name, dir_fd=target, follow_symlinks=False)),
                        'native248-cache-identity-drift')
            check_chain(chain)
            require(names(stage) == {'packages'} and names(origin) == names(target) == rows.keys(),
                    'native248-final-membership-refused')
            within(deadline)
        except BaseException as first:
            try:
                check_chain(target_chain)
                # Check each named leaf against its own creation journal before unlinking.
                for name, wanted in reversed(owned):
                    check_chain(target_chain)
                    unlink_retained_cache_file(target, name, wanted, native248_file_identity)
                check_chain(target_chain)
                require(not names(target), 'native248-cache-cleanup-not-empty')
                check_chain(target_chain)
                os.rmdir(cache.name, dir_fd=parent)
                check_chain(parent_chain)
                try:
                    os.stat(cache.name, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    require(os.fstat(target).st_nlink == 0, 'native248-cache-cleanup-absence-unproven')
                else:
                    raise ValueError('native248-cache-cleanup-absence-unproven')
            except Exception:
                first.add_note('native248-cache-cleanup-uncertain')
            else:
                receipt.update(status='FAIL', cleanup='ROLLED_BACK')
            raise
    receipt.update(status='PIN_MATCH', objects=len(rows), cleanup='NOT_NEEDED')


def rollback_retained_private_cache(receipt, deadline, first):
    """Only creation-journal identities; expiry/sticky Guard means UNCERTAIN."""
    receipt['uncertain'] = True
    if 'directory' not in receipt:
        return
    control = None
    for filename, wanted in reversed(receipt['owned']):
        try:
            within(deadline)
            require(retained_cache_identity(os.fstat(receipt['directory'])) == receipt['parent'] and
                    retained_cache_identity(receipt['cache'].lstat()) == receipt['parent'],
                    'retained-cache-directory-refused')
            unlink_retained_cache_file(receipt['directory'], filename, wanted)
        except BaseException as error:
            receipt['errors'].append(error)
            if not isinstance(error, Exception) and isinstance(first, Exception):
                control = error
    try:
        within(deadline)
        os.lseek(receipt['directory'], 0, os.SEEK_SET)
        require(not os.listdir(receipt['directory']), 'retained-cache-cleanup-uncertain')
    except BaseException as error:
        receipt['errors'].append(error)
        if not isinstance(error, Exception) and isinstance(first, Exception):
            control = error
    try:
        within(deadline)
        os.close(receipt['directory'])
        receipt['directory'] = None
    except BaseException as error:
        receipt['errors'].append(error)
        if not isinstance(error, Exception) and isinstance(first, Exception):
            control = error
    if not receipt['errors']:
        receipt['uncertain'] = False
        receipt['state'] = 'ROLLED_BACK'
    else:
        try:
            BaseException.add_note(first, 'retained-cache-cleanup-uncertain')
        except BaseException as error:
            receipt['errors'].append(error)
            if not isinstance(error, Exception) and isinstance(first, Exception):
                control = error
    if control is not None:
        raise control from first


def finish_retained_private_cache(receipt, deadline):
    """Release the retained seed dirfd only after caller custody/handoff checks."""
    within(deadline)
    require(receipt['state'] == 'SEEDED' and len(receipt['owned']) == 6,
            'retained-cache-finish-state-refused')
    require(retained_cache_identity(os.fstat(receipt['directory'])) == receipt['parent'] and
            retained_cache_identity(receipt['cache'].lstat()) == receipt['parent'],
            'retained-cache-directory-refused')
    os.close(receipt['directory'])
    receipt['directory'] = None
    receipt['state'] = 'HANDED_OFF'
    receipt['uncertain'] = False


def seed_retained_private_cache(cache, source_packet, deadline, receipt, captured):
    """Fixed two-object transport plus old four, same endpoint and ownership."""
    require(type(receipt) is dict and not receipt, 'retained-cache-receipt-refused')
    receipt.update(state='VALIDATING', uncertain=True, owned=[], errors=[])
    # Caller captured early; refuse any new matching environment values as well.
    late = capture_retained_private_environment()
    within(deadline)
    names = {RETAINED_BUBBLEWRAP_PRIVATE_PREFIX + f'{tag}_{i:02d}'
             for _, _, _, tag, sizes in RETAINED_BUBBLEWRAP_PRIVATE_ROWS
             for i in range(1, len(sizes) + 1)}
    require(type(captured) is dict and len(captured) == 3 and
            all(type(name) is str for name in captured) and
            set(captured) == names and len(names) == 3 and not late,
            'retained-cache-schema-refused')
    require(source_packet['metadata_pins']['scripts/ci/inputs.lock.json'] ==
            RETAINED_BUBBLEWRAP_INPUT_SHA256, 'retained-cache-input-binding-refused')
    decoded = []
    for filename, size, pin, tag, sizes in RETAINED_BUBBLEWRAP_PRIVATE_ROWS:
        parts = []
        for i, length in enumerate(sizes, 1):
            within(deadline)
            part = captured[RETAINED_BUBBLEWRAP_PRIVATE_PREFIX + f'{tag}_{i:02d}']
            require(type(part) is str and len(part) == length and
                    re.fullmatch(r'[A-Za-z0-9+/]*={0,2}', part) is not None,
                    'retained-cache-chunk-refused')
            parts.append(part)
        text = ''.join(parts)
        within(deadline)
        try:
            body = base64.b64decode(text.encode('ascii'), validate=True)
        except (ValueError, UnicodeError):
            raise ValueError('retained-cache-base64-refused') from None
        within(deadline)
        require(len(text) == 4*((size+2)//3) and len(body) == size and
                base64.b64encode(body).decode('ascii') == text and
                hashlib.sha256(body).hexdigest() == pin, 'retained-cache-bytes-refused')
        decoded.append((filename, body))
    captured.clear()
    require(sum(len(body) for _, body in decoded) == 40994, 'retained-cache-bound-refused')
    within(deadline)
    parent = cache.lstat()
    require(stat.S_ISDIR(parent.st_mode) and stat.S_IMODE(parent.st_mode) == 0o700 and
            parent.st_uid == os.geteuid() and parent.st_gid == os.getegid(),
            'retained-cache-directory-refused')
    receipt.update(cache=cache, parent=retained_cache_identity(parent))
    receipt['directory'] = os.open(cache, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    require(retained_cache_identity(os.fstat(receipt['directory'])) == receipt['parent'] and
            not os.listdir(receipt['directory']), 'retained-cache-fresh-directory-refused')
    seed_old_four_private_cache(cache, source_packet, deadline, ownership=receipt)
    require(len(receipt['owned']) == 4, 'retained-cache-old-four-refused')
    for filename, body in decoded:
        within(deadline)
        fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                     os.O_CLOEXEC, 0o600, dir_fd=receipt['directory'])
        receipt['owned'].append((filename, None))
        try:
            node = os.fstat(fd)
            receipt['owned'][-1] = (filename, retained_cache_identity(node))
            require(stat.S_ISREG(node.st_mode) and stat.S_IMODE(node.st_mode) == 0o600 and
                    node.st_uid == os.geteuid() and node.st_gid == os.getegid() and node.st_nlink == 1,
                    'retained-cache-owner-refused')
            offset = 0
            while offset < len(body):
                within(deadline)
                written = os.write(fd, body[offset:offset+65536])
                within(deadline)
                require(type(written) is int and 0 < written <= len(body)-offset,
                        'retained-cache-write-refused')
                offset += written
            final = os.fstat(fd)
            require(retained_cache_identity(final) == retained_cache_identity(node) and
                    final.st_nlink == 1 and final.st_size == len(body), 'retained-cache-owner-refused')
        finally:
            first = sys.exception()
            try:
                os.close(fd)
            except BaseException as error:
                receipt['errors'].append(error)
                if first is None:
                    raise
                if not isinstance(error, Exception) and isinstance(first, Exception):
                    raise error from first
                BaseException.add_note(first, 'retained-cache-close-uncertain')
    expected = {r[0] for r in OLD_FOUR_PRIVATE_ROWS} | {r[0] for r in RETAINED_BUBBLEWRAP_PRIVATE_ROWS}
    within(deadline)
    os.lseek(receipt['directory'], 0, os.SEEK_SET)
    require(len(receipt['owned']) == 6 and len(expected) == 6 and
            set(os.listdir(receipt['directory'])) == expected and
            retained_cache_identity(cache.lstat()) == receipt['parent'],
            'retained-cache-membership-refused')
    for filename, wanted in receipt['owned']:
        within(deadline)
        node = os.stat(filename, dir_fd=receipt['directory'], follow_symlinks=False)
        require(retained_cache_identity(node) == wanted and node.st_nlink == 1 and
                stat.S_ISREG(node.st_mode) and stat.S_IMODE(node.st_mode) == 0o600,
                'retained-cache-owner-refused')
    receipt['state'] = 'SEEDED'


def seed_old_four_private_cache(cache, source_packet, deadline, *, ownership=None):
    """Exact old transport only; inherit J and erase chunks before native work."""
    require(ownership is None or type(ownership) is dict and type(ownership['owned']) is list and
            not ownership['owned'], 'private-cache-ownership-refused')
    within(deadline)
    header = {OLD_FOUR_PRIVATE_PREFIX + 'SCHEMA', OLD_FOUR_PRIVATE_PREFIX + 'SOURCE_EPOCH'}
    names = {OLD_FOUR_PRIVATE_PREFIX + f'{tag}_{i:02d}'
             for _, _, _, tag, count in OLD_FOUR_PRIVATE_ROWS for i in range(1, count + 1)}
    # All matching names are removed even if a surplus chunk causes refusal.
    captured = {name: os.environ.pop(name) for name in tuple(os.environ)
                if name.startswith(OLD_FOUR_PRIVATE_PREFIX)}
    within(deadline)
    require(len(captured) <= 21 and set(captured) <= names | header, 'private-cache-schema-refused')
    supplied = any(captured.get(name, '') for name in names)
    if not supplied:
        require(not captured or captured.get(OLD_FOUR_PRIVATE_PREFIX + 'SCHEMA') == '1' and
                captured.get(OLD_FOUR_PRIVATE_PREFIX + 'SOURCE_EPOCH') == '1791748800',
                'private-cache-schema-refused')
        return ()
    require(set(captured) == names | header and
            captured[OLD_FOUR_PRIVATE_PREFIX + 'SCHEMA'] == '1' and
            captured[OLD_FOUR_PRIVATE_PREFIX + 'SOURCE_EPOCH'] == '1791748800' and
            source_packet['metadata_pins']['scripts/ci/inputs.lock.json'] ==
            'beca39e04e125a0fa72dedab2dd772e048655d80c36c216a031df0a0c3852e8f',
            'private-cache-input-binding-refused')
    decoded = []
    for filename, size, pin, tag, count in OLD_FOUR_PRIVATE_ROWS:
        within(deadline)
        length = 4 * ((size + 2) // 3)
        require(count == (length + 32767) // 32768, 'private-cache-schema-refused')
        parts = []
        for i in range(1, count + 1):
            within(deadline)
            part = captured.pop(OLD_FOUR_PRIVATE_PREFIX + f'{tag}_{i:02d}')
            expected = min(32768, length - (i - 1) * 32768)
            require(type(part) is str and len(part) == expected and
                    re.fullmatch(r'[A-Za-z0-9+/]*={0,2}', part) is not None,
                    'private-cache-chunk-refused')
            parts.append(part)
        text = ''.join(parts)
        within(deadline)
        try:
            body = base64.b64decode(text.encode('ascii'), validate=True)
        except (ValueError, UnicodeError):
            raise ValueError('private-cache-base64-refused') from None
        within(deadline)
        require(base64.b64encode(body).decode('ascii') == text and len(body) == size and
                hashlib.sha256(body).hexdigest() == pin, 'private-cache-bytes-refused')
        decoded.append((filename, body))
    captured.clear()
    require(sum(len(body) for _, body in decoded) == 404428, 'private-cache-bound-refused')
    parent = cache.lstat()
    require(stat.S_ISDIR(parent.st_mode) and stat.S_IMODE(parent.st_mode) == 0o700 and
            parent.st_uid == os.geteuid(), 'private-cache-owner-refused')
    directory = os.open(cache, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    owned = [] if ownership is None else ownership['owned']
    identity = lambda node: (node.st_dev, node.st_ino, node.st_mode, node.st_uid, node.st_gid)
    try:
        require(identity(os.fstat(directory)) == identity(parent), 'private-cache-owner-refused')
        for filename, body in decoded:
            within(deadline)
            fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                         os.O_CLOEXEC, 0o600, dir_fd=directory)
            owned.append((filename, None))
            node = None
            try:
                try:
                    node = os.fstat(fd)
                except BaseException as first:
                    if ownership is not None:ownership['errors'].append(first)
                    first.add_note('private-cache-unbound-creation-cleanup-uncertain')
                    raise
                owned[-1] = (filename, identity(node))
                require(stat.S_ISREG(node.st_mode) and stat.S_IMODE(node.st_mode) == 0o600 and
                        node.st_uid == os.geteuid() and node.st_nlink == 1, 'private-cache-owner-refused')
                offset = 0
                while offset < len(body):
                    within(deadline)
                    written = os.write(fd, body[offset:offset + 65536])
                    within(deadline)
                    require(type(written) is int and written > 0, 'private-cache-write-refused')
                    offset += written
                final = os.fstat(fd)
                require(identity(final) == identity(node) and final.st_nlink == 1 and
                        final.st_size == len(body), 'private-cache-owner-refused')
            finally:
                first = sys.exception()
                try:
                    os.close(fd)
                except BaseException as error:
                    if ownership is not None:ownership['errors'].append(error)
                    if first is None:
                        raise
                    if ownership is not None and not isinstance(error, Exception) and isinstance(first, Exception):
                        raise error from first
                    first.add_note('private-cache-close-uncertain')
            require(identity(os.stat(filename, dir_fd=directory, follow_symlinks=False)) == identity(node),
                    'private-cache-owner-refused')
        within(deadline)
        require(identity(cache.lstat()) == identity(parent), 'private-cache-owner-refused')
    except BaseException as first:
        # Remove only these exact owned creations; never foreign/replaced files.
        cleanup_control = None
        for filename, wanted in reversed(owned):
            try:
                within(deadline)
                node = os.stat(filename, dir_fd=directory, follow_symlinks=False)
                if ownership is not None:
                    require(identity(os.fstat(directory)) == identity(parent) and
                            identity(cache.lstat()) == identity(parent) and node.st_nlink == 1,
                            'private-cache-owner-refused')
                if identity(node) != wanted:
                    raise ValueError('private-cache-owner-refused')
                os.unlink(filename, dir_fd=directory)
                if ownership is not None:owned.remove((filename, wanted))
            except BaseException as error:
                if ownership is not None:
                    ownership['errors'].append(error)
                    if not isinstance(error, Exception) and isinstance(first, Exception):cleanup_control = error
                first.add_note('private-cache-cleanup-uncertain')
        if cleanup_control is not None:raise cleanup_control from first
        raise
    finally:
        first = sys.exception()
        try:
            os.close(directory)
        except BaseException as error:
            if ownership is not None:ownership['errors'].append(error)
            if first is None:
                raise
            if ownership is not None and not isinstance(error, Exception) and isinstance(first, Exception):
                raise error from first
            first.add_note('private-cache-close-uncertain')

    return tuple(owned)


def private_input(path, pin, environment, limit):
    """Capture externally pinned private bootstrap bytes once, before interpretation."""
    path = Path(path).absolute()
    require(os.environ.get(environment + '_PATH') == str(path) and os.environ.get(environment + '_SHA256') == pin and
            type(pin) is str and re.fullmatch('[0-9a-f]{64}', pin) and '..' not in path.parts and
            not path.is_relative_to(ROOT) and all(not item.is_symlink() for item in path.parents),
            'bootstrap-input-binding-refused')
    node = lambda value:(value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid,
                         value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
    parent = path.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and stat.S_IMODE(parent.st_mode) == 0o700 and
            parent.st_uid == os.geteuid(), 'bootstrap-input-parent-refused')
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600 and
            before.st_nlink == 1 and before.st_uid == os.geteuid() and 0 < before.st_size <= limit,
            'bootstrap-input-file-refused')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        opened = os.fstat(fd);require(node(opened) == node(before), 'bootstrap-input-replaced')
        chunks = [];size = 0
        while True:
            raw = os.read(fd, min(65536, limit + 1 - size))
            if not raw:break
            chunks.append(raw);size += len(raw);require(size <= limit, 'bootstrap-input-bound-exceeded')
        require(node(os.fstat(fd)) == node(before), 'bootstrap-input-replaced')
        raw = b''.join(chunks)
    finally:os.close(fd)
    after = path.parent.lstat()
    require(node(path.lstat()) == node(before) and
            (after.st_dev, after.st_ino, after.st_mode, after.st_uid, after.st_gid) ==
            (parent.st_dev, parent.st_ino, parent.st_mode, parent.st_uid, parent.st_gid) and
            len(raw) == before.st_size and hashlib.sha256(raw).hexdigest() == pin, 'bootstrap-input-replaced')
    return raw


def clock_domain():
    info = time.get_clock_info('monotonic')
    require(info.monotonic and not info.adjustable and type(info.resolution) is float and
            0 < info.resolution <= 1 and 'CLOCK_MONOTONIC' in info.implementation, 'clock-domain-refused')
    with open('/proc/sys/kernel/random/boot_id', 'rb') as stream:boot = stream.read(128).strip().decode('ascii')
    require(re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot), 'clock-domain-refused')
    before = os.stat('/proc/self/ns/time');fd = os.open('/proc/self/ns/time', os.O_RDONLY | os.O_CLOEXEC)
    try:opened = os.fstat(fd)
    finally:os.close(fd)
    after = os.stat('/proc/self/ns/time')
    require((before.st_dev, before.st_ino) == (opened.st_dev, opened.st_ino) == (after.st_dev, after.st_ino),
            'clock-domain-refused')
    with open('/proc/self/timens_offsets', 'rb') as stream:offsets = stream.read(1024)
    require(len(offsets) < 1024 and {tuple(line.split()) for line in offsets.splitlines()} ==
            {(b'monotonic', b'0', b'0'), (b'boottime', b'0', b'0')}, 'clock-domain-refused')
    return {'clock_id':'CLOCK_MONOTONIC', 'boot_id':boot,
            'time_namespace_device':opened.st_dev, 'time_namespace_inode':opened.st_ino}


def workflow_clock(raw, *, entry, controller_entry=None):
    value = packet.decode(raw)
    keys = {'schema_version', 'purpose', 'source_commit', 'run_id', 'run_attempt', 'nonce',
            'issued_monotonic', 'deadline_monotonic', 'allowance_seconds', 'clock_domain',
            'issuer_source_sha256', 'issuer_workflow_commit'}
    require(type(value) is dict and set(value) == keys and type(value['schema_version']) is int and
            value['schema_version'] == 1 and value['purpose'] == 'development-workflow-clock' and
            type(value['allowance_seconds']) is int and value['allowance_seconds'] == 10800 and
            type(value['nonce']) is str and re.fullmatch('[0-9a-f]{32}', value['nonce']), 'workflow-clock-refused')
    require(type(CLOCK_ISSUER_SHA256) is str and re.fullmatch('[0-9a-f]{64}', CLOCK_ISSUER_SHA256) and
            value['issuer_source_sha256'] == CLOCK_ISSUER_SHA256, 'clock-issuer-not-registered')
    for field, env, expression in (('source_commit','GITHUB_SHA','[0-9a-f]{40}'),
            ('run_id','GITHUB_RUN_ID','[1-9][0-9]{0,19}'), ('run_attempt','GITHUB_RUN_ATTEMPT','[1-9][0-9]{0,9}'),
            ('issuer_workflow_commit','GITHUB_WORKFLOW_SHA','[0-9a-f]{40}')):
        require(type(value[field]) is str and re.fullmatch(expression, value[field]) and value[field] == os.environ.get(env),
                'workflow-clock-binding-refused')
    require(value['issuer_workflow_commit'] == value['source_commit'], 'workflow-clock-binding-refused')
    domain = value['clock_domain']
    require(type(domain) is dict and set(domain) == {'clock_id','boot_id','time_namespace_device','time_namespace_inode'} and
            type(domain['time_namespace_device']) is int and domain['time_namespace_device'] >= 0 and
            type(domain['time_namespace_inode']) is int and domain['time_namespace_inode'] > 0 and
            domain == clock_domain(), 'clock-domain-refused')
    issued, end = value['issued_monotonic'], value['deadline_monotonic']
    require(all(finite(item) and item > 0 for item in (entry, issued, end)) and
            float(end) == float(issued) + 10800 and issued <= entry <= time.monotonic() < end and
            0 <= time.monotonic() - issued < 10800, 'workflow-clock-time-refused')
    if controller_entry is not None:
        require(type(controller_entry) is float and finite(controller_entry) and
                issued <= controller_entry <= entry, 'controller-entry-refused')
    cutoff = min(end - 120, (entry if controller_entry is None else controller_entry) + 10080);within(cutoff)
    return cutoff, end


def original_argv(output, cache, pins):
    view = output / 'repository-handoff/maintained-view'
    result = ['integration']
    for flag, name in (('inputs','inputs.lock.json'), ('recipes','recipes.lock.json'), ('integration','integration.lock.json')):
        result.extend(('--' + flag, str(view / 'scripts/ci' / name), '--' + flag + '-sha256', pins['scripts/ci/' + name]))
    result.extend(('--cache',str(cache),'--output',str(output/'native'),'--integration-output',str(output/'integration')))
    return result


def composed_mode(source_packet, composition):
    require(type(composition) is str and composition in packet.COMPOSED_MODES and
            type(source_packet) is dict and type(source_packet.get('schema_version')) is int and
            source_packet['schema_version'] == 3 and type(source_packet.get('composition')) is str and
            source_packet.get('baseline_id') == packet.BASELINE_ID and source_packet.get('lineage') == packet.LINEAGE and
            type(source_packet.get('source_files')) is dict and
            len(source_packet['source_files']) == {packet.COMPOSITION:261,packet.INSTALLER_COMPOSITION:268}[composition] and
            source_packet['composition'] == composition, 'composed-packet-contract-refused')
    return composition


def composed_sources(root, source_packet, grant_raw, grant_pin, runtime_raw, output, cache, deadline, *, composition=packet.COMPOSITION):
    """Authenticate exact packet and explicit per-run contracts before allocation."""
    within(deadline)
    composed_mode(source_packet,composition)
    grant = packet.decode(grant_raw);runtime = packet.decode(runtime_raw)
    require(type(grant) is dict and grant.get('source_files') == source_packet['source_files'] and
            grant.get('policy_path') == packet.GENERIC_POLICY and grant.get('license_path') == 'LICENSE' and
            type(runtime) is dict and set(runtime) == {'cli_sha256','endpoint_identity','env'}, 'composed-grant-refused')
    handoff_path = 'scripts/ci/development/repository_handoff.py'
    raw, row = packet.read(root / handoff_path)
    require(row == source_packet['source_files'][handoff_path], 'composed-source-drift')
    name = 'development_repository_handoff'
    require(name not in sys.modules, 'composed-module-collision')
    module = types.ModuleType(name);module.__file__ = str(root / handoff_path)
    sys.modules[name] = module
    try:
        exec(compile(raw,module.__file__,'exec'),module.__dict__)
        sources = module.preflight(root,grant_raw,grant_pin,deadline=deadline)
        selected = Development.consume_zsh if composition == packet.ZSH_COMPOSITION else Development.consume
        require(grant['callbacks']['existing_consumers'] == {'path':'scripts/ci/development/controller.py',
                'module':__name__,'qualname':'Development.' + selected.__name__}, 'composed-callback-refused')
        # Authenticate all actual class methods before creating any output.
        sources.callback('existing_consumers',selected.__get__(object.__new__(Development)),deadline)
        argv = original_argv(output,cache,source_packet['metadata_pins'])
        session = module.Session(sources,output/'repository-handoff',job_deadline=deadline,cancelled=cancelled,composition=composition)
        session.view_plan(argv)
        require(module.digest(module.encoded({'argv':argv,'output':str(session.output)})) == grant['initial_invocation_sha256'] and
                module.digest(module.encoded(runtime)) == grant['actor_contract_sha256'], 'composed-grant-refused')
        for env,key in (('GITHUB_SHA','source_commit'),('GITHUB_RUN_ID','run_id'),('GITHUB_RUN_ATTEMPT','run_attempt')):
            require(os.environ.get(env) == grant[key], 'composed-grant-refused')
        authority_name = 'development_repository_authority'
        require(authority_name not in sys.modules and all(grant['callbacks'][role] ==
                {'path':'scripts/ci/development/repository_authority.py','module':authority_name,
                 'qualname':'RootCallbacks.' + role} for role in ('public_receiver','authority_provider')),
                'composed-callback-refused')
        authority = sources.module(authority_name,'scripts/ci/development/repository_authority.py')
        sys.modules[authority_name] = authority
        try:
            callbacks = authority.RootCallbacks(root,grant_raw,grant_pin,runtime_raw,session.output,
                                               deadline=deadline,session=session)
            sources.callback('public_receiver',callbacks.public_receiver,deadline)
            sources.callback('authority_provider',callbacks.authority_provider,deadline)
            sources.guard(deadline)
        except BaseException:
            sys.modules.pop(authority_name,None);raise
        return session, callbacks, runtime, argv
    except BaseException:
        sys.modules.pop(name,None);raise


def broad_source_guard(session, modules, deadline):
    """Validate explicit parent dependencies; an ambient module label is insufficient."""
    sources = session.sources;sources.guard(deadline)
    cache = {}
    for path,module in modules.items():
        require(type(module) is types.ModuleType and module.__file__ == str(sources.root/path) and
                sys.modules.get(module.__name__) is module,'broad-source-module-refused')
        sources.graph_namespace(module,path,modules,{},cache)
        literals = {}
        def literal(node):
            if isinstance(node,ast.Name) and node.id in literals:return literals[node.id]
            if isinstance(node,ast.Dict):return {literal(key):literal(value) for key,value in zip(node.keys,node.values)}
            if isinstance(node,(ast.List,ast.Tuple,ast.Set)):
                values = [literal(item) for item in node.elts]
                return values if isinstance(node,ast.List) else tuple(values) if isinstance(node,ast.Tuple) else set(values)
            if isinstance(node,ast.BinOp) and isinstance(node.op,(ast.Add,ast.Sub,ast.Mult,ast.Pow,ast.BitOr)):
                left,right = literal(node.left),literal(node.right)
                if isinstance(node.op,ast.Add):return left+right
                if isinstance(node.op,ast.Sub):return left-right
                if isinstance(node.op,ast.Mult):return left*right
                if isinstance(node.op,ast.BitOr):return left|right
                require(type(right) is int and 0 <= right <= 32,'broad-source-literal-refused');return left**right
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and isinstance(node.func.value,ast.Name) and node.func.value.id=='re' and node.func.attr=='compile':
                require(len(node.args)==1 and not node.keywords,'broad-source-literal-refused');return re.compile(literal(node.args[0]))
            return ast.literal_eval(node)
        for node in ast.parse(sources.raw[path]).body:
            if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
                try:expected = literal(node.value)
                except (ValueError,TypeError,KeyError):continue  # Runtime objects are code/identity-bound below.
                key = node.targets[0].id;literals[key] = expected
                require(type(module.__dict__.get(key)) is type(expected) and module.__dict__[key] == expected,
                        'broad-source-literal-refused')
    return sources.graph_identity(tuple(modules.values()))


def interrupt(*_):
    global CANCELLED
    CANCELLED = True
    raise KeyboardInterrupt()


def load_native(root):
    sys.path.insert(0, str(root / 'scripts/ci'))
    spec = importlib.util.spec_from_file_location('development_native_arm', root / 'scripts/ci/native_arm.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def cancelled(controller=None):
    integration = sys.modules.get('integration')
    return CANCELLED or bool(controller and controller.cancelled) or bool(integration and integration.CANCEL_REQUESTED)


def run_client(controller, root, output, cache, *, deadline=None):
    from common import base_prerequisite
    report = {'status': 'NOT RUN', 'prerequisite': {}, 'public': []}
    options = {} if deadline is None else {'deadline':deadline}
    if deadline is not None:within(deadline)
    output.mkdir(mode=0o700)
    public = output / 'adapter-status'; public.mkdir()
    try:
        prerequisite = base_prerequisite(controller, **options)
        report['prerequisite'] = prerequisite
        report['status'] = 'FAIL'
        stage = root / 'scripts/client/stage.py'
        args = [sys.executable, '-B', str(stage), 'run', '--image', prerequisite['image_id'],
                '--bootstrap', str(controller.native_out / 'bootstrap.json'),
                '--bootstrap-sha256', digest(controller.native_out / 'bootstrap.json', **options),
                '--packages', prerequisite['packages_lock'], '--packages-sha256', prerequisite['packages_sha256'],
                '--source', str(root), '--stage-sha256', digest(stage, **options), '--guard-sha256', digest(root / 'scripts/ci/source_suites.py', **options),
                '--output', str(output / 'owner-public')]
        code = command(args, output / 'private-driver.log', 420, **({'deadline':deadline} if deadline is not None else {}))
        owner = read_json(output / 'owner-public/receipt.json', **options)
        require(code == 0 and owner.get('status') == 'PASS' and owner.get('native_client_tests') == 'PASS' and
                owner.get('container_cleanup') == owner.get('controller_tmp_removed') == 'PASS' and
                owner.get('image_id') == controller.image and owner.get('packages_sha256') == prerequisite['packages_sha256'],
                'native-client-acceptance-failed')
        report['status'] = 'PASS'
    except (OSError, ValueError, KeyError, TypeError) as error:
        report['error_code'] = 'client-prerequisite-refused' if report['status'] == 'NOT RUN' else 'client-stage-failed'
        report['error_type'] = type(error).__name__
    finally:
        if cancelled(controller):
            report['status'] = 'FAIL'; report['error_code'] = 'cancelled'
        if (output / 'owner-public/receipt.json').is_file():
            report['public'].append(str((output / 'owner-public').absolute()))
        report['public'].append(str(public.absolute()))
        save(public / 'result.json', {key: value for key, value in report.items() if key != 'public'}, **options)
    return report


class Development:
    def __init__(self, root, output, cache, source_packet, *, deadline=None, composition=packet.COMPOSITION,
                 clock_nonce=None, runtime_contract=None):
        self.root, self.output, self.cache, self.packet = root, output, cache, source_packet
        self.deadline = deadline
        self.repository_capture = None
        self.publication_deadline = None
        self.repository_session = None
        self.composition, self.clock_nonce, self.runtime_contract = composition, clock_nonce, runtime_contract
        self.native_preflight_module = None
        self.report = {'schema_version': 1, 'purpose': 'same-job-native-development', 'status': 'FAIL',
                       'development_only': True, 'selected_for_release': False, 'hardware_validation': 'NOT RUN',
                       'performance_acceptance': 'NOT RUN', 'production_trust': 'NOT RUN',
                       'source_commit': os.environ.get('GITHUB_SHA'), 'initial_integration': 'NOT RUN',
                       'baseline_id':packet.BASELINE_ID, 'lineage':packet.LINEAGE, 'publication': 'NOT RUN', 'stages': {name: {'status': 'NOT RUN', 'prerequisite': 'initial-build-not-completed'}
                                                     for name in STAGES}}
        self.public = []
        self.callback_entered = False
        if composition == packet.ZSH_COMPOSITION:
            self.report['stages']['zsh-addon'] = {'status':'NOT RUN','prerequisite':'initial-build-not-completed'}
        (output / 'development-summary').mkdir()
        self.persist()

    def persist(self):
        try:
            save(self.output / 'result.json', self.report)
            save(self.output / 'development-summary/result.json', self.report)
        except BaseException:
            self.report.update(status='FAIL', error_code='durable-status-persistence-failed')
            print(json.dumps({'purpose': 'same-job-native-development', 'status': 'FAIL',
                              'error_code': 'durable-status-persistence-failed'}, sort_keys=True))
            raise

    def persist_installer(self):
        """Retain the first exception while still recording failed terminal persistence."""
        first, code = sys.exception(), self.report.get('error_code')
        try:self.persist()
        except BaseException as error:
            control = retain_installer_control(first, error)
            self.report.update(status='FAIL',status_persistence='FAIL')
            if code is not None:self.report['error_code'] = code
            else:self.report.setdefault('error_code','durable-status-persistence-failed')
            if isinstance(error,KeyboardInterrupt):self.report['cancelled'] = True
            if control is not None:self.report['cancelled'] = True
            stage = self.report['stages'].get('native-install-preflight')
            if stage is not None:stage.update(status='FAIL',status_persistence='FAIL')
            if stage is not None and control is not None:stage['persistence_secondary_control'] = control
            if first is None:raise

    def persist_zsh(self):
        """New-mode terminal writes preserve the established cause and report code."""
        first, code = sys.exception(), self.report.get('error_code')
        try:self.persist()
        except BaseException as error:
            self.report.update(status='FAIL',status_persistence='FAIL')
            if code is not None:self.report['error_code'] = code
            else:self.report.setdefault('error_code','durable-status-persistence-failed')
            if isinstance(error,KeyboardInterrupt):self.report['cancelled'] = True
            stage = self.report['stages'].get('zsh-addon')
            if stage is not None:stage.update(status='FAIL',status_persistence='FAIL')
            if first is None:raise

    def consume(self, controller):
        if self.deadline is None:signal.setitimer(signal.ITIMER_REAL, 0)
        else:
            within(self.deadline)
            signal.setitimer(signal.ITIMER_REAL, self.deadline - time.monotonic())
        require(type(self.composition) is str and self.composition in packet.COMPOSED_MODES, 'composed-packet-contract-refused')
        if self.deadline is not None and self.packet.get('schema_version') == 3:
            composed_mode(self.packet,self.composition)
        if self.composition == packet.INSTALLER_COMPOSITION:
            return self.consume_installer(controller)
        from base_stages import run_arm, run_ksm
        from virtual_stage import run_virtual
        bound_modules = None
        if self.deadline is not None:
            require(self.repository_session is not None,'composed-session-refused')
            self.repository_session.original_context(deadline=self.deadline,controller=controller)
            bound_modules = {'scripts/ci/development/'+name+'.py':sys.modules[name]
                             for name in ('common','packet','base_stages','virtual_stage')}
            bound_modules['scripts/ci/development/controller.py'] = sys.modules[__name__]
            observation = broad_source_guard(self.repository_session,bound_modules,self.deadline)
        self.callback_entered = True
        virtual_names = VIRTUAL_NAMES
        source_map = self.packet.get('source_files', {})
        virtual_pins = None
        if all('scripts/virtual/' + name in source_map for name in virtual_names):
            virtual_pins = {name: source_map['scripts/virtual/' + name]['sha256'] for name in virtual_names}
        # The initial image is still owned by Controller. It removes it only
        # after this callback returns, including after failed consumers.
        for name, action in (('ksm', run_ksm), ('arm-c01-base', run_arm), ('client', run_client), ('virtual', run_virtual)):
            if cancelled(controller):
                raise KeyboardInterrupt()
            output = self.output / name
            try:
                if self.deadline is not None:within(self.deadline)
                if bound_modules is not None:
                    require(broad_source_guard(self.repository_session,bound_modules,self.deadline) == observation,
                            'broad-source-identity-drift')
                kwargs = {'deadline':self.deadline} if self.deadline is not None else {}
                if name == 'virtual' and virtual_pins is not None:
                    # The virtual adapter borrows this field only during its call.
                    state = vars(controller)
                    missing = object()
                    previous = state.get('virtual_packet_sha256', missing)
                    try:
                        state['virtual_packet_sha256'] = virtual_pins
                        value = action(controller, self.root, output, self.cache, **kwargs)
                    finally:
                        if previous is missing:
                            state.pop('virtual_packet_sha256', None)
                        else:
                            state['virtual_packet_sha256'] = previous
                elif name == 'ksm':
                    value = action(controller, self.root, output, **kwargs)
                else:
                    value = action(controller, self.root, output, self.cache, **kwargs)
                if self.deadline is not None:within(self.deadline)
                if bound_modules is not None:
                    require(broad_source_guard(self.repository_session,bound_modules,self.deadline) == observation,
                            'broad-source-identity-drift')
                    self.repository_session.original_context(deadline=self.deadline,controller=controller)
                require(value.get('status') in ('PASS', 'FAIL', 'NOT RUN', 'CAPTURED_REQUIRES_VISUAL_REVIEW'), 'invalid-stage-status')
                require(name == 'virtual' or value['status'] != 'CAPTURED_REQUIRES_VISUAL_REVIEW', 'invalid-review-stage')
                if name == 'virtual' and value['status'] == 'PASS' and value.get('owner_status') == 'CAPTURED_REQUIRES_VISUAL_REVIEW':
                    value = dict(value, status='CAPTURED_REQUIRES_VISUAL_REVIEW', execution_status='PASS')
                for directory in value.get('public', []):
                    path = Path(directory).absolute()
                    require('..' not in path.parts and output.absolute() in path.parents and
                            path.relative_to(output.absolute()).as_posix() in PUBLIC_SELECTORS[name], 'stage-public-path-refused')
                    self.public.append(path)
                self.report['stages'][name] = {key: item for key, item in value.items() if key != 'public'}
            except KeyboardInterrupt:
                self.report['stages'][name] = {'status': 'FAIL', 'error_code': 'cancelled'}
                self.recover_public(name, output)
                raise
            except Exception as error:
                self.report['stages'][name] = {'status': 'FAIL', 'error_code': 'adapter-failed', 'error_type': type(error).__name__}
                self.recover_public(name, output)
            finally:
                self.persist()
        # Do not turn the original four-package summary into a new predicate.
        # Development failures stay authoritative in our separate aggregate.

    def zsh_module(self, controller):
        """Select only the captured pair from the same actual suspended Session."""
        composed_mode(self.packet,self.composition);within(self.deadline)
        require(self.composition == packet.ZSH_COMPOSITION,'zsh-composition-refused')
        session = self.repository_session; owner = sys.modules.get('development_repository_handoff')
        require(type(owner) is types.ModuleType and type(session) is owner.Session and
                type(session.sources) is owner.Sources and session.composition == self.composition and
                session.job_deadline == self.deadline and session.controller is controller,
                'zsh-session-refused')
        session.sources.class_state(session,'scripts/ci/development/repository_handoff.py',owner)
        session.sources.guard(self.deadline)
        session.original_context(deadline=self.deadline,controller=controller)
        graph = session.source_graph.get('zsh')
        require(type(graph) is dict and set(graph) == set(ZSH_NAMES),'zsh-graph-refused')
        for role, name in ZSH_NAMES.items():
            module = graph[role]; path = 'scripts/ci/development/' + role + '.py'
            require(type(module) is types.ModuleType and module.__name__ == name and
                    module.__file__ == str(self.root/path) and sys.modules.get(name) is module and
                    path in session.sources.raw,'zsh-graph-refused')
        module = graph['zsh_session'];callback = module.__dict__.get('run_zsh')
        require(type(callback) is types.FunctionType and callback.__module__ == ZSH_NAMES['zsh_session'] and
                callback.__qualname__ == 'run_zsh' and callback.__globals__ is module.__dict__, 'zsh-callback-refused')
        require(type(self.runtime_contract) is dict and set(self.runtime_contract) == {'cli_sha256','endpoint_identity','env'} and
                hashlib.sha256((json.dumps(self.runtime_contract,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()).hexdigest() ==
                session.sources.grant['actor_contract_sha256'],'zsh-runtime-refused')
        return module

    def consume_zsh(self, controller):
        """Zsh precedes the existing consumers under the retained original job clock."""
        output = self.output/'zsh-addon'
        completed = False
        try:
            if cancelled(controller):raise KeyboardInterrupt()
            module = self.zsh_module(controller);self.callback_entered = True
            runtime_raw = (json.dumps(self.runtime_contract,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
            value = module.run_zsh(controller,self.root,output,self.cache,
                session=self.repository_session,actor_contract_raw=runtime_raw)
            within(self.deadline)
            require(self.zsh_module(controller) is module,'zsh-graph-refused')
            require(type(value) is dict and value.get('stage') == 'zsh-addon' and value.get('status') == 'PASS' and
                    value.get('provisional') is True and value.get('hardware_status') == value.get('installation') == 'NOT RUN' and
                    value.get('selected_for_release') is False and type(value.get('cleanup')) is dict and
                    value['cleanup'].get('status') == 'PASS' and type(value.get('public')) is list and
                    len(value['public']) == 2,'zsh-result-refused')
            selected = [Path(name).absolute() for name in value['public']]
            require(set(selected) == {output/'adapter-status',output/'public'} and len(set(selected)) == 2,
                    'zsh-public-path-refused')
            self.report['stages']['zsh-addon'] = {key:item for key,item in value.items() if key != 'public'}
            self.public.extend(selected)
            completed = True
            self.consume(controller)
        except BaseException as error:
            if not completed:
                self.report['stages']['zsh-addon'] = {'status':'FAIL','error_code':'cancelled' if isinstance(error,KeyboardInterrupt)
                    else 'zsh-stage-failed','error_type':type(error).__name__}
            self.report['status'] = 'FAIL'
            if isinstance(error,KeyboardInterrupt):self.report['cancelled'] = True
            self.report.setdefault('error_code','composed-consumer-failed' if completed else 'zsh-stage-failed')
            raise
        finally:
            first, code = sys.exception(), self.report.get('error_code')
            try:self.persist()
            except BaseException:
                self.report.update(status='FAIL',status_persistence='FAIL')
                if code is not None:self.report['error_code'] = code
                if first is None:raise

    def installer_module(self, controller):
        """Use the same captured SDK classes/graph; the bridge checks actual active frames."""
        composed_mode(self.packet,self.composition);within(self.deadline)
        session = self.repository_session; owner = sys.modules.get('development_repository_handoff')
        require(type(owner) is types.ModuleType and type(session) is owner.Session and
                type(session.sources) is owner.Sources and type(session.composition) is str and
                session.composition == self.composition and session.job_deadline == self.deadline and
                session.controller is controller and type(session.native_consumer_observation) is tuple and
                len(session.native_consumer_observation) == 3 and session.native_consumer_observation[2] is controller and
                session.result['initial_exit_code'] is None, 'installer-owner-refused')
        sources = session.sources
        sources.class_state(session,'scripts/ci/development/repository_handoff.py',owner)
        sources.class_state(sources,'scripts/ci/development/repository_handoff.py',owner)
        sources.guard(self.deadline)
        session.original_context(deadline=self.deadline,controller=controller)
        graph = sources.source_graph(session)
        require(type(graph) is dict and all(type(name) is str for name in graph) and INSTALLER_PATH in graph and
                type(session.source_graph) is dict and session.source_graph.get('native_preflight') is graph[INSTALLER_PATH],
                'installer-graph-refused')
        module = graph[INSTALLER_PATH]
        require(type(module) is types.ModuleType and type(module.__name__) is str and module.__name__ == INSTALLER_NAME and
                type(module.__dict__.get('OWN')) is str and module.OWN == INSTALLER_PATH and
                type(module.__file__) is str and module.__file__ == str(self.root/INSTALLER_PATH) and
                sys.modules.get(INSTALLER_NAME) is module, 'installer-graph-refused')
        callback = module.__dict__.get('run')
        require(type(callback) is types.FunctionType and type(callback.__module__) is str and
                callback.__module__ == INSTALLER_NAME and type(callback.__qualname__) is str and
                callback.__qualname__ == 'run' and callback.__globals__ is module.__dict__, 'installer-callback-refused')
        require(INSTALLER_PATH in sources.raw and INSTALLER_PATH in sources.grant['source_files'] and
                type(module.__dict__.get('ISSUER_SHA')) is str and module.ISSUER_SHA ==
                hashlib.sha256(sources.raw['scripts/ci/development/repository_handoff.py']).hexdigest(), 'installer-issuer-refused')
        sources.graph_namespace(module,INSTALLER_PATH,graph,{}, {})
        module.namespace(module,sources.raw[INSTALLER_PATH],sources.grant['source_files'][INSTALLER_PATH]['sha256'])
        require(type(self.clock_nonce) is str and re.fullmatch('[0-9a-f]{32}',self.clock_nonce) and
                type(self.runtime_contract) is dict and set(self.runtime_contract) == {'cli_sha256','endpoint_identity','env'} and
                hashlib.sha256((json.dumps(self.runtime_contract,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()).hexdigest() ==
                sources.grant['actor_contract_sha256'], 'installer-runtime-refused')
        within(self.deadline)
        if self.native_preflight_module is not None:
            require(self.native_preflight_module is module,'installer-graph-refused')
        self.native_preflight_module = module
        return module

    def consume_installer(self, controller):
        """P0 is a limited result; unrelated broad roles remain NOT RUN."""
        self.report['execution_scope'] = 'native-install-preflight-only'
        self.report['stages']['native-install-preflight'] = {'status':'NOT RUN','scope':'preflight-only'}
        boundary = 'REGISTER'
        try:
            if cancelled(controller):raise KeyboardInterrupt()
            module = self.installer_module(controller)
            self.callback_entered = True
            boundary = 'RUN'
            value = module.run(self.repository_session,controller,self.output/'native-install-preflight',
                deadline=self.deadline,nonce=self.clock_nonce,runtime_contract=self.runtime_contract)
            boundary = 'DEADLINE'
            within(self.deadline)
            boundary = 'REAUTH'
            require(self.installer_module(controller) is module,'installer-graph-refused')
            boundary = 'RESULT'
            require(type(value) is dict and set(value) == {'status','stage','receiver','cleanup','elapsed_seconds',
                    'ABI','native_matrix','hardware_validation','selected_for_release','public'} and value['status'] == 'PASS' and
                    value['stage'] == 'native-install-preflight' and value['ABI'] == value['native_matrix'] ==
                    value['hardware_validation'] == 'NOT RUN' and value['selected_for_release'] is False and
                    type(value['public']) is list and not value['public'] and finite(value['elapsed_seconds']) and
                    value['elapsed_seconds'] >= 0 and type(value['cleanup']) is dict and
                    value['cleanup'] == {'remove_exit':0,'absent':True} and type(value['cleanup']['remove_exit']) is int and
                    type(value['cleanup']['absent']) is bool and type(value['receiver']) is dict and
                    value['receiver'].get('status') == 'PASS_NATIVE_PREFLIGHT_ONLY' and value['receiver'].get('phase') == 'complete' and
                    value['receiver'].get('ABI') == value['receiver'].get('matrix') == 'NOT_RUN', 'installer-result-refused')
            self.report['stages']['native-install-preflight'] = {
                **{key:item for key,item in value.items() if key != 'public'},'scope':'preflight-only'}
        except BaseException as error:
            interrupted = (isinstance(error,KeyboardInterrupt) or cancelled(controller) or
                BaseException.__dict__['__dict__'].__get__(error,type(error)).get('native_preflight_cancelled') is True)
            self.report['stages']['native-install-preflight'] = {'status':'FAIL','error_code':'cancelled' if interrupted else
                'installer-preflight-failed','error_type':type(error).__name__,'scope':'preflight-only'}
            try:
                self.report['stages']['native-install-preflight']['diagnostic'] = {
                    'schema_version':1,'call_boundary':boundary}
                if boundary == 'RUN':
                    state = BaseException.__dict__['__dict__'].__get__(error,type(error))
                    fact = state.get('native_preflight_run_fact')
                    if fact is not None:
                        require(type(fact) is dict and all(type(key) is str for key in fact) and set(fact) in ({'schema_version','stage','predicate','image_config'},
                            {'schema_version','stage','predicate','image_config','receiver_accept'}) and
                            type(fact['schema_version']) is int and fact['schema_version'] in ((3,4) if 'receiver_accept' in fact else (2,)) and
                            type(fact['stage']) is str and fact['stage'] in INSTALLER_RUN_STAGES and
                            type(fact['predicate']) is str and fact['predicate'] in INSTALLER_RUN_PREDICATES,
                            'installer-diagnostic-refused')
                        if fact['predicate'] in ('CONTAINER_ENV_ENV_EQUALITY', 'CONTAINER_ENV_VOLUMES_FALSEY', 'CONTAINER_ENV_HEALTHCHECK_FALSEY'):
                            require(fact['stage']=='CONTAINER_BINDING','installer-container-diagnostic-refused')
                        receiver_detail=None
                        if 'receiver_accept' in fact:
                            receiver_detail=fact['receiver_accept']
                            keys=('start_success','receiver_preflight_only','native_cleanup_pass')
                            require(fact['stage']=='RECEIVER_ACCEPT' and fact['predicate']=='P0_REFUSED' and
                                fact['image_config'] is None and type(receiver_detail) is dict and
                                all(type(key) is str for key in receiver_detail) and
                                set(receiver_detail)==(set(keys)|{'receiver_public','receiver_public_sha256'} if fact['schema_version']==4 else set(keys)) and
                                all(type(receiver_detail[key]) is bool for key in keys) and not all(receiver_detail[key] for key in keys),
                                'installer-receiver-diagnostic-refused')
                            projected={key:receiver_detail[key] for key in keys}
                            if fact['schema_version']==4:
                                public=receiver_public_record(receiver_detail['receiver_public'],receiver_detail['receiver_public_sha256'])
                                require(public is not None and receiver_detail['receiver_preflight_only'] is (public['status']=='PASS_NATIVE_PREFLIGHT_ONLY' and public['phase']=='complete' and public['ABI']==public['matrix']=='NOT_RUN'),
                                    'installer-receiver-diagnostic-refused')
                                projected.update(receiver_public=public,receiver_public_sha256=receiver_detail['receiver_public_sha256'])
                            receiver_detail=projected
                        detail = fact['image_config']
                        if fact['stage'] == 'IMAGE_HANDOFF' and fact['predicate'] == 'IMAGE_CONFIG':
                            names = ('ArgsEscaped','Cmd','Entrypoint','Env','ExposedPorts','Healthcheck','Labels','Shell','StopSignal','User','Volumes','WorkingDir')
                            kinds = ('NoneType','bool','int','float','str','list','dict','UNKNOWN')
                            require(type(detail) is dict and all(type(key) is str for key in detail) and set(detail)=={'boundary','fields'} and
                                type(detail['boundary']) is str and detail['boundary'] in ('CONFIG_TYPE','POLICY_FIELDS','UNKNOWN') and
                                type(detail['fields']) is list and len(detail['fields'])<=12 and
                                all(type(item) is dict and all(type(key) is str for key in item) and set(item)=={'name','kind'} and type(item['name']) is str and
                                    item['name'] in names and type(item['kind']) is str and item['kind'] in kinds for item in detail['fields']),
                                'installer-image-config-diagnostic-refused')
                            fields = [item['name'] for item in detail['fields']]
                            require((detail['boundary']=='POLICY_FIELDS') == bool(fields) and len(set(fields))==len(fields) and
                                tuple(fields)==tuple(name for name in names if name in fields),'installer-image-config-diagnostic-refused')
                            detail = {'boundary':detail['boundary'],'fields':[{'name':item['name'],'kind':item['kind']} for item in detail['fields']]}
                        else:require(detail is None,'installer-image-config-diagnostic-refused')
                        self.report['stages']['native-install-preflight']['diagnostic'] = {
                            'schema_version':3,'call_boundary':boundary,'run_stage':fact['stage'],
                            'run_predicate':fact['predicate'],'capture':'PASS','image_config':detail}
                        if receiver_detail is not None:
                            self.report['stages']['native-install-preflight']['diagnostic'].update(
                                schema_version=5 if 'receiver_public' in receiver_detail else 4,receiver_accept=receiver_detail)
                    elif state.get('native_preflight_run_fact_failed') is True:
                        self.report['stages']['native-install-preflight']['diagnostic'] = {
                            'schema_version':2,'call_boundary':boundary,'run_stage':None,
                            'run_predicate':None,'capture':'FAIL'}
            except BaseException as secondary:
                control = retain_installer_control(error, secondary)
                if control is not None:
                    self.report['cancelled'] = True
                    self.report['stages']['native-install-preflight']['diagnostic_secondary_control'] = control
            self.report['status'] = 'FAIL'
            if interrupted:self.report['cancelled'] = True
            self.report.setdefault('error_code','installer-preflight-cancelled' if interrupted else 'installer-preflight-failed')
            raise
        finally:self.persist_installer()

    def recover_public(self, name, output):
        """Use adapter selectors, never a raw workspace walk after cancellation."""
        try:
            if self.deadline is not None:within(self.deadline)
            if name == 'virtual':
                from virtual_stage import public_paths
                paths = public_paths(output)
            elif name in ('ksm', 'arm-c01-base'):
                from base_stages import recovery_public
                kwargs = {'deadline':self.deadline} if self.deadline is not None else {}
                paths = recovery_public(name, output, **kwargs)
            else:
                paths = []
                for directory in ('adapter-status', 'owner-public'):
                    if self.deadline is not None:within(self.deadline)
                    path = output / directory
                    selected = path.is_dir()
                    if self.deadline is not None:within(self.deadline)
                    if selected:paths.append(path)
            if self.deadline is not None:within(self.deadline)
            for value in paths:
                if self.deadline is not None:within(self.deadline)
                path = Path(value).absolute()
                require('..' not in path.parts and output.absolute() in path.parents and
                        path.relative_to(output.absolute()).as_posix() in PUBLIC_SELECTORS[name], 'stage-public-path-refused')
                if self.deadline is not None:within(self.deadline)
                if path not in self.public:
                    self.public.append(path)
                if self.deadline is not None:within(self.deadline)
            if self.deadline is not None:within(self.deadline)
        except KeyboardInterrupt:
            self.report['stages'][name]['failure_retention'] = 'FAIL'
            raise
        except Exception:
            self.report['stages'][name]['failure_retention'] = 'FAIL'

    def run(self, native, argv):
        try:
            code = native.main(argv, integration_consumers=self.consume)
            self.report['initial_exit_code'] = code
        except KeyboardInterrupt:
            self.report['cancelled'] = True
        except Exception as error:
            self.report.update(error_code='initial-execution-failed', error_type=type(error).__name__)
        finally:
            try:
                initial = read_json(self.output / 'integration/result.json')
                self.report['initial_integration'] = 'PASS' if self.report.get('initial_exit_code') == 0 and initial.get('status') == 'PASS' else 'FAIL'
                self.report['initial_cleanup'] = initial.get('owned_image_cleanup', {'status': 'NOT RUN'})
            except (OSError, ValueError):
                self.report['initial_integration'] = 'FAIL'
            self.report['callback_entered'] = self.callback_entered
            self.report['cancelled'] = self.report.get('cancelled', False) or cancelled()
            self.persist()
        return self.report

    def run_composed(self, session, callbacks, runtime_contract, argv):
        """The held Session alone owns the actual original view and sole producer."""
        composed_mode(self.packet,self.composition)
        require(type(session.composition) is str and session.composition == self.composition and
                self.deadline is not None and session.job_deadline == self.deadline and
                session.output == self.output/'repository-handoff', 'composed-session-refused')
        try:
            within(self.deadline)
            module = sys.modules.get('development_repository_handoff')
            require(type(module) is types.ModuleType and type(session) is module.Session and
                    type(session.sources) is module.Sources and session.sources.root == self.root and
                    session.sources.grant['source_files'] == self.packet['source_files'], 'composed-session-refused')
            session.sources.class_state(session,'scripts/ci/development/repository_handoff.py',module)
            session.sources.class_state(session.sources,'scripts/ci/development/repository_handoff.py',module)
            session.sources.guard(self.deadline)
            self.repository_session = session
            if self.composition == packet.INSTALLER_COMPOSITION:
                require(type(runtime_contract) is dict and runtime_contract == self.runtime_contract, 'installer-runtime-refused')
            selected = self.consume_zsh if self.composition == packet.ZSH_COMPOSITION else self.consume
            value = session.execute(argv, {'existing_consumers':selected,
                    'public_receiver':callbacks.public_receiver,'authority_provider':callbacks.authority_provider}, runtime_contract)
            session.sources.class_state(session,'scripts/ci/development/repository_handoff.py',module)
            session.sources.guard(self.deadline)
            require(type(value) is dict and set(value) == set(session.result) | {'public','phase_public'} and
                    {key:item for key,item in value.items() if key not in ('public','phase_public')} == session.result,
                    'composed-result-refused')
            status = module.status_projection(session.result)
            self.report['repository_handoff'] = status
            phase = value['phase_public']
            if status['status'] == 'PASS':
                require(type(phase) is dict and set(phase) == {'descriptor_bytes','sha256'} and
                        type(phase['descriptor_bytes']) is bytes and phase['descriptor_bytes'] == session.phase_export_raw and
                        phase['sha256'] == session.phase_export_sha256 == hashlib.sha256(phase['descriptor_bytes']).hexdigest(),
                        'composed-phase-descriptor-refused')
                self.repository_capture = (session,module.encoded(status),phase['descriptor_bytes'],phase['sha256'])
            else:require(phase is None, 'composed-phase-descriptor-refused')
            self.report['initial_exit_code'] = value['initial_exit_code']
            self.report['cancelled'] = value['cancelled']
            for name in value['public']:
                path = Path(name).absolute()
                require(path.parent == session.output and path.name in ('status','phase-public'), 'stage-public-path-refused')
                if path.name == 'phase-public':
                    require(self.repository_capture is not None,'composed-phase-descriptor-refused')
                else:self.public.append(path)
        except KeyboardInterrupt:
            self.report.update(cancelled=True,error_code=self.report.get('error_code','composed-execution-cancelled'))
        except Exception as error:
            if 'error_code' not in self.report:
                self.report.update(error_code='composed-execution-failed',error_type=type(error).__name__)
        finally:
            try:
                initial = read_json(self.output/'integration/result.json')
                self.report['initial_integration'] = 'PASS' if type(self.report.get('initial_exit_code')) is int and self.report['initial_exit_code'] == 0 and initial.get('status') == 'PASS' else 'FAIL'
                self.report['initial_cleanup'] = initial.get('owned_image_cleanup',{'status':'NOT RUN'})
            except (OSError,ValueError):self.report['initial_integration'] = 'FAIL'
            self.report['repository_handoff'] = self.report.get('repository_handoff',{'status':'FAIL','cleanup':'UNVERIFIED'})
            self.report['repository_publication'] = self.report.get('repository_publication','NOT RUN')
            self.report['callback_entered'] = self.callback_entered
            self.report['cancelled'] = self.report.get('cancelled',False) or cancelled()
            if self.composition == packet.INSTALLER_COMPOSITION:self.persist_installer()
            elif self.composition == packet.ZSH_COMPOSITION:self.persist_zsh()
            else:self.persist()
        return self.report


def public_policy():
    global POLICY
    if POLICY is None:
        path = ROOT / 'scripts/ci/integration_export.py'
        require(digest(path) == '1ae8aded5ab461b280ca1ff82047f6766d58efacf7a09c83dc84515ac7d2216c', 'public-policy-source-drift')
        spec = importlib.util.spec_from_file_location('development_public_policy', path)
        POLICY = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(POLICY)
    return POLICY


def public_tree(root, opaque_approved=None):
    require('..' not in root.parts and root.is_dir() and not root.is_symlink() and
            all(stat.S_ISDIR(path.lstat().st_mode) for path in root.parents), 'public-directory-required')
    count, size = 0, 0
    policy = public_policy()
    opaque_approved = opaque_approved or {}
    for path in root.rglob('*'):
        info = path.lstat()
        require(not path.is_symlink(), 'public-symlink-refused')
        require(not any(policy.SENSITIVE_PATH.search(part) for part in path.relative_to(root).parts), 'public-sensitive-path-refused')
        if stat.S_ISDIR(info.st_mode):
            continue
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'public-regular-file-required')
        count += 1; size += info.st_size
        require(count <= 4096 and size <= 16 * 1024**2, 'public-bundle-bound-exceeded')
        relative = path.relative_to(root).as_posix()
        source = False
        if root.name == 'public-material' and relative.startswith('source/'):
            name = relative.removeprefix('source/')
            source = name in packet.KSM_FILES
            require(source and digest(path) == read_json(ROOT / 'manifests/reviewed/ksmctl.json').get(name), 'public-gpl-source-binding-refused')
        binary = (root.name == 'public-material' and re.fullmatch(r'attempt-[12]/cachy-asahi-ksmctl-0\.1\.0-1-any\.pkg\.tar\.(xz|zst|gz)', relative)) or (
            root.name == 'public-artifacts' and relative == 'development-ARM-C01-outputs.tar.gz') or (
            root.name in ('minimal-frame', 'overlay-frame') and relative == root.name.removesuffix('-frame') + '.ppm')
        if relative in opaque_approved:
            row = opaque_approved[relative]
            require(row['bytes'] == info.st_size and row['sha256'] == digest(path), 'public-material-binding-refused')
            binary = True
        require(source or binary or path.suffix in policy.SUFFIXES, 'public-file-selector-refused')
        if source or path.suffix in policy.SUFFIXES or (relative in opaque_approved and path.suffix == '.conf'):
            text = read_regular(path, policy.FILE_LIMIT).decode('utf-8')
            require(not policy.PRIVATE_CONTENT.search(text) and
                    all(ord(char) >= 32 or char in '\n\r\t' for char in text), 'public-text-policy-refused')
        else:
            require(not re.search(rb'-----BEGIN (?:PGP PRIVATE KEY BLOCK|(?:[A-Z0-9 ]* )?PRIVATE KEY)-----',
                                  read_regular(path, 8 * 1024**2)), 'public-private-armor-refused')
    require(count > 0, 'empty-public-bundle')


PHASE_RESULT_KEYS = frozenset(('schema_version purpose status development_only selected_for_release '
    'original_B_continuity stable_promotion production_trust published_endpoint hardware_validation installation '
    'native_build repository_authority_sha256 software_environment blockers cleanup phase_receipt_sha256 '
    'phase_request_sha256 original_crypto_verification current_A_authorization repository_input_acceptance '
    'commands tool_sha256 signer namespace lineage release_sha256 release_semantics client_cases '
    'new_signature_and_database_sha256 source_sha256 metadata_sha256 public_files').split())
PHASE_LINEAGE_KEYS = frozenset(('schema_version purpose development_only original_B_continuity '
    'repository_authority_sha256 metadata_sha256 repository_source_commit archive_role input_lineage '
    'original_signer_roles original_crypto_verification phase_receipt_sha256 phase_request_sha256 '
    'current_A_authorization archives').split())
TEST_GENERATE = ['--batch','--no-options','--pinentry-mode','loopback','--passphrase','',
    '--quick-generate-key','TEST ONLY separate repository-client restage <restage@test.invalid>','ed25519','sign','1d']


def phase_filename(name, originals):
    if name in ('result.json','public-key.gpg','bundle/base.json','bundle/spec.json','bundle/release.json',
                'bundle/release.json.sig','bundle/project-license.txt','bundle/evidence/lineage.json'):return True
    if re.fullmatch(r'logs/[0-9]{3}\.(?:stdout|stderr)|envelope-(?:1|2|altered)\.json(?:\.sig)?',name):return True
    if name in {'bundle/provenance/'+package+'.json' for package in originals}:return True
    if re.fullmatch(r'bundle/repo/test-restage\.(?:db|files)(?:\.tar\.gz)?(?:\.sig)?',name):return True
    return any(re.fullmatch(re.escape('bundle/repo/'+package)+r'-[A-Za-z0-9.+_:-]+-any\.pkg\.tar\.(?:xz|zst|gz)(?:\.sig)?',name)
               for package in originals)


def phase_json_privacy(value, *, semantic=None, generation=(), deadline=None):
    """Closed semantic exceptions never change the generic credential regex."""
    policy = public_policy();count = 0
    semantic = {} if semantic is None else semantic
    require(type(semantic) is dict,'phase-json-privacy-refused')
    credentials = re.compile(r'(?:^|[_-])(?:authorization|password|passwd|passphrase|secret|private[_-]?key|token|api[_-]?key|access_token|refresh_token|client_secret)(?:$|[_-])',re.I)
    def visit(item,path=(),depth=0):
        nonlocal count
        count += 1;require(count <= 2000000 and depth <= 32,'phase-json-bound-refused')
        if deadline is not None and count % 256 == 1:within(deadline)
        if type(item) is dict:
            for key,child in item.items():
                require(type(key) is str and len(key) <= 512,'phase-json-type-refused')
                slot = path+(key,)
                if key in ('current_A_authorization','snapshot_authorization','terminal_authorization'):
                    require(slot in semantic and child == semantic[slot] and type(child) is str and
                            child in ('REVOKED','SNAPSHOT_ONLY','VALID_AT_OBSERVATION'),'phase-json-privacy-refused')
                else:require(not credentials.search(key) and not policy.PRIVATE_CONTENT.search(key),'phase-json-privacy-refused')
                visit(child,slot,depth+1)
        elif type(item) is list:
            for index,child in enumerate(item):visit(child,path+(index,),depth+1)
        elif type(item) is str:
            require(len(item) <= 4096 and all(ord(char) >= 32 or char in '\n\r\t' for char in item),'phase-json-text-refused')
            if path in generation:require(item == '--passphrase','phase-json-privacy-refused')
            else:require(not policy.PRIVATE_CONTENT.search(item),'phase-json-privacy-refused')
        else:require(item is None or type(item) in (int,bool),'phase-json-type-refused')
    visit(value)


def phase_result(value, files, descriptor, modules, *, deadline=None):
    """Structure/privacy only; actual input/crypto acceptance belongs to Session."""
    adapter, gate = modules['adapter'], modules['gate']
    sha = lambda value:type(value) is str and re.fullmatch('[0-9a-f]{64}',value)
    require(type(value) is dict and set(value) == PHASE_RESULT_KEYS and type(value['schema_version']) is int and
            value['schema_version'] == 2 and value['purpose'] == 'phase-aware-separate-test-restage' and
            value['status'] == value['repository_input_acceptance'] == value['release_semantics'] == 'PASS' and
            value['development_only'] is True and value['selected_for_release'] is value['original_B_continuity'] is False and
            value['blockers'] == [] and type(value['blockers']) is list and
            all(value[key] == 'NOT RUN' for key in ('stable_promotion','production_trust','published_endpoint',
                'hardware_validation','installation','native_build')) and
            value['current_A_authorization'] == 'REVOKED' and
            value['original_crypto_verification'] == 'independent-public-key-phase-verification', 'phase-result-refused')
    require(type(value['cleanup']) is dict and value['cleanup'] == {'status':'PASS','private_state_absent':True,
            'signer_agent_stop':'PASS'} and type(value['cleanup']['private_state_absent']) is bool and
            all(sha(value[key]) for key in ('repository_authority_sha256','metadata_sha256','phase_receipt_sha256',
                                         'phase_request_sha256','release_sha256')), 'phase-result-refused')
    require(type(value['signer']) is str and re.fullmatch('[0-9A-F]{40}',value['signer']) and
            value['namespace'] == 'test-restage.'+value['repository_authority_sha256'][:16] and
            type(value['source_sha256']) is dict and value['source_sha256'] == adapter.SOURCES and
            type(value['tool_sha256']) is dict and set(value['tool_sha256']) == set(adapter.TOOLS) and
            all(sha(item) for item in value['tool_sha256'].values()), 'phase-result-refused')
    require(type(value['software_environment']) is dict and set(value['software_environment']) == {'architecture','page_size','execution'} and
            value['software_environment']['architecture'] == 'aarch64' and type(value['software_environment']['page_size']) is int and
            value['software_environment']['page_size'] > 0 and value['software_environment']['execution'] == 'local-bounded-private-processes',
            'phase-result-refused')
    require(value['public_files'] == {name:row for name,row in descriptor['public_files'].items() if name != 'result.json'},
            'phase-public-map-refused')
    lineage = adapter.decode(files['bundle/evidence/lineage.json'])
    require(type(lineage) is dict and set(lineage) == PHASE_LINEAGE_KEYS and value['lineage'] == lineage and
            type(lineage['schema_version']) is int and lineage['schema_version'] == 2 and
            lineage['purpose'] == 'phase-aware-separate-test-signer-restaging' and lineage['development_only'] is True and
            lineage['original_B_continuity'] is False and lineage['current_A_authorization'] == 'REVOKED' and
            all(lineage[key] == value[key] for key in ('repository_authority_sha256','metadata_sha256','original_crypto_verification',
                                                       'phase_receipt_sha256','phase_request_sha256')) and
            type(lineage['repository_source_commit']) is str and re.fullmatch('[0-9a-f]{40}',lineage['repository_source_commit']) and
            type(lineage['archives']) is list and len(lineage['archives']) == 4 and
            {row.get('name') for row in lineage['archives'] if type(row) is dict} == adapter.ORIGINALS,
            'phase-lineage-refused')
    input_rows = lineage['input_lineage']
    require(type(input_rows) is list and len(input_rows) == 15 and type(lineage['original_signer_roles']) is dict and
            set(lineage['original_signer_roles']) == {'signer-A','signer-B','verifier'} and
            lineage['archive_role'] in ('baseline','updated'), 'phase-lineage-refused')
    roles = lineage['original_signer_roles']
    for role,row in roles.items():
        require(type(row) is dict and set(row) == {'fingerprint','certificate','certificate_sha256'} and
                type(row['fingerprint']) is str and re.fullmatch('[0-9A-F]{40}',row['fingerprint']) and
                sha(row['certificate_sha256']), 'phase-lineage-refused')
        gate.relative(row['certificate'])
    require(len({row['fingerprint'] for row in roles.values()}) == 3 and
            sum(row.get('signer') == 'signer-A' for row in input_rows if type(row) is dict) == 7 and
            sum(row.get('signer') == 'signer-B' for row in input_rows if type(row) is dict) == 8,
            'phase-lineage-refused')
    for row in lineage['archives']:
        require(type(row) is dict and set(row) == {'name','filename','sha256','version','original_signer','original_signature_sha256'} and
                type(row['name']) is str and row['name'] in adapter.ORIGINALS and type(row['filename']) is str and
                type(row['version']) is str and 0 < len(row['version']) <= 128 and
                re.fullmatch(re.escape(row['name']+'-'+row['version'])+r'-any\.pkg\.tar\.(xz|zst|gz)',row['filename']) and
                sha(row['sha256']) and sha(row['original_signature_sha256']) and
                row['original_signer'] == roles['signer-A' if lineage['archive_role'] == 'baseline' else 'signer-B']['fingerprint'] and
                descriptor['public_files'].get('bundle/repo/'+row['filename'],{}).get('sha256') == row['sha256'],
                'phase-lineage-refused')
    row_keys = {'path','signature','signer','data_sha256','signature_sha256','fingerprint','certificate_sha256',
                'snapshot_integrity','snapshot_authorization','terminal_authorization'}
    semantic = {('current_A_authorization',):'REVOKED'}
    for number,row in enumerate(input_rows):
        require(type(row) is dict and set(row) == row_keys and row['signer'] in ('signer-A','signer-B') and
                row['snapshot_integrity'] == 'VALID' and row['snapshot_authorization'] == 'SNAPSHOT_ONLY' and
                row['terminal_authorization'] == ('REVOKED' if row['signer'] == 'signer-A' else 'VALID_AT_OBSERVATION') and
                type(row['fingerprint']) is str and re.fullmatch('[0-9A-F]{40}',row['fingerprint']) and
                row['fingerprint'] == lineage['original_signer_roles'][row['signer']].get('fingerprint') and
                row['certificate_sha256'] == lineage['original_signer_roles'][row['signer']].get('certificate_sha256') and
                all(sha(row[key]) for key in ('data_sha256','signature_sha256','certificate_sha256')),
                'phase-lineage-refused')
        gate.relative(row['path']);gate.relative(row['signature'])
        semantic[('input_lineage',number,'snapshot_authorization')] = 'SNAPSHOT_ONLY'
        semantic[('input_lineage',number,'terminal_authorization')] = row['terminal_authorization']
    phase_json_privacy(lineage,semantic=semantic,deadline=deadline)
    commands = value['commands'];require(type(commands) is list and 0 < len(commands) <= 256,'phase-command-refused')
    exceptions = []
    for number,row in enumerate(commands):
        require(type(row) is dict and set(row) == {'argv','exit_code','expected','stdout','stdout_sha256','stderr','stderr_sha256'} and
                type(row['argv']) is list and 0 < len(row['argv']) <= 64 and
                all(type(arg) is str and len(arg) <= 4096 and '\0' not in arg for arg in row['argv']) and
                type(row['exit_code']) is int and (type(row['expected']) is int and row['expected'] == row['exit_code'] == 0 or
                type(row['expected']) is str and row['expected'] == 'nonzero' and row['exit_code'] != 0), 'phase-command-refused')
        executable = Path(row['argv'][0]);family = executable.name
        require(executable.is_absolute() and executable.parent in (Path('/usr/bin'),Path('/bin')) and
                (family in adapter.TOOLS or re.fullmatch(r'python3\.[0-9]+',family)),'phase-command-refused')
        if '--passphrase' in row['argv']:
            require(family == 'gpg' and row['argv'][1:] == TEST_GENERATE,'phase-command-refused')
            exceptions.append(('commands',number,'argv',5))
        for stream in ('stdout','stderr'):
            require(row[stream] == f'logs/{number:03d}.{stream}' and row[stream] in files and
                    sha(row[stream+'_sha256']) and adapter.digest(files[row[stream]]) == row[stream+'_sha256'],
                    'phase-command-log-refused')
    phase_json_privacy(value,semantic={('current_A_authorization',):'REVOKED',
        **{('lineage',)+slot:expected for slot,expected in semantic.items()}},generation=tuple(exceptions),deadline=deadline)
    expected_cases = ('cold-readonly','apply-1','repeat-readonly','apply-2','signed-rollback-rejected',
                      'signed-same-sequence-change-rejected','wrong-namespace-rejected')
    require(type(value['client_cases']) is list and len(value['client_cases']) == 7 and
            tuple(row.get('name') for row in value['client_cases'] if type(row) is dict) == expected_cases and
            all(set(row) == {'name','result','expected_rejection','checkpoint_before','checkpoint_after','command_record'} and
                row['result'] == 'PASS' and type(row['command_record']) is int and 0 <= row['command_record'] < len(commands) and
                all(row[key] is None or sha(row[key]) for key in ('checkpoint_before','checkpoint_after'))
                for row in value['client_cases']), 'phase-client-result-refused')
    rejections = (None,None,None,None,'metadata sequence rollback',
                  'same sequence has altered metadata bytes','metadata namespace/signer differs from external pin')
    checkpoints = None
    for number,row in enumerate(value['client_cases']):
        before,after = row['checkpoint_before'],row['checkpoint_after']
        require(row['expected_rejection'] == rejections[number] and
                (before is None if number == 0 else before == checkpoints) and
                (after is not None and after != before if number in (1,3) else after == before) and
                commands[row['command_record']]['expected'] == ('nonzero' if number >= 4 else 0),
                'phase-client-result-refused')
        checkpoints = after
    for name in files:
        gate.relative(name)
    require(adapter.digest(files['bundle/release.json']) == value['release_sha256'] and
            value['new_signature_and_database_sha256'] == {Path(name).name:row['sha256']
                for name,row in descriptor['public_files'].items() if name.startswith('bundle/repo/') and
                ('.pkg.tar.' not in name or name.endswith('.sig'))}, 'phase-result-refused')
    return value


def phase_modules(sources, graph):
    phase = graph['phase']
    require(type(phase) is dict and set(phase) == {'dependencies','phases','gate','adapter'},
            'phase-module-refused')
    files = {'scripts/port/repository-native-handoff/entry.py':graph['entry']}
    selected = {'scripts/port/repository-client-phase-stage/'+name+'.py':module for name,module in phase.items()}
    files.update(selected)
    compiled = {}
    for path,module in selected.items():
        require(type(module) is types.ModuleType and module.__file__ == str(sources.root/path),
                'phase-module-refused')
        # The dependency loader keeps these namespaces private throughout the Session.
        sources.graph_namespace(module,path,files,{},compiled)
    return phase


def phase_capture(development, deadline):
    require(development.repository_capture is not None,'phase-return-authority-required')
    session,status_raw,descriptor_raw,descriptor_sha = development.repository_capture
    module = sys.modules.get('development_repository_handoff')
    require(type(module) is types.ModuleType and type(session) is module.Session and
            type(session.sources) is module.Sources and session.sources.root == development.root and
            session.sources.grant['source_files'] == development.packet['source_files'], 'phase-return-authority-required')
    session.sources.class_state(session,'scripts/ci/development/repository_handoff.py',module)
    session.sources.class_state(session.sources,'scripts/ci/development/repository_handoff.py',module)
    session.sources.guard(deadline)
    observation = session.native_consumer_observation
    require(session.used is True and type(observation) is tuple and len(observation) == 3 and
            type(observation[0]) is types.FrameType and type(observation[1]) is types.FrameType and
            observation[2] is session.controller and session.original_scope is None,
            'phase-return-authority-required')
    native_frame, run_frame, controller = observation
    original = session.source_graph['original'];caller = native_frame.f_back
    require(native_frame.f_code is original['native_arm'].main.__code__ and
            native_frame.f_globals is original['native_arm'].__dict__ and
            run_frame.f_code is original['integration'].Controller.run.__code__ and
            run_frame.f_globals is original['integration'].__dict__ and
            type(controller) is original['integration'].Controller and
            native_frame.f_locals.get('controller') is controller and run_frame.f_locals.get('self') is controller and
            type(caller) is types.FrameType and caller.f_code is module.Session.execute.__code__ and
            caller.f_globals is module.__dict__ and caller.f_locals.get('self') is session and
            type(caller.f_locals.get('code')) is int and caller.f_locals['code'] == 0,
            'phase-return-authority-required')
    status = module.status_projection(module.decode(status_raw))
    require(module.encoded(status) == status_raw and status == session.result == development.report['repository_handoff'] and
            status['status'] == status['cleanup'] == status['input_acceptance'] == status['restage'] == 'PASS' and
            status['initial_exit_code'] == 0 and status['cancelled'] is False and status['error_code'] is None and
            status['execution_grant_sha256'] == session.sources.grant_pin and all(status[key] == session.sources.grant[key]
                for key in ('source_commit','run_id','run_attempt','actor_contract_sha256','initial_invocation_sha256')) and
            development.report['initial_integration'] == development.report['initial_cleanup'].get('status') == 'PASS' and
            not cancelled(), 'phase-return-authority-required')
    require(type(descriptor_raw) is bytes and 0 < len(descriptor_raw) <= packet.FILE_LIMIT and
            module.digest(descriptor_raw) == descriptor_sha == session.phase_export_sha256 and
            descriptor_raw == session.phase_export_raw, 'phase-descriptor-refused')
    descriptor = module.decode(descriptor_raw)
    require(set(descriptor) == {'path','receipt_sha256','receipt_bytes','public_files'} and
            module.encoded(descriptor) == descriptor_raw and descriptor['path'] == str(development.output/'repository-handoff/phase-public') and
            type(descriptor['receipt_bytes']) is int and 0 < descriptor['receipt_bytes'] <= packet.FILE_LIMIT and
            type(descriptor['receipt_sha256']) is str and re.fullmatch('[0-9a-f]{64}',descriptor['receipt_sha256']) and
            type(descriptor['public_files']) is dict and 0 < len(descriptor['public_files']) <= 513,
            'phase-descriptor-refused')
    return phase_files(Path(descriptor['path']),descriptor,phase_modules(session.sources,session.source_graph),deadline)


def phase_public_privacy(files, value, adapter, deadline):
    policy = public_policy()
    export = ['--batch','--no-options','--export',value['signer']]
    key_exports = [row for row in value['commands']
                   if Path(row['argv'][0]).name == 'gpg' and row['argv'][1:] == export]
    public_key = files.get('public-key.gpg')
    require(len(key_exports) == 1 and key_exports[0]['expected'] == key_exports[0]['exit_code'] == 0
            and public_key and files.get(key_exports[0]['stdout']) == public_key,
            'phase-public-key-export-refused')
    key_log = key_exports[0]['stdout']
    for name,raw in files.items():
        within(deadline)
        if name in ('result.json','bundle/evidence/lineage.json'):continue  # Strict typed validation above.
        if name.endswith('.json'):phase_json_privacy(adapter.decode(raw),deadline=deadline)
        elif (name.startswith('logs/') and name != key_log) or name.endswith('.txt'):
            text = raw.decode('utf-8');require(not policy.PRIVATE_CONTENT.search(text) and
                all(ord(char) >= 32 or char in '\n\r\t' for char in text),'phase-public-privacy-refused')
        else:require(not re.search(rb'-----BEGIN (?:PGP PRIVATE KEY BLOCK|(?:[A-Z0-9 ]* )?PRIVATE KEY)-----|\((?:protected-|shadowed-)?private-key',raw),
                     'phase-public-privacy-refused')


def phase_files(root, descriptor, modules, deadline):
    """Bounded immutable byte custody; this helper alone confers no Session authority."""
    gate,adapter = modules['gate'],modules['adapter']
    gate.tree(root,descriptor['public_files'])
    root_node = root.lstat();files = {};total = 0
    directories = {root,*[root/parent for name in descriptor['public_files'] for parent in Path(name).parents]}
    directory_nodes = {}
    for directory in directories:
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and
                stat.S_IMODE(info.st_mode) == 0o700,'phase-public-type-refused')
        directory_nodes[directory] = (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid)
    for name,row in descriptor['public_files'].items():
        within(deadline);gate.relative(name)
        require(type(row) is dict and set(row) == {'sha256','bytes'} and type(row['bytes']) is int and
                0 <= row['bytes'] <= packet.FILE_LIMIT and type(row['sha256']) is str and re.fullmatch('[0-9a-f]{64}',row['sha256']) and
                phase_filename(name,adapter.ORIGINALS), 'phase-public-map-refused')
        info = (root/name).lstat()
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o644,'phase-public-type-refused')
        raw = read_regular(root/name,packet.FILE_LIMIT,deadline=deadline)
        require(len(raw) == row['bytes'] and adapter.digest(raw) == row['sha256'],'phase-public-bytes-refused')
        total += len(raw);require(total <= packet.TOTAL_LIMIT,'phase-public-bound-refused');files[name] = raw
    require(root.lstat() == root_node and 'result.json' in files and
            descriptor['public_files']['result.json'] == {'bytes':descriptor['receipt_bytes'],'sha256':descriptor['receipt_sha256']},
            'phase-public-custody-refused')
    gate.tree(root,descriptor['public_files'])
    for directory,before in directory_nodes.items():
        info = directory.lstat()
        require(before == (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid),'phase-public-custody-refused')
    value = phase_result(adapter.decode(files['result.json']),files,descriptor,modules,deadline=deadline)
    require(files['result.json'] == adapter.encoded(value) and files['bundle/evidence/lineage.json'] == adapter.encoded(value['lineage']),
            'phase-result-canonical-required')
    phase_public_privacy(files,value,adapter,deadline)
    within(deadline)
    return files


def phase_bundle(files, deadline):
    """Publish exactly the captured validated bytes; no mutable path reread."""
    target = io.BytesIO()
    with tarfile.open(fileobj=target,mode='w:gz') as archive:
        for name,raw in sorted(files.items()):
            within(deadline);info = tarfile.TarInfo('phase-public/'+name)
            info.size = len(raw);info.mode = 0o644;info.uid = info.gid = info.mtime = 0
            archive.addfile(info,io.BytesIO(raw))
            require(target.tell() <= packet.FILE_LIMIT,'compressed-bundle-bound-exceeded')
    within(deadline);raw = target.getvalue()
    require(len(raw) <= packet.FILE_LIMIT,'compressed-bundle-bound-exceeded')
    return raw


def publish(development, bundle, emit=print):
    """Only existing producers' explicit public selectors reach workflow logs."""
    report = development.report
    roots = list(development.public)
    native = development.output / 'native'
    if native.is_dir():
        roots.append(native)
    initial = development.output / 'integration/public'
    if initial.is_dir():
        roots.extend(initial / name for name in ('fixtures', 'signer', 'lifecycle', 'repository', 'onboarding', 'desktop', 'source-suites', 'summary')
                     if (initial / name).is_dir())
        try:
            initial_status = read_json(development.output / 'integration/result.json')
        except (OSError, ValueError):
            initial_status = {}
        for directory, stage in (('fixture-archives', 'fixtures'), ('signer-public-artifacts', 'signer'), ('repository-public-artifacts', 'repository')):
            path = initial / directory
            if path.exists() or initial_status.get('stages', {}).get(stage, {}).get('status') == 'PASS':
                roots.append(path)
    records = []
    if development.packet.get('schema_version') == 3:
        try:
            require(development.publication_deadline is not None,'publication-deadline-required')
            data = phase_bundle(phase_capture(development,development.publication_deadline),development.publication_deadline)
            pin = hashlib.sha256(data).hexdigest();name = 'development-repository-handoff-phase-public'
            emit(f'CACHY_ASAHI_EVIDENCE_BEGIN {name} sha256={pin} bytes={len(data)}')
            emit(base64.encodebytes(data).decode(),end='')
            emit(f'CACHY_ASAHI_EVIDENCE_END {name}')
            records.append({'name':name,'archive_root':'phase-public','sha256':pin,'bytes':len(data),'status':'PASS'})
            report['repository_publication'] = 'PASS'
        except Exception as error:
            development.repository_capture = None
            report['repository_publication'] = 'FAIL'
            records.append({'name':'development-repository-handoff-phase-public','status':'FAIL',
                            'error_code':'bounded-phase-publication-failed','error_type':type(error).__name__})
    for root in roots:
        try:
            # The original bootstrap exporter alone has the preexisting
            # context/GPG exclusion; new stages must supply explicit trees.
            if root != native:
                if root.parent == initial and root.name in ('fixture-archives', 'signer-public-artifacts', 'repository-public-artifacts'):
                    from initial_artifacts import receive
                    received = receive(ROOT, development.output / 'integration', root)
                    public_tree(root, {**received['opaque_approved'], **received['text_approved']})
                else:
                    public_tree(root)
            data = bundle(root)
            require(len(data) <= 8 * 1024**2, 'compressed-bundle-bound-exceeded')
            name = 'development-' + root.relative_to(development.output).as_posix().replace('/', '-')
            pin = hashlib.sha256(data).hexdigest()
            emit(f'CACHY_ASAHI_EVIDENCE_BEGIN {name} sha256={pin} bytes={len(data)}')
            emit(base64.encodebytes(data).decode(), end='')
            emit(f'CACHY_ASAHI_EVIDENCE_END {name}')
            records.append({'name': name, 'archive_root': root.name, 'sha256': pin, 'bytes': len(data), 'status': 'PASS'})
        except Exception as error:
            records.append({'name': 'development-' + root.relative_to(development.output).as_posix().replace('/', '-'),
                            'status': 'FAIL', 'error_code': 'bounded-publication-failed', 'error_type': type(error).__name__})
    report['bundles'] = records
    report['publication'] = 'PASS' if records and all(row['status'] == 'PASS' for row in records) else 'FAIL'
    stages = report['stages']
    required = (report.get('initial_integration') == 'PASS' and report.get('initial_cleanup', {}).get('status') == 'PASS'
                and not report.get('cancelled') and report['publication'] == 'PASS')
    if development.packet.get('schema_version') == 3:
        repository = report.get('repository_handoff',{})
        required = required and repository.get('status') == repository.get('cleanup') == repository.get('restage') == repository.get('input_acceptance') == 'PASS' and report.get('repository_publication') == 'PASS'
    required = required and all(stages[name]['status'] == 'PASS' for name in STAGES[:-1])
    if development.composition == packet.ZSH_COMPOSITION:
        required = required and stages.get('zsh-addon',{}).get('status') == 'PASS'
    if development.composition == packet.INSTALLER_COMPOSITION:required = False
    virtual = stages['virtual']['status']
    report['status'] = ('CAPTURED_REQUIRES_VISUAL_REVIEW' if virtual == 'CAPTURED_REQUIRES_VISUAL_REVIEW' else 'PASS') if required and virtual in ('PASS', 'CAPTURED_REQUIRES_VISUAL_REVIEW') else 'FAIL'
    save(development.output / 'result.json', report)
    summary = development.output / 'development-summary'; summary.mkdir(exist_ok=True)
    save(summary / 'result.json', report)
    try:
        public_tree(summary)
        data = bundle(summary); pin = hashlib.sha256(data).hexdigest()
        emit(f'CACHY_ASAHI_EVIDENCE_BEGIN development-observed-summary sha256={pin} bytes={len(data)}')
        emit(base64.encodebytes(data).decode(), end='')
        emit('CACHY_ASAHI_EVIDENCE_END development-observed-summary')
    except Exception:
        report.update(status='FAIL', publication='FAIL', error_code='final-summary-publication-failed')
        save(development.output / 'result.json', report)
        save(summary / 'result.json', report)
    emit(json.dumps(report, sort_keys=True))
    return report['status'] in ('PASS', 'CAPTURED_REQUIRES_VISUAL_REVIEW')


def close_boundary(development, previous, timer):
    """Own pending delivery until cancellation has a durable terminal receipt."""
    global CANCELLED
    def remember(*_):
        global CANCELLED
        CANCELLED = True
    failed = False
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, set(previous))
    # Previous default handlers cannot resume before pending delivery is
    # observed and recorded. The closing handlers only remember signals.
    for sig in previous:
        try:
            signal.signal(sig, remember)
        except KeyboardInterrupt:
            CANCELLED = failed = True
        except Exception:
            failed = True
    try:
        signal.setitimer(signal.ITIMER_REAL, *timer)
    except KeyboardInterrupt:
        CANCELLED = failed = True
    except Exception:
        failed = True
    if signal.sigpending() & set(previous):
        CANCELLED = True
    try:
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
    except KeyboardInterrupt:
        CANCELLED = failed = True
    except Exception:
        failed = True
    def record_failure():
        if development is None:
            print(json.dumps({'purpose':'same-job-native-development','status':'FAIL','execution':'NOT RUN',
                'error_code':'composed-boundary-finalization-failed','cancelled':CANCELLED},sort_keys=True))
            return
        development.report.update(status='FAIL', cancelled=CANCELLED)
        if 'error_code' not in development.report:development.report['error_code'] = 'terminal-finalization-failed'
        development.repository_capture = None
        if development.composition == packet.INSTALLER_COMPOSITION:development.persist_installer()
        elif development.composition == packet.ZSH_COMPOSITION:development.persist_zsh()
        else:development.persist()
        print(json.dumps(development.report, sort_keys=True))
    if failed or CANCELLED:
        record_failure()
    for sig, handler in previous.items():
        try:
            signal.signal(sig, handler)
        except KeyboardInterrupt:
            CANCELLED = failed = True
        except Exception:
            failed = True
    if failed or CANCELLED:
        record_failure()
    return failed or CANCELLED


def retire_installer_module(session, development):
    """Retire only the exact Session graph member; leave foreign registry entries intact."""
    if session is None:return True
    composition = getattr(session,'composition',None)
    require(type(composition) is str and composition in packet.COMPOSED_MODES, 'installer-retirement-refused')
    if composition != packet.INSTALLER_COMPOSITION:return True
    owner = sys.modules.get('development_repository_handoff')
    require(type(owner) is types.ModuleType and type(session) is owner.Session and
            type(session.sources) is owner.Sources and type(session.source_graph) is dict, 'installer-retirement-refused')
    module = session.source_graph.get('native_preflight')
    if module is None:
        # Registration may roll back the graph while retaining a foreign registry entry.
        return sys.modules.get(INSTALLER_NAME) is None and (development is None or development.native_preflight_module is None)
    require(type(module) is types.ModuleType and type(module.__name__) is str and module.__name__ == INSTALLER_NAME and
            type(module.__dict__.get('OWN')) is str and module.OWN == INSTALLER_PATH and
            type(module.__file__) is str and module.__file__ == str(session.sources.root/INSTALLER_PATH) and
            (development is None or development.native_preflight_module is None or development.native_preflight_module is module),
            'installer-retirement-refused')
    registered = sys.modules.get(INSTALLER_NAME)
    if registered is module:del sys.modules[INSTALLER_NAME]
    elif registered is not None:return False
    return True


def retire_zsh_modules(session):
    """Retain unresolved helper custody; retire only this exact Session's healthy pair."""
    if session is None:return True
    composition = getattr(session,'composition',None)
    require(type(composition) is str and composition in packet.COMPOSED_MODES,'zsh-retirement-refused')
    if composition != packet.ZSH_COMPOSITION:return True
    owner = sys.modules.get('development_repository_handoff')
    require(type(owner) is types.ModuleType and type(session) is owner.Session and
            type(session.sources) is owner.Sources,'zsh-retirement-refused')
    session.sources.class_state(session,'scripts/ci/development/repository_handoff.py',owner)
    return session.retire_zsh()


def composed_main(args, pins, *, entry):
    """Root bootstrap inputs are mandatory; construction/preflight never starts actors."""
    global CANCELLED
    native248 = os.environ.pop(NATIVE248_REQUIRED, None)
    retained_chunks = capture_retained_private_environment()
    require(all(getattr(args,name,None) is not None for name in ('clock','clock_sha256','execution_grant',
            'execution_grant_sha256','runtime_contract','runtime_contract_sha256')), 'composed-bootstrap-required')
    composition = getattr(args,'composition',packet.COMPOSITION)
    require(type(composition) is str and composition in packet.COMPOSED_MODES, 'composed-packet-contract-refused')
    if native248 is not None:
        old = [name for name in os.environ if name.startswith(OLD_FOUR_PRIVATE_PREFIX) or
               name == 'CACHY_NATIVE349_INPUTS_SSH_PRIVATE_KEY']
        for name in old:
            os.environ.pop(name)
        require(native248 == '1' and composition == packet.COMPOSITION and not retained_chunks and not old,
                'native248-route-refused')
    clock_raw = private_input(args.clock,args.clock_sha256,'DEVELOPMENT_CLOCK',16*1024)
    deadline, workflow_end = workflow_clock(clock_raw,entry=entry,
        controller_entry=getattr(args,'controller_entry_monotonic',None))
    previous_timer = signal.getitimer(signal.ITIMER_REAL)
    require(previous_timer == (0.0,0.0),'active-enclosing-timer-refused')
    previous = {sig:signal.getsignal(sig) for sig in (signal.SIGINT,signal.SIGTERM,signal.SIGALRM)}
    development = session = None
    native248_receipt = {}
    try:
        for sig in previous:signal.signal(sig,interrupt)
        within(deadline);signal.setitimer(signal.ITIMER_REAL,deadline-time.monotonic())
        source_packet = packet.preflight_composed(ROOT,args.packet,args.development_sha256,os.environ.get('GITHUB_SHA',''),composition=composition)
        composed_mode(source_packet,composition)
        within(deadline)
        require(all(source_packet['metadata_pins'].get(name) == pin for name,pin in pins.items()), 'runtime-metadata-pins-drift')
        if args.check_only:
            print('composed development source packet verified; execution NOT RUN')
            return 0
        grant_raw = private_input(args.execution_grant,args.execution_grant_sha256,'DEVELOPMENT_EXECUTION_GRANT',packet.FILE_LIMIT)
        within(deadline)
        runtime_raw = private_input(args.runtime_contract,args.runtime_contract_sha256,'DEVELOPMENT_RUNTIME_CONTRACT',16*1024)
        within(deadline)
        output, cache = args.output.absolute(), args.cache.absolute()
        require('..' not in output.parts and '..' not in cache.parts and
                all(not p.is_symlink() for p in (cache,*cache.parents,*output.parents)) and
                not output.exists() and not output.is_symlink(), 'fresh-output-required')
        require(not any(a.is_relative_to(b) for a,b in ((output,ROOT),(cache,ROOT),(output,cache),(cache,output))),
                'disjoint-output-cache-required')
        require(Path.cwd().resolve() == ROOT, 'authenticated-checkout-cwd-required')
        session, callbacks, runtime, argv = composed_sources(ROOT,source_packet,grant_raw,args.execution_grant_sha256,
                                                            runtime_raw,output,cache,deadline,composition=composition)
        within(deadline)
        if native248:
            seed_native248_cache(ROOT, cache, source_packet, deadline, native248_receipt)
        output.mkdir(mode=0o700)
        if not native248:
            cache.mkdir(mode=0o700, exist_ok=True)
        if composition == packet.INSTALLER_COMPOSITION:
            seed_receipt = {}
            try:
                seed_retained_private_cache(cache,source_packet,deadline,seed_receipt,retained_chunks)
                development = Development(ROOT,output,cache,source_packet,deadline=deadline,composition=composition,
                    clock_nonce=packet.decode(clock_raw)['nonce'],runtime_contract=runtime)
                development.report.update(source_packet_sha256=args.development_sha256,composition=composition,
                                          execution_grant_sha256=args.execution_grant_sha256)
                finish_retained_private_cache(seed_receipt,deadline)
            except BaseException as first:
                rollback_retained_private_cache(seed_receipt,deadline,first)
                raise
        else:
            if not native248:
                seed_old_four_private_cache(cache,source_packet,deadline)
            development = Development(ROOT,output,cache,source_packet,deadline=deadline,composition=composition,
                clock_nonce=packet.decode(clock_raw)['nonce'],runtime_contract=runtime)
            development.report.update(source_packet_sha256=args.development_sha256,composition=composition,
                                      execution_grant_sha256=args.execution_grant_sha256)
            if native248:
                development.report['native248_retained_inputs'] = native248_receipt
        development.run_composed(session,callbacks,runtime,argv)
        publication_end = min(workflow_end,time.monotonic()+120)
        development.publication_deadline = publication_end
        within(publication_end);signal.setitimer(signal.ITIMER_REAL,publication_end-time.monotonic())
        evidence = session.sources.module('development_log_evidence','scripts/ci/log_evidence.py')
        code = 0 if publish(development,evidence.bundle) else 1
        within(publication_end)
        return code
    except BaseException:
        if development is not None:
            development.report.update(status='FAIL',publication='FAIL')
            if CANCELLED:development.report['cancelled'] = True
            if 'error_code' not in development.report:development.report['error_code'] = 'composed-boundary-failed'
            if composition == packet.INSTALLER_COMPOSITION:development.persist_installer()
            elif composition == packet.ZSH_COMPOSITION:development.persist_zsh()
            else:development.persist()
        else:
            summary = {'purpose':'same-job-native-development','status':'FAIL','execution':'NOT RUN',
                       'error_code':'composed-bootstrap-refused'}
            if native248_receipt:
                summary['native248_retained_inputs'] = native248_receipt
                if native248_receipt['status'] != 'PIN_MATCH':
                    summary['error_code'] = 'native248-seed-refused'
            print(json.dumps(summary,sort_keys=True),flush=True)
        raise
    finally:
        retirement_failed = False
        first = sys.exception()
        try:
            retirement_failed = not retire_installer_module(session,development)
            if composition == packet.ZSH_COMPOSITION:
                retirement_failed = not retire_zsh_modules(session) or retirement_failed
        except BaseException as error:
            retirement_failed = True
            if isinstance(error,KeyboardInterrupt):
                CANCELLED = True
        if retirement_failed and development is not None:
            key = 'zsh_retirement' if composition == packet.ZSH_COMPOSITION else 'native_preflight_retirement'
            code = 'zsh-retirement-failed' if composition == packet.ZSH_COMPOSITION else 'installer-retirement-failed'
            development.report.update(status='FAIL',**{key:'FAIL'})
            development.report.setdefault('error_code',code)
            development.repository_capture = None
            try:
                if composition == packet.INSTALLER_COMPOSITION:development.persist_installer()
                elif composition == packet.ZSH_COMPOSITION:development.persist_zsh()
                else:development.persist()
            except BaseException:
                if first is None:raise
        try:
            try:closing_failed = close_boundary(development,previous,previous_timer)
            except BaseException as error:
                if composition == packet.COMPOSITION or first is None:raise
                closing_failed = True
                if isinstance(error,KeyboardInterrupt):CANCELLED = True
                if development is not None:
                    development.report.update(status='FAIL',terminal_finalization='FAIL')
                    development.report.setdefault('error_code','terminal-finalization-failed')
                    development.repository_capture = None
            if closing_failed or retirement_failed:
                # A finally exception overrides a provisional successful return.
                if first is None or composition == packet.COMPOSITION:raise ValueError('composed-finalization-failed')
        finally:
            if session is not None:
                for name in ('development_repository_authority','development_repository_handoff'):
                    sys.modules.pop(name,None)


def main(argv=None):
    entry = time.monotonic()
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('inputs-sha256', 'recipes-sha256', 'integration-sha256', 'development-sha256'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--packet', type=Path, default=ROOT / 'scripts/ci/development/packet.lock.json')
    parser.add_argument('--cache', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--check-only', action='store_true')
    parser.add_argument('--composition',choices=packet.COMPOSED_MODES,required=True)
    parser.add_argument('--controller-entry-monotonic',type=float)
    for name in ('clock','execution-grant','runtime-contract'):
        parser.add_argument('--'+name,type=Path)
        parser.add_argument('--'+name+'-sha256')
    args = parser.parse_args(argv)
    pins = {'scripts/ci/inputs.lock.json': args.inputs_sha256, 'scripts/ci/recipes.lock.json': args.recipes_sha256,
            'scripts/ci/integration.lock.json': args.integration_sha256}
    if args.composition is not None:return composed_main(args,pins,entry=entry)
    require(args.controller_entry_monotonic is None, 'controller-entry-requires-composition')
    try:
        source_packet = packet.preflight(ROOT, args.packet, args.development_sha256, os.environ.get('GITHUB_SHA', ''))
        require(all(source_packet['metadata_pins'].get(name) == pin for name, pin in pins.items()), 'runtime-metadata-pins-drift')
    except (OSError, ValueError, KeyError, TypeError):
        print(json.dumps({'purpose': 'same-job-native-development', 'status': 'FAIL', 'source_preflight': 'FAIL',
                          'execution': 'NOT RUN', 'error_code': 'reviewed-source-packet-refused'}, sort_keys=True))
        raise
    if args.check_only:
        print('development source packet verified; execution NOT RUN')
        return 0
    output, cache = args.output.absolute(), args.cache.absolute()
    require('..' not in output.parts and '..' not in cache.parts and not cache.is_symlink() and
            not any(p.is_symlink() for p in cache.parents), 'safe-output-cache-required')
    require(not output.exists() and not output.is_symlink() and not any(p.is_symlink() for p in output.parents), 'fresh-output-required')
    require(ROOT not in output.parents and ROOT not in cache.parents and output not in cache.parents and cache not in output.parents and output != cache,
            'disjoint-output-cache-required')
    output.mkdir(mode=0o700)
    cache.mkdir(mode=0o700, exist_ok=True)
    development = Development(ROOT, output, cache, source_packet)
    development.report['source_packet_sha256'] = args.development_sha256
    previous = {sig: signal.signal(sig, interrupt) for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM)}
    previous_timer = signal.getitimer(signal.ITIMER_REAL)
    code = 1
    finalization_failed = False
    try:
        native = load_native(ROOT)
        native_args = ['integration', '--inputs-sha256', args.inputs_sha256, '--recipes-sha256', args.recipes_sha256,
                       '--integration-sha256', args.integration_sha256, '--integration-output', str(output / 'integration'),
                       '--cache', str(cache), '--output', str(output / 'native')]
        signal.setitimer(signal.ITIMER_REAL, 3000)
        development.run(native, native_args)
        signal.setitimer(signal.ITIMER_REAL, 0)
        from log_evidence import bundle
        try:
            code = 0 if publish(development, bundle) else 1
        except KeyboardInterrupt:
            development.report.update(status='FAIL', cancelled=True, publication='FAIL', error_code='publication-cancelled')
            with_signal = {sig: signal.signal(sig, signal.SIG_IGN) for sig in previous}
            try:
                development.persist()
                print(json.dumps(development.report, sort_keys=True))
            finally:
                for sig, handler in with_signal.items():
                    signal.signal(sig, handler)
            code = 1
    finally:
        finalization_failed = close_boundary(development, previous, previous_timer)
    return 1 if finalization_failed else code


if __name__ == '__main__':
    import builtins

    if __builtins__ is builtins:
        __builtins__ = vars(builtins)
    try:
        sys.exit(main())
    except (ValueError, OSError, KeyError, TypeError, KeyboardInterrupt):
        print('FAIL: development boundary/source refusal', file=sys.stderr)
        sys.exit(1)
