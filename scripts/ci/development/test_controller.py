#!/usr/bin/env python3
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import FunctionType, ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import controller
from common import save


def maintained_packet_model(composition, rows=None, **fields):
    """Real current path membership; inert model metadata, never native authority."""
    packet = controller.packet
    if rows is None:
        initial = json.loads((controller.ROOT / packet.INITIAL).read_bytes())
        rows = {name: {'sha256': controller.hashlib.sha256((controller.ROOT/name).read_bytes()).hexdigest(),
                       'mode': (controller.ROOT/name).stat().st_mode & 0o777}
                for name in packet.composed_paths(initial, composition)}
    expected = {packet.COMPOSITION:261, packet.INSTALLER_COMPOSITION:268}[composition]
    if len(rows) != expected:
        raise AssertionError('model requires the exact current Source path set')
    return {'schema_version':3, 'composition':composition, 'baseline_id':packet.BASELINE_ID,
            'lineage':packet.LINEAGE, 'source_files':dict(rows), **fields}


class Native248CacheTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.temp = self.root / 'runner'
        self.temp.mkdir(mode=0o700)
        self.origin = self.temp / (controller.NATIVE248_DIRECTORY + '45-2') / 'packages'
        self.origin.parent.mkdir(mode=0o700)
        self.origin.mkdir(mode=0o700)
        self.cache = self.temp / 'development-cache-45-2'
        self.payload = {'test-1-any.pkg.tar.xz':b'test bytes', 'test-1-any.pkg.tar.xz.sig':b'signature bytes'}
        self.rows = {name:(len(raw),controller.hashlib.sha256(raw).hexdigest())
                     for name,raw in self.payload.items()}
        for name,raw in self.payload.items():
            path = self.origin / name
            path.write_bytes(raw)
            path.chmod(0o600)
        env = patch.dict(os.environ, RUNNER_TEMP=str(self.temp), GITHUB_RUN_ID='45', GITHUB_RUN_ATTEMPT='2')
        env.start()
        self.addCleanup(env.stop)

    def seed(self):
        self.receipt = {}
        with patch.object(controller, 'native248_rows', return_value=self.rows):
            controller.seed_native248_cache(self.root, self.cache, {}, time.monotonic() + 10, self.receipt)

    def test_exact_source_lock_selects_496_package_and_signature_rows(self):
        key = 'scripts/ci/inputs.lock.json'
        actual = {'metadata_pins':{key:controller.packet.BASELINE_INPUTS}}
        rows = controller.native248_rows(controller.ROOT, actual, time.monotonic() + 10)
        self.assertEqual(len(rows), 496)
        self.assertEqual(sum(size for size, _ in rows.values()), 702251555)
        self.assertEqual(len([name for name in rows if name.endswith('.sig')]), 248)
        self.assertIn('bubblewrap-0.13.0-1-aarch64.pkg.tar.xz.sig', rows)
        with self.assertRaisesRegex(ValueError, 'native248-input-lock-refused'):
            controller.native248_rows(controller.ROOT, {'metadata_pins':{key:'0'*64}}, time.monotonic() + 10)

    def test_exact_owned_cache_copy_leaves_stage_unchanged(self):
        self.seed()
        self.assertEqual(self.receipt, {'status':'PIN_MATCH', 'objects':2, 'cleanup':'NOT_NEEDED'})
        self.assertEqual(set(self.cache.iterdir()), {self.cache / name for name in self.rows})
        self.assertEqual(self.cache.stat().st_mode & 0o777, 0o700)
        for name,raw in self.payload.items():
            clone = self.cache / name
            self.assertEqual(clone.read_bytes(), raw)
            self.assertEqual(clone.stat().st_mode & 0o777, 0o600)
            self.assertNotEqual(clone.stat().st_ino, (self.origin / name).stat().st_ino)
            self.assertEqual((self.origin / name).read_bytes(), raw)

    def test_full_membership_is_rechecked_after_the_directory_expands(self):
        size, pin = next(iter(self.rows.values()))
        raw = next(iter(self.payload.values()))
        for number in range(494):
            name = f'test-package-number-{number:03d}-1-any.pkg.tar.xz'
            leaf = self.origin / name
            leaf.write_bytes(raw)
            leaf.chmod(0o600)
            self.rows[name] = (size, pin)
        self.seed()
        self.assertEqual(len(list(self.cache.iterdir())), 496)

    def test_missing_extra_and_unsafe_stage_refuse_before_cache_creation(self):
        sample = self.origin / next(iter(self.rows))
        saved = self.root / 'saved'
        sample.rename(saved)
        with self.assertRaisesRegex(ValueError, 'native248-input-membership-refused'):
            self.seed()
        saved.rename(sample)
        extra = self.origin / 'extra'
        extra.touch()
        with self.assertRaisesRegex(ValueError, 'native248-input-membership-refused'):
            self.seed()
        extra.unlink()
        self.origin.chmod(0o755)
        with self.assertRaisesRegex(ValueError, 'native248-directory-custody-refused'):
            self.seed()
        self.assertFalse(self.cache.exists())

    def test_same_size_hash_drift_rolls_back_the_fresh_cache(self):
        sample = self.origin / next(iter(self.rows))
        sample.write_bytes(b'x' * sample.stat().st_size)
        with self.assertRaisesRegex(ValueError, 'native248-input-pin-drift'):
            self.seed()
        self.assertEqual(self.receipt, {'status':'FAIL', 'cleanup':'ROLLED_BACK'})
        self.assertFalse(self.cache.exists())
        sample.write_bytes(self.payload[sample.name])
        self.seed()

    def test_mid_copy_failure_removes_the_completed_leaf_and_owned_partial(self):
        from contextlib import contextmanager

        real_fdopen = os.fdopen
        writers = 0

        @contextmanager
        def partial(stream):
            def fail_write(data):
                self.assertEqual(stream.write(data[:3]), 3)
                raise OSError('fixture mid-copy error')

            with stream:
                yield SimpleNamespace(write=fail_write)

        def open_with_failure(fd, mode, *args, **kwargs):
            nonlocal writers
            stream = real_fdopen(fd, mode, *args, **kwargs)
            if mode == 'wb':
                writers += 1
                if writers == 2:
                    return partial(stream)
            return stream

        with patch.object(controller.os, 'fdopen', side_effect=open_with_failure), \
             self.assertRaisesRegex(OSError, 'fixture mid-copy error'):
            self.seed()
        self.assertEqual(writers, 2)
        self.assertEqual(self.receipt, {'status':'FAIL', 'cleanup':'ROLLED_BACK'})
        self.assertFalse(self.cache.exists())
        self.assertEqual({n:(self.origin / n).read_bytes() for n in self.rows}, self.payload)

    def test_hardlinked_source_refused_and_external_bytes_preserved(self):
        sample = self.origin / next(iter(self.rows))
        anchor = self.root / 'elsewhere'
        os.link(sample, anchor)
        with self.assertRaisesRegex(ValueError, 'native248-input-custody-refused'):
            self.seed()
        self.assertEqual(anchor.read_bytes(), self.payload[sample.name])

    def test_preexisting_cache_symlink_refused_without_touching_target(self):
        other = self.root / 'other'
        other.mkdir(mode=0o700)
        self.cache.symlink_to(other, target_is_directory=True)
        with self.assertRaises(FileExistsError):
            self.seed()
        self.assertEqual(self.receipt, {'status':'FAIL', 'cleanup':'NOT_NEEDED'})
        self.assertEqual(list(other.iterdir()), [])

    def test_replaced_cache_directory_refuses_and_never_writes_replacement(self):
        copy = controller.native248_copy
        displaced = self.root / 'displaced'

        def change(*args):
            result = copy(*args)
            if not displaced.exists():
                self.cache.rename(displaced)
                self.cache.mkdir(mode=0o700)
            return result

        with patch.object(controller, 'native248_copy', side_effect=change), \
             self.assertRaisesRegex(ValueError, 'native248-directory-identity-drift'):
            self.seed()
        self.assertEqual(self.receipt, {'status':'HOLD', 'cleanup':'UNCERTAIN'})
        self.assertEqual(list(self.cache.iterdir()), [])
        name = next(iter(self.rows))
        self.assertEqual({p.name:p.read_bytes() for p in displaced.iterdir()}, {name:self.payload[name]})

    def test_replaced_cache_leaf_is_preserved_and_reports_hold(self):
        copy = controller.native248_copy
        name = next(iter(self.rows))
        leaf = self.cache / name
        displaced = self.root / 'original'

        def replace(*args):
            result = copy(*args)
            if args[2] == name:
                leaf.rename(displaced)
                leaf.write_bytes(b'foreign bytes')
                leaf.chmod(0o600)
            return result

        with patch.object(controller, 'native248_copy', side_effect=replace), \
             self.assertRaisesRegex(ValueError, 'native248-cache-identity-drift'):
            self.seed()
        self.assertEqual(self.receipt, {'status':'HOLD', 'cleanup':'UNCERTAIN'})
        self.assertEqual(leaf.read_bytes(), b'foreign bytes')
        self.assertEqual(displaced.read_bytes(), self.payload[name])
        self.assertEqual(list(self.cache.iterdir()), [leaf])

    def test_unknown_rollback_keeps_hold_and_preserves_first_error(self):
        name = next(iter(self.rows))
        sample = self.origin / name
        sample.write_bytes(b'x' * sample.stat().st_size)
        with patch.object(controller.os, 'rmdir', side_effect=PermissionError('fixture cleanup refused')), \
             self.assertRaisesRegex(ValueError, 'native248-input-pin-drift') as first:
            self.seed()
        self.assertEqual(self.receipt, {'status':'HOLD', 'cleanup':'UNCERTAIN'})
        self.assertIn('native248-cache-cleanup-uncertain', first.exception.__notes__)
        self.assertEqual(list(self.cache.iterdir()), [])

    def test_directory_close_failure_invalidates_rollback_receipt(self):
        name = next(iter(self.rows))
        sample = self.origin / name
        sample.write_bytes(b'x' * sample.stat().st_size)
        real_close = os.close

        def fail_deleted_cache_close(fd):
            before = os.fstat(fd)
            real_close(fd)
            if controller.stat.S_ISDIR(before.st_mode) and before.st_nlink == 0:
                raise OSError('fixture ambiguous directory retirement')

        with patch.object(controller.os, 'close', side_effect=fail_deleted_cache_close), \
             self.assertRaisesRegex(ValueError, 'native248-input-pin-drift') as first:
            self.seed()
        self.assertEqual(self.receipt, {'status':'HOLD', 'cleanup':'UNCERTAIN'})
        self.assertIn('native248-cache-close-uncertain', first.exception.__notes__)
        self.assertFalse(self.cache.exists())

    def test_invalid_and_mixed_selectors_are_erased_before_private_bootstrap(self):
        packet = controller.packet
        for selector, mode, additional in (
            ('0', packet.COMPOSITION, {}),
            ('1', packet.INSTALLER_COMPOSITION, {}),
            ('1', packet.COMPOSITION, {controller.OLD_FOUR_PRIVATE_PREFIX + 'SCHEMA':'fixture'}),
            ('1', packet.COMPOSITION, {controller.RETAINED_BUBBLEWRAP_PRIVATE_PREFIX + 'PACKAGE_01':'fixture'}),
            ('1', packet.COMPOSITION, {'CACHY_NATIVE349_INPUTS_SSH_PRIVATE_KEY':'fixture'}),
        ):
            environment = {controller.NATIVE248_REQUIRED:selector, **additional}
            args = SimpleNamespace(composition=mode, clock='clock', clock_sha256='pin', execution_grant='grant',
                                   execution_grant_sha256='pin', runtime_contract='runtime', runtime_contract_sha256='pin')
            with self.subTest(mode=mode, selector=selector, mixed=tuple(additional)), \
                 patch.dict(os.environ, environment), patch.object(controller, 'private_input') as capture:
                with self.assertRaisesRegex(ValueError, 'native248-route-refused'):
                    controller.composed_main(args, {}, entry=time.monotonic())
                capture.assert_not_called()
                self.assertTrue(set(environment).isdisjoint(os.environ))


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.output = self.root / 'output'; self.output.mkdir()
        self.dev = controller.Development(self.root, self.output, self.root / 'cache', {})
        self.initial = SimpleNamespace(cancelled=False, installed='sha256:' + 'a' * 64)
        controller.CANCELLED = False
        self.events = []
        self.base = ModuleType('base_stages'); self.virtual = ModuleType('virtual_stage')
        self.base.run_ksm = self.stage('ksm')
        self.base.run_arm = self.stage('arm-c01-base')
        self.virtual.run_virtual = self.stage('virtual', 'CAPTURED_REQUIRES_VISUAL_REVIEW')
        self.modules = patch.dict(sys.modules, {'base_stages': self.base, 'virtual_stage': self.virtual})
        self.modules.start(); self.addCleanup(self.modules.stop)
        self.client = patch.object(controller, 'run_client', self.stage('client'))
        self.client.start(); self.addCleanup(self.client.stop)

    def stage(self, name, status='PASS'):
        def action(initial, root, output, *args):
            self.assertIsNotNone(initial.installed)
            self.events.append(name)
            output.mkdir()
            directory = 'owner-public' if name == 'client' else 'adapter-status' if name == 'virtual' else 'public'
            public = output / directory; public.mkdir()
            save(public / 'result.json', {'status':status})
            return {'status':status,'prerequisite':{'status':'PASS'},'public':[str(public)]}
        return action

    def native(self, initial_pass=True, cleanup_pass=True):
        def main(argv, integration_consumers):
            integration_consumers(self.initial)
            self.events.append('cleanup')
            self.initial.installed = None
            (self.output / 'integration').mkdir()
            save(self.output / 'integration/result.json', {'status':'PASS' if initial_pass and cleanup_pass else 'FAIL',
                                                         'owned_image_cleanup':{'status':'PASS' if cleanup_pass else 'FAIL'}})
            return 0 if initial_pass and cleanup_pass else 1
        return SimpleNamespace(main=main)

    def bundle(self, root):
        return (root / 'result.json').read_bytes()

    def publish(self, bundle=None):
        return controller.publish(self.dev, bundle or self.bundle, emit=lambda *args,**kwargs:None)

    def test_consumers_run_before_cleanup_and_review_is_preserved(self):
        self.dev.run(self.native(), [])
        self.assertEqual(self.events, ['ksm','arm-c01-base','client','virtual','cleanup'])
        self.assertIsNone(self.initial.installed)
        self.assertTrue(self.publish())
        self.assertEqual(self.dev.report['status'], 'CAPTURED_REQUIRES_VISUAL_REVIEW')
        self.assertEqual(self.dev.report['hardware_validation'], 'NOT RUN')

    def test_followup_success_cannot_erase_initial_failure(self):
        self.dev.run(self.native(initial_pass=False), [])
        self.assertFalse(self.publish())
        self.assertEqual(self.dev.report['initial_integration'], 'FAIL')
        self.assertEqual(self.dev.report['status'], 'FAIL')

    def test_successful_capture_adapter_cannot_erase_visual_review(self):
        original = self.stage('virtual')
        def capture(*args):
            return dict(original(*args), owner_status='CAPTURED_REQUIRES_VISUAL_REVIEW', visual_review='REQUIRED')
        self.virtual.run_virtual = capture
        self.dev.run(self.native(), [])
        self.assertTrue(self.publish())
        self.assertEqual(self.dev.report['status'], 'CAPTURED_REQUIRES_VISUAL_REVIEW')

    def test_virtual_pins_only_live_during_virtual_call(self):
        pins = {name: f'{index + 1:064x}' for index,name in enumerate(controller.VIRTUAL_NAMES)}
        source = {'source_files':{'scripts/virtual/'+name:{'sha256':pin} for name,pin in pins.items()}}
        missing, supplied = object(), {'previous': 'value'}
        cases = (None, ValueError('modeled adapter failure'), KeyboardInterrupt())
        for index,error in enumerate(cases):
            for previous in (missing, supplied):
                with self.subTest(error=type(error).__name__, prior=previous is supplied):
                    output = self.root / f'virtual-pin-{index}-{previous is supplied}'
                    output.mkdir()
                    development = controller.Development(self.root,output,self.root/'cache',source)
                    initial = SimpleNamespace(cancelled=False,installed='sha256:'+'a'*64)
                    if previous is supplied:initial.virtual_packet_sha256 = supplied
                    before = vars(initial).copy()
                    ksm, virtual = self.stage('ksm'), self.stage('virtual')
                    def prior_state():
                        self.assertEqual(vars(initial),before)
                        if previous is supplied:self.assertIs(initial.virtual_packet_sha256,supplied)
                    def run_ksm(*args):
                        prior_state()
                        return ksm(*args)
                    def run_virtual(*args):
                        self.assertEqual(initial.virtual_packet_sha256,pins)
                        if error is not None:raise error
                        return virtual(*args)
                    with patch.object(self.base,'run_ksm',run_ksm),patch.object(self.virtual,'run_virtual',run_virtual), \
                            patch.object(development,'recover_public',side_effect=lambda *args:prior_state()):
                        if isinstance(error,KeyboardInterrupt):
                            with self.assertRaises(KeyboardInterrupt) as caught:development.consume(initial)
                            self.assertIs(caught.exception,error)
                        else:
                            development.consume(initial)
                    prior_state()
                    expected = 'PASS' if error is None else 'FAIL'
                    self.assertEqual(development.report['stages']['ksm']['status'],'PASS')
                    self.assertEqual(development.report['stages']['virtual']['status'],expected)

    def test_cleanup_failure_is_authoritative(self):
        self.dev.run(self.native(cleanup_pass=False), [])
        self.assertFalse(self.publish())
        self.assertEqual(self.dev.report['initial_cleanup']['status'], 'FAIL')

    def test_inconsistent_pass_summary_with_failed_cleanup_is_refused(self):
        native = self.native()
        original = native.main
        def inconsistent(*args, **kwargs):
            original(*args, **kwargs)
            save(self.output / 'integration/result.json', {'status':'PASS', 'owned_image_cleanup':{'status':'FAIL'}})
            return 0
        native.main = inconsistent
        self.dev.run(native, [])
        self.assertFalse(self.publish())
        self.assertEqual(self.dev.report['status'], 'FAIL')

    def test_one_followup_failure_does_not_suppress_other_independent_stages(self):
        self.base.run_ksm = self.stage('ksm', 'FAIL')
        self.dev.run(self.native(), [])
        self.assertIn('virtual', self.events)
        self.assertFalse(self.publish())
        self.assertEqual(self.dev.report['stages']['ksm']['status'], 'FAIL')

    def test_missing_installed_prerequisite_remains_named_not_run(self):
        self.virtual.run_virtual = self.stage('virtual', 'NOT RUN')
        self.dev.run(self.native(), [])
        self.assertFalse(self.publish())
        self.assertEqual(self.dev.report['stages']['virtual']['status'], 'NOT RUN')

    def test_adapter_exception_is_fixed_failure_without_exception_content(self):
        def fail(*args): raise ValueError('untrusted confidential content')
        self.base.run_ksm = fail
        self.dev.run(self.native(), [])
        self.assertIn('virtual', self.events)
        self.assertNotIn('confidential', json.dumps(self.dev.report))
        self.assertFalse(self.publish())

    def test_public_path_escape_refused(self):
        def fail(initial, root, output):
            return {'status':'PASS','public':[str(self.root / 'outside')]}
        self.base.run_ksm = fail
        self.dev.run(self.native(), [])
        self.assertEqual(self.dev.report['stages']['ksm']['status'], 'FAIL')
        self.assertFalse(self.publish())

    def test_private_descendant_is_not_a_public_selector(self):
        def unsafe(initial, root, output):
            path = output / 'unselected-private/.gnupg/private-keys-v1.d'
            path.mkdir(parents=True)
            (path / 'mock.key').write_text('synthetic fixture')
            return {'status':'PASS','public':[str(output / 'unselected-private')]}
        self.base.run_ksm = unsafe
        self.dev.run(self.native(), [])
        self.assertEqual(self.dev.report['stages']['ksm']['status'], 'FAIL')
        self.assertFalse(self.publish())
        self.assertFalse(any('unselected-private' in row['name'] for row in self.dev.report['bundles']))

    def test_sensitive_content_inside_an_allowed_selector_is_not_published(self):
        original = self.stage('ksm')
        def unsafe(*args):
            value = original(*args)
            path = Path(value['public'][0]) / '.gnupg/private-keys-v1.d'
            path.mkdir(parents=True); (path / 'mock.key').write_text('synthetic fixture')
            return value
        self.base.run_ksm = unsafe
        self.dev.run(self.native(), [])
        self.assertFalse(self.publish())
        self.assertEqual(self.dev.report['publication'], 'FAIL')

    def test_unknown_suffix_cannot_publish_private_armor(self):
        original = self.stage('ksm')
        def unsafe(*args):
            value = original(*args)
            (Path(value['public'][0]) / 'certificate.asc').write_text('-----BEGIN PGP PRIVATE KEY BLOCK-----\nsynthetic\n')
            return value
        self.base.run_ksm = unsafe
        self.dev.run(self.native(), [])
        self.assertFalse(self.publish())
        self.assertEqual(self.dev.report['publication'], 'FAIL')

    def test_publication_failure_turns_success_into_failure(self):
        self.dev.run(self.native(), [])
        def fail(root):
            if root.name == 'public': raise ValueError('oversize required material')
            return self.bundle(root)
        self.assertFalse(self.publish(fail))
        self.assertEqual(self.dev.report['publication'], 'FAIL')
        self.assertEqual(json.loads((self.output / 'development-summary/result.json').read_text())['status'], 'FAIL')

    def test_final_summary_failure_rewrites_durable_status(self):
        self.dev.run(self.native(), [])
        def fail(root):
            if root.name == 'development-summary': raise OSError()
            return self.bundle(root)
        self.assertFalse(self.publish(fail))
        self.assertEqual(json.loads((self.output / 'result.json').read_text())['status'], 'FAIL')

    def test_late_restoration_cancellation_rewrites_durable_terminal_summary(self):
        self.dev.run(self.native(), []); self.assertTrue(self.publish())
        import signal
        thrown = []
        def restoration(sig, handler):
            if handler == signal.SIG_DFL and not thrown:
                thrown.append(True); raise KeyboardInterrupt()
        with patch.object(signal, 'pthread_sigmask', return_value=set()), patch.object(signal, 'sigpending', return_value=set()), \
                patch.object(signal, 'setitimer'), patch.object(signal, 'signal', side_effect=restoration):
            with patch('builtins.print'):
                self.assertTrue(controller.close_boundary(self.dev, {signal.SIGINT:signal.SIG_DFL, signal.SIGTERM:signal.SIG_DFL}, (0,0)))
        report = json.loads((self.output / 'development-summary/result.json').read_text())
        self.assertEqual(report['status'], 'FAIL'); self.assertTrue(report['cancelled'])

    def test_pending_delivery_interrupt_at_unmask_is_recorded_before_old_handlers(self):
        self.dev.run(self.native(), []); self.assertTrue(self.publish())
        import signal
        delivered = []
        def masking(operation, mask):
            if operation == signal.SIG_SETMASK and not delivered:
                delivered.append(True); raise KeyboardInterrupt()
            return set()
        with patch.object(signal, 'pthread_sigmask', side_effect=masking), patch.object(signal, 'sigpending', return_value=set()), \
                patch.object(signal, 'setitimer'), patch.object(signal, 'signal') as restoring, patch('builtins.print'):
            self.assertTrue(controller.close_boundary(self.dev, {signal.SIGINT:signal.SIG_DFL}, (0,0)))
        report = json.loads((self.output / 'development-summary/result.json').read_text())
        self.assertEqual(report['status'], 'FAIL'); self.assertTrue(report['cancelled'])

    def test_cancelled_callback_stops_followups_and_retains_failure(self):
        def cancel(initial, root, output):
            controller.CANCELLED = True
            raise KeyboardInterrupt()
        self.base.run_ksm = cancel
        self.dev.run(self.native(), [])
        self.assertEqual(self.dev.report['stages']['ksm']['status'], 'FAIL')
        self.assertEqual(self.dev.report['stages']['arm-c01-base']['status'], 'NOT RUN')
        self.assertFalse(self.publish())
        self.assertEqual(json.loads((self.output / 'development-summary/result.json').read_text())['status'], 'FAIL')

    def test_public_tree_rejects_symlink_hardlink_and_nonregular(self):
        import os
        directory = self.root / 'projection'; directory.mkdir()
        source = directory / 'receipt.json'; source.write_text('{}')
        link = directory / 'link'; link.symlink_to(source)
        with self.assertRaises(ValueError): controller.public_tree(directory)
        link.unlink(); os.link(source, link)
        with self.assertRaises(ValueError): controller.public_tree(directory)
        link.unlink(); source.unlink(); os.mkfifo(directory / 'fifo')
        with self.assertRaises(ValueError): controller.public_tree(directory)


class ComposedForwardingTests(unittest.TestCase):
    """Inert stages model forwarding; namespace/frame guards have separate real-source tests."""
    def setUp(self):
        ControllerTests.setUp(self)
        self.alarm=patch.object(controller.signal,'setitimer');self.alarm.start();self.addCleanup(self.alarm.stop)
        self.J=controller.time.monotonic()+300
        self.dev.deadline=self.J
        self.contexts=[]
        self.dev.repository_session=SimpleNamespace(original_context=lambda **kw:self.contexts.append(kw))
        self.guard=patch.object(controller,'broad_source_guard',return_value=('SOURCE MODEL',))
        self.guard.start();self.addCleanup(self.guard.stop)
        self.parent_modules=patch.dict(sys.modules,{'common':sys.modules['common'],'packet':controller.packet})
        self.parent_modules.start();self.addCleanup(self.parent_modules.stop)

    def stage(self,name,status='PASS'):
        base=ControllerTests.stage(self,name,status)
        def action(*args,deadline=None):
            self.assertEqual(deadline,self.J)
            return base(*args)
        return action

    def test_fixed_deadline_reaches_four_stages_and_alarm_is_preserved(self):
        with patch.object(controller.signal,'setitimer') as timer:
            self.dev.consume(self.initial)
        self.assertEqual(self.events,['ksm','arm-c01-base','client','virtual'])
        self.assertEqual(len(self.contexts),5)
        self.assertTrue(all(row=={'deadline':self.J,'controller':self.initial} for row in self.contexts))
        self.assertTrue(all(call.args[1]>0 for call in timer.call_args_list))
        self.assertEqual(self.dev.deadline,self.J)

    def test_expired_cutoff_refuses_before_any_stage(self):
        self.dev.deadline=controller.time.monotonic()-1
        with self.assertRaises(ValueError):self.dev.consume(self.initial)
        self.assertEqual(self.events,[])

    def test_source_identity_change_does_not_promote_returned_stage_pass(self):
        observations=iter([('first',),('first',),('changed',),('changed',),('changed',),('changed',)])
        with patch.object(controller,'broad_source_guard',side_effect=lambda *a:next(observations)):
            self.dev.consume(self.initial)
        self.assertEqual(self.events,['ksm'])
        self.assertEqual(self.dev.report['stages']['ksm']['status'],'FAIL')
        self.assertTrue(all(self.dev.report['stages'][name]['status']=='FAIL' for name in ('arm-c01-base','client','virtual')))

    def test_first_error_survives_terminal_cancellation(self):
        self.dev.report['error_code']='original-first-failure'
        controller.CANCELLED=True
        import signal
        with patch.object(signal,'pthread_sigmask',return_value=set()),patch.object(signal,'sigpending',return_value=set()), \
             patch.object(signal,'setitimer'),patch.object(signal,'signal'),patch('builtins.print'):
            self.assertTrue(controller.close_boundary(self.dev,{signal.SIGINT:signal.SIG_DFL},(0,0)))
        self.assertEqual(self.dev.report['error_code'],'original-first-failure')
        self.assertEqual(self.dev.report['status'],'FAIL')
        self.assertIsNone(self.dev.repository_capture)


class RecoveryDeadlineTests(unittest.TestCase):
    """Private selectors and controlled clock expiry; no stage actors or grants."""
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.output = self.root / 'output'; self.output.mkdir()
        self.J = 200.0; self.now = 100.0
        self.dev = controller.Development(self.root, self.output, self.root / 'cache', {}, deadline=self.J)
        self.clock = patch.object(controller.time, 'monotonic', side_effect=lambda:self.now)
        self.clock.start(); self.addCleanup(self.clock.stop)
        self.base = ModuleType('base_stages'); self.virtual = ModuleType('virtual_stage')
        self.base.recovery_public = lambda name, output, **kw:[output / 'adapter-status']
        self.virtual.public_paths = lambda output:[output / 'adapter-status']
        self.modules = patch.dict(sys.modules, {'base_stages':self.base, 'virtual_stage':self.virtual})
        self.modules.start(); self.addCleanup(self.modules.stop)
        for name in controller.STAGES:
            self.dev.report['stages'][name] = {'status':'FAIL', 'error_code':'original-first-failure'}
            (self.output / name / 'adapter-status').mkdir(parents=True)

    def recover(self, name):
        self.dev.recover_public(name, self.output / name)

    def refused(self, name):
        self.assertEqual(self.dev.report['stages'][name],
                         {'status':'FAIL', 'error_code':'original-first-failure', 'failure_retention':'FAIL'})
        self.assertEqual(self.dev.deadline, self.J)

    def test_base_selectors_receive_exact_J_and_legacy_kwargs_stay_empty(self):
        calls = []
        def selected(name, output, **kwargs):
            calls.append((name, kwargs)); return []
        self.base.recovery_public = selected
        for deadline, expected in ((self.J, {'deadline':self.J}), (None, {})):
            self.dev.deadline = deadline
            for name in ('ksm', 'arm-c01-base'):self.recover(name)
            self.assertEqual(calls[-2:], [('ksm',expected), ('arm-c01-base',expected)])

    def test_finite_recovery_accepts_all_four_selectors_without_new_budget(self):
        for name in controller.STAGES:
            self.recover(name)
            self.assertIn((self.output / name / 'adapter-status').absolute(), self.dev.public)
            self.assertNotIn('failure_retention', self.dev.report['stages'][name])
        self.assertEqual(self.dev.deadline, self.J)

    def test_expired_J_refuses_before_all_selectors(self):
        self.now = self.J
        with patch.object(self.base, 'recovery_public') as base, patch.object(self.virtual, 'public_paths') as virtual, \
             patch.object(Path, 'is_dir') as client:
            for name in controller.STAGES:self.recover(name); self.refused(name)
        base.assert_not_called(); virtual.assert_not_called(); client.assert_not_called()
        self.assertEqual(self.dev.public, [])

    def test_expiry_inside_base_or_virtual_selector_refuses_returned_paths(self):
        def expired(*args, **kwargs):
            self.now = self.J; return [args[-1] / 'adapter-status']
        self.base.recovery_public = expired; self.virtual.public_paths = expired
        for name in ('ksm', 'arm-c01-base', 'virtual'):
            self.now = 100.0; self.recover(name); self.refused(name)
        self.assertEqual(self.dev.public, [])

    def test_client_expiry_inside_each_directory_probe_refuses_selection(self):
        for expiry_call in (1, 2):
            with self.subTest(expiry_call=expiry_call):
                self.now = 100.0; calls = []
                def probe(path):
                    calls.append(path.name)
                    if len(calls) == expiry_call:self.now = self.J
                    return True
                with patch.object(Path, 'is_dir', probe):self.recover('client')
                self.refused('client')
                self.assertEqual(len(calls), expiry_call)
                self.assertEqual(self.dev.public, [])

    def test_expiry_while_iterator_yields_cannot_accept_path(self):
        def selected(output):
            def paths():
                yield output / 'adapter-status'
                self.now = self.J
                yield output / 'virtual-public/result'
            return paths()
        self.virtual.public_paths = selected
        self.recover('virtual'); self.refused('virtual')
        self.assertEqual(self.dev.public, [(self.output / 'virtual/adapter-status').absolute()])

    def test_expiry_on_empty_iterator_completion_is_retention_failure(self):
        def selected(output):
            def paths():
                self.now = self.J
                yield from ()
            return paths()
        self.virtual.public_paths = selected
        self.recover('virtual'); self.refused('virtual')
        self.assertEqual(self.dev.public, [])

    def test_expiry_during_path_validation_prevents_acceptance(self):
        original = Path.absolute
        def expired(path):
            self.now = self.J; return original(path)
        with patch.object(Path, 'absolute', expired):self.recover('ksm')
        self.refused('ksm'); self.assertEqual(self.dev.public, [])

    def test_expiry_after_retention_is_reported_without_renewal(self):
        test = self
        class Retained(list):
            def append(self, path):
                super().append(path); test.now = test.J
        self.dev.public = Retained()
        self.recover('ksm'); self.refused('ksm')

    def test_path_refusal_preserves_first_failure(self):
        self.base.recovery_public = lambda *args, **kwargs:[self.root / 'outside']
        self.recover('ksm'); self.refused('ksm')
        self.assertEqual(self.dev.public, [])

    def test_recovery_interrupt_records_retention_failure_and_preserves_cancel(self):
        self.dev.report['cancelled'] = True
        self.dev.report['stages']['virtual']['error_code'] = 'cancelled'
        def interrupted(output):raise KeyboardInterrupt()
        self.virtual.public_paths = interrupted
        with self.assertRaises(KeyboardInterrupt):self.recover('virtual')
        self.assertEqual(self.dev.report['stages']['virtual'],
                         {'status':'FAIL', 'error_code':'cancelled', 'failure_retention':'FAIL'})
        self.assertTrue(self.dev.report['cancelled']); self.assertEqual(self.dev.deadline, self.J)

    def test_expired_recovery_preserves_authoritative_cancellation(self):
        self.now = self.J; self.dev.report['cancelled'] = True
        self.dev.report['stages']['ksm']['error_code'] = 'cancelled'
        self.recover('ksm')
        self.assertEqual(self.dev.report['stages']['ksm'],
                         {'status':'FAIL', 'error_code':'cancelled', 'failure_retention':'FAIL'})
        self.assertTrue(self.dev.report['cancelled']); self.assertEqual(self.dev.public, [])


class InstallerRoutingModels(unittest.TestCase):
    """Explicit inert SDK/bridge models; actual native frames, authority and P0 NOT RUN."""
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name);self.output = self.root/'output';self.output.mkdir()
        self.J = controller.time.monotonic()+300;self.events = []
        self.runtime = {'cli_sha256':'b'*64,'endpoint_identity':{'fixture':'NO ACTOR'},'env':{}}
        self.packet = maintained_packet_model(controller.packet.INSTALLER_COMPOSITION)
        self.dev = controller.Development(self.root,self.output,self.root/'cache',self.packet,deadline=self.J,
            composition=controller.packet.INSTALLER_COMPOSITION,clock_nonce='c'*32,runtime_contract=self.runtime)
        self.initial = SimpleNamespace(cancelled=False)
        events = self.events
        class SourcesModel:
            def class_state(self, *args):events.append('SDK class MODEL')
            def guard(self, *args):events.append('SDK guard MODEL')
            def graph_namespace(self, *args):events.append('SDK namespace MODEL')
            def source_graph(self, session):events.append('SDK graph MODEL');return self.graph
        class SessionModel:
            def original_context(self, **kwargs):
                events.append('original context MODEL');return {'native_frames':'NOT RUN'}
        self.sources = SourcesModel();self.sources.root = self.root
        self.sources.raw = {'scripts/ci/development/repository_handoff.py':b'SDK SOURCE MODEL ONLY',
                            controller.INSTALLER_PATH:b'BRIDGE SOURCE MODEL ONLY'}
        self.sources.grant = {'source_files':{controller.INSTALLER_PATH:{'sha256':controller.hashlib.sha256(self.sources.raw[controller.INSTALLER_PATH]).hexdigest()}},
            'actor_contract_sha256':controller.hashlib.sha256((json.dumps(self.runtime,sort_keys=True,indent=2)+'\n').encode()).hexdigest()}
        self.packet['source_files'].update(self.sources.grant['source_files'])
        self.sources.grant['source_files'] = self.packet['source_files']
        self.bridge = ModuleType(controller.INSTALLER_NAME);self.bridge.__file__ = str(self.root/controller.INSTALLER_PATH)
        self.bridge.OWN = controller.INSTALLER_PATH
        self.bridge.ISSUER_SHA = controller.hashlib.sha256(self.sources.raw['scripts/ci/development/repository_handoff.py']).hexdigest()
        self.reply = {'status':'PASS','stage':'native-install-preflight','receiver':{'status':'PASS_NATIVE_PREFLIGHT_ONLY',
            'phase':'complete','ABI':'NOT_RUN','matrix':'NOT_RUN'},'cleanup':{'remove_exit':0,'absent':True},
            'elapsed_seconds':0.1,'ABI':'NOT RUN','native_matrix':'NOT RUN','hardware_validation':'NOT RUN',
            'selected_for_release':False,'public':[]}
        self.bridge.__dict__.update(events=events,reply=self.reply,failure=None,after=None)
        exec("def namespace(module, raw, pin):\n events.append('bridge namespace MODEL')\n"
             "def run(session, initial, output, *, deadline, nonce, runtime_contract):\n"
             " events.append(('bridge run MODEL',deadline,nonce,runtime_contract))\n"
             " if failure is not None:raise failure\n"
             " if after is not None:after()\n return reply\n",self.bridge.__dict__)
        self.sources.graph = {controller.INSTALLER_PATH:self.bridge}
        self.session = SessionModel();self.session.sources = self.sources
        self.session.composition = controller.packet.INSTALLER_COMPOSITION;self.session.job_deadline = self.J
        self.session.controller = self.initial;self.session.native_consumer_observation = ('FRAME MODEL','RUN FRAME MODEL',self.initial)
        self.session.result = {'initial_exit_code':None};self.session.source_graph = {'native_preflight':self.bridge}
        self.owner = ModuleType('development_repository_handoff');self.owner.Session = SessionModel;self.owner.Sources = SourcesModel
        self.dev.repository_session = self.session
        self.modules = patch.dict(sys.modules,{'development_repository_handoff':self.owner,controller.INSTALLER_NAME:self.bridge})
        self.modules.start();self.addCleanup(self.modules.stop)
        timer = patch.object(controller.signal,'setitimer');timer.start();self.addCleanup(timer.stop)
        controller.CANCELLED = False

    def runs(self):return [row for row in self.events if type(row) is tuple]

    def test_installer_runs_exact_graph_callback_after_context_without_broad_prerequisites(self):
        self.dev.report['initial_integration'] = 'FAIL';self.dev.report['repository_handoff'] = {'status':'FAIL'}
        with patch.object(controller,'broad_source_guard',side_effect=AssertionError('broad operations forbidden')):
            self.dev.consume(self.initial)
        self.assertEqual(len(self.runs()),1);self.assertLess(self.events.index('original context MODEL'),self.events.index(self.runs()[0]))
        self.assertEqual(self.runs()[0][1:],(self.J,'c'*32,self.runtime));self.assertEqual(self.dev.deadline,self.J)
        self.assertEqual(self.dev.report['stages']['native-install-preflight']['status'],'PASS')
        self.assertTrue(all(self.dev.report['stages'][name]['status']=='NOT RUN' for name in controller.STAGES))
        self.assertEqual(self.dev.report['status'],'FAIL');self.assertEqual(self.dev.report['hardware_validation'],'NOT RUN')

    def test_modes_must_be_builtin_closed_and_packet_session_bound_before_callback(self):
        class Foreign:
            def __eq__(self, value):raise AssertionError('foreign equality forbidden')
            def __hash__(self):raise AssertionError('foreign hash forbidden')
        for value in (None, True, {}, Foreign(), 'foreign', controller.packet.COMPOSITION):
            self.dev.composition = value
            with self.assertRaises(ValueError):self.dev.consume(self.initial)
        self.dev.composition = controller.packet.INSTALLER_COMPOSITION;self.session.composition = controller.packet.COMPOSITION
        with self.assertRaisesRegex(ValueError,'owner-refused'):self.dev.consume(self.initial)
        self.assertFalse(self.runs())

    def test_wrong_issuer_standin_refuses_before_run(self):
        self.bridge.ISSUER_SHA = '7202c974547c05ca8b7f0ad9772d4ac849d9d684d4105a979a3290e7d6622acb'
        with self.assertRaisesRegex(ValueError,'issuer-refused'):self.dev.consume(self.initial)
        self.assertFalse(self.runs());self.assertEqual(self.dev.report['stages']['native-install-preflight']['status'],'FAIL')

    def test_graph_registry_and_class_substitutions_refuse(self):
        foreign = ModuleType(controller.INSTALLER_NAME);foreign.__file__ = self.bridge.__file__
        for change, restore in ((lambda:self.sources.graph.update({controller.INSTALLER_PATH:foreign}),
                                 lambda:self.sources.graph.update({controller.INSTALLER_PATH:self.bridge})),
                                (lambda:sys.modules.update({controller.INSTALLER_NAME:foreign}),
                                 lambda:sys.modules.update({controller.INSTALLER_NAME:self.bridge})),
                                (lambda:self.session.source_graph.update(native_preflight=foreign),
                                 lambda:self.session.source_graph.update(native_preflight=self.bridge)),
                                (lambda:setattr(self.owner,'Sources',type('ForeignSources',(),{})),
                                 lambda:setattr(self.owner,'Sources',type(self.sources)))):
            change()
            try:
                with self.assertRaises(ValueError):self.dev.consume(self.initial)
            finally:restore()
        self.assertFalse(self.runs())

    def test_callback_foreign_globals_wrong_qualname_and_module_refuse(self):
        original = self.bridge.run
        copy = controller.types.FunctionType(original.__code__,dict(self.bridge.__dict__),'run')
        for candidate in (copy, lambda *args,**kwargs:self.reply, object()):
            self.bridge.run = candidate
            with self.assertRaisesRegex(ValueError,'callback-refused'):self.dev.consume(self.initial)
        self.bridge.run = original;self.assertFalse(self.runs())

    def test_nonce_runtime_shape_and_hash_refuse_without_execution(self):
        for nonce in (None,True,'bad','A'*32,'c'*33):
            self.dev.clock_nonce = nonce
            with self.assertRaisesRegex(ValueError,'runtime-refused'):self.dev.consume(self.initial)
        self.dev.clock_nonce = 'c'*32
        for runtime in ({},dict(self.runtime,extra='UNSELECTED'),dict(self.runtime,cli_sha256='a'*64)):
            self.dev.runtime_contract = runtime
            with self.assertRaisesRegex(ValueError,'runtime-refused'):self.dev.consume(self.initial)
        self.assertFalse(self.runs())

    def test_expired_J_refuses_before_callback_and_does_not_renew(self):
        self.dev.deadline = controller.time.monotonic()-1;expired = self.dev.deadline
        with self.assertRaisesRegex(ValueError,'deadline'):self.dev.consume(self.initial)
        self.assertFalse(self.events);self.assertEqual(self.dev.deadline,expired)

    def test_expiry_after_return_never_promotes_limited_pass(self):
        self.bridge.after = lambda:setattr(self.dev,'deadline',controller.time.monotonic()-1)
        with self.assertRaisesRegex(ValueError,'deadline'):self.dev.consume(self.initial)
        self.assertEqual(len(self.runs()),1);self.assertEqual(self.dev.report['stages']['native-install-preflight']['status'],'FAIL')

    def test_ordinary_cancel_fatal_exact_objects_preserve_first_report_cause(self):
        self.dev.report['error_code'] = 'original-first-cause'
        for first in (ValueError('private ordinary'),KeyboardInterrupt(),SystemExit(7)):
            self.bridge.failure = first
            with self.assertRaises(type(first)) as caught:self.dev.consume(self.initial)
            self.assertIs(caught.exception,first);self.assertEqual(self.dev.report['error_code'],'original-first-cause')
            self.assertEqual(self.dev.report['stages']['native-install-preflight']['status'],'FAIL')
            self.assertTrue(all(self.dev.report['stages'][name]['status']=='NOT RUN' for name in controller.STAGES))
        self.assertTrue(self.dev.report['cancelled'])

    def test_later_persistence_failure_cannot_replace_first_bridge_exception(self):
        self.dev.report['error_code'] = 'original-first-cause'
        for first in (ValueError('first ordinary'),KeyboardInterrupt(),SystemExit(7)):
            self.bridge.failure = first
            with patch.object(self.dev,'persist',side_effect=OSError('later persistence')):
                with self.assertRaises(type(first)) as caught:self.dev.consume(self.initial)
            self.assertIs(caught.exception,first);self.assertEqual(self.dev.report['error_code'],'original-first-cause')
            self.assertEqual(self.dev.report['status_persistence'],'FAIL')
        self.assertTrue(self.dev.report['cancelled'])

    def test_persistence_failure_after_success_remains_fatal_without_limited_PASS(self):
        later = OSError('terminal persistence')
        with patch.object(self.dev,'persist',side_effect=later):
            with self.assertRaises(OSError) as caught:self.dev.consume(self.initial)
        self.assertIs(caught.exception,later)
        self.assertEqual(self.dev.report['status'],'FAIL');self.assertEqual(self.dev.report['status_persistence'],'FAIL')
        self.assertEqual(self.dev.report['stages']['native-install-preflight']['status'],'FAIL')

    def test_pending_cancellation_never_enters_bridge(self):
        controller.CANCELLED = True
        with self.assertRaises(KeyboardInterrupt):self.dev.consume(self.initial)
        self.assertFalse(self.runs());self.assertTrue(self.dev.report['cancelled']);controller.CANCELLED = False

    def test_late_graph_drift_refuses_returned_pass(self):
        foreign = ModuleType(controller.INSTALLER_NAME)
        self.bridge.after = lambda:sys.modules.update({controller.INSTALLER_NAME:foreign})
        with self.assertRaisesRegex(ValueError,'graph-refused'):self.dev.consume(self.initial)
        self.assertIs(sys.modules[controller.INSTALLER_NAME],foreign)
        self.assertEqual(self.dev.report['stages']['native-install-preflight']['status'],'FAIL')

    def test_public_result_status_cleanup_types_and_claims_are_closed(self):
        import copy
        pristine = copy.deepcopy(self.reply)
        changes = (lambda r:r.update(status='PASS_NATIVE_PREFLIGHT_ONLY'),lambda r:r.update(extra=True),
                   lambda r:r.update(public=['/unselected']),lambda r:r.update(selected_for_release=True),
                   lambda r:r.update(ABI='PASS'),lambda r:r['cleanup'].update(remove_exit=False),
                   lambda r:r['cleanup'].update(absent=1),lambda r:r['receiver'].update(status='PASS'),
                   lambda r:r['receiver'].update(matrix='PASS'),lambda r:r.update(elapsed_seconds=True))
        for change in changes:
            candidate = copy.deepcopy(pristine);change(candidate);self.bridge.reply = candidate
            with self.assertRaisesRegex(ValueError,'result-refused'):self.dev.consume(self.initial)
        self.assertEqual(self.dev.report['stages']['native-install-preflight']['status'],'FAIL')

    def test_limited_pass_cannot_publish_whole_project_pass_even_with_unrelated_pass_labels(self):
        self.dev.consume(self.initial)
        self.dev.report.update(initial_integration='PASS',initial_cleanup={'status':'PASS'},cancelled=False,
            repository_handoff={'status':'PASS','cleanup':'PASS','restage':'PASS','input_acceptance':'PASS'})
        for name in controller.STAGES:self.dev.report['stages'][name] = {'status':'PASS'}
        self.dev.publication_deadline = self.J
        with patch.object(controller,'phase_capture',return_value=object()),patch.object(controller,'phase_bundle',return_value=b'MODEL'), \
             patch.object(controller,'public_tree'):
            accepted = controller.publish(self.dev,lambda root:b'MODEL',emit=lambda *args,**kwargs:None)
        self.assertFalse(accepted);self.assertEqual(self.dev.report['status'],'FAIL')
        self.assertEqual(self.dev.report['stages']['native-install-preflight']['status'],'PASS')

    def test_owned_registry_retirement_removes_only_exact_captured_module(self):
        self.dev.consume(self.initial)
        self.assertTrue(controller.retire_installer_module(self.session,self.dev))
        self.assertNotIn(controller.INSTALLER_NAME,sys.modules)
        self.assertTrue(controller.retire_installer_module(self.session,self.dev))

    def test_foreign_replacement_or_missing_owned_graph_is_preserved_and_refuses_cleanup(self):
        self.dev.consume(self.initial);foreign = ModuleType(controller.INSTALLER_NAME)
        sys.modules[controller.INSTALLER_NAME] = foreign
        self.assertFalse(controller.retire_installer_module(self.session,self.dev));self.assertIs(sys.modules[controller.INSTALLER_NAME],foreign)
        self.session.source_graph.clear()
        self.assertFalse(controller.retire_installer_module(self.session,self.dev));self.assertIs(sys.modules[controller.INSTALLER_NAME],foreign)

    def test_unselected_session_mode_refuses_retirement_without_foreign_equality(self):
        class Foreign:
            def __eq__(self, other):raise AssertionError('foreign mode equality forbidden')
        self.session.composition = Foreign()
        with self.assertRaisesRegex(ValueError,'retirement-refused'):controller.retire_installer_module(self.session,self.dev)
        self.assertIs(sys.modules[controller.INSTALLER_NAME],self.bridge)

    def test_run_composed_rejects_selected_mode_mismatch_before_session_execution(self):
        self.session.composition = controller.packet.COMPOSITION
        with self.assertRaisesRegex(ValueError,'session-refused'):
            self.dev.run_composed(self.session,SimpleNamespace(),self.runtime,[])
        self.assertFalse(self.runs())


class InstallerCliModeModels(unittest.TestCase):
    """Private clock/packet dispatch models, no actual grant, original frames or actors."""
    def setUp(self):
        self.fixture = ClockContractTests();self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)

    def test_explicit_closed_CLI_modes_forward_and_default_repository_remains(self):
        for mode in controller.packet.COMPOSED_MODES:
            args = ['--inputs-sha256','a'*64,'--recipes-sha256','b'*64,'--integration-sha256','c'*64,
                '--development-sha256','d'*64,'--cache','/model/cache','--output','/model/output','--composition',mode]
            with patch.object(controller,'composed_main',return_value=7) as dispatch:
                self.assertEqual(controller.main(args),7)
            self.assertEqual(dispatch.call_args.args[0].composition,mode)

    def test_foreign_explicit_mode_refuses_before_private_input_or_packet(self):
        args = self.fixture.boundary_args();args.composition = 'foreign'
        with patch.object(controller,'private_input') as capture,patch.object(controller.packet,'preflight_composed') as preflight:
            with self.assertRaisesRegex(ValueError,'contract-refused'):controller.composed_main(args,{},entry=self.fixture.entry)
        capture.assert_not_called();preflight.assert_not_called()

    def test_packet_preflight_receives_explicit_mode_and_wrong_returned_mode_refuses(self):
        args = self.fixture.boundary_args();args.composition = controller.packet.INSTALLER_COMPOSITION
        value = maintained_packet_model(controller.packet.COMPOSITION, metadata_pins={})
        with patch.object(controller,'private_input',return_value=self.fixture.raw(self.fixture.value)), \
             patch.object(controller.signal,'getitimer',return_value=(0.0,0.0)),patch.object(controller.signal,'signal'), \
             patch.object(controller.signal,'setitimer'),patch.object(controller,'close_boundary',return_value=False), \
             patch.object(controller.packet,'preflight_composed',return_value=value) as preflight,patch('builtins.print'):
            with self.assertRaisesRegex(ValueError,'contract-refused'):controller.composed_main(args,{},entry=self.fixture.entry)
        self.assertEqual(preflight.call_args.kwargs,{'composition':controller.packet.INSTALLER_COMPOSITION})


    def test_installer_finalization_preserves_exact_bootstrap_first_cause(self):
        args = self.fixture.boundary_args();args.composition = controller.packet.INSTALLER_COMPOSITION
        for first in (ValueError('bootstrap first'),KeyboardInterrupt(),SystemExit(3)):
            with patch.object(controller,'private_input',return_value=self.fixture.raw(self.fixture.value)), \
                 patch.object(controller.signal,'getitimer',return_value=(0.0,0.0)),patch.object(controller.signal,'signal'), \
                 patch.object(controller.signal,'setitimer'),patch.object(controller,'close_boundary',side_effect=OSError('later finalization')), \
                 patch.object(controller.packet,'preflight_composed',side_effect=first),patch('builtins.print'):
                with self.assertRaises(type(first)) as caught:controller.composed_main(args,{},entry=self.fixture.entry)
            self.assertIs(caught.exception,first)

    def test_installer_failed_retirement_overrides_only_provisional_success(self):
        args = self.fixture.boundary_args();args.composition = controller.packet.INSTALLER_COMPOSITION;args.check_only = True
        value = maintained_packet_model(controller.packet.INSTALLER_COMPOSITION, metadata_pins={})
        with patch.object(controller,'private_input',return_value=self.fixture.raw(self.fixture.value)), \
             patch.object(controller.signal,'getitimer',return_value=(0.0,0.0)),patch.object(controller.signal,'signal'), \
             patch.object(controller.signal,'setitimer'),patch.object(controller,'close_boundary',return_value=False), \
             patch.object(controller,'retire_installer_module',return_value=False), \
             patch.object(controller.packet,'preflight_composed',return_value=value),patch('builtins.print'):
            with self.assertRaisesRegex(ValueError,'finalization-failed'):controller.composed_main(args,{},entry=self.fixture.entry)


class InstallerConstructorSourceTests(unittest.TestCase):
    """Actual captured SDK construction with finite synthetic contracts; no execution grant or actors."""
    @classmethod
    def setUpClass(cls):
        import signal
        import test_repository_handoff
        # The exact graph's isolated stdlib imports can reinitialize _signal.
        # Own the fixture's ambient mutations; never normalize unknown production
        # dispositions or weaken the virtual stage's restoration checks.
        previous={number:signal.getsignal(number) for number in (signal.SIGINT,signal.SIGTERM,signal.SIGALRM)}
        if any(handler not in (signal.SIG_DFL,signal.SIG_IGN) and not callable(handler) for handler in previous.values()):
            raise AssertionError('fixture signal restoration requires known original handlers')
        def restore():
            for number,handler in previous.items():signal.signal(number,handler)
            if any(signal.getsignal(number) is not handler and signal.getsignal(number)!=handler for number,handler in previous.items()):
                raise AssertionError('fixture signal restoration differs')
        cls.addClassCleanup(restore)  # Last cleanup, including failed setup.
        cls.fixture = test_repository_handoff.InstallerGraphFixtures;cls.fixture.setUpClass()
        cls.addClassCleanup(cls.fixture.doClassCleanups)

    def test_actual_source_constructor_propagates_closed_installer_mode_before_allocation(self):
        import copy,hashlib,time,types
        sources = self.fixture.sources;root = self.fixture.root;modules = {}
        sha = lambda raw:hashlib.sha256(raw).hexdigest()
        encoded = lambda value:(json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
        with patch.dict(sys.modules,{}):
            for name in ('common','packet','captured_installer_controller'):
                path = 'scripts/ci/development/'+('controller' if name=='captured_installer_controller' else name)+'.py'
                module = types.ModuleType(name);module.__file__ = str(root/path);sys.modules[name] = module
                exec(compile(sources.raw[path],module.__file__,'exec'),module.__dict__);modules[name] = module
            parent = modules['captured_installer_controller'];output = self.fixture.output.parent/'installer-proposed-output'
            cache = output.parent/'installer-proposed-cache';J = time.monotonic()+60
            packet_model = maintained_packet_model(parent.packet.INSTALLER_COMPOSITION,
                copy.deepcopy(sources.grant['source_files']),
                metadata_pins={name:sha(sources.raw[name]) for name in modules['packet'].COMPOSED_PINS})
            grant = copy.deepcopy(sources.grant)
            grant['callbacks'] = {'existing_consumers':{'path':'scripts/ci/development/controller.py','module':parent.__name__,'qualname':'Development.consume'},
                **{role:{'path':'scripts/ci/development/repository_authority.py','module':'development_repository_authority',
                         'qualname':'RootCallbacks.'+role} for role in ('public_receiver','authority_provider')}}
            grant['baseline_view']['root'] = str(output/'repository-handoff/maintained-view')
            runtime = {'cli_sha256':'b'*64,'endpoint_identity':{'fixture':'NO ACTOR'},'env':{}}
            argv = parent.original_argv(output,cache,packet_model['metadata_pins'])
            grant['initial_invocation_sha256'] = sha(encoded({'argv':argv,'output':str(output/'repository-handoff')}))
            actor_raw = encoded(runtime);grant['actor_contract_sha256'] = sha(actor_raw)
            raw = encoded(grant);pin = sha(raw)
            env = {'GITHUB_SHA':grant['source_commit'],'GITHUB_RUN_ID':grant['run_id'],'GITHUB_RUN_ATTEMPT':grant['run_attempt']}
            # The exact installer graph fixture already imports its selected
            # installer module. Construction must neither replace nor add one.
            held_installer = sys.modules.get(parent.INSTALLER_NAME)
            with patch.dict(controller.os.environ,env):
                session,callbacks,actual,selected = parent.composed_sources(root,packet_model,raw,pin,actor_raw,output,cache,J,
                    composition=parent.packet.INSTALLER_COMPOSITION)
                self.assertEqual(session.composition,parent.packet.INSTALLER_COMPOSITION);self.assertEqual(session.job_deadline,J)
                self.assertEqual(selected,argv);self.assertEqual(actual,runtime);self.assertIs(callbacks._session,session)
                self.assertFalse(session.used);self.assertIsNone(session.view_root);self.assertEqual(session.source_graph,{})
                self.assertFalse(output.exists());self.assertFalse(cache.exists());self.assertIs(sys.modules.get(parent.INSTALLER_NAME),held_installer)
                for name in ('development_repository_handoff','development_repository_authority'):sys.modules.pop(name,None)
                for mode in (None,True,{},'foreign','repository-svg'):
                    with self.subTest(mode=type(mode).__name__),self.assertRaisesRegex(ValueError,'contract-refused'):
                        parent.composed_sources(root,packet_model,raw,pin,actor_raw,output,cache,J,composition=mode)
                    self.assertFalse(output.exists());self.assertFalse(cache.exists())
                with self.assertRaisesRegex(ValueError,'contract-refused'):
                    parent.composed_sources(root,packet_model,raw,pin,actor_raw,output,cache,J)


class ClockContractTests(unittest.TestCase):
    """Private file/domain and finite issuance models, not an actual Root clock grant."""
    def setUp(self):
        import time
        self.entry=time.monotonic();self.pin='b'*64
        self.env={'GITHUB_SHA':'a'*40,'GITHUB_WORKFLOW_SHA':'a'*40,'GITHUB_RUN_ID':'123','GITHUB_RUN_ATTEMPT':'2'}
        self.domain=controller.clock_domain()
        self.value={'schema_version':1,'purpose':'development-workflow-clock','source_commit':'a'*40,'run_id':'123',
            'run_attempt':'2','nonce':'c'*32,'issued_monotonic':self.entry-10,'deadline_monotonic':self.entry-10+10800,
            'allowance_seconds':10800,'clock_domain':self.domain,'issuer_source_sha256':self.pin,'issuer_workflow_commit':'a'*40}
        self.patch=patch.dict(controller.os.environ,self.env);self.patch.start();self.addCleanup(self.patch.stop)
        self.issuer=patch.object(controller,'CLOCK_ISSUER_SHA256',self.pin);self.issuer.start();self.addCleanup(self.issuer.stop)

    def raw(self,value):return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()

    def test_model_clock_is_clipped_once_without_renewal(self):
        J,end=controller.workflow_clock(self.raw(self.value),entry=self.entry)
        self.assertEqual(J,self.entry+10080);self.assertEqual(end,self.value['deadline_monotonic'])
        with patch.object(controller.time,'monotonic',return_value=self.entry+100):
            self.assertEqual(controller.workflow_clock(self.raw(self.value),entry=self.entry),(J,end))

    def test_unregistered_issuer_wrong_job_and_workflow_refuse(self):
        with patch.object(controller,'CLOCK_ISSUER_SHA256',None):
            with self.assertRaises(ValueError):controller.workflow_clock(self.raw(self.value),entry=self.entry)
        for name in ('source_commit','run_id','run_attempt','issuer_workflow_commit','issuer_source_sha256'):
            value=dict(self.value);value[name]='d'*40
            with self.subTest(name=name),self.assertRaises(ValueError):controller.workflow_clock(self.raw(value),entry=self.entry)

    def test_clock_types_expiry_renewal_extra_keys_and_domains_refuse(self):
        import copy
        for key,value in (('issued_monotonic',True),('deadline_monotonic',float('inf')),('deadline_monotonic',10**1000),
                ('deadline_monotonic',self.value['deadline_monotonic']+1),('allowance_seconds',True),('nonce','wrong'),('extra','PRIVATE')):
            candidate=copy.deepcopy(self.value);candidate[key]=value
            with self.subTest(key=key,value=str(value)[:40]),self.assertRaises(ValueError):
                controller.workflow_clock(self.raw(candidate),entry=self.entry)
        for key,value in (('boot_id','d'*36),('time_namespace_device',True),('time_namespace_inode',0),('clock_id','UTC'),('extra',1)):
            candidate=copy.deepcopy(self.value);candidate['clock_domain'][key]=value
            with self.subTest(domain=key),self.assertRaises(ValueError):controller.workflow_clock(self.raw(candidate),entry=self.entry)
        with patch.object(controller.time,'monotonic',return_value=self.value['deadline_monotonic']):
            with self.assertRaises(ValueError):controller.workflow_clock(self.raw(self.value),entry=self.entry)

    def test_private_capture_exact_env_pin_mode_link_type_and_mutation(self):
        import hashlib,os
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);root.chmod(0o700);path=root/'clock.json';raw=self.raw(self.value)
            path.write_bytes(raw);path.chmod(0o600);pin=hashlib.sha256(raw).hexdigest()
            env={'DEVELOPMENT_CLOCK_PATH':str(path),'DEVELOPMENT_CLOCK_SHA256':pin}
            with patch.dict(controller.os.environ,env),patch.object(controller,'ROOT',root/'checkout'):
                self.assertEqual(controller.private_input(path,pin,'DEVELOPMENT_CLOCK',16384),raw)
                path.chmod(0o644)
                with self.assertRaises(ValueError):controller.private_input(path,pin,'DEVELOPMENT_CLOCK',16384)
                path.chmod(0o600);os.link(path,root/'link')
                with self.assertRaises(ValueError):controller.private_input(path,pin,'DEVELOPMENT_CLOCK',16384)
                (root/'link').unlink()
                read=controller.os.read;changed=[]
                def mutate(fd,size):
                    result=read(fd,size)
                    if not changed:changed.append(True);path.write_bytes(b'changed')
                    return result
                with patch.object(controller.os,'read',side_effect=mutate),self.assertRaises(ValueError):
                    controller.private_input(path,pin,'DEVELOPMENT_CLOCK',16384)
                path.unlink();path.symlink_to(root/'missing')
                with self.assertRaises((ValueError,OSError)):controller.private_input(path,pin,'DEVELOPMENT_CLOCK',16384)

    def test_missing_composed_inputs_refuse_before_source_or_output(self):
        args=SimpleNamespace(clock=None)
        with patch.object(controller.packet,'preflight_composed',side_effect=AssertionError('must not preflight')):
            with self.assertRaises(ValueError):controller.composed_main(args,{},entry=self.entry)

    def test_actual_argv_is_explicit19_and_output_bound(self):
        output=Path('/tmp/model-development');cache=Path('/tmp/model-cache')
        pins={'scripts/ci/'+name+'.lock.json':str(number)*64 for number,name in enumerate(('inputs','recipes','integration'),1)}
        argv=controller.original_argv(output,cache,pins)
        self.assertEqual(len(argv),19)
        self.assertEqual(argv[argv.index('--inputs')+1],str(output/'repository-handoff/maintained-view/scripts/ci/inputs.lock.json'))
        self.assertEqual(argv[argv.index('--integration-output')+1],str(output/'integration'))


    def boundary_args(self):
        return SimpleNamespace(clock=Path('/model/clock'),clock_sha256=self.pin,execution_grant=Path('/model/grant'),
            execution_grant_sha256=self.pin,runtime_contract=Path('/model/runtime'),runtime_contract_sha256=self.pin,
            packet=Path('/model/packet'),development_sha256=self.pin,check_only=True)

    def test_active_enclosing_alarm_is_refused_without_renewing_or_installing_handlers(self):
        import signal
        with patch.object(controller,'private_input',return_value=self.raw(self.value)), \
             patch.object(signal,'getitimer',return_value=(5.0,0.0)),patch.object(signal,'signal') as install, \
             patch.object(controller.packet,'preflight_composed') as preflight:
            with self.assertRaisesRegex(ValueError,'active-enclosing-timer-refused'):
                controller.composed_main(self.boundary_args(),{},entry=self.entry)
            install.assert_not_called();preflight.assert_not_called()

    def test_partial_handler_install_restores_every_recorded_handler_before_source(self):
        import signal
        controller.CANCELLED=False;calls=[]
        def install(sig,handler):
            calls.append((sig,handler))
            if sig==signal.SIGTERM and handler is controller.interrupt:raise OSError('fixture install fault')
        previous={signal.SIGINT:signal.default_int_handler,signal.SIGTERM:signal.SIG_DFL,signal.SIGALRM:signal.SIG_DFL}
        with patch.object(controller,'private_input',return_value=self.raw(self.value)), \
             patch.object(signal,'getitimer',return_value=(0.0,0.0)), \
             patch.object(signal,'getsignal',side_effect=lambda sig:previous[sig]),patch.object(signal,'signal',side_effect=install), \
             patch.object(signal,'setitimer'),patch.object(signal,'pthread_sigmask',return_value=set()), \
             patch.object(signal,'sigpending',return_value=set()),patch('builtins.print'), \
             patch.object(controller.packet,'preflight_composed') as preflight:
            with self.assertRaises(OSError):controller.composed_main(self.boundary_args(),{},entry=self.entry)
        preflight.assert_not_called()
        for pair in previous.items():self.assertIn(pair,calls)

    def test_early_pending_cancel_remains_fail_not_successful_check_only(self):
        import signal
        controller.CANCELLED=False
        with patch.object(controller,'private_input',return_value=self.raw(self.value)), \
             patch.object(signal,'getitimer',return_value=(0.0,0.0)),patch.object(signal,'signal'), \
             patch.object(signal,'setitimer'),patch.object(signal,'pthread_sigmask',return_value=set()), \
             patch.object(signal,'sigpending',return_value={signal.SIGTERM}),patch('builtins.print') as report, \
             patch.object(controller.packet,'preflight_composed',return_value={'metadata_pins':{}}):
            with self.assertRaisesRegex(ValueError,'composed-finalization-failed'):
                controller.composed_main(self.boundary_args(),{},entry=self.entry)
        self.assertTrue(controller.CANCELLED)
        self.assertTrue(any('composed-boundary-finalization-failed' in str(call) for call in report.call_args_list))
        controller.CANCELLED=False


class PhaseSchemaTests(unittest.TestCase):
    """Actual captured pure phase codecs, synthetic byte maps; no signing/native authority."""
    @classmethod
    def setUpClass(cls):
        import test_repository_handoff
        cls.fixture=test_repository_handoff.CapturedGraphFixtures;cls.fixture.setUpClass()
        cls.addClassCleanup(cls.fixture.doClassCleanups)
        cls.modules=cls.fixture.session.source_graph['phase']

    def setUp(self):
        import copy,hashlib
        self.copy=copy.deepcopy;self.sha=lambda raw:hashlib.sha256(raw).hexdigest();self.a=self.modules['adapter']
        pin='b'*64;fp='A'*40
        roles={'signer-A':{'fingerprint':fp,'certificate_sha256':pin,'certificate':'public/TEST-signer-A-public.asc'},
               'signer-B':{'fingerprint':'B'*40,'certificate_sha256':'c'*64,'certificate':'public/TEST-signer-B-public.asc'},
               'verifier':{'fingerprint':'C'*40,'certificate_sha256':'d'*64,'certificate':'public/TEST-verifier-public.asc'}}
        input_rows=[]
        for number in range(15):
            role='signer-A' if number<7 else 'signer-B'
            input_rows.append({'path':'public/object-'+str(number),'signature':'public/object-'+str(number)+'.sig','signer':role,
                'data_sha256':pin,'signature_sha256':pin,'fingerprint':roles[role]['fingerprint'],
                'certificate_sha256':roles[role]['certificate_sha256'],'snapshot_integrity':'VALID',
                'snapshot_authorization':'SNAPSHOT_ONLY','terminal_authorization':'REVOKED' if role=='signer-A' else 'VALID_AT_OBSERVATION'})
        self.lineage={'schema_version':2,'purpose':'phase-aware-separate-test-signer-restaging','development_only':True,
            'original_B_continuity':False,'repository_authority_sha256':pin,'metadata_sha256':pin,'repository_source_commit':'a'*40,
            'archive_role':'updated','input_lineage':input_rows,'original_signer_roles':roles,
            'original_crypto_verification':'independent-public-key-phase-verification','phase_receipt_sha256':pin,
            'phase_request_sha256':pin,'current_A_authorization':'REVOKED',
            'archives':[]}
        archives={}
        for name in sorted(self.a.ORIGINALS):
            filename=name+'-0.1.0-1-any.pkg.tar.xz';raw=('SOURCE STRUCTURAL FIXTURE '+name+'\n').encode()
            archives['bundle/repo/'+filename]=raw;archives['bundle/repo/'+filename+'.sig']=b'PUBLIC STRUCTURAL SIG\n'
            self.lineage['archives'].append({'name':name,'filename':filename,'sha256':self.sha(raw),'version':'0.1.0-1',
                                           'original_signer':'B'*40,'original_signature_sha256':pin})
        self.files={'bundle/evidence/lineage.json':self.a.encoded(self.lineage),'bundle/release.json':b'{}\n',
                    'logs/000.stdout':b'','logs/000.stderr':b'',**archives}
        self.public={name:{'sha256':self.sha(raw),'bytes':len(raw)} for name,raw in self.files.items()}
        commands=[{'argv':['/usr/bin/gpg',*controller.TEST_GENERATE],'exit_code':0,'expected':0,
            'stdout':'logs/000.stdout','stdout_sha256':self.sha(b''),'stderr':'logs/000.stderr','stderr_sha256':self.sha(b'')}]
        for number,expected in ((1,0),(2,'nonzero')):
            for stream in ('stdout','stderr'):self.files[f'logs/{number:03d}.{stream}']=b''
            commands.append({'argv':['/usr/bin/python3','-I','client.py','verify'],'exit_code':0 if expected==0 else 1,
                'expected':expected,'stdout':f'logs/{number:03d}.stdout','stdout_sha256':self.sha(b''),
                'stderr':f'logs/{number:03d}.stderr','stderr_sha256':self.sha(b'')})
        public_key = b'\x99\xff\x00PUBLIC KEY FIXTURE'
        self.files.update({'public-key.gpg':public_key,'logs/003.stdout':public_key,'logs/003.stderr':b''})
        commands.append({'argv':['/usr/bin/gpg','--batch','--no-options','--export',fp],'exit_code':0,'expected':0,
            'stdout':'logs/003.stdout','stdout_sha256':self.sha(public_key),
            'stderr':'logs/003.stderr','stderr_sha256':self.sha(b'')})
        self.public.update({name:{'sha256':self.sha(raw),'bytes':len(raw)} for name,raw in self.files.items()})
        self.value={'schema_version':2,'purpose':'phase-aware-separate-test-restage','status':'PASS','development_only':True,
            'selected_for_release':False,'original_B_continuity':False,**{name:'NOT RUN' for name in
            ('stable_promotion','production_trust','published_endpoint','hardware_validation','installation','native_build')},
            'repository_authority_sha256':pin,'software_environment':{'architecture':'aarch64','page_size':4096,'execution':'local-bounded-private-processes'},
            'blockers':[],'cleanup':{'status':'PASS','private_state_absent':True,'signer_agent_stop':'PASS'},
            'phase_receipt_sha256':pin,'phase_request_sha256':pin,'original_crypto_verification':'independent-public-key-phase-verification',
            'current_A_authorization':'REVOKED','repository_input_acceptance':'PASS','commands':commands,
            'tool_sha256':{name:pin for name in self.a.TOOLS},'signer':fp,'namespace':'test-restage.'+pin[:16],
            'lineage':self.lineage,'release_sha256':self.sha(self.files['bundle/release.json']),'release_semantics':'PASS',
            'client_cases':[{'name':name,'result':'PASS','expected_rejection':rejection,'checkpoint_before':before,'checkpoint_after':after,
                            'command_record':1 if rejection is None else 2} for name,rejection,before,after in (
                ('cold-readonly',None,None,None),('apply-1',None,None,'d'*64),('repeat-readonly',None,'d'*64,'d'*64),
                ('apply-2',None,'d'*64,'e'*64),('signed-rollback-rejected','metadata sequence rollback','e'*64,'e'*64),
                ('signed-same-sequence-change-rejected','same sequence has altered metadata bytes','e'*64,'e'*64),
                ('wrong-namespace-rejected','metadata namespace/signer differs from external pin','e'*64,'e'*64))],
            'new_signature_and_database_sha256':{Path(name).name:row['sha256'] for name,row in self.public.items() if name.endswith('.pkg.tar.xz.sig')},'source_sha256':self.a.SOURCES,'metadata_sha256':pin,'public_files':self.public}
        self.descriptor={'public_files':self.public}

    def check(self,value=None):
        return controller.phase_result(self.value if value is None else value,self.files,self.descriptor,self.modules)

    def test_source_defined_public_semantics_and_empty_test_generation_model(self):
        self.assertEqual(set(self.value),controller.PHASE_RESULT_KEYS);self.check()
        self.assertTrue(controller.public_policy().PRIVATE_CONTENT.search(self.a.encoded(self.value).decode()))
        self.assertEqual(self.value['native_build'],'NOT RUN')

    def test_private_phase_modules_reauthenticate_without_registration(self):
        sources, graph = self.fixture.sources, self.fixture.session.source_graph
        registrations = {module.__name__:sys.modules.get(module.__name__) for module in self.modules.values()}
        for module in self.modules.values():
            self.assertIsNot(registrations[module.__name__], module)
        gate = self.modules['gate']
        with self.assertRaisesRegex(self.fixture.a.Refused, 'callback-refused'):
            sources.global_function(gate.accept)
        self.assertIs(controller.phase_modules(sources, graph), self.modules)

        accept = gate.accept
        changed_code = accept.__code__.replace(co_consts=accept.__code__.co_consts + ('unreviewed',))
        for kind, code, namespace in (
            ('foreign globals', accept.__code__, dict(accept.__globals__)),
            ('unreviewed code', changed_code, accept.__globals__),
        ):
            replacement = FunctionType(code, namespace, accept.__name__, accept.__defaults__, accept.__closure__)
            replacement.__kwdefaults__ = accept.__kwdefaults__
            with self.subTest(kind=kind), patch.object(gate, 'accept', replacement):
                with self.assertRaisesRegex(self.fixture.a.Refused, 'callback-refused'):
                    controller.phase_modules(sources, graph)

        self.assertIs(controller.phase_modules(sources, graph), self.modules)
        self.assertEqual({name:sys.modules.get(name) for name in registrations}, registrations)

    def test_binary_public_key_requires_one_exact_export_and_stays_in_its_stdout(self):
        key = self.files['public-key.gpg']
        with self.assertRaises(UnicodeDecodeError):
            key.decode('utf-8')
        deadline = time.monotonic() + 30
        controller.phase_public_privacy(self.files,self.value,self.a,deadline)

        for kind in ('key mismatch','foreign signer','foreign tool','rebound stdout','failed export','duplicate export'):
            files,value = self.files.copy(),self.copy(self.value)
            export = value['commands'][-1]
            if kind == 'key mismatch':files['public-key.gpg'] += b' drift'
            elif kind == 'foreign signer':export['argv'][-1] = 'B'*40
            elif kind == 'foreign tool':export['argv'][0] = '/usr/bin/python3'
            elif kind == 'rebound stdout':export['stdout'] = value['commands'][1]['stdout']
            elif kind == 'failed export':export.update(expected='nonzero',exit_code=1)
            else:value['commands'].append(export.copy())
            with self.subTest(kind=kind),self.assertRaisesRegex(ValueError,'phase-public-key-export-refused'):
                controller.phase_public_privacy(files,value,self.a,deadline)

        for log in (self.value['commands'][1]['stdout'],self.value['commands'][-1]['stderr']):
            with self.subTest(log=log),self.assertRaises(UnicodeDecodeError):
                controller.phase_public_privacy({**self.files,log:key},self.value,self.a,deadline)

    def test_wrong_passphrase_action_value_location_or_executable_refuse(self):
        for kind in ('nonempty','missing','option-equals','file-option','wrong-action','false','wrong-tool','extra-key','alias'):
            value=self.copy(self.value);argv=value['commands'][0]['argv']
            if kind=='nonempty':argv[6]='PRIVATE'
            elif kind=='missing':del argv[6]
            elif kind=='option-equals':argv[5]='--passphrase='
            elif kind=='file-option':argv[5]='--passphrase-file'
            elif kind=='wrong-action':argv[7]='--export-secret-keys'
            elif kind=='false':argv[6]=False
            elif kind=='wrong-tool':argv[0]='/usr/bin/python3'
            elif kind=='extra-key':value['commands'][0]['passphrase']=''
            else:value['random_current_A_authorization']='REVOKED'
            with self.subTest(kind=kind),self.assertRaises((ValueError,TypeError)):
                self.check(value)

    def test_semantic_slot_enum_signer_alias_and_credential_keys_refuse(self):
        for kind in ('current','slot','signer','snapshot','terminal','extra','credentials'):
            value=self.copy(self.value);row=value['lineage']['input_lineage'][0]
            if kind=='current':value['current_A_authorization']='VALID_AT_OBSERVATION'
            elif kind=='slot':value['authorization']='REVOKED'
            elif kind=='signer':row['signer']='signer-B'
            elif kind=='snapshot':row['snapshot_authorization']='VALID'
            elif kind=='terminal':row['terminal_authorization']='VALID_AT_OBSERVATION'
            elif kind=='extra':row['random_authorization']='REVOKED'
            else:value['lineage']['original_signer_roles']['signer-A']['password']='PRIVATE'
            with self.subTest(kind=kind),self.assertRaises((ValueError,TypeError)):
                self.check(value)

    def test_log_hash_and_cleanup_type_status_and_claims_refuse(self):
        for mutate in (lambda value:value['commands'][0].update(stdout_sha256='a'*64),
                       lambda value:value['cleanup'].update(private_state_absent=1),
                       lambda value:value.update(native_build='PASS'),lambda value:value.update(status='FAIL'),
                       lambda value:value.update(extra='PRIVATE'),lambda value:value['client_cases'].pop()):
            value=self.copy(self.value);mutate(value)
            with self.assertRaises((ValueError,TypeError)):
                self.check(value)

    def test_parsed_pass_without_guarded_session_return_has_no_export_authority(self):
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary);dev=controller.Development(output,output,output/'cache',{'schema_version':2})
            dev.report['repository_handoff']=self.copy(self.value)
            with self.assertRaisesRegex(ValueError,'phase-return-authority-required'):
                controller.phase_capture(dev,controller.time.monotonic()+30)

    def test_actual_composed_source_constructor_requires_exact_callbacks_and_invocation(self):
        import types,copy,time
        sources=self.fixture.sources;root=self.fixture.root;modules={}
        with patch.dict(sys.modules,{}):
            for name in ('common','packet','captured_composed_controller'):
                path='scripts/ci/development/'+('controller' if name=='captured_composed_controller' else name)+'.py'
                module=types.ModuleType(name);module.__file__=str(root/path);sys.modules[name]=module
                exec(compile(sources.raw[path],module.__file__,'exec'),module.__dict__);modules[name]=module
            parent=modules['captured_composed_controller'];output=self.fixture.output.parent/'proposed-output';cache=output.parent/'proposed-cache'
            packet_model=maintained_packet_model(parent.packet.COMPOSITION,
                copy.deepcopy(sources.grant['source_files']),
                metadata_pins={name:self.sha(sources.raw[name]) for name in modules['packet'].COMPOSED_PINS})
            grant=copy.deepcopy(sources.grant)
            grant['callbacks']={'existing_consumers':{'path':'scripts/ci/development/controller.py','module':parent.__name__,'qualname':'Development.consume'},
                **{role:{'path':'scripts/ci/development/repository_authority.py','module':'development_repository_authority',
                         'qualname':'RootCallbacks.'+role} for role in ('public_receiver','authority_provider')}}
            grant['baseline_view']['root']=str(output/'repository-handoff/maintained-view')
            runtime={'cli_sha256':'b'*64,'endpoint_identity':{'fixture':'NO ACTOR'},'env':{}}
            argv=parent.original_argv(output,cache,packet_model['metadata_pins'])
            grant['initial_invocation_sha256']=self.sha(self.a.encoded({'argv':argv,'output':str(output/'repository-handoff')}))
            actor_raw=self.a.encoded(runtime);grant['actor_contract_sha256']=self.sha(actor_raw)
            raw=self.a.encoded(grant);pin=self.sha(raw)
            env={'GITHUB_SHA':grant['source_commit'],'GITHUB_RUN_ID':grant['run_id'],'GITHUB_RUN_ATTEMPT':grant['run_attempt']}
            with patch.dict(controller.os.environ,env):
                session,callbacks,actual,selected=parent.composed_sources(root,packet_model,raw,pin,actor_raw,output,cache,time.monotonic()+60)
                self.assertEqual(selected,argv);self.assertEqual(actual,runtime);self.assertFalse(session.used)
                self.assertIsNone(session.view_root);self.assertFalse(output.exists());self.assertFalse(cache.exists())
                self.assertIs(callbacks._session,session)
                for name in ('development_repository_handoff','development_repository_authority'):sys.modules.pop(name,None)
                for kind in ('input-hash','source','callback'):
                    changed=copy.deepcopy(grant)
                    if kind=='input-hash':changed['initial_invocation_sha256']='a'*64
                    elif kind=='source':changed['source_files'].pop('scripts/virtual/image_decode_report.py')
                    else:changed['callbacks']['existing_consumers']['qualname']='Development.run'
                    blob=self.a.encoded(changed)
                    with self.subTest(kind=kind),self.assertRaises(ValueError):
                        parent.composed_sources(root,packet_model,blob,self.sha(blob),actor_raw,output,cache,time.monotonic()+60)
                    self.assertFalse(output.exists())

    def test_actual_captured_parent_module_source_guard_and_tamper(self):
        import types
        sources=self.fixture.sources;root=self.fixture.root
        names=('common','packet','base_stages','virtual_stage','captured_parent_controller')
        paths={name:'scripts/ci/development/'+('controller' if name=='captured_parent_controller' else name)+'.py' for name in names}
        loaded={}
        with patch.dict(sys.modules,{}):
            for name in names:
                module=types.ModuleType(name);module.__file__=str(root/paths[name]);sys.modules[name]=module
                exec(compile(sources.raw[paths[name]],module.__file__,'exec'),module.__dict__);loaded[name]=module
            modules={paths[name]:loaded[name] for name in names}
            # No callbacks or actors; this checks the actual captured implementations.
            observation=controller.broad_source_guard(self.fixture.session,modules,self.fixture.deadline)
            self.assertEqual(observation,controller.broad_source_guard(self.fixture.session,modules,self.fixture.deadline))
            with patch.object(loaded['base_stages'],'KSM_PIN','a'*64),self.assertRaises(ValueError):
                controller.broad_source_guard(self.fixture.session,modules,self.fixture.deadline)
            old=loaded['base_stages'].run_ksm
            foreign=types.FunctionType(old.__code__,dict(old.__globals__),old.__name__)
            with patch.object(loaded['base_stages'],'run_ksm',foreign),self.assertRaises(ValueError):
                controller.broad_source_guard(self.fixture.session,modules,self.fixture.deadline)
            missing=types.ModuleType('base_stages')
            with patch.dict(sys.modules,base_stages=missing),self.assertRaises(ValueError):
                controller.broad_source_guard(self.fixture.session,modules,self.fixture.deadline)

    def test_phase_bundle_uses_immutable_bytes_after_origin_changes(self):
        import io,tarfile,time
        files={'result.json':b'captured'};raw=controller.phase_bundle(files,time.monotonic()+30)
        files['result.json']=b'changed'
        with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as archive:
            self.assertEqual(archive.extractfile('phase-public/result.json').read(),b'captured')
        with self.assertRaises(ValueError):controller.phase_bundle(files,time.monotonic()-1)


    def captured_files(self,root):
        files={**self.files,'result.json':self.a.encoded(self.value)}
        descriptor={'path':str(root),'receipt_sha256':self.sha(files['result.json']),
                    'receipt_bytes':len(files['result.json']),
                    'public_files':{name:{'sha256':self.sha(raw),'bytes':len(raw)} for name,raw in files.items()}}
        root.mkdir(mode=0o700)
        for name,raw in files.items():
            path=root/name
            for parent in reversed(path.relative_to(root).parents):
                (root/parent).mkdir(mode=0o700,exist_ok=True)
            path.write_bytes(raw);path.chmod(0o644)
        return files,descriptor

    def test_same_captured_bytes_survive_late_source_mutation_without_reread(self):
        import time,io,tarfile
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)/'phase-public';files,descriptor=self.captured_files(root)
            original=controller.read_regular;changed=[]
            def mutate(path,*args,**kwargs):
                raw=original(path,*args,**kwargs)
                if path.name=='result.json' and not changed:
                    changed.append(True);path.write_bytes(b'{"status":"FAIL","password":"PRIVATE"}')
                return raw
            with patch.object(controller,'read_regular',side_effect=mutate):
                captured=controller.phase_files(root,descriptor,self.modules,time.monotonic()+30)
            self.assertEqual(captured,files);self.assertNotEqual((root/'result.json').read_bytes(),files['result.json'])
            archive=controller.phase_bundle(captured,time.monotonic()+30)
            with tarfile.open(fileobj=io.BytesIO(archive),mode='r:gz') as bundle:
                self.assertEqual(bundle.extractfile('phase-public/result.json').read(),files['result.json'])

    def test_real_mapped_node_extra_type_link_permissions_and_digest_refuse(self):
        import os,time
        for kind in ('extra','symlink','hardlink','fifo','directory-mode','file-mode','bytes','bool-size'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as temp:
                root=Path(temp)/'phase-public';files,descriptor=self.captured_files(root)
                path=root/'logs/000.stdout'
                if kind=='extra':(root/'not-mapped.json').write_bytes(b'{}')
                elif kind=='symlink':path.unlink();path.symlink_to(root/'logs/000.stderr')
                elif kind=='hardlink':path.unlink();os.link(root/'logs/000.stderr',path)
                elif kind=='fifo':path.unlink();os.mkfifo(path)
                elif kind=='directory-mode':(root/'logs').chmod(0o755)
                elif kind=='file-mode':path.chmod(0o600)
                elif kind=='bytes':path.write_bytes(b'changed')
                else:descriptor['public_files']['logs/000.stdout']['bytes']=False
                with self.assertRaises((ValueError,OSError)):
                    controller.phase_files(root,descriptor,self.modules,time.monotonic()+30)

    def test_canonical_raw_json_unknown_fields_and_privacy_have_no_export_fallback(self):
        import time
        for kind in ('noncanonical','escaped-token','unknown-json','private-log','private-armor'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as temp:
                root=Path(temp)/'phase-public';files,descriptor=self.captured_files(root)
                name='result.json'
                if kind=='noncanonical':raw=json.dumps(self.value).encode()
                elif kind=='escaped-token':raw=files[name].replace(b'--passphrase',b'--pass\\u0070hrase')
                elif kind=='unknown-json':name='bundle/base.json';raw=b'{"random_authorization":"REVOKED"}'
                elif kind=='private-log':name='logs/000.stdout';raw=b'Bearer PRIVATE'
                else:name='public-key.gpg';raw=b'-----BEGIN PGP PRIVATE KEY BLOCK-----'
                path=root/name;path.write_bytes(raw);path.chmod(0o644)
                descriptor['public_files'][name]={'sha256':self.sha(raw),'bytes':len(raw)}
                if name=='result.json':descriptor.update(receipt_sha256=self.sha(raw),receipt_bytes=len(raw))
                else:
                    value=self.copy(self.value)
                    if kind=='private-armor':
                        export=value['commands'][-1];log=export['stdout']
                        (root/log).write_bytes(raw);export['stdout_sha256']=self.sha(raw)
                        descriptor['public_files'][log]={'sha256':self.sha(raw),'bytes':len(raw)}
                    value['public_files']={name:row for name,row in descriptor['public_files'].items() if name!='result.json'}
                    if name=='logs/000.stdout':value['commands'][0]['stdout_sha256']=self.sha(raw)
                    result=self.a.encoded(value);(root/'result.json').write_bytes(result)
                    descriptor.update(receipt_sha256=self.sha(result),receipt_bytes=len(result))
                    descriptor['public_files']['result.json']={'sha256':self.sha(result),'bytes':len(result)}
                if kind=='private-armor':
                    with self.assertRaisesRegex(ValueError,'phase-public-privacy-refused'):
                        controller.phase_files(root,descriptor,self.modules,time.monotonic()+30)
                else:
                    with self.assertRaises((ValueError,OSError)):
                        controller.phase_files(root,descriptor,self.modules,time.monotonic()+30)

    def test_actual_three_public_certificate_roles_and_archive_map_shape(self):
        self.check()
        self.assertEqual(set(self.value['lineage']['original_signer_roles']),{'signer-A','signer-B','verifier'})
        for kind in ('missing-verifier','foreign-role','malformed-certificate','duplicate-fingerprint','archive-extra','archive-hash','archive-signer','wrong-role-count'):
            value=self.copy(self.value);lineage=value['lineage'];roles=lineage['original_signer_roles']
            if kind=='missing-verifier':roles.pop('verifier')
            elif kind=='foreign-role':roles['unknown']=roles.pop('verifier')
            elif kind=='malformed-certificate':roles['verifier']['certificate']='../foreign'
            elif kind=='duplicate-fingerprint':roles['verifier']['fingerprint']=roles['signer-A']['fingerprint']
            elif kind=='archive-extra':lineage['archives'][0]['extra']='not allowed'
            elif kind=='archive-hash':lineage['archives'][0]['sha256']='a'*64
            elif kind=='archive-signer':lineage['archives'][0]['original_signer']='A'*40
            else:
                row=lineage['input_lineage'][7];row.update(signer='signer-A',fingerprint='A'*40,
                    certificate_sha256=roles['signer-A']['certificate_sha256'],terminal_authorization='REVOKED')
            files={**self.files,'bundle/evidence/lineage.json':self.a.encoded(lineage)}
            descriptor={'public_files':{**self.public,'bundle/evidence/lineage.json':{'bytes':len(files['bundle/evidence/lineage.json']),
                'sha256':self.sha(files['bundle/evidence/lineage.json'])}}}
            value['public_files']=descriptor['public_files']
            with self.subTest(kind=kind),self.assertRaises(ValueError):
                controller.phase_result(value,files,descriptor,self.modules)

    def test_declared_client_rejection_and_checkpoint_shape_must_match_source_plan(self):
        for kind in ('rejection','checkpoint','bool','exit'):
            value=self.copy(self.value)
            if kind=='rejection':value['client_cases'][4]['expected_rejection']='other'
            elif kind=='checkpoint':value['client_cases'][1]['checkpoint_after']=None
            elif kind=='bool':value['client_cases'][0]['command_record']=False
            else:value['client_cases'][4]['command_record']=1
            with self.subTest(kind=kind),self.assertRaises(ValueError):self.check(value)

class EarlyEntryModels(unittest.TestCase):
    """Synthetic clock/domain and inert boundary models; no issuance or native authority."""
    def setUp(self):
        from contextlib import ExitStack
        self.stack=ExitStack();self.addCleanup(self.stack.close)
        self.now=100000.0
        self.stack.enter_context(patch.object(controller.time,'monotonic',side_effect=lambda:self.now))
        self.domain={'clock_id':'CLOCK_MONOTONIC','boot_id':'MODEL','time_namespace_device':1,'time_namespace_inode':2}
        self.stack.enter_context(patch.object(controller,'clock_domain',return_value=self.domain))
        self.fixture=ClockContractTests();self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        self.value=dict(self.fixture.value,issued_monotonic=99800.0,deadline_monotonic=110600.0)
        self.entry=100000.0;self.early=99820.0;self.J=109900.0
        controller.CANCELLED=False

    def test_direct_entry_exposes_canonical_builtins_before_main(self):
        script = """
import builtins
from pathlib import Path
import sys

__file__ = sys.argv[1]
assert __builtins__ is builtins
sys.path.insert(0, str(Path(__file__).parent))

def stop_before_main(frame, event, _):
    if event == 'call' and frame.f_code.co_name == 'main' and frame.f_code.co_filename == __file__:
        assert frame.f_globals['__builtins__'] is vars(builtins)
        assert frame.f_builtins is vars(builtins)
        raise SystemExit(0)

sys.settrace(stop_before_main)
exec(compile(Path(__file__).read_bytes(), __file__, 'exec'))
raise AssertionError('controller entry did not call main')
"""
        result = subprocess.run([sys.executable, '-E', '-s', '-B', '-c', script, controller.__file__],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)

    def clock(self,early=None,value=None,entry=None):
        return controller.workflow_clock(self.fixture.raw(self.value if value is None else value),
            entry=self.entry if entry is None else entry,controller_entry=early)

    def args(self,early=None):
        args=self.fixture.boundary_args();args.controller_entry_monotonic=early
        args.composition=controller.packet.INSTALLER_COMPOSITION
        return args

    def cli(self,mode=None,early=None):
        argv=['--inputs-sha256','a'*64,'--recipes-sha256','b'*64,'--integration-sha256','c'*64,
              '--development-sha256','d'*64,'--cache','/model/cache','--output','/model/output','--check-only']
        if mode is not None:argv+=['--composition',mode]
        if early is not None:argv+=['--controller-entry-monotonic',str(early)]
        return argv

    def test_earlier_entry_shortens_and_endpoints_never_extend_local_cutoff(self):
        local,end=self.clock();self.assertEqual((local,end),(110080.0,110600.0))
        for early,expected in ((self.early,self.J),(99800.0,109880.0),(self.entry,local)):
            with self.subTest(early=early):
                J,workflow_end=self.clock(early);self.assertEqual(J,expected)
                self.assertLessEqual(J,local);self.assertEqual(workflow_end,end)
        late=self.entry+600;self.now=late
        J,end=self.clock(self.early,entry=late);self.assertEqual((J,end),(self.J,110600.0))
        self.assertEqual(self.clock(entry=late)[0],110480.0)

    def test_nonfinite_future_preissuance_bool_int_and_foreign_types_refuse_without_hooks(self):
        hooks=[]
        class ForeignFloat(float):
            def __le__(self,other):hooks.append('le');return True
            def __ge__(self,other):hooks.append('ge');return True
            def __float__(self):hooks.append('float');return 99820.0
        for early in (float('nan'),float('inf'),-float('inf'),self.entry+.01,99799.99,True,False,99820,'99820',ForeignFloat(99820)):
            with self.subTest(kind=type(early).__name__),self.assertRaisesRegex(ValueError,'controller-entry-refused'):
                self.clock(early)
        self.assertEqual(hooks,[])

    def test_domain_and_issuer_binding_precede_early_scalar_validation(self):
        wrong=dict(self.value,clock_domain=dict(self.domain,time_namespace_inode=3))
        with self.assertRaisesRegex(ValueError,'clock-domain-refused'):self.clock(True,value=wrong)
        wrong=dict(self.value,issuer_source_sha256='d'*64)
        with self.assertRaisesRegex(ValueError,'issuer-not-registered'):self.clock(True,value=wrong)
        wrong=dict(self.value,run_id='124')
        with self.assertRaisesRegex(ValueError,'binding-refused'):self.clock(True,value=wrong)

    def test_early_cutoff_equality_refuses_before_source_grant_runtime_or_timer(self):
        self.now=self.J
        with patch.object(controller,'private_input',return_value=self.fixture.raw(self.value)) as capture, \
             patch.object(controller.packet,'preflight_composed') as source, \
             patch.object(controller,'composed_sources') as construction,patch.object(controller.signal,'setitimer') as timer:
            with self.assertRaisesRegex(ValueError,'deadline-exceeded'):
                controller.composed_main(self.args(self.early),{},entry=self.now)
        self.assertEqual(capture.call_count,1);self.assertEqual(capture.call_args.args[2],'DEVELOPMENT_CLOCK')
        source.assert_not_called();construction.assert_not_called();timer.assert_not_called()

    def test_invalid_early_refuses_after_only_clock_capture(self):
        for early in (True,self.entry+1,99799.0,float('inf')):
            with self.subTest(early=early),patch.object(controller,'private_input',return_value=self.fixture.raw(self.value)) as capture, \
                 patch.object(controller.packet,'preflight_composed') as source,patch.object(controller.signal,'signal') as handlers:
                with self.assertRaisesRegex(ValueError,'controller-entry-refused'):
                    controller.composed_main(self.args(early),{},entry=self.entry)
                self.assertEqual(capture.call_count,1);source.assert_not_called();handlers.assert_not_called()

    def test_expired_child_clock_refuses_even_with_valid_earlier_entry(self):
        self.now=self.value['deadline_monotonic']
        with self.assertRaisesRegex(ValueError,'clock-time-refused'):self.clock(self.early,entry=self.now)

    def test_cli_records_child_entry_before_parser_and_delivers_exact_float(self):
        import argparse
        events=[];factory=argparse.ArgumentParser
        def monotonic():events.append('entry');return self.entry
        def parser(*args,**kwargs):events.append('parser');return factory(*args,**kwargs)
        for mode in controller.packet.COMPOSED_MODES:
            with patch.object(controller.time,'monotonic',side_effect=monotonic), \
                 patch.object(controller,'argparse',SimpleNamespace(ArgumentParser=parser)), \
                 patch.object(controller,'composed_main',return_value=7) as dispatch:
                self.assertEqual(controller.main(self.cli(mode,self.early)),7)
            self.assertEqual(dispatch.call_args.kwargs,{'entry':self.entry})
            self.assertIs(type(dispatch.call_args.args[0].controller_entry_monotonic),float)
            self.assertEqual(dispatch.call_args.args[0].controller_entry_monotonic,self.early)
        self.assertEqual(events,['entry','parser','entry','parser'])

    def test_early_field_without_explicit_composition_refuses_before_packet_read(self):
        for early in (self.early,'nan','inf'):
            with self.subTest(early=early),patch.object(controller.packet,'preflight') as source, \
                 patch.object(controller,'private_input') as private,patch.object(controller,'composed_main') as composed:
                with self.assertRaises(SystemExit):controller.main(self.cli(early=early))
                source.assert_not_called();private.assert_not_called();composed.assert_not_called()

    def test_absent_composition_refuses_and_explicit_maintained_entry_forwards(self):
        with patch.object(controller.packet,'preflight',return_value={'metadata_pins':{'scripts/ci/inputs.lock.json':'a'*64,
             'scripts/ci/recipes.lock.json':'b'*64,'scripts/ci/integration.lock.json':'c'*64}}),patch('builtins.print'):
            with self.assertRaises(SystemExit):controller.main(self.cli())
        with patch.object(controller,'composed_main',return_value=7) as dispatch:
            self.assertEqual(controller.main(self.cli(controller.packet.COMPOSITION)),7)
        self.assertIsNone(dispatch.call_args.args[0].controller_entry_monotonic)
        self.assertEqual(self.clock(),(self.entry+10080,110600.0))

    def test_delivery_retains_J_through_all_stages_and_keeps_reserved_publication_tail(self):
        from contextlib import ExitStack
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as temporary,ExitStack() as stack:
            root=Path(temporary);checkout=root/'checkout';args=self.args(self.early);args.check_only=False
            args.output=root/'output';args.cache=root/'cache'
            value=maintained_packet_model(args.composition, metadata_pins={})
            runtime={'cli_sha256':'b'*64,'endpoint_identity':{'model':True},'env':{}}
            session=SimpleNamespace(job_deadline=self.J,sources=SimpleNamespace(module=Mock(return_value=SimpleNamespace(bundle=Mock()))))
            callbacks=object();argv=['MODEL'];dev=Mock();dev.report={};captures=[];cutoffs=[]
            def capture(path,pin,kind,limit):
                captures.append(kind)
                return self.fixture.raw(self.value) if kind=='DEVELOPMENT_CLOCK' else b'MODEL'
            stack.enter_context(patch.object(controller,'ROOT',checkout));stack.enter_context(patch.object(controller.Path,'cwd',return_value=checkout))
            stack.enter_context(patch.object(controller,'private_input',side_effect=capture))
            preflight=stack.enter_context(patch.object(controller.packet,'preflight_composed',return_value=value))
            sources=stack.enter_context(patch.object(controller,'composed_sources',return_value=(session,callbacks,runtime,argv)))
            construct=stack.enter_context(patch.object(controller,'Development',return_value=dev))
            # This clock-flow model has no private cache supplier. Its explicit
            # inert seam checks the same cutoff; supplier ownership is tested separately.
            seed=stack.enter_context(patch.object(controller,'seed_retained_private_cache'))
            finish=stack.enter_context(patch.object(controller,'finish_retained_private_cache'))
            stack.enter_context(patch.object(controller.signal,'getitimer',return_value=(0.0,0.0)))
            stack.enter_context(patch.object(controller.signal,'signal'));timers=stack.enter_context(patch.object(controller.signal,'setitimer'))
            stack.enter_context(patch.object(controller,'close_boundary',return_value=False));stack.enter_context(patch.object(controller,'retire_installer_module',return_value=True))
            original=controller.within
            stack.enter_context(patch.object(controller,'within',side_effect=lambda J:(cutoffs.append(J),original(J))[1]))
            publish=stack.enter_context(patch.object(controller,'publish',return_value=False))
            self.assertEqual(controller.composed_main(args,{},entry=self.entry),1)
            self.assertEqual(captures,['DEVELOPMENT_CLOCK','DEVELOPMENT_EXECUTION_GRANT','DEVELOPMENT_RUNTIME_CONTRACT'])
            self.assertEqual(sources.call_args.args[-1],self.J);self.assertEqual(construct.call_args.kwargs['deadline'],self.J)
            self.assertEqual(construct.call_args.kwargs['clock_nonce'],self.value['nonce'])
            self.assertIs(construct.call_args.kwargs['runtime_contract'],runtime)
            dev.run_composed.assert_called_once_with(session,callbacks,runtime,argv)
            self.assertEqual(seed.call_args.args[2],self.J)
            self.assertEqual(finish.call_args.args[1],self.J)
            self.assertIs(seed.call_args.args[3],finish.call_args.args[0])
            self.assertEqual(preflight.call_args.kwargs,{'composition':args.composition})
            self.assertEqual(cutoffs[:-2],[self.J]*len(cutoffs[:-2]));self.assertEqual(cutoffs[-2:],[self.entry+120]*2)
            self.assertEqual(dev.publication_deadline,self.entry+120)
            self.assertEqual(timers.call_args_list[0].args,(controller.signal.ITIMER_REAL,self.J-self.entry))
            self.assertEqual(timers.call_args_list[-1].args,(controller.signal.ITIMER_REAL,120.0));publish.assert_called_once()

    def test_native248_seed_refusal_precedes_development_and_actor(self):
        from contextlib import ExitStack
        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            root = Path(temporary)
            checkout = root / 'checkout'
            args = self.args(self.early)
            args.composition = controller.packet.COMPOSITION
            args.check_only = False
            args.output, args.cache = root / 'output', root / 'cache'
            value = maintained_packet_model(args.composition, metadata_pins={})

            def capture(path, pin, kind, limit):
                return self.fixture.raw(self.value) if kind == 'DEVELOPMENT_CLOCK' else b'MODEL'

            def seed(root, cache, source_packet, deadline, receipt):
                sources.assert_called_once()
                self.assertEqual((root, cache, source_packet, deadline), (checkout, args.cache, value, self.J))
                self.assertFalse(args.output.exists())
                self.assertFalse(args.cache.exists())
                self.assertNotIn(controller.NATIVE248_REQUIRED, os.environ)
                receipt.update(status='HOLD', cleanup='UNCERTAIN')
                raise ValueError('native248-input-membership-refused')

            stack.enter_context(patch.dict(os.environ, {controller.NATIVE248_REQUIRED:'1'}))
            stack.enter_context(patch.object(controller, 'ROOT', checkout))
            stack.enter_context(patch.object(controller.Path, 'cwd', return_value=checkout))
            stack.enter_context(patch.object(controller, 'private_input', side_effect=capture))
            stack.enter_context(patch.object(controller.packet, 'preflight_composed', return_value=value))
            sources = stack.enter_context(patch.object(controller, 'composed_sources',
                return_value=(SimpleNamespace(composition=args.composition), None, None, None)))
            construct = stack.enter_context(patch.object(controller, 'Development'))
            old = stack.enter_context(patch.object(controller, 'seed_old_four_private_cache'))
            stack.enter_context(patch.object(controller, 'seed_native248_cache', side_effect=seed))
            stack.enter_context(patch.object(controller.signal, 'getitimer', return_value=(0.0,0.0)))
            stack.enter_context(patch.object(controller.signal, 'signal'))
            stack.enter_context(patch.object(controller.signal, 'setitimer'))
            stack.enter_context(patch.object(controller, 'close_boundary', return_value=False))
            emit = stack.enter_context(patch('builtins.print'))
            with self.assertRaisesRegex(ValueError, 'native248-input-membership-refused'):
                controller.composed_main(args, {}, entry=self.entry)
            construct.assert_not_called()
            old.assert_not_called()
            self.assertFalse(args.output.exists())
            self.assertEqual(json.loads(emit.call_args.args[0]), {
                'purpose':'same-job-native-development', 'status':'FAIL', 'execution':'NOT RUN',
                'error_code':'native248-seed-refused',
                'native248_retained_inputs':{'status':'HOLD','cleanup':'UNCERTAIN'},
            })

    def test_J_does_not_renew_across_repeated_clock_validation(self):
        expected=self.clock(self.early)
        self.now+=500
        self.assertEqual(self.clock(self.early,entry=self.entry+500),expected)

    def test_cli_boolean_spelling_fails_parser_before_private_or_source(self):
        with patch.object(controller,'private_input') as private,patch.object(controller.packet,'preflight_composed') as source, \
             patch('sys.stderr'),self.assertRaises(SystemExit):
            controller.main(self.cli(controller.packet.INSTALLER_COMPOSITION,'true'))
        private.assert_not_called();source.assert_not_called()


class InstallerCallBoundaryModels(unittest.TestCase):
    """Actual selected AST with inert callbacks and single trace-delivered controls."""
    @classmethod
    def setUpClass(cls):
        import ast,copy,hashlib
        tree=ast.parse(Path(__file__).with_name('controller.py').read_bytes())
        owner=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='Development')
        cls.current=next(n for n in owner.body if isinstance(n,ast.FunctionDef) and n.name=='consume_installer')
        cls.persist=next(n for n in owner.body if isinstance(n,ast.FunctionDef) and n.name=='persist_installer')
        cls.helper=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='retain_installer_control')
        # Counterfactual disables only the complete optional diagnostic block
        # and its five boundary markers; all current cancellation repairs stay.
        cls.previous=copy.deepcopy(cls.current);removed=[0,0]
        for node in ast.walk(cls.previous):
            for field in ('body','orelse','finalbody'):
                if not isinstance(getattr(node,field,None),list):continue
                kept=[]
                for item in getattr(node,field):
                    if isinstance(item,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='boundary' for t in item.targets):
                        removed[0]+=1;continue
                    if isinstance(item,ast.Try) and item.body and isinstance(item.body[0],ast.Assign) and any(isinstance(c,ast.Constant) and c.value=='call_boundary' for c in ast.walk(item.body[0])):
                        removed[1]+=1;continue
                    kept.append(item)
                setattr(node,field,kept)
        assert removed==[5,1]
        assert hashlib.sha256(ast.dump(cls.previous,include_attributes=False).encode()).hexdigest()=='43e046ba55b2a29dbefb7777b588b4b3ae0e0177f44a6b1d94d85ec419216214'
        cls.diagnostic_line=next(n.lineno for n in ast.walk(cls.current) if isinstance(n,ast.Assign) and any(isinstance(c,ast.Constant) and c.value=='call_boundary' for c in ast.walk(n)))

    def model(self,node,boundary=None,error=None,diagnostic_fault=None,trace_control=None,persist_control=None):
        import ast,copy,math,sys,types
        persists=[];registrations=[];deliveries=[]
        value={'status':'PASS','stage':'native-install-preflight','receiver':{'status':'PASS_NATIVE_PREFLIGHT_ONLY','phase':'complete','ABI':'NOT_RUN','matrix':'NOT_RUN'},
            'cleanup':{'remove_exit':0,'absent':True},'elapsed_seconds':0.1,'ABI':'NOT RUN','native_matrix':'NOT RUN','hardware_validation':'NOT RUN','selected_for_release':False,'public':[]}
        def require(condition,code):
            if not condition:raise error or ValueError(code)
        def within(deadline):
            if boundary=='DEADLINE':raise error
        def run(*args,**kwargs):
            if boundary=='RUN':raise error
            return {} if boundary=='RESULT' else value
        module=SimpleNamespace(run=run)
        def register(controller):
            registrations.append(True)
            if boundary=='REGISTER' or boundary=='REAUTH' and len(registrations)==2:raise error
            return module
        class FaultRecord(dict):
            def __setitem__(self,key,value):
                if key=='diagnostic':raise diagnostic_fault
                super().__setitem__(key,value)
        class Stages(dict):
            def __setitem__(self,key,value):
                if diagnostic_fault is not None and value['status']=='FAIL':value=FaultRecord(value)
                super().__setitem__(key,value)
        namespace={'INSTALLER_RUN_STAGES':controller.INSTALLER_RUN_STAGES,
            'INSTALLER_RUN_PREDICATES':controller.INSTALLER_RUN_PREDICATES,
            'cancelled':lambda controller:False,'within':within,'require':require,'sys':sys,'CANCELLED':False,
            'finite':lambda number:type(number) in (int,float) and math.isfinite(number),
            'receiver_public_record':controller.receiver_public_record}
        exec(compile(ast.Module(body=[self.helper,self.persist,node],type_ignores=[]),'<inert-consume-installer>','exec',dont_inherit=True),namespace)
        state=SimpleNamespace(report={'stages':Stages() if diagnostic_fault is not None else {}},callback_entered=False,repository_session=None,
            output=Path('/inert-boundary-model'),deadline=123,clock_nonce='a'*32,runtime_contract={},installer_module=register)
        def persist():
            persists.append((copy.deepcopy(state.report),namespace['CANCELLED']))
            return None
        state.persist=persist
        state.persist_installer=types.MethodType(namespace['persist_installer'],state)
        persist_line=persist.__code__.co_firstlineno+2
        def tracer(frame,event,arg):
            selected=event=='line' and not deliveries and ((trace_control is not None and frame.f_code is namespace['consume_installer'].__code__ and frame.f_lineno==self.diagnostic_line) or
                (persist_control is not None and frame.f_code is persist.__code__ and frame.f_lineno==persist_line))
            if selected:
                control=trace_control if trace_control is not None else persist_control
                deliveries.append(control)
                raise control
            return tracer
        caught=None;previous_trace=sys.gettrace()
        try:
            if trace_control is not None or persist_control is not None:sys.settrace(tracer)
            namespace['consume_installer'](state,None)
        except BaseException as item:caught=item
        finally:sys.settrace(previous_trace)
        self.assertEqual(len(persists),1)
        if trace_control is not None or persist_control is not None:self.assertEqual(len(deliveries),1)
        return state,caught,persists,namespace

    def test_all_five_boundaries_preserve_original_failure(self):
        for boundary in ('REGISTER','RUN','DEADLINE','REAUTH','RESULT'):
            for kind in (ValueError,KeyboardInterrupt,SystemExit):
                old_error=kind('PRIVATE_FIRST');new_error=kind('PRIVATE_FIRST')
                old,previous,_,_=self.model(self.previous,boundary,old_error)
                new,current,_,_=self.model(self.current,boundary,new_error)
                self.assertIs(previous,old_error);self.assertIs(current,new_error);self.assertEqual(current.args,old_error.args)
                diagnostic=new.report['stages']['native-install-preflight'].pop('diagnostic')
                self.assertEqual(diagnostic,{'schema_version':1,'call_boundary':boundary});self.assertEqual(new.report,old.report)

    def test_actual_control_delivery_during_plain_dict_diagnostic(self):
        controls=[KeyboardInterrupt('PRIVATE_CONTROL'),SystemExit(7),BaseException('PRIVATE_DEFERRED'),BaseExceptionGroup('PRIVATE_GROUP',[KeyboardInterrupt()])]
        for control in controls:
            original=ValueError('PRIVATE_FIRST');prior=OSError('PRIVATE_PRIOR');original.__cause__=prior
            state,caught,persists,namespace=self.model(self.current,'RUN',original,trace_control=control)
            self.assertIs(caught,original);self.assertEqual(caught.args,('PRIVATE_FIRST',));self.assertTrue(state.report['cancelled']);self.assertTrue(namespace['CANCELLED'])
            self.assertTrue(persists[0][0]['cancelled']);self.assertTrue(persists[0][1]);self.assertEqual(state.report['error_code'],'installer-preflight-failed')
            self.assertEqual(state.report['stages']['native-install-preflight']['error_type'],'ValueError')
            self.assertEqual(original.__cause__.exceptions,(prior,control))
            tail=caught.__traceback__
            while tail.tb_next:tail=tail.tb_next
            self.assertEqual(tail.tb_frame.f_code.co_name,'run')
            self.assertNotIn('PRIVATE',json.dumps(state.report))

    def test_actual_control_delivery_during_final_persistence(self):
        for control in (KeyboardInterrupt(),SystemExit(9),BaseException('deferred'),BaseExceptionGroup('group',[SystemExit(2)])):
            original=ValueError('PRIVATE_FIRST')
            state,caught,_,namespace=self.model(self.current,'RUN',original,persist_control=control)
            self.assertIs(caught,original);self.assertEqual(caught.args,('PRIVATE_FIRST',));self.assertIs(caught.__cause__,control)
            self.assertTrue(state.report['cancelled']);self.assertTrue(namespace['CANCELLED']);self.assertEqual(state.report['error_code'],'installer-preflight-failed')
            self.assertEqual(state.report['status_persistence'],'FAIL');self.assertIn('persistence_secondary_control',state.report['stages']['native-install-preflight'])

    def test_ordinary_metadata_fault_preserves_original_record(self):
        for boundary in ('REGISTER','RUN','DEADLINE','REAUTH','RESULT'):
            original=ValueError('PRIVATE_FIRST');prior=OSError('PRIVATE_PRIOR');original.__cause__=prior
            old,_,_,_=self.model(self.previous,boundary,ValueError('PRIVATE_FIRST'))
            new,caught,_,namespace=self.model(self.current,boundary,original,diagnostic_fault=OSError('PRIVATE_OPTIONAL'))
            self.assertIs(caught,original);self.assertIs(caught.__cause__,prior);self.assertEqual(new.report,old.report);self.assertFalse(namespace['CANCELLED'])

    def test_success_report_is_unchanged(self):
        old,previous,_,_=self.model(self.previous);new,current,_,namespace=self.model(self.current)
        self.assertIsNone(previous);self.assertIsNone(current);self.assertEqual(new.report,old.report);self.assertTrue(new.callback_entered);self.assertFalse(namespace['CANCELLED'])

class ContainerPredicateDiagnosticModels(unittest.TestCase):
    """Current exact controller methods with inert callbacks; no obsolete fixture."""
    model=InstallerCallBoundaryModels.model

    @classmethod
    def setUpClass(cls):
        import ast
        tree=ast.parse(Path(__file__).with_name('controller.py').read_bytes())
        owner=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='Development')
        cls.current=next(n for n in owner.body if isinstance(n,ast.FunctionDef) and n.name=='consume_installer')
        cls.persist=next(n for n in owner.body if isinstance(n,ast.FunctionDef) and n.name=='persist_installer')
        cls.helper=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='retain_installer_control')
        cls.diagnostic_line=next(n.lineno for n in ast.walk(cls.current) if isinstance(n,ast.Assign) and
            any(isinstance(c,ast.Constant) and c.value=='call_boundary' for c in ast.walk(n)))

    def test_closed_container_selectors_project_without_values_or_exception_changes(self):
        for suffix in ('ENV_EQUALITY','VOLUMES_FALSEY','HEALTHCHECK_FALSEY'):
            original=ValueError('CONTAINER_ENV');prior=OSError('PRIVATE_PRIOR');original.__cause__=prior
            original.native_preflight_run_fact={'schema_version':2,'stage':'CONTAINER_BINDING',
                'predicate':'CONTAINER_ENV_'+suffix,'image_config':None}
            state,caught,persists,_=self.model(self.current,'RUN',original)
            self.assertIs(caught,original);self.assertEqual(caught.args,('CONTAINER_ENV',));self.assertIs(caught.__cause__,prior)
            self.assertEqual(state.report['stages']['native-install-preflight']['diagnostic'],
                {'schema_version':3,'call_boundary':'RUN','run_stage':'CONTAINER_BINDING',
                 'run_predicate':'CONTAINER_ENV_'+suffix,'capture':'PASS','image_config':None})
            self.assertEqual(state.report['status'],'FAIL');self.assertEqual(len(persists),1)
            self.assertNotIn('PRIVATE',json.dumps(state.report))

    def test_container_selectors_refuse_wrong_stage_detail_and_unknown_values(self):
        for suffix in ('ENV_EQUALITY','VOLUMES_FALSEY','HEALTHCHECK_FALSEY'):
            variants=[{'schema_version':2,'stage':stage,'predicate':'CONTAINER_ENV_'+suffix,'image_config':None}
                for stage in controller.INSTALLER_RUN_STAGES if stage!='CONTAINER_BINDING']
            variants.extend([{'schema_version':2,'stage':'CONTAINER_BINDING','predicate':'CONTAINER_ENV_'+suffix,'image_config':{'PRIVATE':'secret'}},
                {'schema_version':2,'stage':'CONTAINER_BINDING','predicate':'CONTAINER_ENV_PRIVATE','image_config':None}])
            for fact in variants:
                original=ValueError('CONTAINER_ENV');original.native_preflight_run_fact=fact
                state,caught,_,_=self.model(self.current,'RUN',original)
                self.assertIs(caught,original)
                diagnostic=state.report['stages']['native-install-preflight']['diagnostic']
                self.assertEqual(diagnostic,{'schema_version':1,'call_boundary':'RUN'})
                self.assertNotIn('PRIVATE',json.dumps(state.report))

    def test_container_selector_control_during_diagnostic_preserves_first_failure(self):
        for control in (KeyboardInterrupt('PRIVATE'),SystemExit(9),BaseException('PRIVATE')):
            original=ValueError('CONTAINER_ENV')
            original.native_preflight_run_fact={'schema_version':2,'stage':'CONTAINER_BINDING',
                'predicate':'CONTAINER_ENV_ENV_EQUALITY','image_config':None}
            state,caught,_,namespace=self.model(self.current,'RUN',original,trace_control=control)
            self.assertIs(caught,original);self.assertIs(caught.__cause__,control)
            self.assertTrue(state.report['cancelled']);self.assertTrue(namespace['CANCELLED'])
            self.assertEqual(caught.args,('CONTAINER_ENV',));self.assertNotIn('PRIVATE',json.dumps(state.report))


class ReceiverAcceptanceProjectionModels(unittest.TestCase):
    model=InstallerCallBoundaryModels.model

    @classmethod
    def setUpClass(cls):
        import ast
        tree=ast.parse(Path(__file__).with_name('controller.py').read_bytes())
        owner=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='Development')
        cls.current=next(n for n in owner.body if isinstance(n,ast.FunctionDef) and n.name=='consume_installer')
        cls.persist=next(n for n in owner.body if isinstance(n,ast.FunctionDef) and n.name=='persist_installer')
        cls.helper=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='retain_installer_control')
        cls.diagnostic_line=next(n.lineno for n in ast.walk(cls.current) if isinstance(n,ast.Assign) and
            any(isinstance(c,ast.Constant) and c.value=='call_boundary' for c in ast.walk(n)))

    def fact(self,detail):
        return {'schema_version':3,'stage':'RECEIVER_ACCEPT','predicate':'P0_REFUSED','image_config':None,'receiver_accept':detail}

    def test_all_eight_boolean_projections_keep_overall_fail_and_scope(self):
        import itertools
        for flags in itertools.product((False,True),repeat=3):
            detail=dict(zip(('start_success','receiver_preflight_only','native_cleanup_pass'),flags))
            original=ValueError('P0_REFUSED');prior=OSError('PRIVATE');original.__cause__=prior
            original.native_preflight_run_fact=self.fact(detail)
            state,caught,persists,_=self.model(self.current,'RUN',original)
            self.assertIs(caught,original);self.assertIs(caught.__cause__,prior);self.assertEqual(caught.args,('P0_REFUSED',))
            diagnostic=state.report['stages']['native-install-preflight']['diagnostic']
            if all(flags):self.assertEqual(diagnostic,{'schema_version':1,'call_boundary':'RUN'})
            else:self.assertEqual(diagnostic,{'schema_version':4,'call_boundary':'RUN','run_stage':'RECEIVER_ACCEPT',
                'run_predicate':'P0_REFUSED','capture':'PASS','image_config':None,'receiver_accept':detail})
            self.assertEqual(state.report['status'],'FAIL');self.assertEqual(len(persists),1)
            self.assertEqual(state.report['stages']['native-install-preflight']['scope'],'preflight-only')
            self.assertNotIn('PRIVATE',json.dumps(state.report))

    def test_invalid_types_shapes_and_wrong_boundaries_are_not_projected(self):
        valid={'start_success':False,'receiver_preflight_only':True,'native_cleanup_pass':True}
        variants=[self.fact(dict(valid,PRIVATE='body')),self.fact({}),self.fact(None)]
        for key in valid:
            for value in (0,1,None,'PRIVATE',[],{}):variants.append(self.fact(dict(valid,**{key:value})))
        variants.extend([dict(self.fact(valid),stage='RETURN'),dict(self.fact(valid),predicate='OTHER'),
                         dict(self.fact(valid),schema_version=2),dict(self.fact(valid),image_config={'PRIVATE':'body'})])
        for fact in variants:
            original=ValueError('P0_REFUSED');original.native_preflight_run_fact=fact
            state,caught,_,_=self.model(self.current,'RUN',original)
            self.assertIs(caught,original)
            self.assertEqual(state.report['stages']['native-install-preflight']['diagnostic'],{'schema_version':1,'call_boundary':'RUN'})
            self.assertNotIn('PRIVATE',json.dumps(state.report))

    def test_old_coarse_and_generic_failures_remain_old_schema(self):
        for predicate in ('P0_REFUSED','OTHER'):
            original=ValueError('PRIVATE');original.native_preflight_run_fact={
                'schema_version':2,'stage':'RECEIVER_ACCEPT','predicate':predicate,'image_config':None}
            state,caught,_,_=self.model(self.current,'RUN',original)
            self.assertIs(caught,original)
            self.assertEqual(state.report['stages']['native-install-preflight']['diagnostic'],{
                'schema_version':3,'call_boundary':'RUN','run_stage':'RECEIVER_ACCEPT','run_predicate':predicate,'capture':'PASS','image_config':None})
            self.assertNotIn('PRIVATE',json.dumps(state.report))

    def test_projection_control_keeps_first_failure_and_sticky_cancel(self):
        for control in (KeyboardInterrupt('PRIVATE'),SystemExit(9),BaseException('PRIVATE')):
            original=ValueError('P0_REFUSED');original.native_preflight_run_fact=self.fact(
                {'start_success':False,'receiver_preflight_only':True,'native_cleanup_pass':True})
            state,caught,_,namespace=self.model(self.current,'RUN',original,trace_control=control)
            self.assertIs(caught,original);self.assertIs(caught.__cause__,control)
            self.assertTrue(state.report['cancelled']);self.assertTrue(namespace['CANCELLED'])
            self.assertNotIn('PRIVATE',json.dumps(state.report))


class CurrentProductSuccessorCountModels(unittest.TestCase):
    def test_exact_current_successor_counts_and_no_historical_count_fallback(self):
        packet=controller.packet
        for mode,count in ((packet.COMPOSITION,261),(packet.INSTALLER_COMPOSITION,268)):
            def value(n):
                return {'schema_version':3,'composition':mode,'baseline_id':packet.BASELINE_ID,
                        'lineage':packet.LINEAGE,'source_files':{str(i):{} for i in range(n)}}
            controller.composed_mode(value(count),mode)
            for n in (count-1,count+1):
                with self.subTest(mode=mode,count=n),self.assertRaisesRegex(ValueError,'composed-packet-contract-refused'):
                    controller.composed_mode(value(n),mode)
            for key in ('baseline_id','lineage'):
                bad=value(count);bad[key]='HISTORICAL_OR_FOREIGN'
                with self.subTest(mode=mode,key=key),self.assertRaisesRegex(ValueError,'composed-packet-contract-refused'):
                    controller.composed_mode(bad,mode)


class ReceiverPublicRecordProjectionModels(unittest.TestCase):
    model=InstallerCallBoundaryModels.model

    @classmethod
    def setUpClass(cls):ReceiverAcceptanceProjectionModels.setUpClass.__func__(cls)

    def record(self,first='BARRIER_FAILED'):
        return dict(schema_version=1,status='FAIL',phase='preflight',barrier='NOT_RUN',ABI='NOT_RUN',matrix='NOT_RUN',
                    tests=0,failures=0,errors=0,skips=0,termination=False,owned_child_cleanup='NOT_STARTED',first_failure=first)

    def fact(self,value=None):
        import hashlib
        value=self.record() if value is None else value
        detail=dict(start_success=False,receiver_preflight_only=False,native_cleanup_pass=True,
                    receiver_public=value,receiver_public_sha256=hashlib.sha256((json.dumps(value,sort_keys=True)+'\n').encode()).hexdigest())
        return dict(schema_version=4,stage='RECEIVER_ACCEPT',predicate='P0_REFUSED',image_config=None,receiver_accept=detail)

    def project(self,fact):
        original=ValueError('P0_REFUSED');original.native_preflight_run_fact=fact
        state,caught,persists,namespace=self.model(self.current,'RUN',original)
        self.assertIs(caught,original);self.assertEqual(len(persists),1)
        self.assertEqual(state.report['status'],'FAIL');self.assertNotIn('PRIVATE',json.dumps(state.report))
        return state.report['stages']['native-install-preflight']['diagnostic']

    def test_complete_public_record_and_canonical_binding_reach_schema5(self):
        for first in ('NONE','INPUT_REFUSED','BARRIER_FAILED','ABI_FAILED','MATRIX_FAILED','CANCELLED','SOURCE_DRIFT',
                      'CHILD_CLEANUP','IO_OR_TOOL_FAILED','PUBLICATION_FAILED','INTERNAL'):
            fact=self.fact(self.record(first));diagnostic=self.project(fact)
            self.assertEqual(diagnostic,dict(schema_version=5,call_boundary='RUN',run_stage='RECEIVER_ACCEPT',
                run_predicate='P0_REFUSED',capture='PASS',image_config=None,receiver_accept=fact['receiver_accept']))

    def test_malformed_payload_digest_version_and_cross_field_claims_fall_back(self):
        import copy
        variants=[];base=self.fact()
        for key,value in (('receiver_public',dict(self.record(),PRIVATE='body')),('receiver_public_sha256','a'*64),
                          ('receiver_preflight_only',True),('start_success',1),('PRIVATE','body')):
            candidate=copy.deepcopy(base);candidate['receiver_accept'][key]=value;variants.append(candidate)
        candidate=copy.deepcopy(base);candidate['schema_version']=3;variants.append(candidate)
        candidate=copy.deepcopy(base);candidate['stage']='RETURN';variants.append(candidate)
        candidate=copy.deepcopy(base);candidate['receiver_accept'].pop('receiver_public_sha256');variants.append(candidate)
        for fact in variants:self.assertEqual(self.project(fact),{'schema_version':1,'call_boundary':'RUN'})

    def test_all_eight_complete_record_boolean_combinations_stay_failed(self):
        import itertools
        for start,outcome,cleanup in itertools.product((False,True),repeat=3):
            value=self.record()
            if outcome:value.update(status='PASS_NATIVE_PREFLIGHT_ONLY',phase='complete',barrier='PASS',tests=1,
                                    owned_child_cleanup='PASS',first_failure='NONE')
            fact=self.fact(value);fact['receiver_accept'].update(start_success=start,receiver_preflight_only=outcome,native_cleanup_pass=cleanup)
            diagnostic=self.project(fact)
            if start and outcome and cleanup:self.assertEqual(diagnostic,{'schema_version':1,'call_boundary':'RUN'})
            else:self.assertEqual(diagnostic['receiver_accept'],fact['receiver_accept']);self.assertEqual(diagnostic['schema_version'],5)

    def test_projection_fault_keeps_first_failure_and_control_semantics(self):
        for secondary in (OSError('PRIVATE'),KeyboardInterrupt('PRIVATE'),SystemExit(9),BaseException('PRIVATE')):
            original=ValueError('P0_REFUSED');original.native_preflight_run_fact=self.fact()
            with patch.object(controller,'receiver_public_record',side_effect=secondary):
                state,caught,_,namespace=self.model(self.current,'RUN',original)
            self.assertIs(caught,original);self.assertEqual(original.args,('P0_REFUSED',))
            self.assertEqual(state.report['status'],'FAIL');self.assertNotIn('PRIVATE',json.dumps(state.report))
            if isinstance(secondary,Exception):self.assertFalse(namespace['CANCELLED'])
            else:self.assertIs(original.__cause__,secondary);self.assertTrue(namespace['CANCELLED']);self.assertTrue(state.report['cancelled'])


class ReceiverPreflightObservationProjectionControls(unittest.TestCase):
    model=InstallerCallBoundaryModels.model
    record=ReceiverPublicRecordProjectionModels.record
    fact=ReceiverPublicRecordProjectionModels.fact
    project=ReceiverPublicRecordProjectionModels.project

    @classmethod
    def setUpClass(cls):ReceiverAcceptanceProjectionModels.setUpClass.__func__(cls)
    def test_optional_closed_diagnostic_reaches_existing_schema5(self):
        for aggregate in controller.BARRIER_PREDICATES:
            value=self.record();value['preflight_diagnostic']=dict(schema_version=1,operation='BARRIER_GATE',aggregate=aggregate)
            fact=self.fact(value);diagnostic=self.project(fact)
            self.assertEqual(diagnostic['schema_version'],5)
            self.assertEqual(diagnostic['receiver_accept']['receiver_public'],value)
            self.assertNotIn('PRIVATE',json.dumps(diagnostic))

    def test_optional_forged_diagnostic_falls_back_without_grant(self):
        for key,item in (('schema_version',True),('operation','PRIVATE'),('aggregate',[]),('extra',True)):
            value=self.record();value['preflight_diagnostic']=dict(schema_version=1,operation='BARRIER_GATE',aggregate='RESULT_UNSUCCESSFUL')
            value['preflight_diagnostic'][key]=item
            self.assertEqual(self.project(self.fact(value)),{'schema_version':1,'call_boundary':'RUN'})



if __name__ == '__main__':
    unittest.main()
