"""Causal source/custody/clock models and harmless host fixtures; no native actors."""
from contextlib import contextmanager
import ast
import copy
import hashlib
import importlib.util
import inspect
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
LEGACY_CANCEL_SOURCE = b'@contextmanager\ndef _signal_handlers(handler):\n    """Install/restore the entire pair while kernel delivery is blocked."""\n    mask = signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)\n    previous = {}\n    try:\n        # Record all originals before mutation; signal.signal can be interrupted\n        # after installing its handler but before returning the original value.\n        previous = {number: signal.getsignal(number) for number in SIGNALS}\n        for number in SIGNALS:\n            signal.signal(number, handler)\n        signal.pthread_sigmask(signal.SIG_SETMASK, mask)\n        yield\n    finally:\n        signal.pthread_sigmask(signal.SIG_BLOCK, SIGNALS)\n        queued = []\n        restoration_error = None\n        try:\n            for number, original in previous.items():\n                # One failed setter must not skip restoring the other signal.\n                # Retry only if the original disposition was not actually set.\n                for _ in range(2):\n                    try:\n                        signal.signal(number, original)\n                    except BaseException as error:\n                        restoration_error = restoration_error or error\n                    if signal.getsignal(number) == original:\n                        break\n                else:\n                    restoration_error = restoration_error or Refused(\'signal handler restoration differs\')\n            # Consume transition events before restoring unblocked defaults.\n            # Signals blocked on entry retain their original pending state.\n            for number in SIGNALS:\n                if number not in mask and number in signal.sigpending():\n                    signal.sigwait({number})\n                    queued.append(number)\n        finally:\n            signal.pthread_sigmask(signal.SIG_SETMASK, mask)\n        for number in queued:\n            handler(number, None)\n        if restoration_error is not None:\n            raise restoration_error\n\n\n@contextmanager\ndef defer_cancellation():\n    pending = []\n    def remember(sig, _):\n        pending.append(sig)\n    try:\n        with _signal_handlers(remember):\n            PENDING.append(pending)\n            try:\n                yield\n            finally:\n                PENDING.pop()\n    finally:\n        if pending:\n            if PENDING:\n                PENDING[-1].extend(pending)\n            else:\n                raise KeyboardInterrupt(\'cancelled\')\n\n\n@contextmanager\ndef cancellation_handlers():\n    def interrupted(*_):\n        raise KeyboardInterrupt(\'cancelled\')\n    with _signal_handlers(interrupted):\n        yield\n'
PATH = Path(__file__).with_name('repository_handoff.py')
spec = importlib.util.spec_from_file_location('repository_handoff',PATH)
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)


class SourceFixtures(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='handoff-adapter-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        rows = {}
        for i in range(239):
            path = self.root/f'file-{i}.txt';path.write_bytes(b'bound');path.chmod(0o644)
            rows[path.name] = {'sha256':adapter.digest(b'bound'),'mode':0o644}
        self.path = self.root/'callbacks.py'
        self.path.write_text('def receiver(path, *, deadline):\n    return {"path":path,"sha256":"a"*64}\n')
        self.path.chmod(0o644)
        rows['callbacks.py'] = {'sha256':adapter.digest(self.path.read_bytes()),'mode':0o644}
        self.grant = {'source_files':rows,'callbacks':{'public_receiver':{
            'path':'callbacks.py','module':'captured_callbacks','qualname':'receiver'}}}
        self.sources = adapter.Sources(self.root,self.grant,time.monotonic()+10)
        self.module = self.sources.module('captured_callbacks','callbacks.py')
        registration=patch.dict(sys.modules,{'captured_callbacks':self.module})
        registration.start();self.addCleanup(registration.stop)

    def test_capture_and_callback_code_bound(self):
        self.sources.callback('public_receiver',self.module.receiver,time.monotonic()+10)

    def test_replace_same_bytes_refused(self):
        replacement = self.root/'replacement';replacement.write_bytes(self.path.read_bytes());replacement.chmod(0o644)
        os.replace(replacement,self.path)
        with self.assertRaises(adapter.Refused):self.sources.guard(time.monotonic()+10)

    def test_mode_drift_refused(self):
        self.path.chmod(0o755)
        with self.assertRaises(adapter.Refused):self.sources.guard(time.monotonic()+10)

    def test_symlink_and_hardlink_refused(self):
        self.path.unlink();self.path.symlink_to(self.root/'file-0.txt')
        with self.assertRaises(OSError):adapter.read(self.path,time.monotonic()+5)
        self.path.unlink();os.link(self.root/'file-0.txt',self.path)
        with self.assertRaises(adapter.Refused):adapter.read(self.path,time.monotonic()+5)

    def test_fifo_read_refuses_without_blocking(self):
        self.path.unlink();os.mkfifo(self.path)
        with self.assertRaises(adapter.Refused):adapter.read(self.path,time.monotonic()+5)

    def test_callback_code_substitution_refused(self):
        def counterfeit(path,*,deadline):return {'path':path,'sha256':'a'*64}
        counterfeit=types.FunctionType(counterfeit.__code__,{'__file__':str(self.path),
            '__name__':'captured_callbacks','__builtins__':__builtins__})
        counterfeit.__module__='captured_callbacks';counterfeit.__qualname__='receiver'
        with self.assertRaises(adapter.Refused):
            self.sources.callback('public_receiver',counterfeit,time.monotonic()+10)

    def test_exact_code_transplanted_into_foreign_globals_refused(self):
        foreign=types.FunctionType(self.module.receiver.__code__,{
            '__name__':'captured_callbacks','__file__':str(self.path),'__builtins__':__builtins__})
        foreign.__qualname__='receiver'
        with self.assertRaises(adapter.Refused):
            self.sources.callback('public_receiver',foreign,time.monotonic()+10)

    def test_callback_ungranted_project_module_global_refused(self):
        extra=types.ModuleType('foreign_project');extra.__file__=str(self.root/'ungranted.py')
        self.module.foreign=extra
        with self.assertRaises(adapter.Refused):
            self.sources.callback('public_receiver',self.module.receiver,time.monotonic()+10)

    def test_callback_foreign_function_global_refused(self):
        self.module.helper=lambda:None
        with self.assertRaises(adapter.Refused):
            self.sources.callback('public_receiver',self.module.receiver,time.monotonic()+10)

    def test_callback_after_source_drift_refused(self):
        self.path.write_text('raise AssertionError("untrusted source imported")\n')
        with self.assertRaises(adapter.Refused):
            self.sources.callback('public_receiver',self.module.receiver,time.monotonic()+10)

    def test_unknown_import_not_executed(self):
        self.sources.raw['callbacks.py']=b'import repository_handoff_ungranted_helper\n'
        with self.assertRaises(adapter.Refused):self.sources.module('bad','callbacks.py')

    def test_source_deadline_and_cancel(self):
        with self.assertRaises(adapter.Refused):self.sources.guard(time.monotonic()-1)
        with self.assertRaises(KeyboardInterrupt):self.sources.guard(time.monotonic()+5,lambda:True)


class DataFixtures(unittest.TestCase):
    def setUp(self):
        # File/IPC-only cases do not model issuer class authentication; tested below.
        state=patch.object(adapter,'authority_state',return_value=None)
        state.start();self.addCleanup(state.stop)
    def test_default_cli_blocks_without_actor(self):
        result=subprocess.run([sys.executable,'-I','-B',str(PATH)],capture_output=True,timeout=5)
        self.assertEqual(result.returncode,1)
        self.assertEqual(json.loads(result.stdout),{'status':'BLOCKED','error_code':'grant-refused','actors':'NOT RUN'})

    def test_duplicate_float_and_unknown_grant_refused_before_import(self):
        for raw in (b'{"a":1,"a":2}',b'{"a":1.0}',b'{"a":NaN}',b'[]',adapter.encoded({'unknown':True})):
            with self.subTest(raw=raw),self.assertRaises((adapter.Refused,KeyError)):
                adapter.preflight('/unused',raw,adapter.digest(raw),deadline=time.monotonic()+5)

    def test_wrong_external_pin_before_source(self):
        with patch.object(adapter,'Sources',side_effect=AssertionError('source touched')):
            with self.assertRaises(adapter.Refused):adapter.preflight('/unused',b'{}','a'*64,deadline=time.monotonic()+5)

    def test_complete_authority_only_issued_status_changes(self):
        candidate={'status':'PENDING','crypto':{'status':'PENDING','receipt':{'sha256':'a'*64}},
                   'files':{'actual.txt':{'sha256':'b'*64,'bytes':10}},'nonce':'c'*32}
        accepted=copy.deepcopy(candidate);accepted['status']=accepted['crypto']['status']='PASS'
        adapter.authority_matches(candidate,accepted)
        self.assertEqual(candidate['status'],'PENDING')
        for action in (lambda x:x['files']['actual.txt'].update(bytes=9),lambda x:x.update(extra='RAW'),
                       lambda x:x.update(status='PENDING'),lambda x:x['crypto'].update(status='PENDING'),
                       lambda x:x.update(nonce='d'*32),lambda x:x['crypto']['receipt'].update(sha256='e'*64)):
            value=copy.deepcopy(accepted);action(value)
            with self.assertRaises(adapter.Refused):adapter.authority_matches(candidate,value)

    def test_returned_callback_actual_file_binding(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'returned.json';path.write_bytes(b'{"status":"PASS"}');path.chmod(0o600)
            sources=types.SimpleNamespace(callback=lambda *a:None)
            result=adapter.returned_file(sources,'public_receiver',lambda *a,**kw:{
                'path':str(path),'sha256':adapter.digest(path.read_bytes())},(),deadline=time.monotonic()+5)
            self.assertEqual(result[1],path.read_bytes())
            with self.assertRaises(adapter.Refused):adapter.returned_file(sources,'public_receiver',lambda *a,**kw:{
                'path':str(path),'sha256':'0'*64},(),deadline=time.monotonic()+5)
            path.chmod(0o666)
            with self.assertRaises(adapter.Refused):adapter.returned_file(sources,'public_receiver',lambda *a,**kw:{
                'path':str(path),'sha256':adapter.digest(path.read_bytes())},(),deadline=time.monotonic()+5)

    def test_harmless_process_pipe_and_socket_receiver(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'result.json'
            # Real finite process stdout pipe; no project executable or compiler.
            result=subprocess.run([sys.executable,'-I','-B','-c','print("receipt")'],capture_output=True,timeout=3)
            self.assertEqual(result.returncode,0)
            left,right=socket.socketpair()
            try:
                left.settimeout(1);right.settimeout(1);left.sendall(result.stdout)
                self.assertEqual(right.recv(64),b'receipt\n')
            finally:left.close();right.close()
            path.write_bytes(adapter.encoded({'status':'fixture-only'}));path.chmod(0o600)
            sources=types.SimpleNamespace(callback=lambda *a:None)
            raw=adapter.returned_file(sources,'public_receiver',lambda *a,**kw:{
                'path':str(path),'sha256':adapter.digest(path.read_bytes())},(),deadline=time.monotonic()+3)[1]
            self.assertEqual(adapter.decode(raw),{'status':'fixture-only'})


class CleanupFixtures(unittest.TestCase):
    def test_private_nested_cleanup_and_no_external_deletion(self):
        with tempfile.TemporaryDirectory() as directory:
            parent=Path(directory);root=parent/'private';root.mkdir(mode=0o700);node=adapter.identity(root.stat())
            nested=root/'nested';nested.mkdir();(nested/'data').write_bytes(b'fixture')
            external=parent/'external';external.write_bytes(b'preserve')
            adapter.remove_private(root,node,time.monotonic()+5)
            self.assertFalse(root.exists());self.assertEqual(external.read_bytes(),b'preserve')

    def test_private_replacement_foreign_type_and_deadline_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            parent=Path(directory);root=parent/'private';root.mkdir(mode=0o700);node=adapter.identity(root.stat())
            root.rename(parent/'moved');root.mkdir(mode=0o700)
            with self.assertRaises(adapter.Refused):adapter.remove_private(root,node,time.monotonic()+5)
            root.rmdir();root=(parent/'moved');node=adapter.identity(root.stat())
            (root/'symlink').symlink_to(parent)
            with self.assertRaises(adapter.Refused):adapter.remove_private(root,node,time.monotonic()+5)
            (root/'symlink').unlink()
            with self.assertRaises(adapter.Refused):adapter.remove_private(root,node,time.monotonic()-1)

    def test_revocation_never_follows_public_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);external=root/'external';external.mkdir();receipt=external/'result.json';receipt.write_bytes(b'PASS')
            alias=root/'phase-public';alias.symlink_to(external,target_is_directory=True)
            with self.assertRaises(adapter.Refused):adapter.revoke_phase_receipt(alias)
            self.assertEqual(receipt.read_bytes(),b'PASS')

    def test_failed_status_recovery_has_no_phase_public(self):
        with tempfile.TemporaryDirectory() as directory:
            output=Path(directory);session=adapter.Session(types.SimpleNamespace(),output/'unused',job_deadline=time.monotonic()+5)
            adapter.publish_status(output/'status',session.result)
            self.assertEqual(adapter.public_paths(output),[output/'status'])
            value=copy.deepcopy(session.result);value.update(status='PASS',callback_entered=True,
                initial_exit_code=0,input_acceptance='PASS',restage='PASS',cleanup='PASS',
                source_commit='a'*40,run_id='1',run_attempt='1',execution_grant_sha256='b'*64)
            value['initial_invocation_sha256']='c'*64
            value['actor_contract_sha256']='d'*64
            adapter.publish_status(output/'status',value,replace=True)
            self.assertEqual(adapter.public_paths(output),[output/'status',output/'phase-public'])
            value.update(status='FAIL',error_code='cleanup-failed')
            adapter.publish_status(output/'status',value,replace=True)
            self.assertEqual(adapter.public_paths(output),[output/'status'])

    def test_actor_contract_status_binding_and_missing_success_refusal(self):
        source=types.SimpleNamespace(grant={'actor_contract_sha256':'d'*64})
        value=adapter.Session(source,'/unused',job_deadline=time.monotonic()+5).result
        self.assertEqual(adapter.status_projection(value)['actor_contract_sha256'],'d'*64)
        for changed in (None,True,'unknown','/private/actor'):
            poisoned=copy.deepcopy(value);poisoned['actor_contract_sha256']=changed
            if changed is None:poisoned['status']='PASS'
            with self.assertRaises(adapter.Refused):adapter.status_projection(poisoned)

    def test_finite_status_privacy_and_boolean_code(self):
        value=adapter.Session(types.SimpleNamespace(),'/unused',job_deadline=time.monotonic()+5).result
        for key,item in [('raw_error','SECRET'),('error_code','/private/path'),('initial_exit_code',True),
                         ('hardware_validation','PASS'),('selected_for_release',True),('cancelled',1)]:
            wrong={**value,key:item}
            with self.assertRaises(adapter.Refused):adapter.status_projection(wrong)


class WiringModels(unittest.TestCase):
    """Clock/one-use/restore causal models, not runtime source or authority admission."""
    def model(self, *, exit_code=0, broad_seconds=2000, capture_error=None, close_error=None, late_cancel=False, phase_descriptor=None):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        root=Path(temporary.name);events=[];clock=[1000]
        grant={'schema_version':2,'source_commit':'a'*40,'run_id':'1','run_attempt':'1','recipe_source_commit':'b'*40,
            'source_files':{'scripts/port/repository-client-native/entry.py':{'sha256':'c'*64},
                            'scripts/port/repository-client-phase-stage/entry.py':{'sha256':'d'*64}},
            'maps':{name:{'path':name+'.json','sha256':'e'*64} for name in ('runtime','collector','phase')}}
        runtime_contract={'cli_sha256':'f'*64,'endpoint_identity':[], 'env':{}}
        grant['actor_contract_sha256']=adapter.digest(adapter.encoded(runtime_contract))
        grant['initial_invocation_sha256']=adapter.digest(adapter.encoded({'argv':['integration'],'output':str(root/'output')}))
        raw={name+'.json':b'{}' for name in ('runtime','collector','phase')}
        sources=types.SimpleNamespace(root=root,grant=grant,raw=raw,grant_pin='c'*64,
            guard=lambda *a:events.append('guard'),callback=lambda role,*a:events.append('callback-'+role),
            source_graph=lambda *a,**kw:events.append('graph-source-check'))
        with patch.object(adapter.time,'monotonic',return_value=clock[0]):
            session=adapter.Session(sources,root/'output',job_deadline=10000)
        @contextmanager
        def interpose(*args):
            events.append('interpose')
            try:yield
            finally:events.append('restore')
        def broad(controller):events.append('broad');clock[0]+=broad_seconds
        def native(argv,*,integration_consumers):
            events.append('native-main')
            try:integration_consumers(types.SimpleNamespace())
            except BaseException:events.append('native-caught');return 1
            events.append('original-final-cleanup');clock[0]+=20
            return exit_code
        @contextmanager
        def originals(*args,**kwargs):
            events.append('original-source-before')
            try:yield {'native_arm':types.SimpleNamespace(main=native),'integration':types.SimpleNamespace(),
                'repository_projection':types.SimpleNamespace(inventory=types.ModuleType('inventory')),
                'desktop_projection':types.SimpleNamespace(policy=types.ModuleType('policy'))}
            finally:events.append('original-source-after')
        def close():
            events.append('transport-close')
            if close_error:raise close_error
        @contextmanager
        def defer():yield
        collector={'common':types.SimpleNamespace(CANCELLATION_EVENTS=set(),CANCELLATION_UNCERTAIN=set(),defer_cancellation=defer)}
        def dependencies(*args,**kwargs):return ({}, {}) if kwargs.get('phase') else (collector,{})
        service={'pending':types.SimpleNamespace(interpose=interpose),'transport':types.SimpleNamespace(close=close)}
        entry=types.SimpleNamespace(authenticated=lambda *a,**kw:({'launch':types.SimpleNamespace(CANCELLATION_EVENTS=set(),CANCELLATION_UNCERTAIN=set())},{}),dependency_entry=dependencies,
            services=lambda *a,**kw:service,original_modules=originals)
        sources.module=lambda *a:entry
        def pending(*args):
            events.append('pending');session.end=min(session.job_deadline,clock[0]+1200);session.work_end=session.end-60
            session.result['callback_entered']=True;session.pending_capture={}
            if capture_error:
                with session.step('capture-failed'):raise capture_error
        def terminal(*args):
            session.tick();events.append('terminal')
            adapter.need(type(args[0]) is int and args[0]==0,'initial-failed')
            session.result.update(input_acceptance='PASS',restage='PASS')
            if phase_descriptor is not None:
                session.phase_export_raw=adapter.encoded(phase_descriptor)
                session.phase_export_sha256=adapter.digest(session.phase_export_raw)
        callbacks={'existing_consumers':broad,'public_receiver':lambda *a:None,'authority_provider':lambda *a:None}
        session.pending_consumer=pending;session.terminal_consumer=terminal
        # Budget-only models; explicit view/frame custody is exercised by actual-source fixtures below.
        session.cancellation_observed=lambda *args:False;session.cancellation_teardown_uncertain=lambda *args:False;session.downstream_signal_disposition=lambda *args:(False,False)
        session.view_plan=lambda argv:root/'output'/'original-view'
        session.prepare_view=lambda path:None
        session.observe_native_consumer=lambda controller:setattr(session,'controller',controller)
        env={'GITHUB_SHA':grant['source_commit'],'GITHUB_RUN_ID':'1','GITHUB_RUN_ATTEMPT':'1'}
        with patch.object(adapter.time,'monotonic',side_effect=lambda:clock[0]),patch.dict(os.environ,env), \
             patch.object(adapter,'authority_state',return_value=None), \
             patch.object(adapter,'revoke_phase_receipt') as revoke:
            if late_cancel:
                original_publish=adapter.publish_status
                def publish(*args,**kwargs):
                    original_publish(*args,**kwargs)
                    if not kwargs.get('replace'):raise KeyboardInterrupt()
                with patch.object(adapter,'publish_status',side_effect=publish):
                    result=session.execute(['integration'],callbacks,{'cli_sha256':'f'*64,'endpoint_identity':[], 'env':{}})
            else:result=session.execute(['integration'],callbacks,{'cli_sha256':'f'*64,'endpoint_identity':[], 'env':{}})
        return session,result,events,clock

    def test_existing_consumers_precede_one_fixed_cutoff_and_native_return(self):
        session,result,events,clock=self.model()
        self.assertEqual(result['status'],'PASS');self.assertEqual(events.count('native-main'),1)
        self.assertLess(events.index('broad'),events.index('pending'))
        self.assertEqual(session.end,4200);self.assertEqual(session.work_end,4140)
        self.assertLess(events.index('original-final-cleanup'),events.index('terminal'))
        self.assertLess(events.index('terminal'),events.index('original-source-after'))
        self.assertIn('restore',events);self.assertIn('transport-close',events)
        with self.assertRaises(adapter.Refused):session.execute(['integration'],{}, {})

    def test_original_nonzero_or_boolean_exit_refuses(self):
        for value in (1,True):
            session,result,events,_=self.model(exit_code=value)
            self.assertEqual(result['status'],'FAIL');self.assertEqual(result['cleanup'],'PASS')
            self.assertEqual(result['error_code'],'initial-failed');self.assertIn('restore',events)

    def test_capture_first_failure_survives_original_return_and_cleanup(self):
        session,result,events,_=self.model(capture_error=ValueError('private/raw/error'))
        self.assertEqual(result['status'],'FAIL');self.assertEqual(result['error_code'],'capture-failed')
        self.assertEqual(result['initial_exit_code'],1);self.assertIn('restore',events)
        self.assertNotIn('private/raw/error',json.dumps(result))

    def test_cleanup_failure_prevents_success_and_retains_first_failure(self):
        session,result,_,_=self.model(close_error=OSError('PRIVATE'))
        self.assertEqual((result['status'],result['cleanup'],result['error_code']),('FAIL','FAIL','cleanup-failed'))
        _,result,_,_=self.model(capture_error=ValueError('first'),close_error=OSError('later'))
        self.assertEqual(result['error_code'],'capture-failed')
        self.assertFalse(session.private.exists())

    def test_late_publication_cancel_rewrites_fail(self):
        session,result,_,_=self.model(late_cancel=True)
        self.assertEqual(result['status'],'FAIL');self.assertTrue(result['cancelled'])
        self.assertEqual(adapter.decode((session.output/'status/result.json').read_bytes())['status'],'FAIL')

    def test_return_only_phase_descriptor_after_cleanup_and_durable_success(self):
        descriptor={'path':'MODEL ONLY','receipt_sha256':'a'*64,'receipt_bytes':12,'public_files':{}}
        session,result,events,_=self.model(phase_descriptor=descriptor)
        self.assertEqual(result['phase_public'],{'descriptor_bytes':adapter.encoded(descriptor),
            'sha256':adapter.digest(adapter.encoded(descriptor))})
        self.assertEqual(result['cleanup'],'PASS')
        self.assertNotIn('phase_public',adapter.decode((session.output/'status/result.json').read_bytes()))
        self.assertLess(events.index('terminal'),events.index('transport-close'))

    def test_cleanup_or_late_cancel_never_returns_captured_phase_authority(self):
        for options in ({'close_error':OSError('private')},{'late_cancel':True},{'exit_code':1}):
            session,result,_,_=self.model(phase_descriptor={'path':'MODEL ONLY'},**options)
            self.assertEqual(result['status'],'FAIL');self.assertIsNone(result['phase_public'])
            self.assertEqual(result['public'],[str(session.output/'status')])
            self.assertEqual(adapter.decode((session.output/'status/result.json').read_bytes())['status'],'FAIL')

    def test_sticky_deadline_no_renewal(self):
        session,result,_,clock=self.model()
        clock[0]=session.end+1
        with patch.object(adapter.time,'monotonic',side_effect=lambda:clock[0]),self.assertRaises(adapter.Refused):session.tick()


class TerminalModels(unittest.TestCase):
    """Cross-receipt wiring using modeled gates; no cryptographic/native acceptance."""
    def run_case(self,*,mutate_issued=False,late_cancel=False,poison_capture=False,
                 substitute_candidate=False,candidate_count=None,staged_count=None,injected=None,authority=None,
                 restage_receipt=None, adapter_outcome=None):
        state=patch.object(adapter,'authority_state',return_value=None)
        state.start();self.addCleanup(state.stop)
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        root=Path(temporary.name);private=root/'private';private.mkdir(mode=0o700)
        output=root/'output';output.mkdir(mode=0o700)
        external=root/'external.json';first=adapter.encoded({'status':'PASS','bound':'initial'})
        external.write_bytes(first);external.chmod(0o600)
        source=types.SimpleNamespace(root=root,grant={'policy_path':'policy','license_path':'license'},
            raw={'policy':b'{}','license':b'MIT'},guard=lambda *a:None,callback=lambda *a:None)
        events=[];cancel=[False]
        session=adapter.Session(source,output,job_deadline=time.monotonic()+1200,cancelled=lambda:cancel[0])
        session.end=session.job_deadline;session.work_end=session.end-60;session.private=private
        session.pending_capture={};session.controller=object();session.job={};session.supervise=object()
        runtime = None
        if restage_receipt is not None:
            path = ROOT/adapter.PREFIXES['runtime']/'supervisor.py'
            runtime = types.ModuleType('terminal_model_supervisor')
            runtime.__file__ = str(path)
            exec(compile(path.read_bytes(),str(path),'exec'),vars(runtime))
            session.supervise = object.__new__(runtime.RoleSupervisor)
            session.supervise.receipts = []
        session.collected={'components':{'status':'PASS'}}
        (private/'pending/custody').mkdir(parents=True)
        (private/'pending/custody/launch.json').write_bytes(b'{}')
        capture=types.SimpleNamespace(encoded=adapter.encoded,decode=adapter.decode,
            read=lambda path,**kw:adapter.read(path,session.work_end)[0],
            write_atomic=lambda path,raw,**kw:Path(path).write_bytes(raw))
        files={f'raw/modeled-{index}':{'sha256':adapter.digest(b'test'),'bytes':4} for index in range(829)}
        receipt_name='terminal/public-acceptance.json'
        files[receipt_name]={'sha256':adapter.digest(first),'bytes':len(first)}
        candidate={'status':'PENDING','crypto':{'status':'PENDING','request':{'sha256':'a'*64},'receipt':{'sha256':'b'*64}},
                   'files':copy.deepcopy(files)}
        if substitute_candidate:
            candidate['files']['raw/substituted']=candidate['files'].pop('raw/modeled-0')
        def at(phase, value=None):
            if injected is not None and injected[0] == phase:
                injected_error = injected[1]
                if callable(injected_error):
                    injected_error = injected_error(runtime,restage_receipt,session.supervise)
                raise injected_error
            return value
        def stage(captured,receipt,controller,destination,**kwargs):
            events.append('terminal-inputs')
            at('broker-input-capture')
            external.write_bytes(adapter.encoded({'status':'FAIL','raw_text':'private'}))
            raw=kwargs['public_acceptance_path'].read_bytes()
            if poison_capture:raw=adapter.encoded({'status':'PASS','bound':'mutated'})
            staged=copy.deepcopy(files)
            staged[receipt_name]={'sha256':adapter.digest(raw),'bytes':len(raw)}
            return {'records':{'public_acceptance':adapter.decode(raw)},'files':staged,
                    'file_count':len(staged) if staged_count is None else staged_count}
        def crypto(*args,**kwargs):
            events.append('crypto');target=Path(args[4]);target.mkdir()
            (target/'result.json').write_bytes(b'{"status":"PASS"}')
            self.assertNotEqual(target,kwargs['crypto_root'])
        def seal(*args,**kwargs):events.append('independent-seal');return {'status':'PASS-input-acceptance'}
        def restage(*args,**kwargs):
            events.append('independent-restage')
            if runtime is not None:
                session.supervise.receipts.append(restage_receipt)
            at('broker-restage')
            if adapter_outcome is not None:
                return adapter_outcome
            destination=Path(args[11]);destination.mkdir(mode=0o700)
            value={'status':'PASS','cleanup':{'status':'PASS'},'public_files':{}}
            (destination/'result.json').write_bytes(adapter.encoded(value));return value
        def crypto_request(*args, public_prefix, **kwargs):
            self.assertEqual(public_prefix,'public')
            return {'files':dict.fromkeys((str(i) for i in range(128)),{}),'signed_objects':[{}]*15}
        broker=types.SimpleNamespace(capture_file_map=lambda *a,**kw:{},crypto_request=crypto_request,
            attest_crypto=crypto,terminal_inputs=stage,authority_candidate=lambda *a,**kw:at('broker-candidate',{
                'status':'PENDING-external-authority',
                'file_count':len(candidate['files']) if candidate_count is None else candidate_count,
                'authority':copy.deepcopy(candidate)}),
            seal_terminal=seal,restage=restage)
        pending=types.SimpleNamespace(checkpoints=types.SimpleNamespace(records=[]))
        def receiver(*args,**kwargs):return {'path':str(external),'sha256':adapter.digest(first)}
        def issuer(path,pin,input_root,*,deadline):
            events.append('external-issuer');raw=path.read_bytes();self.assertEqual(adapter.digest(raw),pin)
            value=adapter.decode(raw);value['status']=value['crypto']['status']='PASS'
            self.assertEqual(value['files'],files)
            self.assertEqual(len(value['files']),830)
            if mutate_issued:value['files']['terminal/public-acceptance.json']['bytes']+=1
            issued=private/'issued.json';issued.write_bytes(adapter.encoded(value));issued.chmod(0o600)
            if late_cancel:cancel[0]=True
            return {'path':str(issued),'sha256':adapter.digest(issued.read_bytes())}
        def mapped(*args):
            at('verify-public-map');events.append('exact-public-map')
        collector={'common':types.SimpleNamespace(mapped=mapped)}
        callbacks={'public_receiver':receiver,'authority_provider':issuer if authority is None else authority}
        try:
            session.terminal_consumer(0,{'pending':pending},{'broker':broker,'capture':capture,'supervisor':runtime},collector,{},callbacks)
        except BaseException as error:return session,events,error,external
        return session,events,None,external

    def test_external_file_mutation_does_not_change_captured_public_acceptance(self):
        session,events,error,external=self.run_case()
        self.assertIsNone(error)
        self.assertEqual(session.result['restage'],'PASS')
        self.assertEqual(adapter.decode(external.read_bytes())['status'],'FAIL')
        self.assertLess(events.index('external-issuer'),events.index('independent-seal'))
        self.assertLess(events.index('independent-seal'),events.index('independent-restage'))
        self.assertIn('exact-public-map',events)

    def test_phase_descriptor_captures_the_validated_receipt_and_exact_map(self):
        session,events,error,_=self.run_case()
        self.assertIsNone(error)
        descriptor=adapter.decode(session.phase_export_raw)
        raw=(session.output/'phase-public/result.json').read_bytes()
        self.assertEqual(descriptor,{'path':str(session.output/'phase-public'),
            'receipt_sha256':adapter.digest(raw),'receipt_bytes':len(raw),
            'public_files':{**adapter.decode(raw)['public_files'],
                'result.json':{'sha256':adapter.digest(raw),'bytes':len(raw)}}})
        self.assertEqual(session.phase_export_sha256,adapter.digest(session.phase_export_raw))
        (session.output/'phase-public/result.json').write_bytes(b'changed')
        self.assertEqual(descriptor,adapter.decode(session.phase_export_raw))

    def test_broker_authority_count_and_map_must_match_before_issuer(self):
        for drift in ({'substitute_candidate':True},{'candidate_count':829},{'staged_count':829}):
            with self.subTest(drift=drift):
                session,events,error,_=self.run_case(**drift)
                self.assertIsInstance(error,adapter.Refused)
                self.assertEqual(str(error),'authority-failed')
                self.assertNotIn('external-issuer',events)
                self.assertEqual(session.result['input_acceptance'],'NOT RUN')

    def test_full_authority_data_mutation_refuses_before_phase(self):
        session,events,error,_=self.run_case(mutate_issued=True)
        self.assertIsInstance(error,adapter.Refused);self.assertNotIn('independent-seal',events)
        self.assertEqual(session.result['error_code'],'authority-failed')

    def test_owned_public_capture_mutation_is_not_new_authority(self):
        session,events,error,_=self.run_case(poison_capture=True)
        self.assertIsInstance(error,adapter.Refused);self.assertNotIn('external-issuer',events)

    def test_cancel_after_issuer_refuses_acceptance(self):
        session,events,error,_=self.run_case(late_cancel=True)
        self.assertIsInstance(error,KeyboardInterrupt);self.assertNotIn('independent-seal',events)

    def authority_observation(self, session, error):
        session.startup_phase, session.native_hook_entered = 'original-returned', True
        session.startup_failed(error)
        session.startup_failed(KeyboardInterrupt('late private detail'))
        session.result.update(status='FAIL',error_code='authority-failed',cleanup='PASS')
        value = session.startup_projection()
        self.assertEqual(value['schema_version'],5)
        self.assertNotIn('PRIVATE',adapter.encoded(value).decode())
        self.assertLessEqual(len(adapter.encoded(value)),1024)
        return value

    def test_restaging_refusal_exposes_only_the_captured_stage(self):
        for stage in ('broker-restage','verify-public-map'):
            with self.subTest(stage=stage):
                original = ValueError('PRIVATE refusal input')
                session,_,error,_ = self.run_case(injected=(stage,original))
                self.assertIs(error,original)
                self.assertEqual(session.result['input_acceptance'],'PASS')
                self.assertEqual(session.result['restage'],'NOT RUN')
                session.startup_phase,session.native_hook_entered = 'original-returned',True
                session.startup_failed(error)
                session.startup_failed(KeyboardInterrupt('PRIVATE late detail'))
                session.result.update(status='FAIL',cleanup='PASS',error_code='restage-failed')
                refusal = session.startup_projection()
                self.assertEqual(refusal['schema_version'],6)
                self.assertEqual(refusal['restage'],{'stage':stage,'last_retired_role':None,'role_status':None,
                                                       'supervisor_reason':None})
                self.assertNotIn('PRIVATE',adapter.encoded(refusal).decode())
                for update in ({'cancelled':True},{'cleanup':'FAIL'}):
                    with patch.dict(session.result,**update):
                        self.assertNotIn('restage',session.startup_projection())
                session.startup_failure['restage']['last_retired_role'] = 'PRIVATE'
                with self.assertRaises(adapter.Refused):
                    session.startup_projection()

    def test_restaging_only_attributes_an_owned_reaped_role(self):
        receipt = {'role':'phase-restage','status':'FAIL',
                   'cleanup':{'status':'PASS','group_absent':True,'reaped':True},
                   'stderr':b'PRIVATE worker text'}
        for retired,bound in ((True,True),(False,True),(True,False)):
            with self.subTest(retired=retired,bound=bound):
                model = copy.deepcopy(receipt)
                model['cleanup']['reaped'] = retired
                def failure(runtime, selected, supervisor):
                    if not bound:
                        return runtime.Refused('role-insufficient-cleanup-budget',selected)
                    exec(compile("def owned_call(self, role):\n    receipt = self.receipts[-1]\n"
                                 "    raise Refused('role-descendant-bound',receipt)\n",
                                 runtime.__file__,'exec'),vars(runtime))
                    runtime.RoleSupervisor._call = runtime.owned_call
                    supervisor._call('phase-restage')
                session,_,error,_ = self.run_case(injected=('broker-restage',failure),restage_receipt=model)
                session.startup_phase,session.native_hook_entered = 'original-returned',True
                session.startup_failed(error)
                session.result.update(status='FAIL',cleanup='PASS',error_code='restage-failed')
                observed = session.startup_projection()
                verified = retired and bound
                self.assertEqual(observed['restage'],{'stage':'broker-restage',
                    'last_retired_role':'phase-restage' if verified else None,'role_status':'FAIL' if verified else None,
                    'supervisor_reason':'role-descendant-bound' if verified else None})
                self.assertNotIn('PRIVATE',adapter.encoded(observed).decode())

    def test_failed_adapter_phase_requires_closed_category_and_retired_successful_role(self):
        receipt = {'role':'phase-restage','status':'PASS','pid':123,'ownership_verified':True,'forced_kill':False,
                   'natural_exit':{'code':os.CLD_EXITED,'status':0},'reaped':[{'pid':123,'status':0}],
                   'cleanup':{'status':'PASS','group_absent':True,'reaped':True},'stderr':b'PRIVATE stderr'}
        for phase, role_change, status, verified in (
                ('client-apply-2', {}, 'FAIL', True),
                ('PRIVATE phase', {}, 'FAIL', False),
                ('client-apply-2', {'reaped':[]}, 'FAIL', False),
                ('client-apply-2', {'role':'bind-metadata'}, 'FAIL', False),
                ('client-apply-2', {}, 'PASS', False)):
            with self.subTest(phase=phase, role_change=role_change, status=status):
                outcome = {'status':status,'cleanup':{'status':'FAIL'},'failure_phase':phase,
                           'blockers':['PRIVATE blocker'],'commands':[{'argv':['PRIVATE argv']}]}
                session,_,error,_ = self.run_case(restage_receipt={**receipt, **role_change}, adapter_outcome=outcome)
                self.assertIsInstance(error,adapter.Refused)
                self.assertEqual(session.result['input_acceptance'],'PASS')
                self.assertEqual(session.result['restage'],'NOT RUN')
                self.assertIsNone(session.phase_export_raw)
                session.startup_phase,session.native_hook_entered = 'original-returned',True
                session.startup_failed(error)
                session.result.update(status='FAIL',cleanup='PASS',error_code='restage-failed')
                observed = session.startup_projection()
                self.assertEqual(observed['schema_version'],7 if verified else 6)
                self.assertEqual(observed['restage'].get('adapter_failure_phase'),phase if verified else None)
                self.assertNotIn('PRIVATE',adapter.encoded(observed).decode())
                if verified:
                    with patch.dict(session.result,cleanup='FAIL'):
                        self.assertNotIn('restage',session.startup_projection())

    def test_authority_broker_and_return_boundaries_preserve_the_first_failure(self):
        for phase in ('broker-input-capture','broker-candidate'):
            error = ValueError('PRIVATE input detail')
            session,_,caught,_ = self.run_case(injected=(phase,error))
            self.assertIs(caught,error)
            value = self.authority_observation(session,caught)
            self.assertEqual(value['kind'],'VALUE_ERROR')
            self.assertEqual(value['authority'],{'phase':phase,'verified_child_refusal':False})
        session,_,error,_ = self.run_case(mutate_issued=True)
        self.assertEqual(str(error),'authority-failed')
        value = self.authority_observation(session,error)
        self.assertEqual(value['kind'],'SOURCE_REFUSAL')
        self.assertEqual(value['authority'],{'phase':'return-validation','verified_child_refusal':False})
        session.result['error_code'] = 'callback-refused'
        self.assertNotIn('authority',session.startup_projection())

    def test_authority_uses_the_bound_provider_frame_and_redacts_precondition_error(self):
        path = PATH.with_name('repository_authority.py')
        authority = types.ModuleType('model_root_callbacks')
        authority.__file__ = str(path)
        exec(compile(path.read_bytes(),str(path),'exec'),vars(authority))
        instance = object.__new__(authority.RootCallbacks)
        object.__setattr__(instance,'_failure',None)
        error = ValueError('PRIVATE provider detail')
        with patch.object(authority.RootCallbacks,'_live',side_effect=error):
            session,_,caught,_ = self.run_case(authority=instance.authority_provider)
        self.assertIs(caught,error)
        self.assertEqual(instance._failure,'authority-refused')
        value = self.authority_observation(session,caught)
        self.assertEqual(value['authority'],{'phase':'provider-precondition','verified_child_refusal':False})

    def test_verified_authority_child_refusal_requires_exact_owned_receipt(self):
        path = ROOT/adapter.PREFIXES['runtime']/'supervisor.py'
        runtime = types.ModuleType('authority_test_supervisor')
        runtime.__file__ = str(path)
        exec(compile(path.read_bytes(),str(path),'exec'),vars(runtime))
        supervisor = object.__new__(runtime.RoleSupervisor)
        supervisor.failed = True
        receipt = {'pid':42,'role':'phase-accept','status':'FAIL','ownership_verified':True,'forced_kill':False,
                   'natural_exit':{'code':os.CLD_EXITED,'status':1},
                   'reaped':[{'pid':42,'status':256}],
                   'cleanup':{'status':'PASS','group_absent':True,'reaped':True},
                   'stdout':b'PRIVATE output'}
        supervisor.receipts = [receipt]
        context = {'runtime':{'supervisor':runtime},'supervisor':supervisor}
        failure = runtime.Refused('role-natural-exit-required',receipt)
        session = object.__new__(adapter.Session)
        self.assertTrue(session.authority_child_refusal(failure,context))
        for change in ({'ownership_verified':False},{'forced_kill':True},{'role':'collect-base'},
                       {'cleanup':{'status':'FAIL'}},{'reaped':[]},{'natural_exit':{'code':os.CLD_EXITED,'status':0}}):
            with self.subTest(change=change),patch.dict(receipt,**change):
                self.assertFalse(session.authority_child_refusal(failure,context))
        self.assertFalse(session.authority_child_refusal(runtime.Refused(failure.args[0],dict(receipt)),context))
        self.assertFalse(session.authority_child_refusal(runtime.Cancelled(failure.args[0],receipt),context))


class InterfaceFixtures(unittest.TestCase):
    def test_exact_existing_broker_api_signatures_accept_adapter_call_shapes(self):
        source=Path(__file__).resolve().parents[2]/'port/repository-native-handoff/broker.py'
        tree=ast.parse(source.read_bytes());namespace={}
        functions=[]
        for node in tree.body:
            if isinstance(node,ast.FunctionDef):
                node.body=[ast.Pass()];node.decorator_list=[];node.returns=None;functions.append(node)
        exec(compile(ast.fix_missing_locations(ast.Module(body=functions,type_ignores=[])),str(source),'exec'),namespace)
        current=ast.parse(PATH.read_bytes())
        tested=[]
        for node in ast.walk(current):
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and isinstance(node.func.value,ast.Name) and node.func.value.id=='broker':
                self.assertIn(node.func.attr,namespace)
                args=[None for item in node.args];keywords={item.arg:None for item in node.keywords}
                self.assertNotIn(None,keywords)
                inspect.signature(namespace[node.func.attr]).bind(*args,**keywords)
                tested.append(node.func.attr)
        self.assertEqual(len(tested),12)


class AuthorityStateFixtures(unittest.TestCase):
    """Real captured method/class/state controls; no verifier/authority actor."""
    def setUp(self):
        SourceFixtures.setUp(self)
        self.path.write_text('class RootCallbacks:\n'
            '    def __init__(self, binding): self.binding = binding\n'
            '    def handoff_binding(self): return dict(self.binding)\n'
            '    def receiver(self, path, *, deadline): return {"path":path,"sha256":"a"*64}\n')
        grant=copy.deepcopy(self.grant)
        grant['source_files']['callbacks.py']['sha256']=adapter.digest(self.path.read_bytes())
        grant['callbacks']['public_receiver']['qualname']='RootCallbacks.receiver'
        grant.update(source_commit='a'*40,run_id='1',run_attempt='1',actor_contract_sha256='b'*64)
        grant['initial_invocation_sha256']='d'*64
        self.sources=adapter.Sources(self.root,grant,time.monotonic()+5);self.sources.grant_pin='c'*64
        self.module=self.sources.module('captured_callbacks','callbacks.py')
        sys.modules['captured_callbacks']=self.module
        self.binding={'schema_version':1,'purpose':'root-repository-handoff-live-binding',
            'source_commit':'a'*40,'run_id':'1','run_attempt':'1','actor_contract_sha256':'b'*64,
            'initial_invocation_sha256':'d'*64,
            'execution_grant_sha256':'c'*64,'integration_lock_sha256':adapter.INITIAL,
            'policy_sha256':adapter.POLICY,'license_sha256':adapter.LICENSE,'supported_models':[]}
        self.instance=self.module.RootCallbacks(copy.deepcopy(self.binding))

    def test_actual_method_class_and_live_data_binding(self):
        self.sources.callback('public_receiver',self.instance.receiver,time.monotonic()+5)
        adapter.authority_state(self.sources,self.instance.receiver,time.monotonic()+5)

    def test_foreign_self_and_subclass_refused(self):
        for instance in (types.SimpleNamespace(binding=self.binding),
                         type('Foreign',(self.module.RootCallbacks,),{})(self.binding)):
            callback=types.MethodType(self.module.RootCallbacks.receiver,instance)
            with self.assertRaises(adapter.Refused):self.sources.callback('public_receiver',callback,time.monotonic()+5)

    def test_contradictory_missing_unknown_self_state_refused(self):
        for action in (lambda x:x.update(run_id='2'),lambda x:x.pop('actor_contract_sha256'),
                       lambda x:x.update(extra='RAW'),lambda x:x.update(supported_models=['Mac']),
                       lambda x:x.update(schema_version=True)):
            instance=self.module.RootCallbacks(copy.deepcopy(self.binding));action(instance.binding)
            with self.assertRaises(adapter.Refused):adapter.authority_state(self.sources,instance.receiver,time.monotonic()+5)

    def test_injected_verifier_function_refused(self):
        self.instance.verifier=lambda *a:{'status':'PASS'}
        with self.assertRaises(adapter.Refused):adapter.authority_state(self.sources,self.instance.receiver,time.monotonic()+5)

    def test_substituted_class_constructor_code_refused(self):
        self.module.RootCallbacks.__init__=lambda *a:None
        with self.assertRaises(adapter.Refused):self.sources.callback('public_receiver',self.instance.receiver,time.monotonic()+5)

    def test_exact_code_transplanted_into_foreign_globals_refused(self):
        foreign=types.FunctionType(self.module.RootCallbacks.receiver.__code__,{
            '__name__':'captured_callbacks','__file__':str(self.path),'__builtins__':__builtins__})
        foreign.__qualname__='RootCallbacks.receiver'
        with self.assertRaises(adapter.Refused):self.sources.callback('public_receiver',foreign,time.monotonic()+5)


class InitialInvocationFixtures(unittest.TestCase):
    def test_path_hash_extra_arg_and_output_substitution_refuse_before_actor(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            argv=['integration','--inputs','/reviewed/inputs','--inputs-sha256','a'*64,
                  '--recipes','/reviewed/recipes','--recipes-sha256','b'*64,
                  '--integration','/reviewed/initial','--integration-sha256','c'*64]
            contract={'cli_sha256':'d'*64,'endpoint_identity':[],'env':{}}
            granted_output=root/'output'
            grant={'initial_invocation_sha256':adapter.digest(adapter.encoded({'argv':argv,'output':str(granted_output)})),
                   'actor_contract_sha256':adapter.digest(adapter.encoded(contract))}
            cases=[]
            for index in (2,4,6,8,10,12):
                changed=list(argv);changed[index]='changed';cases.append((changed,granted_output))
            cases += [(argv+['--probe'],granted_output),(argv,root/'foreign-output')]
            for changed,output in cases:
                source=types.SimpleNamespace(grant=grant,callback=lambda *a: (_ for _ in ()).throw(AssertionError('callback touched')))
                session=adapter.Session(source,output,job_deadline=time.monotonic()+5)
                with self.assertRaises(adapter.Refused):session.execute(changed,{},contract)
                self.assertFalse(output.exists())

class CapturedGraphFixtures(unittest.TestCase):
    """Actual current selected261 source/slot graph; modeled registered policy, no actors."""
    @classmethod
    def setUpClass(cls):
        import signal
        # Standalone and indirect graph fixtures both own these ambient changes.
        # Restore the genuine pre-fixture state after all graph cleanups, never
        # replace an unknown incoming disposition with an invented default.
        previous={number:signal.getsignal(number) for number in (signal.SIGINT,signal.SIGTERM,signal.SIGALRM)}
        if any(handler not in (signal.SIG_DFL,signal.SIG_IGN) and not callable(handler) for handler in previous.values()):
            raise AssertionError('fixture signal restoration requires known original handlers')
        def restore():
            for number,handler in previous.items():signal.signal(number,handler)
            if any(signal.getsignal(number) is not handler and signal.getsignal(number)!=handler for number,handler in previous.items()):
                raise AssertionError('fixture signal restoration differs')
        cls.addClassCleanup(restore)
        cls.temporary=tempfile.TemporaryDirectory(prefix='handoff-actual-graph-')
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.root=Path(cls.temporary.name)/'source';cls.root.mkdir()
        cls.output=Path(cls.temporary.name)/'output';project=PATH.parents[3]
        # Explicit source-only fixture closure; no unregistered packet-map read.
        names=set(json.loads((project/'scripts/ci/integration.lock.json').read_bytes())['source_files'])
        names.update('''
.github/workflows/native-arm-development.yml
manifests/reviewed/repository-generic-policy.json
manifests/reviewed/maintained-composed-v1.json
manifests/reviewed/ksmctl.json
packages/tools/cachy-asahi-ksmctl/.SRCINFO
packages/tools/cachy-asahi-ksmctl/LICENSE
packages/tools/cachy-asahi-ksmctl/NOTICE
packages/tools/cachy-asahi-ksmctl/PKGBUILD
packages/tools/cachy-asahi-ksmctl/README.md
packages/tools/cachy-asahi-ksmctl/adaptation.patch
packages/tools/cachy-asahi-ksmctl/cachy-asahi-ksmctl
packages/tools/cachy-asahi-ksmctl/check-source.py
packages/tools/cachy-asahi-ksmctl/management-policy.md
packages/tools/cachy-asahi-ksmctl/native-stage.md
packages/tools/cachy-asahi-ksmctl/policy.py
packages/tools/cachy-asahi-ksmctl/source-provenance.json
packages/tools/cachy-asahi-ksmctl/test_ksmctl.py
packages/tools/cachy-asahi-ksmctl/test_policy.py
packages/tools/cachy-asahi-ksmctl/upstream-ksmctl
scripts/ci/development/base_stages.py
scripts/ci/development/common.py
scripts/ci/development/controller.py
scripts/ci/development/initial_artifacts.py
scripts/ci/development/packet.py
scripts/ci/development/repository_authority.py
scripts/ci/development/repository_handoff.py
scripts/ci/development/test_base_stages.py
scripts/ci/development/test_common.py
scripts/ci/development/test_controller.py
scripts/ci/development/test_initial_artifacts.py
scripts/ci/development/test_packet.py
scripts/ci/development/test_repository_authority.py
scripts/ci/development/test_repository_handoff.py
scripts/ci/development/test_virtual_stage.py
scripts/ci/development/virtual_stage.py
scripts/ci/integration.lock.json
scripts/client/client.py
scripts/client/stage.py
scripts/client/test_client.py
scripts/client/test_stage.py
scripts/experiments/arm_c01.py
scripts/experiments/corpus.py
scripts/experiments/stage.lock.json
scripts/experiments/stage.py
scripts/experiments/test_arm_c01.py
scripts/experiments/test_corpus.py
scripts/experiments/test_stage.py
scripts/port/refreshed-desktop/proposed-builder-inventory.lock
scripts/port/repository-client-native/base.py
scripts/port/repository-client-native/common.py
scripts/port/repository-client-native/crypto.py
scripts/port/repository-client-native/entry.py
scripts/port/repository-client-native/orchestrator.py
scripts/port/repository-client-native/provenance.py
scripts/port/repository-client-native/review.lock.json
scripts/port/repository-client-native/source-map.json
scripts/port/repository-client-native/worker.py
scripts/port/repository-client-phase-stage/adapter.py
scripts/port/repository-client-phase-stage/dependencies.py
scripts/port/repository-client-phase-stage/entry.py
scripts/port/repository-client-phase-stage/gate.py
scripts/port/repository-client-phase-stage/phases.py
scripts/port/repository-client-phase-stage/review.lock.json
scripts/port/repository-client-phase-stage/source-map.json
scripts/port/repository-client-stage/adapter.py
scripts/port/repository-client-stage/gate.py
scripts/port/repository-native-handoff/broker.py
scripts/port/repository-native-handoff/capture.py
scripts/port/repository-native-handoff/entry.py
scripts/port/repository-native-handoff/launch.py
scripts/port/repository-native-handoff/producer.py
scripts/port/repository-native-handoff/source-map.json
scripts/port/repository-native-handoff/supervisor.py
scripts/port/repository-native-handoff/transport.py
scripts/virtual/audit_tooling.py
scripts/virtual/common.py
scripts/virtual/controller.py
scripts/virtual/gbm_probe.c
scripts/virtual/guest.py
scripts/virtual/prepare.py
scripts/virtual/run.py
scripts/virtual/test_controller.py
scripts/virtual/test_virtual.py
scripts/virtual/tooling-audit.json
scripts/virtual/tooling.lock.json
scripts/virtual/image_decode_probe.c
scripts/virtual/image_decode_report.py
scripts/virtual/test_image_decode_probe.py
packages/shells/cachy-asahi-zsh-autosuggestions/.SRCINFO
packages/shells/cachy-asahi-zsh-autosuggestions/LICENSE.project
packages/shells/cachy-asahi-zsh-autosuggestions/LICENSE.upstream
packages/shells/cachy-asahi-zsh-autosuggestions/NOTICE
packages/shells/cachy-asahi-zsh-autosuggestions/PKGBUILD
packages/shells/cachy-asahi-zsh-autosuggestions/README.md
packages/shells/cachy-asahi-zsh-autosuggestions/check-module.py
packages/shells/cachy-asahi-zsh-autosuggestions/integration-proposal.json
packages/shells/cachy-asahi-zsh-autosuggestions/opt-in.zsh
packages/shells/cachy-asahi-zsh-autosuggestions/source-provenance.json
packages/shells/cachy-asahi-zsh-autosuggestions/usage.md
packages/shells/cachy-asahi-zsh-autosuggestions/zsh-autosuggestions.zsh
'''.split())
        names.update(getattr(cls,'ADDITIONAL_SOURCES',()))
        rows={}
        for name in sorted(names):
            # Explicit harmless fixture bytes, never an ignored artifact dependency
            # or authority for production. Root registers the actual policy path.
            raw=(b'{\n  "coordinated_sets": [\n    {\n      "name": "generic-Hyprland-builder",\n      "versions": {\n        "aquamarine": "0.15.1-1",\n        "hyprgraphics": "0.5.1-4",\n        "hyprland": "0.56.2-4",\n        "hyprlang": "0.6.8-5",\n        "hyprutils": "0.14.2-1"\n      }\n    }\n  ],\n  "platform_scope": "generic-builder-only",\n  "protected_packages": [\n    "pacman",\n    "glibc",\n    "bash",\n    "filesystem"\n  ],\n  "purpose": "reviewed-generic-restage-policy",\n  "review_status": "ACCEPTED",\n  "selected_packages": [\n    "cachy-asahi-fish-config",\n    "cachy-asahi-hyprland-settings",\n    "cachy-asahi-setup",\n    "cachy-asahi-zsh-config"\n  ],\n  "supported_models": []\n}\n' if name=='manifests/reviewed/repository-generic-policy.json'
                 else (project/name).read_bytes());destination=cls.root/name
            destination.parent.mkdir(parents=True,exist_ok=True);destination.write_bytes(raw)
            mode=0o644 if name=='manifests/reviewed/repository-generic-policy.json' else (project/name).stat().st_mode&0o777
            destination.chmod(mode)
            rows[name]={'sha256':adapter.digest(raw),'mode':mode}
        cls.a=types.ModuleType('handoff_actual_graph');cls.a.__file__=str(cls.root/'scripts/ci/development/repository_handoff.py')
        cls.registration=patch.dict(sys.modules,{cls.a.__name__:cls.a});cls.registration.start()
        cls.addClassCleanup(cls.registration.stop)
        exec(compile((cls.root/'scripts/ci/development/repository_handoff.py').read_bytes(),cls.a.__file__,'exec'),cls.a.__dict__)
        cls.deadline=time.monotonic()+600
        actor={'cli_sha256':'b'*64,'endpoint_identity':{'fixture':'NO ACTOR'},'env':{}}
        cls.grant={'schema_version':2,'purpose':'reviewed-same-job-handoff-execution',
            'source_peer_preflight':'PASS','development_only':True,'added_seconds':1200,
            'source_commit':'a'*40,'recipe_source_commit':'c'*40,'run_id':'123','run_attempt':'2',
            'source_files':rows,'maps':{},'callbacks':{},
            'policy_path':'manifests/reviewed/repository-generic-policy.json',
            'license_path':'LICENSE','actor_contract_sha256':adapter.digest(adapter.encoded(actor)),
            'initial_invocation_sha256':adapter.digest(adapter.encoded({'argv':['SOURCE-ONLY-NO-ACTOR'],
                                                                       'output':str(cls.output)}))}
        initial=json.loads((cls.root/'scripts/ci/integration.lock.json').read_bytes())
        cls.grant['baseline_view']={'schema_version':2,'baseline_id':'maintained-native-baseline-v3-desktop2-setup3-vim-9.2.1178-1','purpose':'maintained-v2-160-copy-view',
            'full_source_root':str(cls.root),'root':str(cls.output/'maintained-view'),
            'integration_lock_sha256':cls.a.INITIAL,'source_rows_sha256':cls.a.digest(cls.a.encoded(initial['source_files'])),
            'file_count':162,'argv_mode':'absolute-view-metadata'}
        for role,prefix in cls.a.PREFIXES.items():
            path=prefix+'/source-map.json';cls.grant['maps'][role]={'path':path,'sha256':rows[path]['sha256']}
        cls.grant['callbacks']['existing_consumers']={'path':'scripts/ci/development/repository_handoff.py',
            'module':cls.a.__name__,'qualname':'main'}
        for role in ('public_receiver','authority_provider'):
            cls.grant['callbacks'][role]={'path':'scripts/ci/development/repository_authority.py',
                'module':'handoff_actual_authority','qualname':'RootCallbacks.'+role}
        raw=cls.a.encoded(cls.grant);pin=cls.a.digest(raw)
        cls.sources=cls.a.preflight(cls.root,raw,pin,deadline=cls.deadline)
        cls.entry=cls.sources.module('handoff_actual_entry',cls.a.PREFIXES['runtime']+'/entry.py')
        cls.runtime,_=cls.entry.authenticated(cls.root/cls.grant['maps']['runtime']['path'],
            cls.grant['maps']['runtime']['sha256'],deadline=cls.deadline,source_root=cls.root/cls.a.PREFIXES['runtime'])
        def load(role):
            prefix=cls.a.PREFIXES[role]
            return cls.entry.dependency_entry(cls.root,prefix+'/entry.py',rows[prefix+'/entry.py']['sha256'],
                cls.grant['maps'][role]['path'],cls.grant['maps'][role]['sha256'],deadline=cls.deadline,phase=role=='phase')[0]
        cls.collector=load('collector');cls.phase=load('phase')
        cls.session=cls.a.Session(cls.sources,cls.output,job_deadline=cls.deadline,
                                 composition=getattr(cls,'COMPOSITION','repository-svg-maintained-v1'))
        cls.output.mkdir(mode=0o700);cls.session.prepare_view(cls.output/'maintained-view')
        cls.session.used=True  # Inert registration model; Session.execute is never called.
        cls.session.source_graph={'entry':cls.entry,'runtime':cls.runtime,'collector':cls.collector,
            'phase':cls.phase,'original':{},'original_aliases':{}}
        if cls.session.composition == 'installer-preflight-maintained-v1':
            cls.session.register_native_preflight()
            cls.installer=cls.session.source_graph['native_preflight']
            def unregister():
                if sys.modules.get('native_install_preflight') is cls.installer:del sys.modules['native_install_preflight']
            cls.addClassCleanup(unregister)
        cls.sources.source_graph(cls.session,capture=True)
        cls.partial_observation=cls.sources.graph_observation
        cls.scope=cls.entry.original_modules(cls.session.view_root,cls.session.view_root/'scripts/ci/integration.lock.json',
            cls.a.INITIAL,deadline=cls.deadline,verification_deadline=cls.deadline)
        cls.original=cls.scope.__enter__();cls.addClassCleanup(cls.scope.__exit__,None,None,None)
        cls.session.original_scope=cls.scope
        cls.session.source_graph.update(original=cls.original,original_aliases={
            'repository_projection.inventory':cls.original['repository_projection'].inventory,
            'desktop_projection.policy':cls.original['desktop_projection'].policy})
        cls.sources.source_graph(cls.session,capture=True)
        cls.authority=cls.sources.module('handoff_actual_authority','scripts/ci/development/repository_authority.py')
        cls.authority_registration=patch.dict(sys.modules,{cls.authority.__name__:cls.authority})
        cls.authority_registration.start();cls.addClassCleanup(cls.authority_registration.stop)
        with patch.dict(os.environ,GITHUB_SHA=cls.grant['source_commit'],GITHUB_RUN_ID='123',GITHUB_RUN_ATTEMPT='2'):
            cls.callback=cls.authority.RootCallbacks(cls.root,raw,pin,cls.a.encoded(actor),cls.output,
                deadline=cls.deadline,session=cls.session)

    def check(self):
        with patch.dict(os.environ,GITHUB_SHA=self.grant['source_commit'],GITHUB_RUN_ID='123',GITHUB_RUN_ATTEMPT='2'):
            self.a.authority_state(self.sources,self.callback.public_receiver,
                min(self.deadline,self.session.work_end) if self.session.work_end is not None else self.deadline)
        self.assertFalse((self.root/'output').exists())

    def refuse(self):
        with self.assertRaises(self.a.Refused):self.check()

    @staticmethod
    def collected_with_ownership(counts):
        packages = [
            {'name':f'fixture-{package}', 'version':'1-1', 'arch':'aarch64',
             'files':[f'usr/share/fixture-{package}/file-{index}' for index in range(count)],
             'depend':[], 'provides':[], 'conflict':[]}
            for package,count in enumerate(counts)
        ]
        return {'status':'PENDING','components':{'base':{'packages':packages}}}

    def test_captured_desktop_installed_ownership_size(self):
        # Exact installed-file counts from seven pinned packages, in a 341-package base.
        counts = [6730,2867,3071,2371,2447,2227,1949] + [0]*334
        self.assertEqual(sum(counts),21662)
        with patch.object(self.session,'collected',self.collected_with_ownership(counts)):
            self.check()

    def test_captured_desktop_ownership_scale(self):
        # 89,433 was the modeled complete listing size including directory rows.
        counts = [263]*91 + [262]*250
        with patch.object(self.session,'collected',self.collected_with_ownership(counts)):
            self.check()

    def test_ownership_limit_is_cumulative_across_packages(self):
        observed = self.collected_with_ownership([100000,100000])
        packages = observed['components']['base']['packages']
        with patch.object(self.session,'collected',observed):
            self.check()
            packages[1]['files'].append('usr/share/fixture-1/one-more')
            self.refuse()

    def test_ownership_requires_exact_lists_of_strings(self):
        observed = self.collected_with_ownership([1])
        package = observed['components']['base']['packages'][0]
        for files in (('usr/share/file',),[b'usr/share/file'],[['usr/share/file']]):
            with self.subTest(files=files),patch.object(self.session,'collected',observed):
                package['files'] = files
                self.refuse()

    def test_other_collected_lists_keep_structural_limit(self):
        observed = self.collected_with_ownership([20000])
        observed['components']['packages'] = observed['components']['base']['packages']
        with patch.object(self.session,'collected',observed):
            self.refuse()

    def test_actual_slots_and_full_source_namespaces_accept_inert_state(self):
        self.check()
        with patch.dict(os.environ,GITHUB_SHA=self.grant['source_commit'],GITHUB_RUN_ID='123',GITHUB_RUN_ATTEMPT='2'):
            self.assertEqual(len(self.callback.handoff_binding()),12)
        self.assertEqual(len(self.sources.raw),261)
        self.assertIs(self.sources.source_graph(self.session)['scripts/ci/integration.py'],self.original['integration'])

    def test_unobserved_graph_refuses_before_authority(self):
        with patch.object(self.sources,'graph_observation',None):self.refuse()

    def test_equal_code_foreign_namespace_refused(self):
        old=self.runtime['broker'];foreign=types.ModuleType(old.__name__);foreign.__dict__.update(old.__dict__)
        with patch.dict(self.runtime,broker=foreign):self.refuse()

    def test_loader_function_closure_substitution_refused(self):
        old=self.phase['dependencies'].load_collector
        cells=[types.CellType(cell.cell_contents) for cell in old.__closure__]
        foreign=types.FunctionType(old.__code__,old.__globals__,old.__name__,old.__defaults__,tuple(cells))
        foreign.__qualname__=old.__qualname__;foreign.__kwdefaults__=old.__kwdefaults__
        with patch.object(self.phase['dependencies'],'load_collector',foreign):self.refuse()

    def test_second_capture_refuses_poisoned_existing_dependency_graph(self):
        old=self.phase['dependencies'].load_collector
        foreign=types.FunctionType(old.__code__,old.__globals__,old.__name__,old.__defaults__,
            tuple(types.CellType(cell.cell_contents) for cell in old.__closure__))
        foreign.__qualname__=old.__qualname__;foreign.__kwdefaults__=old.__kwdefaults__
        with patch.object(self.sources,'graph_observation',self.partial_observation), \
             patch.object(self.phase['dependencies'],'load_collector',foreign):
            with self.assertRaises(self.a.Refused):self.sources.source_graph(self.session,capture=True)

    def test_same_function_cell_poisoned_root_refused(self):
        function=self.phase['dependencies'].load_collector
        cell=function.__closure__[function.__code__.co_freevars.index('root')];old=cell.cell_contents
        try:cell.cell_contents=self.root/'foreign';self.refuse()
        finally:cell.cell_contents=old

    def test_same_function_cell_poisoned_module_refused(self):
        function=self.phase['dependencies'].load_collector
        group=function.__closure__[function.__code__.co_freevars.index('collector')].cell_contents
        old=group['crypto'];foreign=types.ModuleType(old.__name__);foreign.__dict__.update(old.__dict__)
        with patch.dict(group,crypto=foreign):self.refuse()

    def test_nested_loader_namespace_method_poison_refused(self):
        hidden=self.phase['dependencies'].load_collector()['crypto']
        with patch.object(hidden,'attest',lambda *args,**kwargs:{'status':'PASS'}):self.refuse()

    def test_foreign_class_subclass_and_slot_descriptor_refused(self):
        with patch.object(self.authority,'RootCallbacks',type('RootCallbacks',(type(self.callback),),{})):self.refuse()
        old=type(self.callback)._session
        with patch.object(type(self.callback),'_session',property(lambda x:self.session)):self.refuse()
        self.assertIs(type(self.callback)._session,old)

    def test_same_source_helper_method_object_replacement_refused(self):
        old=type(self.session).tick
        foreign=types.FunctionType(old.__code__,old.__globals__,old.__name__,old.__defaults__)
        foreign.__qualname__=old.__qualname__;foreign.__kwdefaults__=old.__kwdefaults__
        with patch.object(type(self.session),'tick',foreign):self.refuse()

    def test_slot_uninitialized_or_extra_context_refused(self):
        with patch.object(type(self.callback),'handoff_binding',lambda x:self.callback.handoff_binding()):self.refuse()
        with patch.object(self.session,'cancelled',lambda:False):self.refuse()

    def test_contextmanager_same_wrapper_foreign_generator_refused(self):
        old=type(self.session).step
        foreign=types.FunctionType(old.__code__,old.__globals__,old.__name__,old.__defaults__,
            (types.CellType(lambda:None),));foreign.__wrapped__=lambda:None
        with patch.object(type(self.session),'step',foreign):self.refuse()

    def test_controller_foreign_class_refused(self):
        with patch.object(self.session,'controller',types.SimpleNamespace()):self.refuse()

    def test_real_controller_construction_source_state_without_stages(self):
        module=self.original['integration']
        controller=module.Controller('sha256:'+'a'*64,module.Path(self.root/'native-output'),
            module.Path(self.root/'controller-source-only'),
            self.a.decode(self.sources.raw['scripts/ci/integration.lock.json']),self.grant['source_commit'])
        with patch.object(self.session,'controller',controller):self.check()
        path='scripts/ci/integration.py'
        self.assertIs(self.authority.authenticate_class(controller,'Controller',self.session.view_root/path,
            self.sources.raw[path],registered=False),module.__dict__)
        self.assertEqual(controller.report['stages'],{})
        self.assertEqual(controller.report['status'],'FAIL')

    def test_source_method_or_deadline_poison_refused(self):
        with patch.object(type(self.sources),'guard',lambda *a:None):self.refuse()
        with self.assertRaises(self.a.Refused):self.a.authority_state(self.sources,self.callback.public_receiver,time.monotonic()-1)

    def test_path_subclass_executable_state_refused(self):
        class ForeignPath(type(Path())):
            def __truediv__(self,other):raise AssertionError('foreign path executed')
        old=self.callback._root
        try:
            object.__setattr__(self.callback,'_root',ForeignPath(old))
            self.refuse()
        finally:object.__setattr__(self.callback,'_root',old)

    def test_recapture_after_full_graph_refused(self):
        with self.assertRaises(self.a.Refused):self.sources.source_graph(self.session,capture=True)

    def test_original_private_alias_foreign_namespace_refused(self):
        old=self.original['repository_projection'].inventory
        foreign=types.ModuleType(old.__name__);foreign.__dict__.update(old.__dict__)
        with patch.dict(self.session.source_graph['original_aliases'],{'repository_projection.inventory':foreign}):self.refuse()

    def test_supervisor_exact_captured_guard_and_grants_no_role_actor(self):
        module=self.runtime['supervisor'];code=next(code for code in self.a.code_objects(
            compile(self.sources.raw[self.a.PREFIXES['runtime']+'/entry.py'],self.entry.__file__,'exec'))
            if code.co_qualname=='services.<locals>.source_guard')
        rows=self.a.decode(self.sources.raw[self.grant['maps']['runtime']['path']])
        values={'cancelled':None,'job_deadline':self.session.job_deadline,
            'root':self.root/self.a.PREFIXES['runtime'],'rows':rows,'source_identities':None}
        guard=types.FunctionType(code,self.entry.__dict__,'source_guard',None,
            tuple(types.CellType(values[name]) for name in code.co_freevars))
        grants={role:{'module':'broker','source_file':str(self.root/self.a.PREFIXES['runtime']/'broker.py'),
            'source_sha256':rows['broker.py']['sha256']} for role in module.ROLES}
        with patch.object(self.session,'work_end',self.deadline-60):
            supervisor=module.RoleSupervisor(grants,deadline=self.session.work_end,source_guard=guard)
            with patch.object(self.session,'supervise',supervisor):
                self.check()
                with patch.dict(supervisor.grants,{'phase-accept':{**grants['phase-accept'],'module':'foreign'}}):self.refuse()
                cell=guard.__closure__[code.co_freevars.index('root')];old=cell.cell_contents
                try:cell.cell_contents=self.root/'foreign';self.refuse()
                finally:cell.cell_contents=old
        self.assertEqual(supervisor.receipts,[])
        self.assertFalse(supervisor.active)

    def test_view_is_exact162_maintained_only_with_real_original_scan(self):
        context=self.session.original_context(deadline=self.deadline)
        self.assertIs(context['original']['native_arm'],self.original['native_arm'])
        self.assertEqual(context['root'],self.session.view_root)
        self.assertEqual(len(self.original['integration'].scan(self.session.view_root)),161)
        target=self.output/'freeze-source-only.json'
        self.original['native_arm'].freeze_recipes(target)
        data=json.loads(target.read_bytes())
        self.assertEqual(len(data),4);self.assertEqual(sum(len(row) for row in data.values()),72)
        self.assertEqual(len(self.a.decode(context['receipt'])['files']),162)
        self.assertEqual(self.original['native_arm'].ROOT,self.session.view_root)

    def test_current_full_checkout_scanner_sees_addon_view_remains_original(self):
        project=PATH.parents[3]
        actual=self.original['integration'].scan(project)
        initial=self.a.decode(self.sources.raw['scripts/ci/integration.lock.json'])['source_files']
        self.assertGreaterEqual(len(actual),171)
        self.assertTrue(set('packages/shells/cachy-asahi-zsh-autosuggestions/'+name
            for name in ('.SRCINFO','LICENSE.project','LICENSE.upstream','NOTICE','PKGBUILD','README.md',
                         'check-module.py','integration-proposal.json','opt-in.zsh','source-provenance.json',
                         'usage.md','zsh-autosuggestions.zsh')) <= set(actual)-set(initial))
        self.assertEqual(len(self.original['integration'].scan(self.session.view_root)),161)

    def test_old_schema_refuses_current_preflight(self):
        grant=copy.deepcopy(self.grant);grant['schema_version']=1;grant.pop('baseline_view')
        raw=self.a.encoded(grant)
        with self.assertRaises(self.a.Refused):self.a.preflight(self.root,raw,self.a.digest(raw),deadline=self.deadline)

    def test_metadata_path_hash_duplicates_and_output_selection_before_actor(self):
        view=self.session.view_root
        argv=['integration']
        for flag,name in (('--inputs','inputs.lock.json'),('--recipes','recipes.lock.json'),('--integration','integration.lock.json')):
            argv.extend((flag,str(view/'scripts/ci'/name),flag+'-sha256',self.a.digest(self.sources.raw['scripts/ci/'+name])))
        argv.extend(('--cache',str(self.output/'cache'),'--output',str(self.output/'native'),
                     '--integration-output',str(self.output/'integration')))
        self.assertEqual(self.session.view_plan(argv),view)
        for index in (2,4,6,8,10,12):
            changed=list(argv);changed[index]='foreign'
            with self.assertRaises(self.a.Refused):self.session.view_plan(changed)
        with self.assertRaises(self.a.Refused):self.session.view_plan(argv+['--recipes',str(self.root/'scripts/ci/recipes.lock.json')])
        with patch.object(self.session,'output',self.output/'different'):
            with self.assertRaises(self.a.Refused):self.session.view_plan(argv)

    def test_view_extra_empty_directory_and_foreign_namespace_refuse(self):
        extra=self.session.view_root/'extra-empty';extra.mkdir(mode=0o700)
        try:self.refuse()
        finally:extra.rmdir()
        other=types.ModuleType('integration');other.__dict__.update(self.original['integration'].__dict__)
        with patch.dict(self.original,integration=other):self.refuse()

    def test_copy_same_bytes_replaced_inode_and_mode_refuse(self):
        path=self.session.view_root/'LICENSE';old=path.stat();raw=path.read_bytes()
        replacement=path.with_name('LICENSE-new');replacement.write_bytes(raw);replacement.chmod(old.st_mode&0o777)
        backup=path.with_name('LICENSE-private-backup');path.rename(backup)
        try:
            replacement.rename(path)
            with self.assertRaises(self.a.Refused):self.session.verify_view(self.deadline)
        finally:path.unlink();backup.rename(path)
        path.chmod(0o600)
        try:
            with self.assertRaises(self.a.Refused):self.session.verify_view(self.deadline)
        finally:path.chmod(old.st_mode&0o777)
        # A rename changes ctime. Restore fixture custody by a fresh copy rather
        # than rebinding the production receipt to changed bytes/nodes.
        self._refresh_view_fixture()

    def _refresh_view_fixture(self):
        try:self.scope.__exit__(None,None,None)
        except ValueError as error:self.assertEqual(str(error),'original-source-drift')
        self.a.remove_private(self.session.view_root,self.session.view_node,self.deadline)
        self.session.view_root=None;self.session.view_receipt=None
        self.session.prepare_view(self.output/'maintained-view')
        scope=self.entry.original_modules(self.session.view_root,self.session.view_root/'scripts/ci/integration.lock.json',
            self.a.INITIAL,deadline=self.deadline,verification_deadline=self.deadline)
        original=scope.__enter__();type(self).scope=scope;type(self).addClassCleanup(scope.__exit__,None,None,None)
        self.session.original_scope=scope
        self.session.source_graph.update(original=original,original_aliases={
            'repository_projection.inventory':original['repository_projection'].inventory,
            'desktop_projection.policy':original['desktop_projection'].policy})
        # Fixture reset only: actual producer forbids a second capture/copy.
        self.sources.graph_observation=self.partial_observation
        self.sources.source_graph(self.session,capture=True)
        type(self).original=original

    def test_fabricated_same_class_controller_has_no_native_frame_custody(self):
        module=self.original['integration']
        controller=module.Controller('sha256:'+'a'*64,module.Path(self.output/'no-native'),
            module.Path(self.output/'fabricated-controller'),
            self.a.decode(self.sources.raw['scripts/ci/integration.lock.json']),self.grant['source_commit'])
        with self.assertRaises(self.a.Refused):self.session.observe_native_consumer(controller)
        with self.assertRaises(self.a.Refused):self.session.original_context(deadline=self.deadline,controller=controller)
        self.assertIsNone(self.session.native_consumer_observation)

    def test_context_ready_does_not_accept_foreign_or_closed_generator(self):
        @contextmanager
        def foreign():yield self.original
        scope=foreign();scope.__enter__()
        try:
            with patch.object(self.session,'original_scope',scope):
                with self.assertRaises(self.a.Refused):self.session.original_context(deadline=self.deadline)
        finally:scope.__exit__(None,None,None)
        with patch.object(self.session,'original_scope',None):
            with self.assertRaises(self.a.Refused):self.session.original_context(deadline=self.deadline)

    def test_immutable_receipt_unknown_fields_or_wrong_live_binding_refuse(self):
        old=self.a.decode(self.session.view_receipt)
        for mutate in (lambda value:value.update(raw='private error'),lambda value:value.update(run_attempt='3'),
                       lambda value:value.update(file_count=True)):
            value=copy.deepcopy(old);mutate(value);raw=self.a.encoded(value)
            with patch.object(self.session,'view_receipt',raw),patch.object(self.session,'view_receipt_sha256',self.a.digest(raw)):
                with self.assertRaises(self.a.Refused):self.session.verify_view(self.deadline)

    def test_context_refuses_surplus_canonical_directory_receipt_row(self):
        value=copy.deepcopy(self.a.decode(self.session.view_receipt))
        value['directories']['ghost']=value['directories']['.'];raw=self.a.encoded(value)
        with patch.object(self.session,'view_receipt',raw),patch.object(self.session,'view_receipt_sha256',self.a.digest(raw)):
            with self.assertRaises(self.a.Refused):self.session.original_context(deadline=self.deadline)
        self.assertEqual(self.session.original_context(deadline=self.deadline)['receipt'],self.session.view_receipt)

    def test_context_refuses_noncanonical_directory_receipt_names(self):
        original=self.a.decode(self.session.view_receipt)
        for name in ('../ghost','./ghost','ghost/','a//b','/ghost','','..'):
            with self.subTest(name=name):
                value=copy.deepcopy(original);value['directories'][name]=value['directories']['.'];raw=self.a.encoded(value)
                with patch.object(self.session,'view_receipt',raw),patch.object(self.session,'view_receipt_sha256',self.a.digest(raw)):
                    with self.assertRaises(self.a.Refused):self.session.original_context(deadline=self.deadline)

    def test_context_refuses_missing_or_aliased_directory_receipt_rows(self):
        original=self.a.decode(self.session.view_receipt)
        child=next(name for name in original['directories'] if name!='.')
        for name,alias in (('.',None),(child,None),(child,child+'/..')):
            with self.subTest(name=name,alias=alias):
                value=copy.deepcopy(original);node=value['directories'].pop(name)
                if alias is not None:value['directories'][alias]=node
                raw=self.a.encoded(value)
                with patch.object(self.session,'view_receipt',raw),patch.object(self.session,'view_receipt_sha256',self.a.digest(raw)):
                    with self.assertRaises(self.a.Refused):self.session.original_context(deadline=self.deadline)


    def isolated_view(self):
        temporary=tempfile.TemporaryDirectory(prefix='original-view-control-');self.addCleanup(temporary.cleanup)
        output=Path(temporary.name)/'output';output.mkdir(mode=0o700)
        grant=copy.deepcopy(self.grant);grant['baseline_view']['root']=str(output/'maintained-view')
        sources=self.a.Sources(self.root,grant,self.deadline);sources.grant_pin=self.a.digest(self.a.encoded(grant))
        session=self.a.Session(sources,output,job_deadline=self.deadline)
        def cleanup():
            if session.view_root is not None and session.view_root.exists():
                self.a.remove_private(session.view_root,session.view_node,self.deadline)
        self.addCleanup(cleanup)
        return session

    def test_partial_copy_write_failure_registers_only_owned_cleanup(self):
        session=self.isolated_view()
        with patch.object(self.a.os,'write',side_effect=OSError('PRIVATE')):
            with self.assertRaises(OSError):session.prepare_view(session.output/'maintained-view')
        self.assertIsNotNone(session.view_node)
        self.assertIsNone(session.view_receipt)
        self.a.remove_private(session.view_root,session.view_node,self.deadline)
        self.assertFalse(session.view_root.exists())
        self.assertIsNone(self.session.result['initial_exit_code'])

    def test_view_copy_cancel_expiry_and_wrong_root_before_writes(self):
        for mode in ('cancel','expired','wrong-root'):
            session=self.isolated_view()
            if mode=='cancel':session.cancelled=lambda:True
            if mode=='expired':session.job_deadline=time.monotonic()-1
            root=session.output/('foreign' if mode=='wrong-root' else 'maintained-view')
            with self.assertRaises((self.a.Refused,KeyboardInterrupt)):session.prepare_view(root)
            self.assertFalse(root.exists())

    def test_directory_replacement_preserving_file_nodes_refuses(self):
        session=self.isolated_view();session.prepare_view(session.output/'maintained-view')
        directory=session.view_root/'examples';moved=session.output/'moved-examples'
        directory.rename(moved);directory.mkdir(mode=0o700)
        for child in list(moved.iterdir()):child.rename(directory/child.name)
        try:
            with self.assertRaises(self.a.Refused):session.verify_view(self.deadline)
        finally:moved.rmdir()

    def test_symlink_fifo_hardlink_and_added_file_refuse(self):
        for kind in ('symlink','fifo','hardlink','file'):
            session=self.isolated_view();session.prepare_view(session.output/'maintained-view')
            extra=session.view_root/'extra'
            if kind=='symlink':extra.symlink_to(session.view_root/'LICENSE')
            elif kind=='fifo':os.mkfifo(extra)
            elif kind=='hardlink':os.link(session.view_root/'LICENSE',extra)
            else:extra.write_bytes(b'PRIVATE')
            try:
                with self.assertRaises(self.a.Refused):session.verify_view(self.deadline)
            finally:extra.unlink()

    def test_view_cleanup_refuses_replaced_root_preserves_foreign_node(self):
        session=self.isolated_view();session.prepare_view(session.output/'maintained-view')
        original=session.output/'original-owned';session.view_root.rename(original)
        session.view_root.mkdir(mode=0o700);(session.view_root/'foreign').write_bytes(b'UNRELATED')
        try:
            with self.assertRaises(self.a.Refused):self.a.remove_private(session.view_root,session.view_node,self.deadline)
            self.assertEqual((session.view_root/'foreign').read_bytes(),b'UNRELATED')
        finally:
            (session.view_root/'foreign').unlink();session.view_root.rmdir();original.rename(session.view_root)



class InstallerGraphFixtures(unittest.TestCase):
    """Actual Session/Sources registration; no admitted controller/native frames."""
    COMPOSITION='installer-preflight-maintained-v1'
    ADDITIONAL_SOURCES=('scripts/install/native_preflight.py','scripts/install/test_native_preflight.py',
        'scripts/install/local_transaction.py','scripts/install/test_local_transaction.py',
        'scripts/install/native_arm_trial.py','scripts/install/test_native_arm_trial.py',
        'scripts/port/kernel-native-job/runtime.py')
    @classmethod
    def setUpClass(cls): CapturedGraphFixtures.setUpClass.__func__(cls)
    def check(self): return self.sources.source_graph(self.session)
    @contextmanager
    def fresh_registration(self,composition='installer-preflight-maintained-v1'):
        session=self.a.Session(self.sources,self.root/'no-actor-output',job_deadline=self.deadline,
                               composition=composition)
        session.used=True
        session.source_graph={key:self.session.source_graph[key] for key in ('entry','runtime','collector','phase')}
        session.source_graph.update(original={},original_aliases={})
        with patch.object(self.sources,'graph_observation',None),patch.dict(sys.modules):
            sys.modules.pop('native_install_preflight',None)
            try:yield session
            finally:sys.modules.pop('native_install_preflight',None)
    def test_exact_captured_module_callback_and_unchanged_original_graph(self):
        graph=self.check(); module=graph['scripts/install/native_preflight.py']
        self.assertIs(module,self.installer); self.assertIs(sys.modules['native_install_preflight'],module)
        self.assertEqual((module.OWN,module.run.__module__,module.run.__qualname__),
            ('scripts/install/native_preflight.py','native_install_preflight','run'))
        self.assertEqual(len(self.sources.raw),268)
        self.assertEqual(len(self.sources.grant),17); self.assertEqual(len(self.sources.grant['baseline_view']),9)
        self.assertEqual(len(self.sources.grant['callbacks']),3)
        self.assertEqual(set(self.session.source_graph),
            {'entry','runtime','collector','phase','original','original_aliases','native_preflight'})
        self.assertIs(graph['scripts/ci/integration.py'],self.original['integration'])
        self.assertIsNone(self.session.native_consumer_observation)
        self.assertIsNone(self.session.result['initial_exit_code'])
    def test_registration_and_graph_capture_validate_actual_bridge_before_and_after(self):
        calls=[]
        def trace(frame,event,arg):
            if event=='call' and frame.f_code.co_qualname=='namespace' and frame.f_globals.get('__name__')=='native_install_preflight':
                calls.append((frame.f_locals['module'],frame.f_locals['raw'],frame.f_locals['pin']))
            return trace
        with self.fresh_registration() as session:
            previous=sys.gettrace();sys.settrace(trace)
            try:
                callback=session.register_native_preflight()
                modules=self.sources.source_graph(session,capture=True)
            finally:sys.settrace(previous)
            module=modules['scripts/install/native_preflight.py']
            self.assertIs(callback,module.run);self.assertEqual(len(calls),4)
            for actual,raw,pin in calls:
                self.assertIs(actual,module);self.assertIs(raw,self.sources.raw[module.OWN])
                self.assertEqual(pin,self.sources.grant['source_files'][module.OWN]['sha256'])
    def test_unknown_modes_refuse_and_legacy_registration_starts_no_loader(self):
        for mode in ('installer','repository-svg','installer-preflight',True,None,{}):
            with self.assertRaises(self.a.Refused):
                self.a.Session(self.sources,self.root/'absent',job_deadline=self.deadline,composition=mode)
        with self.fresh_registration('repository-svg-maintained-v1') as session:
            with self.assertRaises(self.a.Refused):session.register_native_preflight()
            self.assertNotIn('native_install_preflight',sys.modules)
            self.assertNotIn('native_preflight',session.source_graph)
    def test_graph_mode_missing_extra_or_wrong_module_keys_refuse(self):
        with patch.object(self.session,'composition','repository-svg-maintained-v1'):
            with self.assertRaises(self.a.Refused):self.check()
        for change in ({'extra':self.installer},{'native_preflight':None}):
            with patch.dict(self.session.source_graph,change):
                with self.assertRaises(self.a.Refused):self.check()
        with patch.dict(self.session.source_graph):
            del self.session.source_graph['native_preflight']
            with self.assertRaises(self.a.Refused):self.check()
    def test_foreign_mode_and_callback_identity_labels_refuse_without_equality(self):
        calls=[]
        class Foreign:
            def __eq__(self,other):calls.append('equality');raise RuntimeError('foreign equality')
        foreign=Foreign()
        for target,field in ((self.session,'composition'),(self.installer,'OWN'),
                             (self.installer,'__name__'),(self.installer.run,'__module__')):
            old=getattr(target,field);setattr(target,field,foreign)
            try:
                with self.assertRaises(self.a.Refused):self.check()
            finally:setattr(target,field,old)
        with self.fresh_registration() as session:
            session.composition=foreign
            with self.assertRaises(self.a.Refused):session.register_native_preflight()
        self.assertEqual(calls,[])
    def test_foreign_module_subclass_namespace_or_sys_modules_refuse(self):
        class ForeignModule(types.ModuleType): pass
        for replacement in (None,types.ModuleType('native_install_preflight'),ForeignModule('native_install_preflight')):
            with patch.dict(sys.modules,{'native_install_preflight':replacement}):
                with self.assertRaises(self.a.Refused):self.check()
        foreign=types.ModuleType('native_install_preflight');foreign.__dict__.update(self.installer.__dict__)
        with patch.dict(sys.modules,{'native_install_preflight':foreign}), \
             patch.dict(self.session.source_graph,{'native_preflight':foreign}):
            with self.assertRaises(self.a.Refused):self.check()
    def test_exact_callback_tuple_code_globals_defaults_and_import_custody_refuse(self):
        callback=self.installer.run
        foreign=types.FunctionType(callback.__code__,{'__builtins__':__builtins__})
        for replacement in (foreign,lambda *args,**kwargs:{'status':'PASS'}):
            with patch.object(self.installer,'run',replacement):
                with self.assertRaises(ValueError):self.check()
        for field,value in (('__module__','foreign'),('__qualname__','foreign'),
                            ('__defaults__',('foreign',)),('__kwdefaults__',{'nonce':'foreign'})):
            old=getattr(callback,field);setattr(callback,field,value)
            try:
                with self.assertRaises(ValueError):self.check()
            finally:setattr(callback,field,old)
        with patch.object(self.installer,'Path',type(Path())):
            with self.assertRaises(ValueError):self.check()
    def test_each_required_source_and_grant_row_is_required_before_registration(self):
        for path in self.ADDITIONAL_SOURCES:
            for rows in (self.sources.raw,self.sources.grant['source_files']):
                with self.fresh_registration() as session,patch.dict(rows):
                    del rows[path]
                    with self.assertRaises(self.a.Refused):session.register_native_preflight()
                    self.assertNotIn('native_install_preflight',sys.modules)
                    self.assertNotIn('native_preflight',session.source_graph)
    def test_ambient_module_once_registration_and_recapture_refuse(self):
        with self.fresh_registration() as session:
            with patch.dict(sys.modules,{'native_install_preflight':self.installer}):
                with self.assertRaises(self.a.Refused):session.register_native_preflight()
            session.register_native_preflight();self.sources.source_graph(session,capture=True)
            with self.assertRaises(self.a.Refused):session.register_native_preflight()
            with self.assertRaises(self.a.Refused):self.sources.source_graph(session,capture=True)
        with self.assertRaises(self.a.Refused):self.sources.source_graph(self.session,capture=True)
    def test_equal_source_bytes_replacement_is_refused_by_actual_source_guard(self):
        with tempfile.TemporaryDirectory(prefix='installer-graph-source-identity-') as temporary:
            root=Path(temporary)/'source';shutil.copytree(self.root,root)
            sources=self.a.Sources(root,self.grant,self.deadline)
            path=root/'scripts/install/native_preflight.py';saved=path.with_suffix('.retained')
            path.rename(saved)
            path.write_bytes(saved.read_bytes());path.chmod(saved.stat().st_mode&0o777)
            with self.assertRaises(self.a.Refused):sources.guard(self.deadline)
        self.check()
    def test_registration_refusal_after_attachment_rolls_back_owned_namespace(self):
        # A synchronous source-only trace trips the existing deadline after attachment.
        with self.fresh_registration() as session:
            old=self.deadline
            def trace(frame,event,arg):
                if event=='line' and frame.f_code is self.a.Session.register_native_preflight.__code__ and 'native_preflight' in session.source_graph:
                    session.job_deadline=time.monotonic()-1
                return trace
            previous=sys.gettrace();sys.settrace(trace)
            try:
                with self.assertRaises(self.a.Refused):session.register_native_preflight()
            finally:sys.settrace(previous);session.job_deadline=old
            self.assertNotIn('native_install_preflight',sys.modules)
            self.assertNotIn('native_preflight',session.source_graph)


class StartupRefusalModels(unittest.TestCase):
    """Closed diagnostics only: partial dummy contracts/actor boundaries are models."""
    def setUp(self):
        self.end=time.monotonic()+60
        self.root=PATH.resolve().parents[3]
        raw=PATH.read_bytes()
        rows=copy.deepcopy(json.loads((self.root/'scripts/ci/development/packet.lock.json').read_bytes())['source_files'])
        for name,row in rows.items():row['sha256']=adapter.digest((self.root/name).read_bytes())
        self.grant={'source_files':rows,
            'source_commit':'a'*40,'recipe_source_commit':'a'*40,'run_id':'1','run_attempt':'1',
            'actor_contract_sha256':'b'*64,'initial_invocation_sha256':'c'*64}
        self.sources=adapter.Sources(self.root,self.grant,self.end)
        self.session=adapter.Session(self.sources,self.root/'never-allocated',job_deadline=self.end,
                                     composition='installer-preflight-maintained-v1')
        self.module=patch.dict(sys.modules,{adapter.__name__:adapter});self.module.start();self.addCleanup(self.module.stop)
    def fail(self,phase='capture-original',error=None):
        self.session.startup_phase=phase
        self.session.startup_failed(error or adapter.Refused('callback-refused'))
        self.session.result.update(status='FAIL',error_code='callback-refused',cleanup='FAIL')
    def test_actual_class_source_guard_failure_only_marker_and_privacy(self):
        import contextlib,io
        self.fail()
        output=io.StringIO()
        with contextlib.redirect_stdout(output):self.session.emit_startup_refusal(self.end)
        text=output.getvalue();prefix='MAINTAINED_COMPOSED_STARTUP_REFUSAL='
        self.assertTrue(text.startswith(prefix));value=json.loads(text[len(prefix):])
        self.assertEqual(value['schema_version'],2)
        self.assertEqual(set(value),{'schema_version','purpose','status','phase','kind','site','object_clause','object_callsite','native_hook_entered','error_code','cleanup'})
        self.assertEqual((value['status'],value['phase'],value['cleanup']),('FAIL','capture-original','FAIL'))
        self.assertNotIn(str(self.root),text);self.assertLessEqual(len(text),1024)
        self.session.result['status']='PASS'
        with self.assertRaises(adapter.Refused):self.session.startup_projection()
    def test_baseline_marker_tracks_pending_boundaries_and_resets_on_success(self):
        phases = ('provenance','staging','collect-base','receive-base','consume-provenance','base-result')
        first = ValueError('private original failure')
        for target in (*phases, None):
            with self.subTest(target=target):
                session = adapter.Session(self.sources,self.root/'never-allocated',job_deadline=self.end)
                session.private = session.output
                session.startup_phase, session.native_hook_entered = 'native-hook', True
                def at(phase, value=None):
                    if phase == target:raise first
                    return value
                def collect(*args, supervise, deadline, **kwargs):
                    for role in phases[2:5]:
                        supervise(role,lambda:at(role),deadline=deadline)
                    return {'status':'PENDING'}
                broker = types.SimpleNamespace(identity=lambda job:None,authority_selections=lambda *a,**k:None,
                    baseline_provenance=lambda *a,**k:at('provenance',{
                        'file_count':243,'selections':{},'request':{'files':{}}}),
                    stage_exact=lambda *a,**k:at('staging'),collect_baseline=collect)
                capture = types.SimpleNamespace(encoded=adapter.encoded,decode=lambda raw:raw,
                    read=lambda *a,**k:at('base-result',{'files':[None]*688}))
                services = {'pending':types.SimpleNamespace(contract={'nonce':'model'},capture=lambda *a,**k:None),
                    'supervise_factory':lambda end:lambda role,callback,*,deadline:callback()}
                def pending():
                    return session.pending_consumer(types.SimpleNamespace(image='model'),services,
                        {'broker':broker,'capture':capture},{},{})
                with patch.object(adapter.Session,'tick',return_value=None):
                    if target is None:
                        self.assertEqual(pending()['status'],'PENDING')
                        self.assertIsNone(session.baseline_phase)
                        continue
                    with self.assertRaises(ValueError) as caught:pending()
                self.assertIs(caught.exception,first)
                session.startup_failed(first)
                session.result.update(status='FAIL',error_code='baseline-failed',cleanup='PASS')
                value = session.startup_projection()
                self.assertEqual(value['schema_version'],3)
                self.assertEqual(value['baseline'],{'phase':target,'child_error':None})
    def test_baseline_child_category_requires_current_receipt_and_cleanup(self):
        import contextlib,io
        session = self.session
        path = self.root/adapter.PREFIXES['runtime']/'supervisor.py'
        supervisor = types.ModuleType('baseline_test_supervisor')
        supervisor.__file__ = str(path)
        exec(compile(path.read_bytes(),str(path),'exec'),vars(supervisor))
        session.source_graph = {'runtime':{'supervisor':supervisor}}
        session.supervise = object.__new__(supervisor.RoleSupervisor)
        session.supervise.failed = True
        session.operation = 'baseline-failed'
        session.startup_phase, session.native_hook_entered = 'native-hook', True
        session.baseline_phase, session.baseline_receipts_before = 'receive-base', 0
        receipt = {'role':'receive-base','status':'FAIL','child_error':'VALUE_ERROR',
                   'cleanup':{'status':'PASS','group_absent':True,'reaped':True},
                   'stdout':b'SECRET private child output'}
        session.supervise.receipts = [receipt]
        first = supervisor.Refused('SECRET private error',receipt)
        session.baseline_receipts_before = 1
        self.assertIsNone(session.baseline_child_error(first))  # No new receipt on this call.
        session.baseline_receipts_before = 0
        self.assertIsNone(session.baseline_child_error(supervisor.Refused('same bytes',dict(receipt))))
        self.assertIsNone(session.baseline_child_error(supervisor.Cancelled('cancelled',receipt)))
        with patch.dict(receipt,role='collect-base'):
            self.assertIsNone(session.baseline_child_error(first))
        with patch.dict(receipt,child_error='SECRET'):
            self.assertIsNone(session.baseline_child_error(first))
        with patch.dict(receipt,cleanup={'status':'FAIL'}):
            self.assertIsNone(session.baseline_child_error(first))
        session.startup_failed(first)
        session.startup_failed(SystemExit(99))
        session.result.update(status='FAIL',error_code='baseline-failed',cleanup='PASS')
        output = io.StringIO()
        with contextlib.redirect_stdout(output):session.emit_startup_refusal(self.end)
        text = output.getvalue()
        value = json.loads(text.removeprefix('MAINTAINED_COMPOSED_STARTUP_REFUSAL='))
        self.assertEqual(value['baseline'],{'phase':'receive-base','child_error':'VALUE_ERROR'})
        self.assertLessEqual(len(text),1024)
        self.assertNotIn('SECRET',text)
        for change in ({'cleanup':'FAIL'},{'cancelled':True}):
            with patch.dict(session.result,**change):
                self.assertEqual(session.startup_projection()['baseline'],{'phase':'receive-base','child_error':None})
        with patch.dict(session.startup_failure['baseline'],child_error='SECRET'),self.assertRaises(adapter.Refused):
            session.startup_projection()
    def test_post_return_class_state_marker_uses_closed_stage_role_and_check(self):
        import contextlib,io
        session = self.session
        source = 'scripts/ci/development/repository_handoff.py'
        observations = [('public_receiver','before','PUBLIC_RECEIVER_BEFORE'),
                        ('public_receiver','callback','PUBLIC_RECEIVER_CALLBACK'),
                        ('public_receiver','after','PUBLIC_RECEIVER_AFTER'),
                        ('authority_provider','before','AUTHORITY_PROVIDER_BEFORE'),
                        ('authority_provider','callback','AUTHORITY_PROVIDER_CALLBACK'),
                        ('authority_provider','after','AUTHORITY_PROVIDER_AFTER')]
        for role,when,stage in observations:
            with self.subTest(stage=stage):
                session.startup_failure = None
                session.startup_phase, session.native_hook_entered = 'original-returned', True
                calls = []
                def refused():
                    with patch.object(session,'private_fixture','SECRET',create=True):
                        self.sources.class_state(session,source,adapter)
                def verify(sources,callback,deadline):
                    if when == 'before' or (when == 'after' and calls):refused()
                def invoke(**kwargs):
                    calls.append(True)
                    if when == 'callback':refused()
                with patch.object(adapter,'authority_state',verify),patch.object(adapter.Sources,'callback'):
                    with self.assertRaises(adapter.Refused) as caught:
                        adapter.returned_file(self.sources,role,invoke,(),deadline=self.end)
                self.assertEqual(calls,[] if when == 'before' else [True])
                session.startup_failed(caught.exception)
                session.startup_failed(SystemExit(99))
                session.result.update(status='FAIL',error_code='callback-refused',cleanup='PASS')
                output = io.StringIO()
                with contextlib.redirect_stdout(output):session.emit_startup_refusal(self.end)
                candidate = output.getvalue()
                value = json.loads(candidate.removeprefix('MAINTAINED_COMPOSED_STARTUP_REFUSAL='))
                self.assertEqual(value['schema_version'],4)
                self.assertEqual(value['site'],'CLASS_STATE')
                self.assertEqual(value['class_state'],{'stage':stage,'class_role':'SESSION','check':'INSTANCE_FIELDS'})
                self.assertNotIn('SECRET',candidate)
                self.assertNotIn(str(self.root),candidate)
                self.assertLessEqual(len(candidate),1024)
        for field in ('stage','class_role','check'):
            with patch.dict(session.startup_failure['class_state'],**{field:'SECRET'}),self.assertRaises(adapter.Refused):
                session.startup_projection()
        session.startup_failure = None
        session.startup_phase = 'native-hook'
        session.startup_failed(caught.exception)
        self.assertEqual(session.startup_projection()['schema_version'],2)
    def test_internal_closed_source_site_and_sticky_first_observation(self):
        try:self.sources.graph_function(lambda:None,None,callsite='DECLARED')
        except adapter.Refused as error:
            first=error
        else:self.fail('graph function accepted')
        self.assertEqual(str(first),'callback-refused')
        self.assertEqual(first._source_refusal_site,'GRAPH_OBJECT_BINDING')
        self.assertEqual(first._graph_object_clause,'MODULE_TYPE')
        self.fail(error=first);before=dict(self.session.startup_failure)
        self.session.startup_phase='cleanup';self.session.startup_failed(SystemExit(17))
        self.assertEqual(self.session.startup_failure,before)
        self.assertEqual(self.session.startup_projection()['site'],'GRAPH_OBJECT_BINDING')
        self.assertEqual(self.session.startup_projection()['object_clause'],'MODULE_TYPE')
        self.assertEqual(self.session.startup_projection()['object_callsite'],'OTHER')
        self.assertEqual(self.session.result['error_code'],'callback-refused')
    def test_graph_held_code_binding_refusal_is_closed(self):
        module=types.ModuleType('diagnostic-held-code-model')
        module.__file__=str(self.root/'scripts/ci/development/repository_handoff.py')
        exec(compile('def callback():pass',module.__file__,'exec'),module.__dict__)
        try:self.sources.graph_function(module.callback,module)
        except adapter.Refused as error:first=error
        else:self.fail('foreign held code accepted')
        self.assertEqual(str(first),'callback-refused')
        self.assertEqual(first._source_refusal_site,'GRAPH_HELD_CODE_BINDING')
        self.fail(error=first)
        self.assertEqual(self.session.startup_projection()['site'],'GRAPH_HELD_CODE_BINDING')
    def test_invalid_diagnostic_and_expiry_refuse_without_output(self):
        import contextlib,io
        self.fail()
        for key,value in [('phase','/private/path'),('kind','SECRET'),('site','traceback'),
                          ('object_clause','PRIVATE'),('object_callsite','/private/callsite')]:
            previous=self.session.startup_failure[key];self.session.startup_failure[key]=value
            with self.subTest(key=key),self.assertRaises(adapter.Refused):self.session.startup_projection()
            self.session.startup_failure[key]=previous
        self.session.native_hook_entered=1
        with self.assertRaises(adapter.Refused):self.session.startup_projection()
        self.session.native_hook_entered=False
        output=io.StringIO()
        with contextlib.redirect_stdout(output),self.assertRaises(adapter.Refused):
            self.session.emit_startup_refusal(time.monotonic()-1)
        self.assertEqual(output.getvalue(),'')
    def test_execute_causal_phase_and_unaccepted_native_hook_models(self):
        from contextlib import ExitStack
        # These are explicit inert SDK/graph/native models, never valid Source grants/frames.
        cases=[(phase,adapter.Refused('callback-refused'),False,None) for phase in ('construct-services','capture-original','native-hook')]
        cases.extend([('capture-original',adapter.Refused('callback-refused'),True,SystemExit(42)),
                      ('construct-services',KeyboardInterrupt('private-cancel'),False,None),
                      ('construct-services',SystemExit(18),False,None),
                      ('capture-original',adapter.Refused('callback-refused'),False,KeyboardInterrupt('private-emit'))])
        for phase,first,cleanup_fault,emit_fault in cases:
            with self.subTest(phase=phase,kind=type(first).__name__),tempfile.TemporaryDirectory(prefix='diagnostic-model-') as temporary:
                output=Path(temporary)/'handoff';runtime={'cli_sha256':'d'*64,'endpoint_identity':[1]*6,'env':{}}
                argv=['integration'];models=[];status=[]
                def refused():raise first
                entry=types.SimpleNamespace(authenticated=lambda *a,**k:({'launch':types.SimpleNamespace(CANCELLATION_EVENTS=set(),CANCELLATION_UNCERTAIN=set())},{}),
                    dependency_entry=lambda *a,**k:({'common':types.SimpleNamespace(CANCELLATION_EVENTS=set(),CANCELLATION_UNCERTAIN=set(),defer_cancellation=lambda:__import__('contextlib').nullcontext())},{}))
                if phase=='construct-services':entry.services=lambda *a,**k:refused()
                else:
                    def close():
                        if cleanup_fault:raise OSError('private-cleanup')
                    entry.services=lambda *a,**k:{'transport':types.SimpleNamespace(close=close)}
                @contextmanager
                def original(*a,**k):
                    def native(argv,*,integration_consumers):return integration_consumers(object())
                    yield {'native_arm':types.SimpleNamespace(main=native),
                           'repository_projection':types.SimpleNamespace(inventory=None),
                           'desktop_projection':types.SimpleNamespace(policy=None)}
                entry.original_modules=original
                grant={'source_commit':'a'*40,'run_id':'1','run_attempt':'1','actor_contract_sha256':adapter.digest(adapter.encoded(runtime)),
                    'initial_invocation_sha256':adapter.digest(adapter.encoded({'argv':argv,'output':str(output)})),
                    'maps':{name:{'path':'model-map','sha256':'e'*64} for name in ('runtime','collector','phase')},
                    'source_files':{adapter.PREFIXES['collector']+'/entry.py':{'sha256':'f'*64},adapter.PREFIXES['phase']+'/entry.py':{'sha256':'f'*64}}}
                sources=types.SimpleNamespace(grant=grant,grant_pin='0'*64,root=self.root,raw={'model-map':b'{}'},
                    module=lambda *a:entry)
                session=adapter.Session(sources,output,job_deadline=self.end,composition='installer-preflight-maintained-v1')
                def graph(owner,*,capture=False):
                    if phase=='capture-original' and owner.source_graph['original']:refused()
                sources.source_graph=graph
                def remove(path,node,end):
                    if path is None:return
                    # Tiny model-only paths: never source custody or production cleanup.
                    shutil.rmtree(path)
                observed=[];real_failed=adapter.Session.startup_failed
                def record_failed(self,error):observed.append(error);return real_failed(self,error)
                def emit(self,end):
                    models.append(self.startup_projection())
                    if emit_fault is not None:raise emit_fault
                with ExitStack() as stack:
                    for name,value in [('bindings',lambda *a:None),('remove_private',remove),('revoke_phase_receipt',lambda *a:None),
                        ('publish_status',lambda *a,**k:status.append(copy.deepcopy(a[1])))]:stack.enter_context(patch.object(adapter,name,value))
                    stack.enter_context(patch.dict(os.environ,{'GITHUB_SHA':'a'*40,'GITHUB_RUN_ID':'1','GITHUB_RUN_ATTEMPT':'1'}))
                    for name,value in [('cancellation_observed',lambda *args:False),('cancellation_teardown_uncertain',lambda *args:False),('downstream_signal_disposition',lambda *args:(False,False)),('view_plan',lambda self,argv:output/'view'),('prepare_view',lambda self,root:None),
                        ('register_native_preflight',lambda self:None),('observe_native_consumer',lambda self,controller:refused()),
                        ('emit_startup_refusal',emit),('startup_failed',record_failed)]:
                        stack.enter_context(patch.object(adapter.Session,name,value))
                    result=session.execute(argv,{},runtime)
                self.assertEqual(result['status'],'FAIL')
                self.assertEqual(result['error_code'],'cancelled' if isinstance(first,KeyboardInterrupt) else 'source-refused' if isinstance(first,SystemExit) else 'callback-refused')
                self.assertIs(observed[0],first)
                self.assertIsNone(result['initial_exit_code']);self.assertFalse(result['callback_entered'])
                self.assertEqual(models[0]['phase'],phase)
                self.assertIs(models[0]['native_hook_entered'],phase=='native-hook')
                self.assertIsNone(result['phase_public']);self.assertEqual(result['cleanup'],'FAIL' if cleanup_fault else 'PASS')
                self.assertIs(result['cancelled'],isinstance(first,KeyboardInterrupt) or isinstance(emit_fault,KeyboardInterrupt))
                self.assertTrue(all(item['status']=='FAIL' for item in status))
    def test_ordinary_interrupt_fatal_kinds_preserve_cause_objects(self):
        for error,kind in ((ValueError('SECRET /private/path'),'VALUE_ERROR'),(KeyboardInterrupt('SECRET'),'INTERRUPT'),(SystemExit(77),'FATAL')):
            self.session.startup_failure=None;self.fail(error=error)
            self.assertEqual(self.session.startup_projection()['kind'],kind)
            self.assertEqual(self.session.result['error_code'],'callback-refused')
            self.assertNotIn('SECRET',adapter.encoded(self.session.startup_projection()).decode())
            # Capturing metadata never modifies or replaces the provided cause object.
            self.assertEqual(error.args,('SECRET /private/path',) if kind=='VALUE_ERROR' else ('SECRET',) if kind=='INTERRUPT' else (77,))


class OptionalDiagnosticPublicationCorrection(unittest.TestCase):
    """Actual execute body with tiny inert boundaries, never valid native grants/frames."""
    def test_compound_interrupt_replacement_fault_old_red_new_green(self):
        from contextlib import ExitStack,nullcontext
        corrected_raw=PATH.read_text()
        self.assertEqual(hashlib.sha256(corrected_raw.encode()).hexdigest(),'285568ae93b7deb52634b07e53255a4f5d3eff3ffae38981cc4a58e8d10b1dfc')
        # Counterfactual of this pinned Source: reverse only the optional publication branch.
        new_branch="                try:publish_status(self.output/'status',self.result,replace=True)\n                except BaseException:\n                    pass  # Optional re-publication cannot replace the first failure.\n"
        old_branch="                publish_status(self.output/'status',self.result,replace=True)\n"
        self.assertEqual(corrected_raw.count(new_branch),1)
        old_raw=corrected_raw.replace(new_branch,old_branch,1).encode()
        self.assertEqual(hashlib.sha256(old_raw).hexdigest(),'ea53324540a7eb265dc01fbf827c14291266ba130072013e6b891ba406d9980c')
        old=types.ModuleType('frozen_optional_diagnostic_old');old.__file__=str(PATH)
        exec(compile(old_raw,str(PATH),'exec'),old.__dict__)
        for late_type in (OSError,KeyboardInterrupt,SystemExit):
            for cleanup_fault in (False,True):
                for module,corrected in ((old,False),(adapter,True)):
                    with self.subTest(late=late_type.__name__,cleanup=cleanup_fault,corrected=corrected),tempfile.TemporaryDirectory(prefix='optional-diagnostic-compound-') as temporary:
                        output=Path(temporary)/'handoff';runtime={'cli_sha256':'d'*64,'endpoint_identity':[1]*6,'env':{}}
                        argv=['integration'];first=module.Refused('callback-refused');emit_fault=KeyboardInterrupt('PRIVATE_EMIT');late=late_type('PRIVATE_REPLACEMENT');published=[]
                        def refuse(*a,**k):raise first
                        entry=types.SimpleNamespace(authenticated=lambda *a,**k:({'launch':types.SimpleNamespace(CANCELLATION_EVENTS=set(),CANCELLATION_UNCERTAIN=set())},{}),dependency_entry=lambda *a,**k:({'common':types.SimpleNamespace(CANCELLATION_EVENTS=set(),CANCELLATION_UNCERTAIN=set(),defer_cancellation=nullcontext)},{}),services=refuse)
                        grant={'source_commit':'a'*40,'run_id':'1','run_attempt':'1','actor_contract_sha256':module.digest(module.encoded(runtime)),
                            'initial_invocation_sha256':module.digest(module.encoded({'argv':argv,'output':str(output)})),
                            'maps':{name:{'path':'model-map','sha256':'e'*64} for name in ('runtime','collector','phase')},
                            'source_files':{module.PREFIXES[name]+'/entry.py':{'sha256':'f'*64} for name in ('collector','phase')}}
                        source=types.SimpleNamespace(grant=grant,grant_pin='0'*64,root=PATH.resolve().parents[3],raw={'model-map':b'{}'},module=lambda *a:entry,source_graph=lambda *a,**k:None)
                        session=module.Session(source,output,job_deadline=time.monotonic()+60,composition='installer-preflight-maintained-v1')
                        if hasattr(module.Session,'cancellation_observed'):session.cancellation_observed=lambda *args:False;session.cancellation_teardown_uncertain=lambda *args:False;session.downstream_signal_disposition=lambda *args:(False,False)
                        def emit(self,end):raise emit_fault
                        def publish(path,value,**kwargs):
                            published.append(copy.deepcopy(value))
                            if kwargs.get('replace'):raise late
                        def remove(path,*args):
                            if cleanup_fault:raise OSError('PRIVATE_CLEANUP')
                            if path is not None and Path(path).exists():shutil.rmtree(path)
                        with ExitStack() as stack:
                            for name,fn in [('bindings',lambda *a:None),('remove_private',remove),('revoke_phase_receipt',lambda *a:None),('publish_status',publish)]:stack.enter_context(patch.object(module,name,fn))
                            stack.enter_context(patch.dict(os.environ,{'GITHUB_SHA':'a'*40,'GITHUB_RUN_ID':'1','GITHUB_RUN_ATTEMPT':'1'}))
                            for name,fn in [('view_plan',lambda self,argv:output/'view'),('prepare_view',lambda *a:None),('register_native_preflight',lambda *a:None),('emit_startup_refusal',emit)]:stack.enter_context(patch.object(module.Session,name,fn))
                            if corrected:result=session.execute(argv,{},runtime)
                            else:
                                try:session.execute(argv,{},runtime)
                                except BaseException as got:self.assertIs(got,late)
                                else:raise AssertionError('old source no longer reproduces late escape')
                        self.assertEqual(len(published),2);self.assertTrue(all(p['status']=='FAIL' for p in published))
                        self.assertIs(session.result['cancelled'],True)
                        self.assertEqual(session.result['error_code'],'callback-refused')
                        self.assertEqual(session.result['cleanup'],'FAIL' if cleanup_fault else 'PASS')
                        self.assertEqual(session.startup_failure,{'phase':'construct-services','kind':'SOURCE_REFUSAL','site':'OTHER','object_clause':'OTHER','object_callsite':'OTHER'})
                        if corrected:
                            self.assertEqual(result['status'],'FAIL');self.assertIs(result['cancelled'],True)
                            self.assertEqual(result['error_code'],'callback-refused');self.assertIsNone(result['initial_exit_code'])
                            self.assertFalse(result['callback_entered']);self.assertIsNone(result['phase_public'])
                            self.assertEqual(len(result['public']),1)



class FrozenFileHookModels(unittest.TestCase):
    """Exact reviewed stdlib constructor only; no Source grant/native actors."""
    def test_exact_factory_and_foreign_globals_defaults_cells_refuse(self):
        import importlib.machinery as machinery
        path = adapter.PREFIXES['runtime']+'/entry.py'
        source = b'FILE_HOOK = machinery.FileFinder.path_hook((machinery.ExtensionFileLoader, machinery.EXTENSION_SUFFIXES), (machinery.SourceFileLoader, machinery.SOURCE_SUFFIXES))'
        owner = types.ModuleType('owned_entry');owner.machinery=machinery
        hook = machinery.FileFinder.path_hook((machinery.ExtensionFileLoader,machinery.EXTENSION_SUFFIXES),
                                             (machinery.SourceFileLoader,machinery.SOURCE_SUFFIXES))
        owner.FILE_HOOK=hook
        sources = object.__new__(adapter.Sources);sources.raw={path:source}
        sources.frozen_file_hook(hook,owner)
        foreign = types.FunctionType(hook.__code__,dict(hook.__globals__),closure=hook.__closure__)
        foreign.__qualname__=hook.__qualname__;foreign.__module__=hook.__module__
        owner.FILE_HOOK=foreign
        with self.assertRaises(adapter.Refused):sources.frozen_file_hook(foreign,owner)
        owner.FILE_HOOK=hook
        hook.__defaults__=(False,)
        with self.assertRaises(adapter.Refused):sources.frozen_file_hook(hook,owner)
        hook.__defaults__=None
        hook.__closure__[0].cell_contents=object
        with self.assertRaises(adapter.Refused):sources.frozen_file_hook(hook,owner)

    def test_source_constructor_and_extra_metadata_refuse(self):
        import importlib.machinery as machinery
        path=adapter.PREFIXES['runtime']+'/entry.py';owner=types.ModuleType('owned_entry');owner.machinery=machinery
        hook=machinery.FileFinder.path_hook((machinery.ExtensionFileLoader,machinery.EXTENSION_SUFFIXES),
                                          (machinery.SourceFileLoader,machinery.SOURCE_SUFFIXES))
        owner.FILE_HOOK=hook
        sources=object.__new__(adapter.Sources)
        sources.raw={path:b'FILE_HOOK = machinery.FileFinder.path_hook()'}
        with self.assertRaises(adapter.Refused):sources.frozen_file_hook(hook,owner)
        sources.raw[path]=b'FILE_HOOK = machinery.FileFinder.path_hook((machinery.ExtensionFileLoader, machinery.EXTENSION_SUFFIXES), (machinery.SourceFileLoader, machinery.SOURCE_SUFFIXES))'
        hook.unregistered=True
        with self.assertRaises(adapter.Refused):sources.frozen_file_hook(hook,owner)


class ServiceAttributionModels(unittest.TestCase):
    """Exact source traceback provenance; inert file/signal seams only."""
    def model(self):
        import ast,contextlib
        root=Path('/diagnostic-source-model')
        paths={name:adapter.PREFIXES['runtime']+'/'+name+'.py' for name in ('entry','broker','transport')}
        paths['common']=adapter.PREFIXES['collector']+'/common.py'
        raw={paths[name]:(LEGACY_CANCEL_SOURCE if name=='common' else (ROOT/paths[name]).read_bytes()) for name in paths}
        selected={'entry':{'read','captures','services'},'broker':{'Pending'},
                  'transport':{'read_file','directory','DockerTransport'},'common':{'_signal_handlers','defer_cancellation'}}
        modules={}
        for name,path in paths.items():
            module=types.ModuleType('diagnostic_'+name);module.__file__=str(root/path)
            module.__dict__.update(Path=Path,contextmanager=contextlib.contextmanager,need=adapter.need,
                re=__import__('re'),stat=__import__('stat'),SOURCES={n+'.py' for n in ('entry','capture','producer','launch','transport','supervisor','broker')},
                MODULES=('capture','producer','launch','transport','supervisor','broker'),check=lambda end:None,
                capture=types.SimpleNamespace(need=adapter.need,digest=adapter.digest),ENV_KEYS={'PATH','HOME','DOCKER_CONFIG','DOCKER_HOST','DOCKER_BUILDKIT','LC_ALL','TMPDIR'},PENDING=[],SIGNALS=(2,15),Refused=ValueError,MAX_BYTES=64*1024**2)
            tree=ast.parse(raw[path]);nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name in selected[name]]
            codes={code.co_qualname:code for code in adapter.code_objects(compile(raw[path],module.__file__,'exec'))}
            def function(node,qualname):
                defaults=tuple(eval(compile(ast.Expression(value),'literal-model-default','eval'),module.__dict__) for value in node.args.defaults)
                value=types.FunctionType(codes[qualname],module.__dict__,node.name,defaults or None)
                value.__kwdefaults__={arg.arg:eval(compile(ast.Expression(default),'literal-model-default','eval'),module.__dict__) for arg,default in zip(node.args.kwonlyargs,node.args.kw_defaults) if default is not None} or None
                for decorator in reversed(node.decorator_list):
                    self.assertIsInstance(decorator,ast.Name);self.assertEqual(decorator.id,'contextmanager')
                    value=contextlib.contextmanager(value)
                return value
            for node in nodes:
                if isinstance(node,ast.FunctionDef):module.__dict__[node.name]=function(node,node.name)
                else:module.__dict__[node.name]=type(node.name,(object,),{'__module__':module.__name__,**{method.name:function(method,node.name+'.'+method.name) for method in node.body if isinstance(method,ast.FunctionDef)}})
            modules[name]=module
        sources=object.__new__(adapter.Sources);sources.root=root;sources.raw=raw
        sources.grant={'source_files':{p:{'sha256':adapter.digest(data),'mode':0o644} for p,data in raw.items()}}
        session=object.__new__(adapter.Session);session.sources=sources
        session.source_graph={'entry':modules['entry'],'runtime':{name:modules[name] for name in ('broker','transport')},'collector':{'common':modules['common']}}
        session.startup_phase='construct-services';session.startup_failure=None
        return session,modules

    def error(self,callback):
        try:callback()
        except TypeError as error:return error
        raise AssertionError('expected inert TypeError')

    def test_source_read_capture_pending_and_transport_sites(self):
        session,m=self.model()
        cases=[(lambda:m['entry'].read(None),'SERVICE_SOURCE_READ'),
               (lambda:m['entry'].captures(None,{'one.py':{'sha256':'a'*64,'mode':0o644}},deadline=200),'SERVICE_SOURCE_CAPTURE'),
               (lambda:m['broker'].Pending(None,b'x',adapter.digest(b'x'),job_deadline=200),'SERVICE_PENDING'),
               (lambda:m['transport'].read_file(None),'SERVICE_TRANSPORT_CLI'),
               (lambda:m['transport'].directory(None).__enter__(),'SERVICE_TRANSPORT_DIRECTORY')]
        for callback,expected in cases:
            with self.subTest(site=expected):
                error=self.error(callback);before=(error.args,error.__traceback__)
                self.assertEqual(session.service_failure_site(error),expected)
                self.assertEqual((error.args,error.__traceback__),before)
        module=m['transport'];module.signal=types.SimpleNamespace(SIG_BLOCK=0,SIG_SETMASK=1,pthread_sigmask=lambda *a:set())
        module.CLI=Path('/never-read');module.read_file=lambda *a,**k:None
        env={'PATH':'/usr/bin:/bin','DOCKER_HOST':'unix:///run/docker.sock','DOCKER_BUILDKIT':'0','LC_ALL':'C'}
        error=self.error(lambda:module.DockerTransport(cli_sha256='a'*64,endpoint_identity=[1]*6,env=env,create_validator=lambda *a:None))
        self.assertEqual(session.service_failure_site(error),'SERVICE_TRANSPORT_INIT')
        value=object.__new__(module.DockerTransport);value.fd=1;value.cli={'sha256':'a'*64}
        error=self.error(value._preflight)
        self.assertEqual(session.service_failure_site(error),'SERVICE_TRANSPORT_PREFLIGHT')

    def test_cancellation_entry_exit_and_no_kernel_operations(self):
        session,m=self.model();module=m['common']
        def fail(*args):raise TypeError('SECRET /private/path')
        module.signal=types.SimpleNamespace(SIG_BLOCK=0,SIG_SETMASK=1,pthread_sigmask=fail)
        error=self.error(lambda:module.defer_cancellation().__enter__())
        self.assertEqual(session.service_failure_site(error),'SERVICE_CANCEL_ENTER')
        handlers={2:0,15:0}
        def setter(number,value):
            if value==0:raise TypeError('SECRET /private/path')
            previous=handlers[number];handlers[number]=value;return previous
        module.signal=types.SimpleNamespace(SIG_BLOCK=0,SIG_SETMASK=1,pthread_sigmask=lambda *a:set(),getsignal=lambda n:handlers[n],signal=setter,sigpending=lambda:set())
        context=module.defer_cancellation();context.__enter__()
        error=self.error(lambda:context.__exit__(None,None,None))
        self.assertEqual(session.service_failure_site(error),'SERVICE_CANCEL_EXIT_SET_HANDLER_API_MODULE')
        self.assertEqual(module.PENDING,[])

    def test_foreign_provenance_optional_failure_first_cause_privacy(self):
        import ast,copy
        session,m=self.model();error=self.error(lambda:m['entry'].read(None))
        tree=ast.parse((ROOT/'scripts/ci/development/repository_handoff.py').read_bytes())
        owner=next(node for node in tree.body if isinstance(node,ast.ClassDef) and node.name=='Session')
        init=next(node for node in owner.body if isinstance(node,ast.FunctionDef) and node.name=='__init__')
        state=next(node.value for node in init.body if isinstance(node,ast.Assign) and any(isinstance(target,ast.Attribute) and target.attr=='result' for target in node.targets))
        session.result=eval(compile(ast.Expression(state),'model-result-literal','eval'),{'self':session,'sources':session.sources})
        session.result.update(status='FAIL',error_code='source-refused',cleanup='PASS');session.native_hook_entered=False
        result_before=copy.deepcopy(session.result)
        session.startup_failed(error);before=dict(session.startup_failure)
        projection=session.startup_projection()
        self.assertEqual(set(projection),{'schema_version','purpose','status','phase','kind','site','object_clause','object_callsite','native_hook_entered','error_code','cleanup'})
        self.assertEqual((projection['status'],projection['error_code'],projection['cleanup']),('FAIL','source-refused','PASS'))
        self.assertFalse(projection['native_hook_entered']);self.assertLessEqual(len(adapter.encoded(projection)),1024)
        self.assertEqual(session.result,result_before)
        session.startup_failed(TypeError('SECRET /private/path'))
        self.assertEqual(session.startup_failure,before)
        text=adapter.encoded(before).decode();self.assertNotIn('SECRET',text);self.assertNotIn('/diagnostic-source-model',text)
        foreign=types.FunctionType(m['entry'].read.__code__,dict(m['entry'].__dict__))
        foreign.__defaults__=m['entry'].read.__defaults__;foreign.__kwdefaults__=dict(m['entry'].read.__kwdefaults__)
        error=self.error(lambda:foreign(None));self.assertEqual(session.service_failure_site(error),'OTHER')
        error=self.error(lambda:m['entry'].read(None));path=adapter.PREFIXES['runtime']+'/entry.py'
        original=(error.args,error.__traceback__);pin=session.sources.grant['source_files'][path]['sha256']
        session.sources.grant['source_files'][path]['sha256']='0'*64
        self.assertEqual(session.service_failure_site(error),'OTHER')
        session.sources.grant['source_files'][path]['sha256']=pin
        class Poison:
            def __eq__(self,other):raise AssertionError('foreign equality hook')
        m['entry'].__file__=Poison()
        self.assertEqual(session.service_failure_site(error),'OTHER')
        session.startup_failure=None;session.service_failure_site=lambda error:(_ for _ in ()).throw(KeyboardInterrupt())
        session.startup_failed(error)
        self.assertEqual(session.startup_failure,{'phase':'construct-services','kind':'TYPE_ERROR','site':'OTHER','object_clause':'OTHER','object_callsite':'OTHER'})
        self.assertEqual((error.args,error.__traceback__),original)
        self.assertEqual(session.result,result_before)

class CancellationExitAttributionModels(unittest.TestCase):
    """Exact compiled cancellation code; all signal operations are inert seams."""
    model=ServiceAttributionModels.model
    error=ServiceAttributionModels.error

    def failure(self,operation):
        session,modules=self.model();common=modules['common']
        handlers={2:0,15:0};counts={'mask':0,'read':0};first=TypeError('PRIVATE /never/exported')
        def fail():raise first
        def mask(*args):
            counts['mask']+=1
            if (operation=='block' and counts['mask']==3) or (operation=='mask' and counts['mask']==4):fail()
            return set()
        def setter(number,value):
            if operation=='set' and value==0:fail()
            previous=handlers[number];handlers[number]=value;return previous
        def getter(number):
            counts['read']+=1
            if operation=='get' and counts['read']==3:fail()
            return handlers[number]
        def pending():
            if operation=='query':fail()
            return {2} if operation in ('wait','replay') else set()
        def wait(numbers):
            if operation=='wait':fail()
            return 2
        common.signal=types.SimpleNamespace(SIG_BLOCK=0,SIG_SETMASK=1,pthread_sigmask=mask,
            signal=setter,getsignal=getter,sigpending=pending,sigwait=wait)
        if operation=='replay':
            def handler(*args):fail()
            context=common._signal_handlers(handler)
        else:context=common.defer_cancellation()
        context.__enter__();error=self.error(lambda:context.__exit__(None,None,None))
        self.assertIs(error,first);self.assertEqual(common.PENDING,[])
        return session,common,error

    def test_seven_exact_exit_api_sites_and_unchanged_errors(self):
        labels={'block':'BLOCK','set':'SET_HANDLER_API_MODULE','get':'HANDLER_CHECK','query':'PENDING_CHECK',
                'wait':'PENDING_WAIT','mask':'SET_MASK','replay':'REPLAY'}
        for operation,suffix in labels.items():
            with self.subTest(operation=operation):
                session,common,error=self.failure(operation);before=(error.args,error.__traceback__)
                self.assertEqual(session.service_failure_site(error),'SERVICE_CANCEL_EXIT_'+suffix)
                self.assertEqual((error.args,error.__traceback__),before)

    def test_optional_projection_and_first_cause_keep_closed_failure(self):
        import ast,copy
        session,common,error=self.failure('set')
        tree=ast.parse((ROOT/'scripts/ci/development/repository_handoff.py').read_bytes())
        owner=next(node for node in tree.body if isinstance(node,ast.ClassDef) and node.name=='Session')
        init=next(node for node in owner.body if isinstance(node,ast.FunctionDef) and node.name=='__init__')
        state=next(node.value for node in init.body if isinstance(node,ast.Assign) and any(isinstance(target,ast.Attribute) and target.attr=='result' for target in node.targets))
        session.result=eval(compile(ast.Expression(state),'inert-result-literal','eval'),{'self':session,'sources':session.sources})
        session.result.update(status='FAIL',error_code='source-refused',cleanup='PASS');session.native_hook_entered=False
        result_before=copy.deepcopy(session.result);original=(error.args,error.__traceback__)
        session.startup_failed(error);before=dict(session.startup_failure);projection=session.startup_projection()
        self.assertEqual(set(projection),{'schema_version','purpose','status','phase','kind','site','object_clause','object_callsite','native_hook_entered','error_code','cleanup'})
        self.assertEqual(projection['site'],'SERVICE_CANCEL_EXIT_SET_HANDLER_API_MODULE')
        self.assertEqual((projection['status'],projection['error_code'],projection['cleanup']),('FAIL','source-refused','PASS'))
        self.assertFalse(projection['native_hook_entered']);self.assertLessEqual(len(adapter.encoded(projection)),1024)
        self.assertNotIn('PRIVATE',adapter.encoded(projection).decode());self.assertNotIn('/never/',adapter.encoded(projection).decode())
        session.startup_failed(TypeError('later'));self.assertEqual(session.startup_failure,before)
        session.startup_failure=None
        def attribution_failed(error):raise KeyboardInterrupt()
        session.service_failure_site=attribution_failed;session.startup_failed(error)
        self.assertEqual(session.startup_failure,{'phase':'construct-services','kind':'TYPE_ERROR','site':'OTHER','object_clause':'OTHER','object_callsite':'OTHER'})
        self.assertEqual(session.result,result_before);self.assertEqual((error.args,error.__traceback__),original)

    def test_exit_provenance_refuses_foreign_namespace_hash_and_filename(self):
        import contextlib
        session,common,error=self.failure('set')
        path=adapter.PREFIXES['collector']+'/common.py'
        pin=session.sources.grant['source_files'][path]['sha256']
        session.sources.grant['source_files'][path]['sha256']='0'*64
        self.assertEqual(session.service_failure_site(error),'OTHER')
        session.sources.grant['source_files'][path]['sha256']=pin
        filename=common.__file__;common.__file__='/foreign'
        self.assertEqual(session.service_failure_site(error),'OTHER');common.__file__=filename
        underlying=common._signal_handlers.__wrapped__
        foreign=types.FunctionType(underlying.__code__,dict(common.__dict__))
        # Use a fresh valid inert signal state; only the matching globals differ.
        handlers={2:0,15:0}
        def setter(number,value):
            if value==0:raise TypeError('PRIVATE')
            previous=handlers[number];handlers[number]=value;return previous
        foreign.__globals__['signal']=types.SimpleNamespace(SIG_BLOCK=0,SIG_SETMASK=1,
            pthread_sigmask=lambda *args:set(),getsignal=lambda number:handlers[number],signal=setter,sigpending=lambda:set())
        context=contextlib.contextmanager(foreign)(lambda *args:None);context.__enter__()
        observed=self.error(lambda:context.__exit__(None,None,None))
        self.assertEqual(session.service_failure_site(observed),'OTHER')

class HandlerArgumentAttributionModels(unittest.TestCase):
    """Exact Source setter frame plus closed API body; no kernel operations."""
    model = ServiceAttributionModels.model
    error = ServiceAttributionModels.error
    MESSAGE = 'signal handler must be signal.SIG_IGN, signal.SIG_DFL, or a callable object'

    def failure(self, original, text=None, later=0):
        session, modules = self.model(); common = modules['common']
        api = types.ModuleType('signal'); handlers = {2:original, 15:later}
        first = TypeError(self.MESSAGE if text is None else text)
        calls = []
        def setter(number, value):
            calls.append((number, value))
            if number == 2 and value is original: raise first
            previous = handlers[number]; handlers[number] = value; return previous
        api.__dict__.update(_signal=types.SimpleNamespace(signal=setter), _enum_to_int=lambda v:v,
            _int_to_enum=lambda v,k:v, Handlers=object(), SIG_DFL=0, SIG_IGN=1,
            SIG_BLOCK=0, SIG_SETMASK=1, pthread_sigmask=lambda *a:set(),
            getsignal=lambda number:handlers[number], sigpending=lambda:set())
        exec('def signal(signalnum, handler):\n    handler = _signal.signal(_enum_to_int(signalnum), _enum_to_int(handler))\n    return _int_to_enum(handler, Handlers)\n', api.__dict__)
        common.signal = api
        context = common.defer_cancellation(); context.__enter__()
        error = self.error(lambda:context.__exit__(None,None,None))
        self.assertIs(error, first); self.assertEqual(common.PENDING, [])
        return session, common, error, calls

    def test_five_closed_handler_kinds_and_two_api_codes(self):
        values = [('NONE',None),('DEFAULT',0),('IGNORE',1),('CALLABLE',lambda *a:None),('OTHER',object())]
        for kind, original in values:
            for message, code in ((None,'BAD_HANDLER_API'),('PRIVATE /do/not/export','OTHER_TYPEERROR')):
                with self.subTest(kind=kind,code=code):
                    session, common, error, calls = self.failure(original,message)
                    before = (error.args,error.__traceback__)
                    self.assertEqual(session.service_failure_site(error),'SERVICE_CANCEL_EXIT_SET_HANDLER_'+kind+'_'+code)
                    self.assertEqual((error.args,error.__traceback__),before)
                    self.assertEqual(sum(number == 2 and value is original for number,value in calls),2)
                    self.assertEqual(common.signal.getsignal(15),0)

    def test_saved_error_uses_api_argument_not_later_loop_original(self):
        session, common, error, _ = self.failure(None,later=0)
        trace = error.__traceback__
        while trace and not (trace.tb_frame.f_code.co_name == '_signal_handlers' and trace.tb_next is not None and trace.tb_next.tb_frame.f_code.co_name == 'signal'): trace=trace.tb_next
        self.assertIsNotNone(trace); self.assertEqual(trace.tb_frame.f_locals['original'],0)
        self.assertIsNone(trace.tb_next.tb_frame.f_locals['handler'])
        self.assertEqual(session.service_failure_site(error),'SERVICE_CANCEL_EXIT_SET_HANDLER_NONE_BAD_HANDLER_API')

    def test_exact_source_and_api_shape_refuse_foreign_observations(self):
        session, common, error, _ = self.failure(None)
        path=adapter.PREFIXES['collector']+'/common.py'; pin=session.sources.grant['source_files'][path]['sha256']
        session.sources.grant['source_files'][path]['sha256']='0'*64
        self.assertEqual(session.service_failure_site(error),'OTHER')
        session.sources.grant['source_files'][path]['sha256']=pin
        original=common.signal.signal
        common.signal.signal=lambda *a:None
        self.assertEqual(session.service_failure_site(error),'SERVICE_CANCEL_EXIT_SET_HANDLER_WRAPPER_GLOBALS')
        common.signal.signal=original
        class Poison:
            def __eq__(self, other): raise AssertionError('opaque equality must never run')
        common.signal.signal=types.FunctionType(original.__code__.replace(co_consts=(Poison(),)),original.__globals__)
        self.assertEqual(session.service_failure_site(error),'SERVICE_CANCEL_EXIT_SET_HANDLER_WRAPPER_CONSTANTS')
        common.signal.signal=original
        name=common.__file__; common.__file__='/foreign'
        self.assertEqual(session.service_failure_site(error),'OTHER'); common.__file__=name

    def test_first_cause_closed_projection_and_optional_failure_preserved(self):
        import ast,copy
        session, common, error, _ = self.failure(None,'PRIVATE /never/export')
        owner=next(n for n in ast.parse((ROOT/'scripts/ci/development/repository_handoff.py').read_bytes()).body if isinstance(n,ast.ClassDef) and n.name=='Session')
        init=next(n for n in owner.body if isinstance(n,ast.FunctionDef) and n.name=='__init__')
        state=next(n.value for n in init.body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Attribute) and t.attr=='result' for t in n.targets))
        session.result=eval(compile(ast.Expression(state),'model-state','eval'),{'self':session,'sources':session.sources})
        session.result.update(status='FAIL',error_code='source-refused',cleanup='PASS');session.native_hook_entered=False
        before=copy.deepcopy(session.result);exception_before=(error.args,error.__traceback__)
        session.startup_failed(error);observed=dict(session.startup_failure);projection=session.startup_projection()
        self.assertEqual(set(projection),{'schema_version','purpose','status','phase','kind','site','object_clause','object_callsite','native_hook_entered','error_code','cleanup'})
        self.assertEqual(projection['site'],'SERVICE_CANCEL_EXIT_SET_HANDLER_NONE_OTHER_TYPEERROR')
        self.assertLessEqual(len(adapter.encoded(projection)),1024)
        self.assertNotIn('PRIVATE',adapter.encoded(projection).decode());self.assertNotIn('/never/',adapter.encoded(projection).decode())
        session.startup_failed(TypeError('later'));self.assertEqual(session.startup_failure,observed)
        session.startup_failure=None;session.service_failure_site=lambda error:(_ for _ in ()).throw(KeyboardInterrupt())
        session.startup_failed(error);self.assertEqual(session.startup_failure,{'phase':'construct-services','kind':'TYPE_ERROR','site':'OTHER','object_clause':'OTHER','object_callsite':'OTHER'})
        self.assertEqual(session.result,before);self.assertEqual((error.args,error.__traceback__),exception_before)

class SignalWrapperCompatibilityModels(unittest.TestCase):
    """Pinned CPython body shape; inert signal API and exact project code only."""
    model=ServiceAttributionModels.model
    error=ServiceAttributionModels.error
    MESSAGE=HandlerArgumentAttributionModels.MESSAGE
    # Same body in pinned CPython 3.12.3 and 3.14.0; Python-2.0 provenance retained.
    BODY='def signal(signalnum, handler):\n    handler = _signal.signal(_enum_to_int(signalnum), _enum_to_int(handler))\n    return _int_to_enum(handler, Handlers)\n'

    def failure(self,original=None,text=None,variant=None,context='bare'):
        import __future__
        session,modules=self.model();common=modules['common'];api=types.ModuleType('signal')
        handlers={2:original,15:0};first=TypeError(self.MESSAGE if text is None else text);restoring=[False]
        def setter(number,value):
            restoring[0]=number==2 and value is original
            if restoring[0] and variant!='OFFSET':raise first
            previous=handlers[number];handlers[number]=value;return previous
        def convert(value,kind):
            if variant=='OFFSET' and restoring[0]:raise first
            return value
        api.__dict__.update(_signal=types.SimpleNamespace(signal=setter),_enum_to_int=lambda value:value,
            _int_to_enum=convert,Handlers=object(),SIG_DFL=0,SIG_IGN=1,SIG_BLOCK=0,SIG_SETMASK=1,
            pthread_sigmask=lambda *a:set(),getsignal=lambda n:handlers[n],sigpending=lambda:set())
        flags=__future__.annotations.compiler_flag if variant=='FLAGS' else 0
        prefix='import _signal\n' if context=='module' else ''
        code=next(code for code in adapter.code_objects(compile(prefix+self.BODY,'<closed-pinned-signal-body>','exec',flags=flags,dont_inherit=True)) if code.co_name=='signal')
        api.signal=types.FunctionType(code,api.__dict__)
        if variant=='STATE':api.signal.__defaults__=(0,)
        if variant=='CONSTANTS':api.signal.__code__=api.signal.__code__.replace(co_consts=(object(),))
        if variant=='CODE':api.signal.__code__=api.signal.__code__.replace(co_varnames=('signalnum','replacement'))
        common.signal=api;context=common.defer_cancellation();context.__enter__()
        error=self.error(lambda:context.__exit__(None,None,None));self.assertIs(error,first);self.assertEqual(common.PENDING,[])
        if variant=='MODULE':api.__name__='foreign'
        if variant=='TYPE':api.signal=object()
        if variant=='GLOBALS':api.signal=types.FunctionType(api.signal.__code__,dict(api.__dict__))
        if variant=='FRAME':api.signal=types.FunctionType(api.signal.__code__.replace(),api.__dict__)
        return session,error,common

    def test_selected_body_keeps_all_ten_handler_observations(self):
        for context in ('bare','module'):
            for kind,value in (('NONE',None),('DEFAULT',0),('IGNORE',1),('CALLABLE',lambda:None),('OTHER',object())):
                for text,code in ((None,'BAD_HANDLER_API'),('PRIVATE /never/export','OTHER_TYPEERROR')):
                    session,error,common=self.failure(value,text,context=context);before=(error.args,error.__traceback__)
                    self.assertEqual(session.service_failure_site(error),'SERVICE_CANCEL_EXIT_SET_HANDLER_'+kind+'_'+code)
                    self.assertEqual((error.args,error.__traceback__),before)

    def test_nine_closed_refusals_keep_handler_unobserved(self):
        suffixes={'MODULE':'API_MODULE','TYPE':'WRAPPER_TYPE','GLOBALS':'WRAPPER_GLOBALS','STATE':'WRAPPER_STATE',
            'CONSTANTS':'WRAPPER_CONSTANTS','FLAGS':'WRAPPER_FLAGS','CODE':'WRAPPER_CODE','FRAME':'API_FRAME','OFFSET':'API_OFFSET'}
        for variant,suffix in suffixes.items():
            with self.subTest(variant=variant):
                session,error,common=self.failure(variant=variant);before=(error.args,error.__traceback__)
                self.assertEqual(session.service_failure_site(error),'SERVICE_CANCEL_EXIT_SET_HANDLER_'+suffix)
                self.assertEqual((error.args,error.__traceback__),before)

    def test_closed_projection_first_cause_and_optional_fault(self):
        import ast,copy
        session,error,common=self.failure(variant='FLAGS')
        owner=next(node for node in ast.parse((ROOT/'scripts/ci/development/repository_handoff.py').read_bytes()).body if isinstance(node,ast.ClassDef) and node.name=='Session')
        init=next(node for node in owner.body if isinstance(node,ast.FunctionDef) and node.name=='__init__')
        state=next(node.value for node in init.body if isinstance(node,ast.Assign) and any(isinstance(target,ast.Attribute) and target.attr=='result' for target in node.targets))
        session.result=eval(compile(ast.Expression(state),'inert-result-literal','eval'),{'self':session,'sources':session.sources})
        session.result.update(status='FAIL',error_code='source-refused',cleanup='PASS');session.native_hook_entered=False
        result=copy.deepcopy(session.result);before=(error.args,error.__traceback__)
        session.startup_failed(error);failure=dict(session.startup_failure);projection=session.startup_projection()
        self.assertEqual(projection['site'],'SERVICE_CANCEL_EXIT_SET_HANDLER_WRAPPER_FLAGS')
        self.assertEqual((projection['status'],projection['error_code'],projection['cleanup']),('FAIL','source-refused','PASS'))
        self.assertFalse(projection['native_hook_entered']);self.assertEqual(len(projection),11);self.assertLessEqual(len(adapter.encoded(projection)),1024)
        self.assertNotIn('PRIVATE',adapter.encoded(projection).decode());session.startup_failed(TypeError('later'));self.assertEqual(session.startup_failure,failure)
        def broken(error):raise KeyboardInterrupt()
        session.service_failure_site=broken;session.startup_failure=None;session.startup_failed(error)
        self.assertEqual(session.startup_failure,{'phase':'construct-services','kind':'TYPE_ERROR','site':'OTHER','object_clause':'OTHER','object_callsite':'OTHER'})
        self.assertEqual(session.result,result);self.assertEqual((error.args,error.__traceback__),before)

    def test_ambient_future_context_keeps_standard_wrapper(self):
        import ast,__future__
        flags=__future__.annotations.compiler_flag
        raw=(ROOT/'scripts/ci/development/repository_handoff.py').read_bytes()
        module=types.ModuleType('inert_future_wrapper_adapter');module.__file__=str(ROOT/'scripts/ci/development/repository_handoff.py')
        exec(compile(raw,module.__file__,'exec',flags=flags,dont_inherit=True),module.__dict__)
        nodes=[node for node in ast.parse((ROOT/'scripts/ci/development/test_repository_handoff.py').read_bytes()).body
            if isinstance(node,ast.ClassDef) and node.name in ('ServiceAttributionModels','HandlerArgumentAttributionModels','SignalWrapperCompatibilityModels')]
        namespace=dict(unittest=unittest,adapter=module,types=types,Path=Path,ROOT=ROOT)
        exec(compile(ast.Module(body=nodes,type_ignores=[]),'<inert-future-models>','exec',flags=flags,dont_inherit=True),namespace)
        model=namespace['SignalWrapperCompatibilityModels']('test_selected_body_keeps_all_ten_handler_observations')
        with self.assertRaisesRegex(NameError,'LEGACY_CANCEL_SOURCE'):
            model.failure(context='bare')
        namespace['LEGACY_CANCEL_SOURCE']=LEGACY_CANCEL_SOURCE
        for context in ('bare','module'):
            session,error,common=model.failure(context=context)
            self.assertEqual(session.service_failure_site(error),'SERVICE_CANCEL_EXIT_SET_HANDLER_NONE_BAD_HANDLER_API')

# SPDX-License-Identifier: MIT
import signal
class OpaqueCancellationModels(unittest.TestCase):
    """No process or kernel calls: explicit model of Python-cache/native opacity."""
    class Signals:
        SIG_BLOCK, SIG_SETMASK = signal.SIG_BLOCK, signal.SIG_SETMASK
        def __init__(self, blocked=()):
            self.mask=set(blocked);self.pending=set();self.handlers={signal.SIGINT:signal.default_int_handler,signal.SIGTERM:None}
            self.initial=dict(self.handlers);self.setters=[];self.waits=[];self.fault=None
        def pthread_sigmask(self,how,values):
            old=set(self.mask)
            self.mask=self.mask|set(values) if how==self.SIG_BLOCK else set(values)
            return old
        def getsignal(self,number):return self.handlers[number]
        def signal(self,number,value):
            self.setters.append((number,value))
            if value is None:raise TypeError('signal handler must be signal.SIG_IGN, signal.SIG_DFL, or a callable object')
            old=self.handlers[number];self.handlers[number]=value
            if self.fault and value is self.initial[number]:raise self.fault
            return old
        def sigpending(self):return set(self.pending)
        def sigwait(self,values):
            assert set(values)<=self.mask and self.pending&set(values)
            number=next(iter(self.pending&set(values)));self.pending.remove(number);self.waits.append(number);return number
    def setUp(self):
        path=Path(adapter.__file__).resolve().parents[3]/'scripts/port/repository-client-native/common.py'
        self.common=types.ModuleType('opaque_model_common');self.common.__file__=str(path)
        exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True),self.common.__dict__)
        self.api=self.Signals();self.original=self.common.signal;self.common.signal=self.api
        self.assertEqual((self.common.PENDING,self.common.SIGNAL_SCOPES),([],[]))
    def tearDown(self):
        self.common.signal=self.original
        self.assertEqual((self.common.PENDING,self.common.SIGNAL_SCOPES),([],[]))
    def restored(self,mask=()):
        self.assertEqual(self.api.handlers,self.api.initial);self.assertEqual(self.api.mask,set(mask))
        self.assertFalse(any(number==signal.SIGTERM for number,value in self.api.setters))
    def test_no_signal_preserves_opaque_and_known_pair(self):
        for factory in (self.common.defer_cancellation,self.common.cancellation_handlers):
            with factory():self.assertEqual(self.api.mask,{signal.SIGTERM})
            self.restored()
    def test_prompt_checkpoint_and_exit_both_cancel(self):
        for checkpoint in (True,False):
            reached=[]
            with self.assertRaises(KeyboardInterrupt):
                with self.common.cancellation_handlers():
                    self.api.pending.add(signal.SIGTERM)
                    if checkpoint:self.common.need(True,'unused')
                    reached.append(True)
            self.assertEqual(reached,[] if checkpoint else [True]);self.restored()
        self.assertEqual(self.api.waits,[signal.SIGTERM]*2)
    def test_nested_defer_inherits_pollable_block_and_finishes(self):
        reached=[]
        with self.assertRaises(KeyboardInterrupt):
            with self.common.defer_cancellation():
                with self.common.defer_cancellation():
                    self.api.pending.add(signal.SIGTERM);self.common.need(True,'unused');reached.append('inner')
                    self.assertEqual(self.common.PENDING[-1],[signal.SIGTERM])
                self.assertEqual(self.common.PENDING[-1],[signal.SIGTERM]);reached.append('outer')
        self.assertEqual(reached,['inner','outer']);self.restored()
    def test_originally_blocked_pending_is_not_consumed(self):
        self.api.mask={signal.SIGTERM};self.api.pending={signal.SIGTERM}
        with self.common.cancellation_handlers():
            with self.common.defer_cancellation():self.common.need(True,'unused')
        self.assertEqual(self.api.pending,{signal.SIGTERM});self.assertEqual(self.api.waits,[]);self.restored({signal.SIGTERM})
    def test_body_first_failure_retains_cancellation_and_setter_fault(self):
        failure=ValueError('first-model-failure')
        with self.assertRaises(ValueError) as got:
            with self.common.defer_cancellation():
                self.api.pending.add(signal.SIGTERM);raise failure
        self.assertIs(got.exception,failure);self.assertIsInstance(failure.__cause__,KeyboardInterrupt);self.restored()
        self.assertIs(self.common.cancellation_requested(),True)
        fault=RuntimeError('restoration-model-fault');self.api.fault=fault
        with self.assertRaises(ValueError) as got:
            with self.common.cancellation_handlers():raise failure
        self.assertIs(got.exception,failure);self.assertIn(fault,failure.__cause__.exceptions);self.restored()
    def test_restoration_fault_is_not_ignored(self):
        fault=RuntimeError('restoration-model-fault');self.api.fault=fault
        with self.assertRaises(RuntimeError) as got:
            with self.common.defer_cancellation():pass
        self.assertIs(got.exception,fault);self.restored()
    def test_wait_checkpoints_at_fifty_ms_and_preserves_deadline(self):
        api=self.api
        class Child:
            args=['inert'];calls=[]
            def wait(self,timeout):
                self.calls.append(timeout);api.pending.add(signal.SIGTERM)
                raise subprocess.TimeoutExpired(self.args,timeout)
        child=Child()
        with self.assertRaises(KeyboardInterrupt):
            with self.common.cancellation_handlers():self.common.wait_process(child,self.common.time.monotonic()+1)
        self.assertEqual(len(child.calls),1);self.assertLessEqual(child.calls[0],.05);self.restored()
        with self.assertRaises(subprocess.TimeoutExpired):self.common.wait_process(child,self.common.time.monotonic()-1)
    def test_owned_child_setup_restores_original_mask_without_polling_block(self):
        self.api.mask={signal.SIGINT}
        calls=[];original=self.common.resource
        class Limits:
            RLIMIT_AS,RLIMIT_CPU,RLIMIT_NOFILE,RLIMIT_FSIZE,RLIMIT_CORE=range(5)
            def setrlimit(self,kind,value):calls.append((kind,value))
        self.common.resource=Limits()
        try:
            with self.common.defer_cancellation():self.common.limits()
        finally:
            self.common.resource=original
        self.assertEqual(self.api.mask,{signal.SIGINT});self.assertEqual(len(calls),5)
        self.assertEqual(self.api.waits,[])
    def test_sticky_cancellation_query_is_closed_and_independent_of_failure(self):
        self.assertIs(self.common.cancellation_requested(),False)
        with self.assertRaises(KeyboardInterrupt):
            with self.common.cancellation_handlers():
                self.api.pending.add(signal.SIGTERM);self.common.cancellation_checkpoint()
        self.assertIs(self.common.cancellation_requested(),True)
        for foreign in ({True},{99},['15']):
            self.common.CANCELLATION_EVENTS=foreign
            with self.assertRaises(self.common.Refused):self.common.cancellation_requested()
        self.common.CANCELLATION_EVENTS=set()
    def test_scope_refuses_foreign_callbacks_and_signal_objects_without_execution(self):
        called=[]
        class Foreign:
            def __hash__(self):called.append('hash');raise AssertionError('foreign hash executed')
        with self.common.defer_cancellation():
            scope=self.common.SIGNAL_SCOPES[-1]
            for bad in ((lambda *args:called.append('callback'),scope[1],scope[2]),(scope[0],(Foreign(),),scope[2])):
                self.common.SIGNAL_SCOPES[-1]=bad
                with self.assertRaises(self.common.Refused):self.common.cancellation_checkpoint()
            self.common.SIGNAL_SCOPES[-1]=scope
        self.assertEqual(called,[])

# SPDX-License-Identifier: MIT
class OpaqueCancellationReportingModels(unittest.TestCase):
    """Exact Session.execute with inert service/actor/source boundaries."""
    def common(self):
        path=Path(adapter.__file__).resolve().parents[3]/'scripts/port/repository-client-native/common.py'
        module=types.ModuleType('reporting_model_common');module.__file__=str(path)
        exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True),module.__dict__)
        module.signal=OpaqueCancellationModels.Signals()
        return module
    def test_first_failure_and_cancellation_are_independent_execute_fields(self):
        from contextlib import ExitStack
        for first_failure,pending,observer_fault in ((True,True,None),(True,False,None),(False,True,None),
                (True,False,'registry'),(True,False,'function'),(True,False,'enum'),(True,True,'teardown'),(True,False,'interrupt')):
            with self.subTest(first=first_failure,pending=pending,observer=observer_fault),tempfile.TemporaryDirectory(prefix='opaque-disposition-model-') as temporary:
                common=self.common();output=Path(temporary)/'handoff';runtime={'cli_sha256':'d'*64,'endpoint_identity':[1]*6,'env':{}};argv=['integration'];published=[];seen=[]
                first=adapter.Refused('callback-refused')
                original_mask=common.signal.pthread_sigmask
                mask_calls=[]
                def teardown_mask(*args):
                    mask_calls.append(args)
                    if len(mask_calls)==3:
                        if observer_fault=='interrupt':raise KeyboardInterrupt('inert final-block interrupt')
                        raise OSError('inert final-block fault')
                    return original_mask(*args)
                if observer_fault in ('teardown','interrupt'):common.signal.pthread_sigmask=teardown_mask
                def services(*args,**kwargs):
                    if pending:common.signal.pending.add(signal.SIGTERM)
                    if observer_fault=='registry':common.CANCELLATION_EVENTS=set()
                    if observer_fault=='function':common.cancellation_requested=lambda:True
                    if observer_fault=='enum':common.CANCELLATION_EVENTS.add(99)
                    if first_failure:raise first
                    return {'transport':types.SimpleNamespace(close=lambda:None)}
                collector={'common':common}
                entry=types.SimpleNamespace(authenticated=lambda *a,**k:({'launch':types.SimpleNamespace(CANCELLATION_EVENTS=set(),CANCELLATION_UNCERTAIN=set())},{}),
                    dependency_entry=lambda *a,**k:({}, {}) if k.get('phase') else (collector,{}),services=services)
                sources=adapter.Sources.__new__(adapter.Sources)
                sources.root=Path(adapter.__file__).resolve().parents[3];sources.original_root=None
                path=adapter.PREFIXES['collector']+'/common.py'
                sources.raw={path:Path(common.__file__).read_bytes(),'model-map':b'{}'}
                sources.grant={'source_commit':'a'*40,'run_id':'1','run_attempt':'1',
                    'actor_contract_sha256':adapter.digest(adapter.encoded(runtime)),
                    'initial_invocation_sha256':adapter.digest(adapter.encoded({'argv':argv,'output':str(output)})),
                    'maps':{role:{'path':'model-map','sha256':'e'*64} for role in ('runtime','collector','phase')},
                    'source_files':{adapter.PREFIXES[role]+'/entry.py':{'sha256':'f'*64} for role in ('collector','phase')}}
                sources.grant_pin='0'*64;sources.module=lambda *args:entry;sources.source_graph=lambda *a,**k:None
                session=adapter.Session(sources,output,job_deadline=time.monotonic()+30,composition='installer-preflight-maintained-v1')
                session.downstream_signal_disposition=lambda *args:(False,False)
                original_failed=adapter.Session.startup_failed
                def failed(self,error):seen.append(error);return original_failed(self,error)
                def remove(path,*args):
                    if path is not None and Path(path).exists():shutil.rmtree(path)
                with ExitStack() as stack:
                    for name,value in [('bindings',lambda *a:None),('remove_private',remove),
                            ('revoke_phase_receipt',lambda *a:None),('publish_status',lambda p,v,**k:published.append(copy.deepcopy(v)))]:
                        stack.enter_context(patch.object(adapter,name,value))
                    stack.enter_context(patch.dict(os.environ,{'GITHUB_SHA':'a'*40,'GITHUB_RUN_ID':'1','GITHUB_RUN_ATTEMPT':'1'}))
                    for name,value in [('view_plan',lambda *a:output/'view'),('prepare_view',lambda *a:None),
                            ('register_native_preflight',lambda *a:None),('emit_startup_refusal',lambda *a:None),('startup_failed',failed)]:
                        stack.enter_context(patch.object(adapter.Session,name,value))
                    result=session.execute(argv,{},runtime)
                self.assertEqual(result['status'],'FAIL');self.assertFalse(result['callback_entered'])
                self.assertIsNone(result['initial_exit_code']);self.assertEqual(len(published),1)
                if first_failure:
                    self.assertIs(seen[0],first);self.assertEqual(result['error_code'],'callback-refused')
                    self.assertEqual(session.startup_failure['kind'],'SOURCE_REFUSAL')
                else:
                    self.assertIsInstance(seen[0],KeyboardInterrupt);self.assertEqual(result['error_code'],'cancelled')
                self.assertIs(result['cancelled'],pending or observer_fault=='interrupt')
                self.assertEqual(result['cleanup'],'FAIL' if observer_fault else 'PASS')
                if first_failure and pending:
                    causes=first.__cause__.exceptions if isinstance(first.__cause__,BaseExceptionGroup) else (first.__cause__,)
                    self.assertTrue(any(isinstance(item,KeyboardInterrupt) for item in causes))
                self.assertEqual(common.PENDING,[]);self.assertEqual(common.SIGNAL_SCOPES,[])
    def test_observer_binds_code_globals_and_registry_identity(self):
        common=self.common();sources=adapter.Sources.__new__(adapter.Sources)
        sources.root=Path(adapter.__file__).resolve().parents[3]
        sources.original_root=None
        path=adapter.PREFIXES['collector']+'/common.py';sources.raw={path:Path(common.__file__).read_bytes()}
        session=adapter.Session.__new__(adapter.Session);session.sources=sources
        events=common.CANCELLATION_EVENTS;collector={'common':common}
        self.assertIs(session.cancellation_observed(collector,events),False)
        events.add(signal.SIGTERM);self.assertIs(session.cancellation_observed(collector,events),True)
        with self.assertRaises(adapter.Refused):session.cancellation_observed(collector,set(events))
        callback=common.cancellation_requested
        for foreign in (lambda:True,types.FunctionType(callback.__code__,dict(callback.__globals__))):
            common.cancellation_requested=foreign
            with self.assertRaises(adapter.Refused):session.cancellation_observed(collector,events)
        common.cancellation_requested=callback;events.add(True)
        with self.assertRaises(common.Refused):session.cancellation_observed(collector,events)

# SPDX-License-Identifier: MIT
class SignalTeardownFailureModels(unittest.TestCase):
    """Every teardown API is an inert seam; no real signal operation."""
    class Signals(OpaqueCancellationModels.Signals):
        def __init__(self,site,known=False,permanent=False):
            super().__init__();self.site=site;self.permanent=permanent;self.fault=OSError('inert teardown fault')
            self.counts={};self.armed=False;self.primary=self.fault
            # Parent model's setter fault hook is distinct from this site injector.
            self.fault=None
            if known:self.handlers={signal.SIGINT:0,signal.SIGTERM:0};self.initial=dict(self.handlers)
        def fault_at(self,site):
            self.counts[site]=self.counts.get(site,0)+1
            if self.armed and site==self.site and (self.permanent or self.counts[site]==1):raise self.primary
        def pthread_sigmask(self,how,values):
            if self.armed:self.fault_at('block' if how==self.SIG_BLOCK else 'mask')
            return super().pthread_sigmask(how,values)
        def signal(self,number,value):
            if self.armed:self.fault_at('set')
            return super().signal(number,value)
        def getsignal(self,number):
            if self.armed:self.fault_at('get')
            return super().getsignal(number)
        def sigpending(self):self.fault_at('pending');return super().sigpending()
        def sigwait(self,values):self.fault_at('wait');return super().sigwait(values)
    def common(self):
        path=Path(adapter.__file__).resolve().parents[3]/'scripts/port/repository-client-native/common.py'
        module=types.ModuleType('teardown_model_common');module.__file__=str(path)
        exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True),module.__dict__)
        return module
    def causes(self,error):
        if isinstance(error,BaseExceptionGroup):
            return [leaf for child in error.exceptions for leaf in self.causes(child)]
        return [error]
    def test_six_api_fault_sites_keep_body_and_dispose_scope(self):
        for site in ('block','mask','get','set','pending','wait'):
            with self.subTest(site=site):
                common=self.common();api=self.Signals(site,known=site in ('get','set'));common.signal=api
                first=ValueError('first body failure')
                try:
                    with common.defer_cancellation():
                        if site=='wait':api.pending.add(signal.SIGTERM)
                        api.armed=True;raise first
                except ValueError as error:
                    self.assertIs(error,first);self.assertIn(api.primary,self.causes(error.__cause__))
                else:self.fail('body error missing')
                self.assertEqual((common.SIGNAL_SCOPES,common.PENDING),([],[]))
                self.assertEqual(api.handlers,api.initial)
                self.assertIn(site,common.CANCELLATION_UNCERTAIN)
                self.assertIs(common.cancellation_uncertain(),True)
                if site not in ('pending',):self.assertEqual(api.mask,set())
                self.assertFalse(any(value is None for number,value in api.setters))
                if site=='wait':
                    self.assertIs(common.cancellation_requested(),True)
                    self.assertTrue(any(isinstance(item,KeyboardInterrupt) for item in self.causes(first.__cause__)))
    def test_fault_without_body_is_raised_not_ignored(self):
        common=self.common();api=self.Signals('block');common.signal=api
        with self.assertRaises(OSError) as got:
            with common.defer_cancellation():api.armed=True
        self.assertIs(got.exception,api.primary);self.assertEqual(common.SIGNAL_SCOPES,[])
        self.assertTrue(common.cancellation_uncertain())
    def test_multiple_faults_and_preexisting_cause_are_retained(self):
        common=self.common();api=self.Signals('mask',permanent=True);common.signal=api
        prior=RuntimeError('preexisting cause');first=ValueError('body');first.__cause__=prior
        try:
            with common.defer_cancellation():api.pending.add(signal.SIGTERM);api.armed=True;raise first
        except ValueError as got:self.assertIs(got,first)
        leaves=self.causes(first.__cause__)
        self.assertIn(prior,leaves);self.assertIn(api.primary,leaves)
        self.assertTrue(any(isinstance(item,KeyboardInterrupt) for item in leaves))
        self.assertEqual((common.SIGNAL_SCOPES,common.PENDING),([],[]))
        self.assertTrue(common.cancellation_requested());self.assertTrue(common.cancellation_uncertain())
    def test_permanent_wait_failure_retains_event_and_protective_block(self):
        common=self.common();api=self.Signals('wait',permanent=True);common.signal=api
        first=ValueError('body')
        try:
            with common.defer_cancellation():api.pending.add(signal.SIGTERM);api.armed=True;raise first
        except ValueError as got:self.assertIs(got,first)
        self.assertEqual(api.counts['wait'],2);self.assertIn(signal.SIGTERM,api.mask)
        self.assertIn(signal.SIGTERM,api.pending);self.assertEqual((common.SIGNAL_SCOPES,common.PENDING),([],[]))
        self.assertTrue(common.cancellation_requested());self.assertTrue(common.cancellation_uncertain())
        self.assertIn('wait',common.CANCELLATION_UNCERTAIN);self.assertIn('mask',common.CANCELLATION_UNCERTAIN)
    def test_scope_mismatch_and_rebinding_restore_exact_owned_prefix(self):
        for rebind in (False,True):
            common=self.common();api=self.Signals(None);common.signal=api
            first=ValueError('body');registry=common.SIGNAL_SCOPES
            try:
                with common.defer_cancellation():
                    if rebind:common.SIGNAL_SCOPES=[]
                    else:common.SIGNAL_SCOPES.append(('foreign-row',))
                    raise first
            except ValueError as got:self.assertIs(got,first)
            self.assertIs(common.SIGNAL_SCOPES,registry);self.assertEqual(registry,[])
            self.assertEqual(common.PENDING,[]);self.assertIn('registry',common.CANCELLATION_UNCERTAIN)
            self.assertTrue(any(isinstance(item,common.Refused) for item in self.causes(first.__cause__)))
            self.assertEqual(api.mask,set())
    def test_nested_failure_disposes_inner_and_preserves_outer_pending_transfer(self):
        common=self.common();api=self.Signals('block');common.signal=api
        first=ValueError('body');reached=[]
        try:
            with common.defer_cancellation():
                outer=common.SIGNAL_SCOPES[0]
                try:
                    with common.defer_cancellation():
                        api.pending.add(signal.SIGTERM);api.armed=True;raise first
                except ValueError as got:
                    self.assertIs(got,first);self.assertEqual(common.SIGNAL_SCOPES,[outer]);reached.append('outer')
                self.assertEqual(common.PENDING[-1],[signal.SIGTERM])
                raise first
        except ValueError as got:self.assertIs(got,first)
        self.assertEqual(reached,['outer']);self.assertEqual((common.SIGNAL_SCOPES,common.PENDING),([],[]))
        self.assertTrue(common.cancellation_requested());self.assertTrue(common.cancellation_uncertain())
    def test_uncertainty_registry_is_closed(self):
        common=self.common()
        for bad in ({'raw errno/path'}, {True}, ['block']):
            common.CANCELLATION_UNCERTAIN=bad
            with self.assertRaises(common.Refused):common.cancellation_uncertain()
    def test_replay_failure_retains_body_and_marks_uncertainty(self):
        common=self.common();api=self.Signals(None);common.signal=api
        body=ValueError('body');fault=OSError('inert replay fault')
        def handler(*args):raise fault
        try:
            with common._signal_handlers(handler):api.pending.add(signal.SIGTERM);raise body
        except ValueError as got:self.assertIs(got,body)
        self.assertIn(fault,self.causes(body.__cause__));self.assertIn('replay',common.CANCELLATION_UNCERTAIN)
        self.assertEqual(common.SIGNAL_SCOPES,[]);self.assertEqual(api.mask,set())
    def test_teardown_interrupt_retains_cancel_without_guessing_signal_number(self):
        common=self.common();api=self.Signals('mask');common.signal=api
        api.primary=KeyboardInterrupt('inert teardown interrupt');body=ValueError('body')
        try:
            with common.defer_cancellation():api.armed=True;raise body
        except ValueError as got:self.assertIs(got,body)
        self.assertIn(api.primary,self.causes(body.__cause__))
        self.assertEqual(common.CANCELLATION_EVENTS,{'INTERRUPT'})
        self.assertTrue(common.cancellation_requested());self.assertTrue(common.cancellation_uncertain())
        self.assertEqual(common.SIGNAL_SCOPES,[]);self.assertEqual(api.mask,set())
    def test_permanent_block_failure_never_attempts_unprotected_handler_restoration(self):
        common=self.common();api=self.Signals('block',known=True,permanent=True);common.signal=api
        body=ValueError('body');setters=[]
        try:
            with common.defer_cancellation():setters=list(api.setters);api.armed=True;raise body
        except ValueError as got:self.assertIs(got,body)
        self.assertEqual(api.setters,setters);self.assertEqual(api.mask,set(common.SIGNALS))
        self.assertEqual(common.SIGNAL_SCOPES,[]);self.assertEqual(common.PENDING,[])
        self.assertEqual(common.CANCELLATION_UNCERTAIN,{'block','handler','mask'})

# SPDX-License-Identifier: MIT
class DownstreamSignalModels(unittest.TestCase):
    """Selected Source contexts and polls; every kernel/process seam is inert."""
    class Signals:
        SIGINT,SIGTERM,SIG_BLOCK,SIG_SETMASK=signal.SIGINT,signal.SIGTERM,signal.SIG_BLOCK,signal.SIG_SETMASK
        SIGKILL=signal.SIGKILL
        def __init__(self,opaque=True,blocked=()):
            self.handlers={2:0,15:None if opaque else 1};self.initial=dict(self.handlers)
            self.mask=set(blocked);self.pending=set();self.setters=[];self.waits=[]
            self.armed=False;self.site=None;self.permanent=False;self.counts={}
            self.fault=OSError('inert downstream API fault')
        def trip(self,site):
            if self.armed and site==self.site:
                self.counts[site]=self.counts.get(site,0)+1
                if self.permanent or self.counts[site]==1:raise self.fault
        def pthread_sigmask(self,how,numbers):
            self.trip('block' if how==self.SIG_BLOCK else 'mask');old=set(self.mask)
            self.mask=self.mask|set(numbers) if how==self.SIG_BLOCK else set(numbers);return old
        def getsignal(self,number):self.trip('get');return self.handlers[number]
        def signal(self,number,handler):
            self.trip('set');self.setters.append((number,handler))
            if handler is None:raise TypeError('signal handler must be signal.SIG_IGN, signal.SIG_DFL, or a callable object')
            old=self.handlers[number];self.handlers[number]=handler;return old
        def sigpending(self):self.trip('pending');return set(self.pending)
        def sigwait(self,numbers):
            self.trip('wait');assert set(numbers)<=self.mask and self.pending&set(numbers)
            number=next(iter(self.pending&set(numbers)));self.pending.remove(number);self.waits.append(number);return number
        def emit(self,number=15):
            if number in self.mask:self.pending.add(number)
            else:self.handlers[number](number,None)
    @staticmethod
    def modules(root=None):
        root=Path(root or Path(adapter.__file__).resolve().parents[3])
        prefix=root/'scripts/port/repository-native-handoff'
        launch=types.ModuleType('downstream_model_launch');launch.__file__=str(prefix/'launch.py')
        exec(compile((prefix/'launch.py').read_bytes(),launch.__file__,'exec',dont_inherit=True),launch.__dict__)
        transport=types.ModuleType('downstream_model_transport');transport.__file__=str(prefix/'transport.py')
        with patch.dict(sys.modules,launch=launch):
            exec(compile((prefix/'transport.py').read_bytes(),transport.__file__,'exec',dont_inherit=True),transport.__dict__)
        return launch,transport
    @staticmethod
    def causes(error,seen=None):
        seen=set() if seen is None else seen
        if error is None or id(error) in seen:return []
        seen.add(id(error))
        if isinstance(error,BaseExceptionGroup):
            return [leaf for child in error.exceptions for leaf in DownstreamSignalModels.causes(child,seen)]
        return [error]+DownstreamSignalModels.causes(error.__cause__,seen)
    def fresh(self,opaque=True,blocked=()):
        launch,transport=self.modules();api=self.Signals(opaque,blocked)
        launch.signal=transport.signal=api;return launch,transport,api
    def restored(self,launch,api,mask=()):
        self.assertEqual(api.handlers,api.initial);self.assertEqual(api.mask,set(mask))
        self.assertEqual(launch.SIGNAL_SCOPES,[])
        self.assertFalse(any(handler is None for number,handler in api.setters))
    def test_both_scopes_known_opaque_and_body_identity(self):
        for opaque in (False,True):
            for which in ('launch','transport'):
                for failing in (False,True):
                    launch,transport,api=self.fresh(opaque);state=launch.Cancellation();first=ValueError('body')
                    factory=launch.cancellation_handlers if which=='launch' else transport.handlers
                    try:
                        with factory(state):
                            if failing:raise first
                    except ValueError as got:self.assertIs(got,first);self.assertTrue(failing)
                    else:self.assertFalse(failing)
                    self.restored(launch,api);self.assertFalse(launch.cancellation_uncertain())
    def test_both_clean_cancel_and_body_plus_pending_keep_cause(self):
        for which in ('launch','transport'):
            for failing in (False,True):
                launch,transport,api=self.fresh();state=launch.Cancellation();first=ValueError('body')
                prior=RuntimeError('prior');first.__cause__=prior
                factory=launch.cancellation_handlers if which=='launch' else transport.handlers
                try:
                    with factory(state):
                        api.emit()
                        if failing:raise first
                except BaseException as got:
                    if failing:
                        self.assertIs(got,first);self.assertIn(prior,self.causes(got.__cause__))
                        self.assertTrue(any(isinstance(leaf,launch.Cancelled) for leaf in self.causes(got.__cause__)))
                    else:self.assertIsInstance(got,launch.Cancelled)
                else:self.fail('cancellation lost')
                self.restored(launch,api);self.assertTrue(state.pending);self.assertTrue(launch.cancellation_requested())
                self.assertFalse(launch.cancellation_uncertain())
    def test_checkpoints_preserve_prompt_and_known_asynchronous_behavior(self):
        for which in ('launch','transport'):
            launch,transport,api=self.fresh();state=launch.Cancellation();steps=[]
            factory=launch.cancellation_handlers if which=='launch' else transport.handlers
            alive=launch.alive if which=='launch' else transport.alive
            with self.assertRaises(launch.Cancelled):
                with factory(state):api.emit();alive(time.monotonic()+10);steps.append('too-late')
            self.assertEqual(steps,[]);self.restored(launch,api)
        launch,transport,api=self.fresh(False);state=transport.Events();steps=[]
        with self.assertRaises(transport.Cancelled):
            with transport.handlers(state):api.emit(2);steps.append('too-late')
        self.assertEqual(steps,[]);self.restored(launch,api)
    def test_nested_opaque_transport_propagates_and_child_mask_is_outer_entry(self):
        launch,transport,api=self.fresh(blocked={2});outer=launch.Cancellation();inner=transport.Events()
        first=None
        try:
            with launch.cancellation_handlers(outer):
                with transport.handlers(inner) as child_mask:
                    self.assertEqual(child_mask,{2});self.assertEqual(api.mask,{2,15})
                    api.emit();transport.alive(time.monotonic()+10)
        except launch.Cancelled as got:first=got
        self.assertIsNotNone(first);self.assertTrue(outer.pending);self.assertTrue(inner.cancelled)
        self.restored(launch,api,{2});self.assertFalse(launch.cancellation_uncertain())
    def test_nested_defer_finishes_and_keeps_first_body(self):
        for failing in (False,True):
            launch,transport,api=self.fresh();state=launch.Cancellation();steps=[];first=ValueError('body')
            try:
                with launch.cancellation_handlers(state):
                    with state.defer():
                        with state.defer():api.emit();launch.alive(time.monotonic()+10);steps.append('inner')
                        steps.append('outer')
                        if failing:raise first
            except BaseException as got:
                if failing:self.assertIs(got,first)
                else:self.assertIsInstance(got,launch.Cancelled)
            else:self.fail('deferred cancel lost')
            self.assertEqual(steps,['inner','outer']);self.assertEqual(state.depth,0);self.restored(launch,api)
    def test_originally_blocked_pending_is_preserved_across_both_scopes(self):
        launch,transport,api=self.fresh(blocked={15});api.pending.add(15)
        outer=launch.Cancellation();inner=transport.Events()
        with launch.cancellation_handlers(outer):
            with transport.handlers(inner) as child_mask:
                self.assertEqual(child_mask,{15});transport.alive(time.monotonic()+10)
                with inner.defer():launch.alive(time.monotonic()+10)
        self.restored(launch,api,{15});self.assertEqual(api.pending,{15});self.assertEqual(api.waits,[])
        self.assertFalse(outer.pending);self.assertFalse(inner.pending);self.assertFalse(launch.cancellation_requested())
    def test_all_six_teardown_sites_preserve_body_and_secondary_causes(self):
        for which in ('launch','transport'):
            for site in ('block','mask','get','set','pending','wait'):
                launch,transport,api=self.fresh(site not in ('get','set'));state=launch.Cancellation()
                factory=launch.cancellation_handlers if which=='launch' else transport.handlers
                first=ValueError('body');prior=RuntimeError('prior');first.__cause__=prior
                try:
                    with factory(state):
                        if site=='wait':api.pending.add(15)
                        api.site=site;api.armed=True;raise first
                except ValueError as got:
                    self.assertIs(got,first);self.assertIn(prior,self.causes(got.__cause__))
                    self.assertIn(api.fault,self.causes(got.__cause__))
                else:self.fail('first body lost')
                self.assertTrue(launch.cancellation_uncertain());self.assertEqual(launch.SIGNAL_SCOPES,[])
                self.assertEqual(state.depth,0);self.assertFalse(any(handler is None for number,handler in api.setters))
                self.assertEqual(state.pending,site=='wait')
    def test_permanent_wait_retains_pending_and_protective_block(self):
        launch,transport,api=self.fresh();state=transport.Events();first=ValueError('body')
        try:
            with transport.handlers(state):api.pending.add(15);api.site='wait';api.permanent=True;api.armed=True;raise first
        except ValueError as got:self.assertIs(got,first)
        self.assertIn(api.fault,self.causes(first.__cause__));self.assertEqual(api.counts['wait'],2)
        self.assertEqual(api.pending,{15});self.assertIn(15,api.mask);self.assertTrue(state.cancelled)
        self.assertTrue(launch.cancellation_uncertain());self.assertEqual(launch.SIGNAL_SCOPES,[])
    def test_registry_disposal_and_retained_unknown_interrupt(self):
        for mode in ('row','rebind','interrupt'):
            launch,transport,api=self.fresh();state=launch.Cancellation();first=ValueError('body');registry=launch.SIGNAL_SCOPES
            try:
                with launch.cancellation_handlers(state):
                    if mode=='row':registry.append(('foreign',))
                    elif mode=='rebind':launch.SIGNAL_SCOPES=[]
                    else:api.site='block';api.fault=KeyboardInterrupt('inert unknown number');api.armed=True
                    raise first
            except ValueError as got:self.assertIs(got,first)
            self.assertIs(launch.SIGNAL_SCOPES,registry);self.assertEqual(registry,[])
            self.assertTrue(launch.cancellation_uncertain());self.assertEqual(state.pending,mode=='interrupt')
            if mode=='interrupt':self.assertEqual(launch.CANCELLATION_EVENTS,{'INTERRUPT'})
    def test_permanent_block_and_replay_faults_keep_body_and_closed_uncertainty(self):
        launch,transport,api=self.fresh(False);state=transport.Events();first=ValueError('body')
        try:
            with transport.handlers(state):api.site='block';api.permanent=True;api.armed=True;raise first
        except ValueError as got:self.assertIs(got,first)
        self.assertEqual(api.counts['block'],2);self.assertEqual(api.mask,{2,15})
        self.assertTrue(launch.cancellation_uncertain());self.assertIn('handler',state.uncertain)
        self.assertEqual(launch.SIGNAL_SCOPES,[]);self.assertIn(api.fault,self.causes(first.__cause__))
        launch,transport,api=self.fresh();state=launch.Cancellation();first=ValueError('body');fault=OSError('inert replay')
        def original(number,frame):raise fault
        api.handlers[2]=api.initial[2]=original
        try:
            with state.defer():api.emit(2);raise first
        except ValueError as got:self.assertIs(got,first)
        self.assertIn(fault,self.causes(first.__cause__));self.assertIn('replay',state.uncertain)
        self.assertTrue(state.pending);self.assertTrue(launch.cancellation_requested());self.assertTrue(launch.cancellation_uncertain())
        self.restored(launch,api)
    def test_captured_global_and_state_set_identities_roll_back_after_rebinding(self):
        for name in ('CANCELLATION_EVENTS','CANCELLATION_UNCERTAIN','numbers','uncertain'):
            launch,transport,api=self.fresh();state=launch.Cancellation();first=ValueError('body')
            owner=launch if name.startswith('CANCELLATION_') else state;registry=getattr(owner,name)
            try:
                with launch.cancellation_handlers(state):setattr(owner,name,set());raise first
            except ValueError as got:self.assertIs(got,first)
            self.assertIs(getattr(owner,name),registry);self.assertTrue(launch.cancellation_uncertain())
            self.assertIn('registry',state.uncertain);self.restored(launch,api)
    def test_retain_fault_keeps_primary_and_both_prior_and_secondary(self):
        launch,_,_=self.fresh();first=ValueError('body');prior=RuntimeError('prior');first.__cause__=prior
        secondary=OSError('secondary');self.assertIs(launch.retain_fault(first,secondary),first)
        self.assertEqual(self.causes(first.__cause__),[prior,secondary])
        self.assertIs(launch.retain_fault(first,first),first)
    def test_observer_binds_source_registries_and_closed_fields(self):
        launch,transport,api=self.fresh();sources=adapter.Sources.__new__(adapter.Sources)
        root=Path(adapter.__file__).resolve().parents[3];sources.root=root;sources.original_root=None
        path=adapter.PREFIXES['runtime']+'/launch.py';sources.raw={path:Path(launch.__file__).read_bytes()}
        session=adapter.Session.__new__(adapter.Session);session.sources=sources
        events,uncertainty=launch.CANCELLATION_EVENTS,launch.CANCELLATION_UNCERTAIN
        observe=lambda:session.downstream_signal_disposition({'launch':launch},events,uncertainty)
        self.assertEqual(observe(),(False,False));events.add(15);self.assertEqual(observe(),(True,False))
        uncertainty.add('wait');self.assertEqual(observe(),(True,True))
        with self.assertRaises(adapter.Refused):session.downstream_signal_disposition({'launch':launch},set(events),uncertainty)
        saved=launch.cancellation_requested
        for foreign in (lambda:True,types.FunctionType(saved.__code__,dict(saved.__globals__))):
            launch.cancellation_requested=foreign
            with self.assertRaises(adapter.Refused):observe()
        launch.cancellation_requested=saved
        for bad in (True,99,'private/path'):
            events.add(bad)
            with self.assertRaises(launch.Refused):observe()
            events.remove(bad)
        uncertainty.add('raw errno')
        with self.assertRaises(launch.Refused):observe()
    def test_exact_supervisor_inert_pipe_child_mask_and_failure_reporting(self):
        for failing in (False,True):
            launch,transport,api=self.fresh(blocked={2});first=ValueError('callback first cause');calls=[]
            class Stream:
                closed=False
                def __init__(self,number):self.number=number
                def fileno(self):return self.number
                def close(self):self.closed=True
            process=types.SimpleNamespace(pid=41000,stdin=None,stdout=Stream(31),stderr=Stream(32),
                wait=lambda timeout:0)
            class Selector:
                def __init__(self):self.keys={}
                def __enter__(self):return self
                def __exit__(self,*args):pass
                def register(self,stream,events,data):self.keys[stream]=types.SimpleNamespace(fileobj=stream,fd=stream.fileno(),data=data)
                def unregister(self,stream):self.keys.pop(stream)
                def select(self,timeout):calls.append(('selector_timeout',timeout));return [(key,1) for key in list(self.keys.values())]
            def popen(*args,**options):
                options['preexec_fn']();calls.append(('child_mask',set(api.mask)))
                return process
            delivered=set()
            def read(fd,count):
                if failing and fd==31 and fd not in delivered:delivered.add(fd);return b'x'
                return b''
            def callback(chunk):
                api.pending.add(15)
                # The first block belongs to entering cleanup defer. Fault only
                # its teardown block; this is a modeled API fault, not a syscall.
                original=api.trip;armed_counts=[]
                def fault(site):
                    if site=='block':
                        armed_counts.append(site)
                        if len(armed_counts)==2:raise api.fault
                    return original(site)
                api.trip=fault;raise first
            transport.os=types.SimpleNamespace(set_blocking=lambda *a:None,read=read)
            transport.subprocess=types.SimpleNamespace(Popen=popen,PIPE=-1,DEVNULL=-3)
            transport.selectors=types.SimpleNamespace(DefaultSelector=Selector,EVENT_READ=1,EVENT_WRITE=2)
            transport.exited=lambda p:0
            transport.group_signal=lambda pid,number:calls.append(('owned_model_group',pid,number))
            outer=launch.Cancellation();outer.deferring=True
            with launch.cancellation_handlers(outer):
                try:
                    result,observation=transport.supervise(['inert-child'],env={},deadline=time.monotonic()+10,
                        limit=100,on_stdout=callback if failing else None)
                except transport.Refused as error:
                    self.assertTrue(failing);self.assertIs(error.__cause__,first)
                    observation=error.observation;result=error.result
                    self.assertTrue(any(isinstance(item,launch.Cancelled) for item in self.causes(first.__cause__)))
                    self.assertIn(api.fault,self.causes(first.__cause__))
                else:self.assertFalse(failing);self.assertEqual(result['exit_code'],0)
                self.assertTrue(observation['direct_child_reaped']);self.assertTrue(observation['group_disposal_requested'])
                self.assertEqual(observation['cancelled'],failing)
                self.assertEqual(observation['signal_teardown_uncertain'],failing)
                self.assertEqual(next(row[1] for row in calls if row[0]=='child_mask'),{2})
                self.assertTrue(all(0<=row[1]<=.05 for row in calls if row[0]=='selector_timeout'))
                self.assertTrue(process.stdout.closed and process.stderr.closed)
                self.assertEqual(outer.pending,failing)
            self.assertEqual(outer.pending,failing);self.restored(launch,api,{2})

# SPDX-License-Identifier: MIT
class DownstreamCancellationReportingModels(OpaqueCancellationReportingModels):
    """Use the actual downstream observer in the exact inert Session.execute."""
    def test_downstream_body_cancel_and_uncertainty_are_independent_execute_fields(self):
        from contextlib import ExitStack
        for pending,uncertain,fault in ((False,False,None),(True,False,None),(False,True,None),
                (True,True,None),(True,False,'registry'),(False,False,'function'),(False,False,'enum')):
            with self.subTest(cancel=pending,uncertain=uncertain,observer=fault),tempfile.TemporaryDirectory(prefix='downstream-reporting-') as temporary:
                launch,transport=DownstreamSignalModels.modules();api=DownstreamSignalModels.Signals()
                launch.signal=transport.signal=api;state=launch.Cancellation()
                common=self.common();output=Path(temporary)/'handoff';published=[];seen=[]
                runtime_contract={'cli_sha256':'d'*64,'endpoint_identity':[1]*6,'env':{}};argv=['integration']
                first=adapter.Refused('callback-refused')
                def services(*args,**kwargs):
                    try:
                        with launch.cancellation_handlers(state):
                            # A typed call to the exact Source handler models an
                            # observed event, independently of the primary failure.
                            if pending:
                                state.deferring=True;state.handler(signal.SIGTERM,None);state.deferring=False
                            if uncertain:api.site='block';api.armed=True
                            raise first
                    finally:
                        if fault=='registry':launch.CANCELLATION_EVENTS=set()
                        elif fault=='function':launch.cancellation_requested=lambda:True
                        elif fault=='enum':launch.CANCELLATION_EVENTS.add(99)
                collector={'common':common};runtime={'launch':launch}
                entry=types.SimpleNamespace(authenticated=lambda *a,**k:(runtime,{}),
                    dependency_entry=lambda *a,**k:({}, {}) if k.get('phase') else (collector,{}),services=services)
                sources=adapter.Sources.__new__(adapter.Sources)
                sources.root=Path(adapter.__file__).resolve().parents[3];sources.original_root=None
                sources.raw={adapter.PREFIXES['collector']+'/common.py':Path(common.__file__).read_bytes(),
                    adapter.PREFIXES['runtime']+'/launch.py':Path(launch.__file__).read_bytes(),'model-map':b'{}'}
                sources.grant={'source_commit':'a'*40,'run_id':'1','run_attempt':'1',
                    'actor_contract_sha256':adapter.digest(adapter.encoded(runtime_contract)),
                    'initial_invocation_sha256':adapter.digest(adapter.encoded({'argv':argv,'output':str(output)})),
                    'maps':{role:{'path':'model-map','sha256':'e'*64} for role in ('runtime','collector','phase')},
                    'source_files':{adapter.PREFIXES[role]+'/entry.py':{'sha256':'f'*64} for role in ('collector','phase')}}
                sources.grant_pin='0'*64;sources.module=lambda *a:entry;sources.source_graph=lambda *a,**k:None
                session=adapter.Session(sources,output,job_deadline=time.monotonic()+30,composition='installer-preflight-maintained-v1')
                original_failed=adapter.Session.startup_failed
                def failed(self,error):seen.append(error);return original_failed(self,error)
                def remove(path,*args):
                    if path is not None and Path(path).exists():shutil.rmtree(path)
                with ExitStack() as stack:
                    for name,value in [('bindings',lambda *a:None),('remove_private',remove),
                            ('revoke_phase_receipt',lambda *a:None),('publish_status',lambda p,v,**k:published.append(copy.deepcopy(v)))]:
                        stack.enter_context(patch.object(adapter,name,value))
                    stack.enter_context(patch.dict(os.environ,{'GITHUB_SHA':'a'*40,'GITHUB_RUN_ID':'1','GITHUB_RUN_ATTEMPT':'1'}))
                    for name,value in [('view_plan',lambda *a:output/'view'),('prepare_view',lambda *a:None),
                            ('register_native_preflight',lambda *a:None),('emit_startup_refusal',lambda *a:None),('startup_failed',failed)]:
                        stack.enter_context(patch.object(adapter.Session,name,value))
                    result=session.execute(argv,{},runtime_contract)
                self.assertEqual(result['status'],'FAIL');self.assertFalse(result['callback_entered'])
                self.assertIs(seen[0],first);self.assertEqual(result['error_code'],'callback-refused')
                self.assertEqual(session.startup_failure['kind'],'SOURCE_REFUSAL');self.assertEqual(len(published),1)
                self.assertIs(result['cancelled'],pending and fault is None)
                self.assertEqual(result['cleanup'],'FAIL' if uncertain or fault else 'PASS')
                if pending:self.assertTrue(any(isinstance(leaf,launch.Cancelled) for leaf in DownstreamSignalModels.causes(first.__cause__)))
                self.assertEqual(launch.SIGNAL_SCOPES,[]);self.assertEqual((common.PENDING,common.SIGNAL_SCOPES),([],[]))


class CapabilityRepresentationModels(unittest.TestCase):
    """Source inspection predicates on inert data; no container or kernel API."""
    @classmethod
    def setUpClass(cls):
        raw=(ROOT/'scripts/port/repository-native-handoff/launch.py').read_text()
        current="type(host.get('CapAdd')) is list\n             and len(host['CapAdd']) == 6 and _cap_add_matches(host['CapAdd'])"
        previous="isinstance(host.get('CapAdd'), list)\n             and len(host['CapAdd']) == 6 and set(host['CapAdd']) == set(CAPS)"
        current_observe='observe(_cap_add_matches(add, _caps) if add is not None else False, add is not None)'
        previous_observe='observe(set(add) == set(_caps) if add is not None else False, add is not None)'
        assert raw.count(current)==raw.count(current_observe)==1
        selected={'Refused','need','_cap_add_matches','inspect_owned','_label_inspect','_inspect_diagnostic',
                  '_resource_snapshot','_closed_resource_snapshot','_capture_resource_snapshot','_resource_diagnostic'}
        literals={'CAPS','RESOURCE_FIELDS','INSPECT_DIAGNOSTIC_CHECKS'}
        def model(text):
            nodes=[node for node in ast.parse(text).body if
                isinstance(node,(ast.FunctionDef,ast.ClassDef)) and node.name in selected or
                isinstance(node,ast.Assign) and any(isinstance(target,ast.Name) and target.id in literals for target in node.targets)]
            module=types.ModuleType('inert_capability_inspection');module.Path=Path
            exec(compile(ast.Module(body=nodes,type_ignores=[]),'<inert-capability-predicates>','exec',dont_inherit=True),module.__dict__)
            return module
        cls.new=model(raw);cls.old=model(raw.replace(current,previous,1).replace(current_observe,previous_observe,1))

    def record(self,caps=None):
        module=self.new;expected={'cid':'a'*64,'name':'owned-model','image':'sha256:'+'b'*64,'nonce':'c'*32,
            'worker_args':['-B','/runner/repository.py'],'binds':{key:Path('/model'+key) for key in ('/inputs','/runner','/out')}}
        host={'NetworkMode':'none','CgroupnsMode':'private','ReadonlyRootfs':True,'Privileged':False,
            'CapDrop':['ALL'],'CapAdd':list(module.CAPS) if caps is None else caps,
            'PidsLimit':512,'Memory':8*1024**3,'NanoCpus':4*10**9,'SecurityOpt':['no-new-privileges'],
            'Tmpfs':{'/scratch':'rw,nosuid,nodev,exec,size=6g,mode=0700',
                     '/test-home':'rw,nosuid,nodev,exec,size=128m,mode=0700'}}
        row={'Id':expected['cid'],'Name':'/'+expected['name'],'Image':expected['image'],'HostConfig':host,
            'Config':{'User':'0:0','OpenStdin':True,'Tty':False,'Entrypoint':['/usr/bin/python3'],
                'Cmd':expected['worker_args'],'Env':['CACHY_ASAHI_REPOSITORY_CONTAINER=1',
                    'CACHY_ASAHI_DISPOSABLE_REPOSITORY='+expected['nonce'],'CACHY_ASAHI_IMAGE_ID='+expected['image']]},
            'Mounts':[{'Type':'bind','Destination':key,'Source':str(path),'RW':key=='/out'} for key,path in expected['binds'].items()],
            'State':{'Status':'exited','Running':False,'OOMKilled':False,'ExitCode':0,'Error':''}}
        return row,expected

    def refused(self,module,row,expected,terminal=False):
        try:module.inspect_owned([row],expected,terminal=terminal)
        except module.Refused as error:return error  # Preserve traceback custody for diagnostics.
        self.fail('inspection unexpectedly accepted the negative fixture')

    def test_observed_prefixed_set_old_red_new_green_and_all64_spellings(self):
        prefixed=['CAP_'+cap for cap in self.new.CAPS];row,expected=self.record(prefixed)
        caught=self.refused(self.old,row,expected)
        old=self.old._resource_diagnostic(caught)
        self.assertEqual((old['known_mask'],old['failed_mask'],old['cap_add_count'],old['cap_add_plain_mask'],
            old['cap_add_prefixed_mask'],old['cap_add_unknown_count'],old['cap_add_effective_duplicates']),
            (16383,128,6,0,63,0,0))
        self.assertEqual(self.old._inspect_diagnostic(caught),'INSPECT_RESOURCES')
        for mask in range(64):
            caps=[('CAP_' if mask&(1<<number) else '')+cap for number,cap in enumerate(self.new.CAPS)]
            for values in (caps,list(reversed(caps))):
                row,expected=self.record(values)
                self.assertIs(self.new.inspect_owned([row],expected,terminal=True),row)
                state=self.new._resource_snapshot(row['HostConfig'])
                self.assertEqual((state['known_mask'],state['failed_mask'],state['cap_add_plain_mask'],state['cap_add_prefixed_mask']),
                                 (16383,0,63^mask,mask))
                self.assertEqual(len(state),26);self.assertEqual(self.new._closed_resource_snapshot(state),state)

    def test_alias_duplicates_unknown_and_foreign_protocols_refuse(self):
        calls=[]
        class ForeignList(list):
            def __len__(self):calls.append('len');raise AssertionError('foreign length')
        class ForeignString(str):
            def __eq__(self,value):calls.append('eq');raise AssertionError('foreign equality')
            def __hash__(self):calls.append('hash');raise AssertionError('foreign hash')
        caps=list(self.new.CAPS)
        bad=[caps[:-1],caps+['NET_ADMIN'],caps[:-1]+['NET_ADMIN'],caps[:-1]+['ALL'],caps[:-1]+['cap_SYS_CHROOT'],
             caps[:-1]+['CAP_CAP_SYS_CHROOT'],caps[:-1]+['sys_chroot'],caps[:-1]+[caps[0]],
             caps[:-1]+['CAP_'+caps[0]],caps[:-1]+[True],caps[:-1]+['x'*33],caps[:-1]+['x'*100000],
             tuple(caps),ForeignList(caps),caps[:-1]+[ForeignString(caps[-1])],None,{},'CHOWN']
        for value in bad:
            self.assertFalse(self.new._cap_add_matches(value))
            row,expected=self.record();row['HostConfig']['CapAdd']=value
            caught=self.refused(self.new,row,expected)
            self.assertEqual(self.new._inspect_diagnostic(caught),'INSPECT_RESOURCES')
            diagnostic=self.new._resource_diagnostic(caught)
            self.assertIsNotNone(diagnostic);self.assertEqual(len(diagnostic),26)
            self.assertTrue(all(item is None or type(item) in (int,bool) for item in diagnostic.values()))
        self.assertEqual(calls,[])

    def test_other_resource_limits_and_negative_masks_remain_closed(self):
        changes=[('NetworkMode','bridge',0),('CgroupnsMode','host',1),('ReadonlyRootfs',False,2),('Privileged',True,3),
                 ('CapDrop',[],4),('PidsLimit',513,8),('Memory',8*1024**3-1,9),('NanoCpus',4*10**9+1,10),
                 ('SecurityOpt',['no-new-privileges:true'],11),('Devices',['device'],13),
                 ('DeviceRequests',[{}],13),('Binds',['bind'],13),('VolumesFrom',['foreign'],13)]
        for key,value,bit in changes:
            row,expected=self.record(['CAP_'+cap for cap in self.new.CAPS]);row['HostConfig'][key]=value
            caught=self.refused(self.new,row,expected)
            self.assertEqual(self.new._resource_diagnostic(caught)['failed_mask'],1<<bit)
        row,expected=self.record();row['HostConfig']['Tmpfs']['/scratch']='rw,nosuid,nodev,exec,size=7g,mode=0700'
        caught=self.refused(self.new,row,expected)
        self.assertEqual(self.new._resource_diagnostic(caught)['failed_mask'],1<<12)

    def test_identity_config_mount_and_terminal_refusals_preserved(self):
        changes=[('Id','foreign','INSPECT_IDENTITY'),('Name','/foreign','INSPECT_IDENTITY'),
                 ('Image','sha256:'+'f'*64,'INSPECT_IDENTITY'),('Mounts',[],'INSPECT_MOUNTS')]
        for key,value,label in changes:
            row,expected=self.record(['CAP_'+cap for cap in self.new.CAPS]);row[key]=value
            caught=self.refused(self.new,row,expected,terminal=True)
            self.assertEqual(self.new._inspect_diagnostic(caught),label)
        for group,key,value,label in [('Config','User','1000:1000','INSPECT_CONFIG'),
                ('Config','OpenStdin',False,'INSPECT_CONFIG'),('State','ExitCode',1,'INSPECT_TERMINAL'),
                ('State','Running',True,'INSPECT_TERMINAL'),('State','OOMKilled',True,'INSPECT_TERMINAL')]:
            row,expected=self.record(['CAP_'+cap for cap in self.new.CAPS]);row[group][key]=value
            caught=self.refused(self.new,row,expected,terminal=True)
            self.assertEqual(self.new._inspect_diagnostic(caught),label)

class GenuineSignalBootstrapRegression(unittest.TestCase):
    """Actual graph/context, exact old Source counterfactual; no role actors."""
    def test_actual_graph_retains_three_custom_handlers_and_empty_supervisor(self):
        entry='scripts/port/repository-native-handoff/entry.py'
        mapping='scripts/port/repository-native-handoff/source-map.json'
        current=(ROOT/entry).read_bytes()
        self.assertEqual(hashlib.sha256(current).hexdigest(),'3fbe452340ba4465372da189fe535e3817cf57e1c82ce34107e896e1d8e199d5')
        self.assertEqual(current.count(b'import _signal\n'),1)
        previous=current.replace(b'import _signal\n',b'',1)
        self.assertEqual(hashlib.sha256(previous).hexdigest(),'ad092d5d4b9f5266327f042735f7e5d3df481209a7aa31e616c39841e3dfc79b')
        # Root's genuine initial stdlib objects are the explicit precondition.
        # This never authorizes a caller cache by a plausible module label.
        model=r'''
import _signal,json,signal,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import test_repository_handoff as fixture
numbers=(signal.SIGINT,signal.SIGTERM,signal.SIGALRM)
originals={n:signal.getsignal(n) for n in numbers}
python_getter,C_getter=signal.getsignal,_signal.getsignal
seen=[]
def one(*args):seen.append(2)
def two(*args):seen.append(15)
def three(*args):seen.append(14)
callbacks=dict(zip(numbers,(one,two,three)))
def held():return [python_getter(n) is callbacks[n] and C_getter(n) is callbacks[n] for n in numbers]
cls=fixture.InstallerGraphFixtures
try:
 for n,callback in callbacks.items():signal.signal(n,callback)
 before=held();cls.setUpClass();after_graph=held()
 error=None
 try:
  with cls.runtime['supervisor'].handlers(lambda *_:None):pass
 except BaseException as failure:error=type(failure).__name__
 after_supervisor=held()
 cls.doClassCleanups();cleanup_errors=len(cls.tearDown_exceptions);after_cleanup=held()
 print(json.dumps({'before':before,'after_graph':after_graph,'after_supervisor':after_supervisor,
  'after_cleanup':after_cleanup,'supervisor_error':error,'cleanup_errors':cleanup_errors,
  'signals_observed':seen,'actors_executed':False}))
finally:
 cls.doClassCleanups()
 for n,handler in originals.items():signal.signal(n,handler)
'''
        selected=set(json.loads((ROOT/'scripts/ci/development/packet.lock.json').read_bytes())['source_files'])
        selected.update(InstallerGraphFixtures.ADDITIONAL_SOURCES)
        selected.update(('scripts/ci/development/packet.lock.json','scripts/ci/development/test_repository_handoff.py'))
        for corrected,body in ((False,previous),(True,current)):
            with self.subTest(corrected=corrected),tempfile.TemporaryDirectory(prefix='genuine-signal-bootstrap-') as temporary:
                base=Path(temporary);source=base/'source';source.mkdir(mode=0o700)
                for name in sorted(selected):
                    original=ROOT/name;target=source/name;target.parent.mkdir(parents=True,exist_ok=True)
                    target.write_bytes(original.read_bytes());target.chmod(original.stat().st_mode&0o777)
                (source/entry).write_bytes(body)
                rows=json.loads((source/mapping).read_bytes());held_rows=copy.deepcopy(rows)
                rows['entry.py']['sha256']=hashlib.sha256(body).hexdigest()
                self.assertEqual({n:r for n,r in rows.items() if n!='entry.py'},
                                 {n:r for n,r in held_rows.items() if n!='entry.py'})
                (source/mapping).write_bytes(adapter.encoded(rows))
                home=base/'home';scratch=base/'scratch';home.mkdir(mode=0o700);scratch.mkdir(mode=0o700)
                result=subprocess.run([sys.executable,'-I','-B','-c',model,str(source/'scripts/ci/development')],
                    cwd=source,env={'PATH':'/usr/bin:/bin','HOME':str(home),'TMPDIR':str(scratch),
                    'LANG':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1'},capture_output=True,timeout=90)
                self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace')[-2000:])
                self.assertLess(len(result.stdout)+len(result.stderr),1024*1024)
                value=json.loads(result.stdout)
                self.assertEqual(value['before'],[True]*3)
                self.assertEqual(value['after_graph'],[corrected]*3)
                self.assertEqual(value['supervisor_error'],None if corrected else 'TypeError')
                if corrected:self.assertEqual(value['after_supervisor'],[True]*3)
                self.assertEqual(value['after_cleanup'],[True]*3);self.assertEqual(value['cleanup_errors'],0)
                self.assertEqual(value['signals_observed'],[]);self.assertFalse(value['actors_executed'])
                self.assertEqual(list(home.iterdir()),[]);self.assertEqual(list(scratch.iterdir()),[])


if __name__ == '__main__':unittest.main()
