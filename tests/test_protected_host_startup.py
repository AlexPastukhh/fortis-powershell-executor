"""Actual protected startup/ledger/worker composition with disposable files.

Windows SID/ACL, native handle and TLS are controlled platform seams. No
Windows command is run, no installed material is read. The fixture uses
the real existing-only SQLite connections and the real host binding.
"""
from contextlib import closing,contextmanager,redirect_stdout
from io import StringIO
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

from fortis_powershell_executor import owner_shell,protected_release_host as host
from fortis_powershell_executor.existing_ledger import ExistingLedger,LedgerDenied,legacy_history,file_lease
from fortis_powershell_executor.release_handoff import ReleaseHandoffStore,ReleaseDenied,digest,canonical
from test_release_handoff import KEY,OWNER,ACTOR,claims,signed

def uid():return str(uuid.uuid4())

class FileLeaseTests(unittest.TestCase):
    def test_caller_denial_preserved_and_native_lease_released(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'existing.sqlite'
            path.write_bytes(b'fixture')
            original=ReleaseDenied('FIXTURE_CALLER_DENIED')
            with self.assertRaises(ReleaseDenied) as caught:
                with file_lease(path):raise original
            self.assertIs(caught.exception,original)
            # On Windows an outstanding no-delete handle prevents unlink.
            path.unlink()
            self.assertFalse(path.exists())

    def test_acquisition_failure_is_not_caller_denial(self):
        import os
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'absent.sqlite'
            if os.name=='nt':
                with self.assertRaisesRegex(LedgerDenied,'RELEASE_HOST_BUSY_OR_LOCK_UNAVAILABLE') as caught:
                    with file_lease(path):self.fail('missing file opened')
                self.assertIsInstance(caught.exception.__cause__,ReleaseDenied)
            else:
                with self.assertRaises(FileNotFoundError):
                    with file_lease(path):self.fail('missing file opened')
            self.assertFalse(path.exists())

class ProtectedStartupTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name)
        self.root=self.base/'Fortis'/'OwnerShell'/'release-handoff';self.root.mkdir(parents=True)
        self.legacy=self.root.parent/'legacy.sqlite'
        self.release=self.root/'release.sqlite'
        self.oldid=uid()
        original=owner_shell.ShellWorker(self.legacy,runner=lambda _:dict(exitCode=0,stdout='fixture',stderr=''))
        self.oldreceipt=original.run({'requestId':self.oldid,'command':'fixture'})
        self.machine_id=uid()
        self.machine_receipt=original.run({'requestId':self.machine_id,'command':'fixture-machine'},
            machine_claims={'requestId':self.machine_id,'commandSha256':hashlib.sha256(b'fixture-machine').hexdigest(),
                            'actor':'fortis-repo','target':'owner-host','coreFingerprint':'4'*64})
        self.original=ReleaseHandoffStore(self.release,key=KEY,admission=self.allowed,initialize=True)
        self.controller=self.base/'fortis_approvals'/'deploy'/'Manage-Integrations.ps1'
        self.controller.parent.mkdir(parents=True);self.controller.write_text('# inert fixture only')
        self.config=self.root/'config';self.config.write_text('fixture')
        self.probes=self.root/'probes';self.probes.write_text('fixture')
        self.secret=self.root.parent/'secret';self.secret.write_text('fixture-legacy-owner-bearer-32bytes')
        self.root.joinpath('proof-key').write_bytes(KEY)
        self.root.joinpath('bearer').write_text('fixture-release-bearer-32bytes-only')
        self.root.joinpath('host.lock').touch(mode=0o600)
        # Exact material binding with stock DTO shape. This test never
        # substitutes the real paired CHECK test or launches a controller.
        sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
        artifacts={'gateway':'a'*64,'registry':'b'*64}
        checkpoint={'fixture':'checkpoint'}
        items={'gateway':{},'registry':{}}
        compatibility={'artifacts':artifacts,'gateway':{'profileDigest':'c'*64},
                       'registry':{'profileDigest':'d'*64,'items':items,'checkpoint':checkpoint}}
        normal={'phase':'NORMAL'}
        auth={'attemptId':uid(),'targetNonce':uid(),'sourceRecordDigest':'e'*64,
              'normalDigest':digest(normal),'compatibilityDigest':digest(compatibility)}
        intent={'normal':normal,'authorization':auth,'compatibility':compatibility}
        source='f'*32;pair='1'*64;controller=sha(self.controller)
        manifest=dict(schemaVersion=1,sourceRunId=source,sourceRecordDigest=auth['sourceRecordDigest'],
            sourceSha='a'*40,controllerSha256=controller,normalDigest=auth['normalDigest'],targetNonce=auth['targetNonce'],
            artifacts=artifacts,checkpoint=checkpoint,items=items,gatewayProfileDigest='c'*64,registryProfileDigest='d'*64,
            launchPinsDigest=digest({'kind':'ORDINARY_CHECK_LAUNCH_V1','sourceRunId':source,
                'controllerSha256':controller,'intentDigest':digest(intent),'pairDigest':pair}))
        self.job=dict(schemaVersion=1,releaseId=uid(),actionId=uid(),action='CHECK',repository='AlexPastukhh/fortis-approvals',
                      sourceSha=manifest['sourceSha'],manifestDigest=digest(manifest),controllerSha256=controller,expectedPhase='NORMAL')
        binding=dict(sourceRunId=source,sourceRecordDigest=auth['sourceRecordDigest'],targetNonce=auth['targetNonce'],
                     attemptId=auth['attemptId'],intentDigest=digest(intent),pairDigest=pair,manifestDigest=digest(manifest))
        self.material=dict(schemaVersion=1,actions=[dict(job=self.job,manifest=manifest,intent=intent,contextBinding=binding)],
                           current={self.job['releaseId']:self.job['actionId']})
        self.write('materials.json',self.material)
        settings={k:False for k in ('enableDynamicGitHubRepositories','enableOwnerShell','enableActionCoreNetwork','enableObservatoryNetwork')}
        settings.update(config=str(self.config),configSha256=sha(self.config),probes=str(self.probes),
                        probesSha256=sha(self.probes),vaultVolume='fixture',ciControlRepositories='',
                        preserveUncertainRequests='',preserveClaimedJobs='')
        self.profile=dict(schemaVersion=2,controller=str(self.controller),controllerSha256=controller,
            owner=OWNER,actor=ACTOR,settings=settings,shellReceiptDb=str(self.legacy),
            legacyWritersQuiescent=True,legacyQuiescenceEvidenceDigest='2'*64,
            executorRoot=str(Path(host.__file__).resolve().parents[1]),
            ledgerPins={'legacy':ExistingLedger.observe(self.legacy,readonly=True),
                        'release':ExistingLedger.observe(self.release,readonly=False)})
        self.write('profile.json',self.profile)
        pub=self.root.parents[1]/'GatewayReleases';pub.mkdir()
        (pub/'maintenance-publication-v3.json').write_bytes(canonical(dict(
            schema='fortis-successor-maintenance-publication-v2',state='Committed',record=normal)))
        # Only platform-specific seams. All reads and DB checks are real.
        for patcher in (patch.object(owner_shell,'require_owner_windows'),
                        patch.object(host,'host_root',return_value=self.root),
                        patch.object(host,'private',side_effect=lambda p:Path(p).exists() and not Path(p).is_symlink()),
                        patch.object(host,'console_available',return_value=True)):
            patcher.start();self.addCleanup(patcher.stop)

    @contextmanager
    def allowed(self,*_):yield True
    def write(self,name,data):self.root.joinpath(name).write_bytes(canonical(data))
    def open(self,*,enabled=True):
        # Actual socket listener, no network requests. TLS native certificate
        # provisioning is an explicit platform seam for this offline test.
        with patch.object(owner_shell.ssl,'SSLContext') as tls:
            tls.return_value.wrap_socket.side_effect=lambda sock,**kw:sock
            server=owner_shell.start_owner_shell('127.0.0.1',0,'fixture-cert','fixture-key','fixture-ca',
                str(self.secret),str(self.legacy),release_handoff=enabled,start_consumer=False)
            self.addCleanup(server.server_close)
            return server
    def manual(self):
        with redirect_stdout(StringIO()) as out:host.manual_admission()
        return out.getvalue().strip()
    def manual_maintenance(self):
        with redirect_stdout(StringIO()) as out:host.maintenance_admission()
        return out.getvalue().strip()
    def proof(self,stage='accept'):
        return signed(claims(self.job,now=int(time.time())),stage)

    def gate_state(self,h,state):
        history=h.worker._delivery_outcome(self.job['actionId'])['delivery']
        path=self.root/('delivery-'+self.job['actionId']+'-'+history['gate']+'.json')
        row=json.loads(path.read_bytes());row['state']=state
        path.write_bytes(canonical(row))

    def test_phase_reserved_and_lost_decline_ack(self):
        server=self.open();h=server.release_handoff.host;store=h.store
        ctx=self.material['actions'][0]['contextBinding'];check='a'*64
        first=dict(phase='CHECK_SEALED',attemptId=ctx['attemptId'],checkDigest=check,
                   recordDigest=check,backupDigest=None,completion=None)
        calls=[]
        def stock(job,mode,lifetime):
            if mode=='Check':calls.append(mode)
            elif mode=='Evidence':return {'outcome':{'state':'CHECK_SEALED','receiptDigest':check,
                **{k:ctx[k] for k in ('attemptId','intentDigest','pairDigest')}}}
            elif mode=='DeliveryEvidence':return first
            elif mode=='Apply':
                calls.append(mode)
                self.gate_state(h,'DECLINED_BEFORE_EFFECT')
                raise OSError('fixture lost decline ACK')
            else:self.fail(mode)
        c=claims(self.job,now=int(time.time()))
        store.accept(self.job,signed(c,'accept'));store.release(self.job,signed(c,'release'))
        with patch.object(h,'_call',side_effect=stock):
            # Kill before the stock process is even invoked. The exact
            # RESERVED gate, not a missing receipt, establishes no effect.
            with patch.object(h,'advance_delivery',side_effect=OSError('before native launch')):
                h.worker.run_once(self.job['actionId'])
            status=store.status(self.job['actionId'],owner=OWNER,actor=ACTOR)['deliveryOutcome']
            self.assertEqual(status['unused'],'Apply')
            self.assertIsNone(status['pending'])
            h.worker.run_once(self.job['actionId'])
            self.assertEqual(calls,['Check'])
            h.worker.continue_original('current')
            status=store.status(self.job['actionId'],owner=OWNER,actor=ACTOR)['deliveryOutcome']
            self.assertEqual(status['declined'],'Apply')
            self.assertIsNone(status['pending'])
            self.assertEqual(calls,['Check','Apply'])
            h.worker.run_once(self.job['actionId'])
            self.assertEqual(calls,['Check','Apply'])
            with self.assertRaises(ReleaseDenied):self.manual()
        print('ORIGINAL_PHASE_RESERVED_AND_DECLINE_ACK_PASS',flush=True)

    def test_offline_material_settlement_uses_only_original_windows_inventory(self):
        h=self.open().release_handoff.host
        entry=self.material['actions'][0]
        record=self.root.parents[1]/'GatewayReleases'/('ordinary-preparation-'+self.job['releaseId']+'.json')
        record.write_bytes(canonical({'phase':'PREPARED','pins':{'controllerSha256':self.job['controllerSha256']},'prepared':{'checkMaterial':{'executor':entry}}}))
        with patch.object(h,'_call',return_value={'releaseId':self.job['releaseId'],
                 'actionId':self.job['actionId'],'state':'PUBLISHED','deploymentAuthorized':False}) as call:
            h.settle_materials()
            self.assertEqual(call.call_args.args[:2],(self.job,'MaterialSettlement'))
            self.assertEqual(call.call_count,1)
        record.write_bytes(canonical({'phase':'PREPARED','pins':{'controllerSha256':self.job['controllerSha256']},'prepared':{'checkMaterial':{'executor':{}}}}))
        with patch.object(h,'_call') as call:
            with self.assertRaises(ReleaseDenied):h.settle_materials()
            call.assert_not_called()

    def test_released_readiness_waits_without_stock_probe(self):
        h=self.open().release_handoff.host
        c=claims(self.job,now=int(time.time()))
        self.assertEqual(h.store.accept(self.job,signed(c,'accept'))['state'],'HELD')
        self.assertEqual(h.store.release(self.job,signed(c,'release'))['state'],'RELEASED')
        with patch.object(h,'_call',side_effect=AssertionError('unexpected probe')):
            self.assertEqual(h.readiness(self.job['actionId']),{'job':self.job,'releasedWait':True})
        self.assertEqual(h.store.status(self.job['actionId'],owner=OWNER,actor=ACTOR)['state'],'RELEASED')

    def test_preparing_recovery_uses_retained_release_not_argv(self):
        h=self.open().release_handoff.host
        release=uid()
        record=self.root.parents[1]/'GatewayReleases'/('ordinary-preparation-'+release+'.json')
        record.write_bytes(canonical({'schema':'fortis-ordinary-preparation-publication-v1',
              'phase':'PREPARING','pins':{'releaseId':release,'controllerSha256':self.job['controllerSha256']}}))
        with patch.object(host,'powershell',return_value='fixture-powershell'), patch.object(h,'_launch_result',side_effect=ReleaseDenied('FIXTURE_AUTHORITY_DENIED')) as launch_result:
            with self.assertRaises(ReleaseDenied):h.settle_materials()
            argv=launch_result.call_args.args[0]
            self.assertEqual(argv[-4:],['-Action','ResumeOrdinaryPreparation','-OrdinaryReleaseId',release])
            self.assertNotIn('-ConfirmWorkerQuiescent',argv)
        other=uid()
        (record.parent/('ordinary-preparation-'+other+'.json')).write_bytes(canonical({
            'schema':'fortis-ordinary-preparation-publication-v1','phase':'PREPARING','pins':{'releaseId':other,'controllerSha256':self.job['controllerSha256']}}))
        with patch.object(h,'_resume_preparation') as resume:
            with self.assertRaises(ReleaseDenied):h.settle_materials()
            resume.assert_not_called()

    def test_returned_delivery_retains_hold_and_never_looks_installed(self):
        h=self.open().release_handoff.host;store=h.store
        ctx=self.material['actions'][0]['contextBinding'];check='a'*64
        first=dict(phase='CHECK_SEALED',attemptId=ctx['attemptId'],checkDigest=check,
                   recordDigest=check,backupDigest=None,completion=None)
        attempt={'attemptId':ctx['attemptId'],'sourceGeneration':'2'*64}
        previous={'phase':'APPLY_STOP','attempt':attempt}
        held={'phase':'RECOVERY_HOLD','attempt':attempt,'generation':attempt['sourceGeneration'],
              'previousDigest':digest(previous)}
        holds={'snapshotRevision':5,'eventDigest':'3'*64,'holds':[
            {'stateFreeze':True,'pairId':ctx['attemptId'],'pairDigest':ctx['pairDigest']} for _ in range(2)]}
        publication=dict(schema='fortis-successor-maintenance-publication-v2',state='Committed',
            sourceRecordHash=ctx['sourceRecordDigest'],record=held,digest=digest(held),
            registryDigest=digest(holds),previousRegistryDigest=digest(holds),previous=previous)
        returned=dict(phase='RETURNED_RECOVERY_HOLD',attemptId=ctx['attemptId'],checkDigest=check,
            recordDigest='4'*64,publication=publication,holdSnapshot=holds,
            checkpoint={'snapshotRevision':5,'eventDigest':'3'*64})
        observed=[first]
        def stock(job,mode,lifetime):
            if mode=='Check':return None
            if mode=='Evidence':return {'outcome':{'state':'CHECK_SEALED','receiptDigest':check,
                **{k:ctx[k] for k in ('attemptId','intentDigest','pairDigest')}}}
            if mode=='DeliveryEvidence':return observed[0]
            if mode=='Apply':
                self.gate_state(h,'EFFECT_ADMITTED')
                raise OSError('fixture lost Apply')
            self.fail(mode)
        c=claims(self.job,now=int(time.time()))
        store.accept(self.job,signed(c,'accept'));store.release(self.job,signed(c,'release'))
        with patch.object(h,'_call',side_effect=stock):
            h.worker.run_once(self.job['actionId'])
            observed[0]=returned
            h.worker.run_once(self.job['actionId'])
            result=store.status(self.job['actionId'],owner=OWNER,actor=ACTOR)['deliveryOutcome']
            self.assertEqual(result['phase'],'RETURNED_RECOVERY_HOLD')
            self.assertFalse(result['installed'])
            self.assertIsNone(result['pending'])
            with store.db(readonly=True) as db:self.assertTrue(store.delivery_unresolved(db))
            with self.assertRaises(ReleaseDenied):self.manual()
            h.worker.run_once(self.job['actionId'])
        print('ORIGINAL_RETURNED_HOLD_RETAINED_PASS',flush=True)

    def test_original_delivery_survives_lost_ack_and_restart(self):
        # Actual protected ledger and worker, synthetic stock effect seam.
        # Only the original positive successor may settle a pending phase.
        server=self.open();h=server.release_handoff.host
        ctx=self.material['actions'][0]['contextBinding']
        check='a'*64;record='b'*64;backup='c'*64
        attempt={'attemptId':ctx['attemptId']}
        evidence={'controllers':{role:{'applyRecordDigest':record,'backupRecordDigest':backup}
                                 for role in ('gateway','registry')}}
        pending={'phase':'COMPLETION_PENDING','attempt':attempt,'proofDigest':digest(evidence)}
        receipts={'attemptId':ctx['attemptId'],'pairDigest':ctx['pairDigest'],'holdSnapshot':{'holds':[]}}
        normal={'phase':'NORMAL','attempt':attempt,'previousDigest':digest(pending),'proofDigest':digest(receipts)}
        completion={'pending':pending,'evidence':evidence,'readback':receipts,'normal':normal}
        phases=('CHECK_SEALED','STAGED_TARGET_FROZEN','BACKUP_FROZEN','NORMAL')
        observations=[dict(phase=phase,attemptId=ctx['attemptId'],checkDigest=check,
                           recordDigest=check if i==0 else record,backupDigest=backup if i>=2 else None,
                           completion=completion if i==3 else None) for i,phase in enumerate(phases)]
        actual=[-1];calls=[]
        def stock(job,mode,lifetime):
            self.assertEqual(self.job,job)
            if mode=='Check':
                calls.append(mode);actual[0]=0
            elif mode=='Evidence':
                self.assertGreaterEqual(actual[0],0)
                return {'outcome':{'state':'CHECK_SEALED','receiptDigest':check,
                        **{k:ctx[k] for k in ('attemptId','intentDigest','pairDigest')}}}
            elif mode=='DeliveryEvidence':return observations[actual[0]]
            elif mode=='Apply':
                calls.append(mode);self.gate_state(h,'EFFECT_ADMITTED');actual[0]=1;raise OSError('fixture lost ACK')
            elif mode=='Backup':
                calls.append(mode);self.gate_state(h,'EFFECT_ADMITTED');raise OSError('fixture unknown outcome')
            elif mode=='Promote':
                calls.append(mode);self.gate_state(h,'EFFECT_ADMITTED');actual[0]=3;raise OSError('fixture lost ACK')
            else:self.fail(mode)
        c=claims(self.job,now=int(time.time()))
        store=server.release_handoff.store
        store.accept(self.job,signed(c,'accept'));store.release(self.job,signed(c,'release'))
        with patch.object(h,'_call',side_effect=stock):
            h.worker.run_once(self.job['actionId'])
        self.assertEqual(calls,['Check','Apply','Backup'])
        def status(s):return s.status(self.job['actionId'],owner=OWNER,actor=ACTOR)['deliveryOutcome']
        self.assertEqual(status(store)['pending'],'Backup')
        self.assertEqual(status(store)['phase'],'STAGED_TARGET_FROZEN')
        with self.assertRaises(ReleaseDenied):self.manual()
        server.server_close()
        second=self.open();h=second.release_handoff.host;store=second.release_handoff.store
        with patch.object(h,'_call',side_effect=stock):
            h.worker.continue_original(self.job['actionId'])
            self.assertEqual(calls,['Check','Apply','Backup'])
            # External stock recovery is represented by its positive
            # original readback; never a second Backup invocation here.
            actual[0]=2
            h.worker.run_once(self.job['actionId'])
            self.assertEqual(calls,['Check','Apply','Backup'])
            self.assertEqual(status(store)['phase'],'BACKUP_FROZEN')
            h.worker.continue_original(self.job['actionId'])
            self.assertEqual(status(store)['phase'],'NORMAL')
            self.assertIsNone(status(store)['pending'])
            h.worker.continue_original(self.job['actionId'])
        self.assertEqual(calls,['Check','Apply','Backup','Promote'])
        self.assertEqual(status(store)['completionDigest'],digest(receipts))
        print('ORIGINAL_DELIVERY_RESTART_NORMAL_PASS',flush=True)

    def test_seal_atomic_and_decline_never_automatically_replayed(self):
        server=self.open();h=server.release_handoff.host;store=server.release_handoff.store
        ctx=self.material['actions'][0]['contextBinding'];check='a'*64
        calls=[]
        first=dict(phase='CHECK_SEALED',attemptId=ctx['attemptId'],checkDigest=check,
                   recordDigest=check,backupDigest=None,completion=None)
        def stock(job,mode,lifetime):
            if mode=='Check':calls.append(mode)
            elif mode=='Evidence':return {'outcome':{'state':'CHECK_SEALED','receiptDigest':check,
                **{k:ctx[k] for k in ('attemptId','intentDigest','pairDigest')}}}
            elif mode=='DeliveryEvidence':return first
            elif mode=='Apply':
                calls.append(mode)
                self.gate_state(h,'DECLINED_BEFORE_EFFECT')
                return {'state':'DECLINED_BEFORE_EFFECT','action':'Apply','predecessor':first}
            else:self.fail(mode)
        c=claims(self.job,now=int(time.time()))
        store.accept(self.job,signed(c,'accept'));store.release(self.job,signed(c,'release'))
        with patch.object(h,'_call',side_effect=stock):
            # Lose the process immediately after the atomic seal commit.
            with patch.object(h.worker,'_continue_delivery',side_effect=RuntimeError('fixture crash')):
                try:h.worker.run_once(self.job['actionId'])
                except RuntimeError:pass
            outcome=store.status(self.job['actionId'],owner=OWNER,actor=ACTOR)['deliveryOutcome']
            self.assertEqual(outcome['phase'],'CHECK_SEALED')
            with store.db(readonly=True) as db:self.assertTrue(store.delivery_unresolved(db))
            with self.assertRaises(ReleaseDenied):self.manual()
            h.worker.run_once(self.job['actionId'])
            self.assertEqual(calls,['Check'])
            h.worker.continue_original(self.job['actionId'])
            self.assertEqual(calls,['Check','Apply'])
            outcome=store.status(self.job['actionId'],owner=OWNER,actor=ACTOR)['deliveryOutcome']
            self.assertEqual(outcome['declined'],'Apply')
            self.assertIsNone(outcome['pending'])
            h.worker.run_once(self.job['actionId'])
            self.assertEqual(calls,['Check','Apply'])
            with self.assertRaises(ReleaseDenied):self.manual()

    def test_manual_recovery_requires_original_pending_attempt(self):
        server=self.open();h=server.release_handoff.host;store=server.release_handoff.store
        ctx=self.material['actions'][0]['contextBinding'];check='a'*64
        first=dict(phase='CHECK_SEALED',attemptId=ctx['attemptId'],checkDigest=check,
                   recordDigest=check,backupDigest=None,completion=None)
        def stock(job,mode,lifetime):
            if mode=='Check':return None
            if mode=='Evidence':return {'outcome':{'state':'CHECK_SEALED','receiptDigest':check,
                **{k:ctx[k] for k in ('attemptId','intentDigest','pairDigest')}}}
            if mode=='DeliveryEvidence':return first
            if mode=='Apply':
                self.gate_state(h,'EFFECT_ADMITTED')
                raise OSError('fixture lost ACK')
            self.fail(mode)
        c=claims(self.job,now=int(time.time()))
        store.accept(self.job,signed(c,'accept'));store.release(self.job,signed(c,'release'))
        with patch.object(h,'_call',side_effect=stock):h.worker.run_once(self.job['actionId'])
        base=self.root.parents[1]/'GatewayReleases'
        target='a'*32;path=base/target/'record.json';path.parent.mkdir()
        record=dict(schema='fortis-extension-release-v1',phase='Prepared',ordinaryHandover={},
            source={'hash':ctx['sourceRecordDigest']},
            runtime={'runId':target,'image':'sha256:'+self.material['actions'][0]['manifest']['artifacts']['gateway'],
                     'registryReleaseNonce':ctx['targetNonce']},
            bootstrapOwnerGo={'sourceRecordDigest':ctx['sourceRecordDigest'],'attemptId':ctx['attemptId'],
                              'intentDigest':ctx['intentDigest'],'checkDigest':check})
        path.write_bytes(canonical(record))
        (base/'attempt.json').write_bytes(canonical({'record':str(path)}))
        with redirect_stdout(StringIO()) as out:host.manual_admission('Apply',str(path))
        self.assertEqual(out.getvalue().strip(),'FORTIS_RELEASE_MANUAL_ADMISSION_PASS')
        with self.assertRaises(ReleaseDenied):host.manual_admission('Backup')
        with self.assertRaises(ReleaseDenied):host.manual_admission('Apply',str(path.parent/'other.json'))
        record['bootstrapOwnerGo']['intentDigest']='9'*64
        path.write_bytes(canonical(record))
        with self.assertRaises(ReleaseDenied):host.manual_admission('Apply',str(path))

    def test_controller_cutover_rejects_unfinished_and_preserves_terminal_readback(self):
        # Pin the actual disposable stock history before dispatch.
        entry=self.material['actions'][0];ctx=entry['contextBinding']
        base=self.root.parents[1]/'GatewayReleases'
        source=base/ctx['sourceRunId']/'record.json';source.parent.mkdir()
        source.write_bytes(canonical({'runtime':{'runId':ctx['sourceRunId']}}))
        source_digest=hashlib.sha256(source.read_bytes()).hexdigest()
        entry['intent']['authorization']['sourceRecordDigest']=source_digest
        entry['manifest']['sourceRecordDigest']=source_digest
        ctx['sourceRecordDigest']=source_digest
        ctx['intentDigest']=digest(entry['intent'])
        entry['manifest']['launchPinsDigest']=digest({'kind':'ORDINARY_CHECK_LAUNCH_V1',
            'sourceRunId':ctx['sourceRunId'],'controllerSha256':self.job['controllerSha256'],
            'intentDigest':ctx['intentDigest'],'pairDigest':ctx['pairDigest']})
        self.job['manifestDigest']=ctx['manifestDigest']=digest(entry['manifest'])
        self.write('materials.json',self.material)
        auth={'job':self.job,'manifest':entry['manifest']}
        context={'intent':entry['intent'],'intentDigest':ctx['intentDigest'],'pairDigest':ctx['pairDigest'],
                 'checkAuthorization':auth,'begin':{'fixture':'original'},'payload':{'fixture':'sealed'}}
        (base/('maintenance-'+ctx['sourceRunId']+'.json')).write_bytes(canonical(context))
        check_path=base/('image-check-'+ctx['attemptId'].replace('-',''))/'record.json'
        check_path.parent.mkdir()
        check_path.write_bytes(canonical({'schema':'fortis-extension-image-check-v1','phase':'Ready',
            'binding':{'ordinaryIntentDigest':ctx['intentDigest']},
            'maintenanceSeal':{'handoffHistory':{'authorization':auth}}}))
        check=hashlib.sha256(check_path.read_bytes()).hexdigest()
        server=self.open();h=server.release_handoff.host;store=h.store
        c=claims(self.job,now=int(time.time()))
        store.accept(self.job,signed(c,'accept'))
        old_controller=self.controller.read_bytes();old_profile=dict(self.profile)
        self.controller.write_text('# different inert fixture')
        self.profile['controllerSha256']=hashlib.sha256(self.controller.read_bytes()).hexdigest()
        self.write('profile.json',self.profile)
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_CONTROLLER_ORIGINAL_PIN_REQUIRED'):self.open()
        self.controller.write_bytes(old_controller);self.profile=old_profile
        self.write('profile.json',self.profile)
        store.release(self.job,signed(c,'release'))
        record='b'*64;backup='c'*64;attempt={'attemptId':ctx['attemptId']}
        evidence={'controllers':{r:{'applyRecordDigest':record,'backupRecordDigest':backup}
                                 for r in ('gateway','registry')}}
        pending={'phase':'COMPLETION_PENDING','attempt':attempt,'proofDigest':digest(evidence)}
        receipts={'attemptId':ctx['attemptId'],'pairDigest':ctx['pairDigest'],'holdSnapshot':{'holds':[]}}
        normal={'phase':'NORMAL','attempt':attempt,'previousDigest':digest(pending),'proofDigest':digest(receipts)}
        completion={'pending':pending,'evidence':evidence,'readback':receipts,'normal':normal}
        phases=('CHECK_SEALED','STAGED_TARGET_FROZEN','BACKUP_FROZEN','NORMAL')
        observations=[dict(phase=phase,attemptId=ctx['attemptId'],checkDigest=check,
                           recordDigest=check if i==0 else record,backupDigest=backup if i>=2 else None,
                           completion=completion if i==3 else None) for i,phase in enumerate(phases)]
        actual=[0]
        def stock(job,mode,lifetime):
            if mode=='Check':return None
            if mode=='Evidence':return {'outcome':{'state':'CHECK_SEALED','receiptDigest':check,
                **{k:ctx[k] for k in ('attemptId','intentDigest','pairDigest')}}}
            if mode=='DeliveryEvidence':return observations[actual[0]]
            self.assertEqual(mode,('Apply','Backup','Promote')[actual[0]])
            self.gate_state(h,'EFFECT_ADMITTED');actual[0]+=1
        with patch.object(h,'_call',side_effect=stock):h.worker.run_once(self.job['actionId'])
        self.assertEqual(actual[0],3)
        terminal=store.status(self.job['actionId'],owner=OWNER,actor=ACTOR)
        self.assertEqual(terminal['deliveryOutcome']['phase'],'NORMAL')
        server.server_close()
        self.controller.write_text('# upgraded inert fixture')
        self.profile['controllerSha256']=hashlib.sha256(self.controller.read_bytes()).hexdigest()
        self.write('profile.json',self.profile)
        h=self.open().release_handoff.host
        self.assertEqual(h.store.status(self.job['actionId'],owner=OWNER,actor=ACTOR),terminal)
        with patch.object(h,'_call',side_effect=AssertionError('historical controller launch')):
            proof=h.evidence(self.job['actionId'])
        self.assertEqual(proof['context'],context)
        self.assertEqual(proof['job'],self.job)
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_CONTROLLER_ORIGINAL_PIN_REQUIRED'):
            h._call(self.job,'Check',None)
        # New exact material can use the current executable pin.
        fresh=json.loads(canonical(entry));fresh['job'].update(releaseId=uid(),actionId=uid(),
            controllerSha256=self.profile['controllerSha256'])
        fresh['manifest']['controllerSha256']=fresh['job']['controllerSha256']
        fresh['manifest']['launchPinsDigest']=digest({'kind':'ORDINARY_CHECK_LAUNCH_V1',
            'sourceRunId':ctx['sourceRunId'],'controllerSha256':fresh['job']['controllerSha256'],
            'intentDigest':ctx['intentDigest'],'pairDigest':ctx['pairDigest']})
        fresh['job']['manifestDigest']=fresh['contextBinding']['manifestDigest']=digest(fresh['manifest'])
        self.material['actions'].append(fresh);self.material['current'][fresh['job']['releaseId']]=fresh['job']['actionId']
        self.write('materials.json',self.material)
        c=claims(fresh['job'],now=int(time.time()))
        self.assertEqual(h.store.accept(fresh['job'],signed(c,'accept'))['state'],'HELD')
        check_path.write_bytes(b'changed')
        with self.assertRaises(ReleaseDenied):h.evidence(self.job['actionId'])

    def test_preparation_wait_and_unknown_are_distinct(self):
        h=self.open().release_handoff.host
        release=uid()
        path=self.root.parents[1]/'GatewayReleases'/('ordinary-preparation-'+release+'.json')
        path.write_bytes(canonical({'schema':'fortis-ordinary-preparation-publication-v1',
              'phase':'PREPARING','pins':{'releaseId':release,'controllerSha256':self.job['controllerSha256']}}))
        with patch.object(h,'normal',return_value=False),patch.object(h,'_resume_preparation') as resume:
            self.assertIs(h.settle_materials(),False)
            resume.assert_not_called()
        self.assertEqual(h.preparation_status(release)['reason'],'PREPARATION_WAIT_MAINTENANCE')
        with patch.object(h,'_resume_preparation',side_effect=OSError('unknown launch ACK')):
            with self.assertRaises(OSError):h.settle_materials()
        self.assertEqual(h.preparation_status(release)['reason'],'PREPARATION_ORIGINAL_READBACK_REQUIRED')
        self.assertEqual(h.preparation_status(uid())['state'],'NOT_STARTED')

    def test_never_dispatched_retirement_does_not_cover_held_released_or_history(self):
        h=self.open().release_handoff.host;store=h.store
        with h.boundary.hold():
            actions,current=h.inventory()
            with store.db(readonly=True) as db:
                proofs=h._unused_preparation_proofs(db,actions,current)
            self.assertEqual(len(proofs),1)
            marker={'proof':proofs[0],'reason':'CORE_HISTORY_CHANGED','witnessDigest':'2'*64}
            self.assertEqual(host.retirement_checked(marker,self.job,h.key,h.release_pin),marker)
            bad={**marker,'proof':{**marker['proof'],'mac':'0'*64}}
            with self.assertRaises(ReleaseDenied):host.retirement_checked(bad,self.job,h.key,h.release_pin)
            retired={**self.material,'actions':[{**self.material['actions'][0],'retired':marker}],'current':{}}
            self.write('materials.json',retired)
            self.assertEqual(h.inventory()[1],{})
            with self.assertRaises(ReleaseDenied):store.accept(self.job,self.proof())
            self.write('materials.json',self.material)
        c=claims(self.job,now=int(time.time()))
        store.accept(self.job,signed(c,'accept'))
        with h.boundary.hold(),store.db(readonly=True) as db:
            self.assertEqual(h._unused_preparation_proofs(db,actions,current),[])
        store.release(self.job,signed(c,'release'))
        with h.boundary.hold(),store.db(readonly=True) as db:
            self.assertEqual(h._unused_preparation_proofs(db,actions,current),[])
        self.write('materials.json',retired)
        with self.assertRaises(ReleaseDenied):h.inventory()
        self.write('materials.json',self.material)
        self.assertEqual(store.status(self.job['actionId'],owner=OWNER,actor=ACTOR)['state'],'RELEASED')

    def _fence_original_before_dispatch(self, released):
        server=self.open();h=server.release_handoff.host;store=h.store
        c=claims(self.job,now=int(time.time()))
        store.accept(self.job,signed(c,'accept'))
        if released:store.release(self.job,signed(c,'release'))
        original='RELEASED' if released else 'HELD'
        with self.assertRaises(ReleaseDenied):
            store.request_recovery(self.job,signed(dict(c,approvalId=uid()),'recover'))
        self.assertEqual(store.status(self.job['actionId'],owner=OWNER,actor=ACTOR)['state'],original)
        result=store.request_recovery(self.job,signed(c,'recover'))
        self.assertEqual(result['state'],'RECOVERY_REQUIRED')
        self.assertEqual(store.release(self.job,signed(c,'release'))['state'],'RECOVERY_REQUIRED')
        with store.db(readonly=True) as db:
            self.assertTrue(store.ledger_complete(db))
            self.assertIsNone(db.execute('SELECT 1 FROM release_check_execution WHERE action_id=?',
                                        (self.job['actionId'],)).fetchone())
        server.server_close()
        h=self.open().release_handoff.host
        self.assertEqual(h.store.status(self.job['actionId'],owner=OWNER,actor=ACTOR)['state'],
                         'RECOVERY_REQUIRED')

    def test_original_held_recovery_fences_late_release(self):
        self._fence_original_before_dispatch(False)

    def test_original_released_recovery_fences_late_dispatch(self):
        self._fence_original_before_dispatch(True)

    def test_cancelled_resource_cutover_only_exact_terminal(self):
        old=self.profile['controllerSha256']
        self.write('materials.json',dict(schemaVersion=1,actions=[],current={}))
        base=self.root.parents[1]/'GatewayReleases'
        release=uid()
        path=base/('ordinary-resources-'+release+'.json')
        candidate=dict(releaseId=release,sourceSha='a'*40,sourceRevision=3,normalDigest='b'*64)
        record=dict(schema='fortis-ordinary-resource-preparation-v1',phase='CANCELLED',candidate=candidate,
            supersededBy=dict(candidate,releaseId=uid(),sourceSha='c'*40,sourceRevision=4),
            sourceRecordDigest='d'*64,controllerSha256=old,targetNonce=uid(),
            steps=[dict(role='gateway-image',state='CONFIRMED',receipt={'image':'sha256:'+'1'*64}),
                   dict(role='registry-image',state='RESERVED',receipt=None)])
        path.write_bytes(canonical(record))
        self.controller.write_text('# upgraded controller fixture')
        self.profile['controllerSha256']=hashlib.sha256(self.controller.read_bytes()).hexdigest()
        self.write('profile.json',self.profile)
        server=self.open()
        self.assertIsNone(server.release_handoff.host._resource_candidate())
        server.server_close()
        for bad in (dict(record,phase='RESOURCING'),
                    dict(record,supersededBy=dict(candidate)),
                    dict(record,steps=[dict(role='gateway-image',state='DISPATCHED',receipt=None)]),
                    dict(record,steps=[dict(role='registry-image',state='RESERVED',receipt=None)])):
            path.write_bytes(canonical(bad))
            with self.assertRaises((ReleaseDenied,ValueError)):self.open()
        path.write_bytes(canonical(record))
        self.assertIsNone(self.open().release_handoff.host._resource_candidate())
        print('CANCELLED_RESOURCE_TERMINAL_CUTOVER_PASS',release,flush=True)

    def test_source_wait_before_resource_record(self):
        self.profile['preparationMode']='automatic';self.write('profile.json',self.profile)
        h=self.open().release_handoff.host
        release=uid()
        wait={'requiredSha':'a'*40,'observedSha':'b'*40,'condition':'STALE'}
        result={'state':'WAIT_SOURCE','releaseId':release,'sourceWait':wait,'deploymentAuthorized':False}
        with patch.object(host,'powershell',return_value='fixture-powershell'),patch.object(h,'_launch_result',return_value=result):
            h.prepare_registered()
        self.assertEqual(h.preparation_status(release),{'releaseId':release,'state':'NOT_STARTED',
            'reason':'PREPARATION_WAIT_EXACT_SOURCE','sourceWait':wait})
        self.assertNotIn('sourceWait',h.preparation_status(uid()))
        with patch.object(host,'powershell',return_value='fixture-powershell'),patch.object(h,'_launch_result',return_value={**result,'sourceWait':{**wait,'requiredSha':'bad'}}):
            with self.assertRaises(ReleaseDenied):h.prepare_registered()
        self.assertEqual(h.preparation_status(release)['reason'],'CHECK_MATERIAL_NOT_PRODUCED')

    def _poll_wait_source(self,results):
        # Actual periodic consumer and protected host/ledger. The native
        # controller process is the fixture seam; no machine Pull authority
        # or new CHECK is obtained from a source observation.
        self.profile['preparationMode']='automatic'
        self.write('profile.json',self.profile)
        self.write('materials.json',dict(schemaVersion=1,actions=[],current={}))
        h=self.open().release_handoff.host
        release=self.job['releaseId'];action=self.job['actionId']
        seen=[];ticks=[0];statuses=[]
        def launch(argv,lifetime,env,interactive):
            self.assertEqual(argv[-2:],['-Action','PrepareRegisteredOrdinary'])
            self.assertFalse(interactive)
            self.assertFalse(any('PULL' in k.upper() for k in env if k.startswith('FORTIS_')))
            result=results[len(seen)]
            seen.append(result)
            if result['state']=='PUBLISHED':
                self.assertEqual(result['actionId'],action)
                # Same material as the original candidate, positive
                # publication at the controlled process boundary.
                self.write('materials.json',self.material)
            return result
        class Tick:
            def wait(inner,seconds):
                if seconds!=.5:raise AssertionError('unexpected consumer failure')
                if seen:
                    previous=seen[-1]
                    statuses.append(h._source_wait)
                    if previous['state']=='WAIT_SOURCE':
                        self.assertEqual(h.preparation_status(release)['sourceWait'],previous['sourceWait'])
                        self.assertEqual(h.inventory()[1],{})
                    else:self.assertIsNone(h._source_wait)
                ticks[0]+=31
                return len(seen)==len(results)
            def is_set(inner):return False
        with patch.object(host,'powershell',return_value='fixture-powershell'),patch.object(
                h,'_launch_result',side_effect=launch),patch.object(host.time,'monotonic',side_effect=lambda:ticks[0]):
            h.consume(Tick())
        self.assertEqual(seen,results)
        self.assertEqual(len(statuses),len(results))
        self.assertEqual(h.inventory()[1],{release:action})
        self.assertIsNone(h._source_wait)
        with h.store.db(readonly=True) as db:
            self.assertTrue(h.store.ledger_complete(db))
            self.assertEqual(db.execute('SELECT COUNT(*) FROM release_actions').fetchone()[0],0)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM release_action_history').fetchone()[0],0)
        self.assertEqual(h.store.status(action,owner=OWNER,actor=ACTOR)['state'],'NOT_FOUND')

    def test_wait_source_passive_poll_resume(self):
        release=self.job['releaseId'];action=self.job['actionId']
        rows=[{'state':'WAIT_SOURCE','releaseId':release,'deploymentAuthorized':False,
               'sourceWait':{'requiredSha':'b'*40,'observedSha':head,'condition':condition}}
              for condition,head in (('STALE','0'*40),('UNKNOWN',None),('DIRTY','b'*40))]
        rows.extend([{'state':'PUBLISHED','releaseId':release,'actionId':action,'deploymentAuthorized':False},
                     {'state':'NONE','deploymentAuthorized':False}])
        self._poll_wait_source(rows)
        print('WAIT_SOURCE_PASSIVE_POLL_RESUME_PASS',flush=True)

    def test_wait_source_stock_poll_join(self):
        import os,subprocess
        source=os.environ.get('FORTIS_APPROVALS_SOURCE_ROOT')
        ps=os.environ.get('FORTIS_ORDINARY_PREPARATION_PWSH')
        if not source or not ps or os.environ.get('FORTIS_CROSS_REPO_CHECK')!='1':
            self.skipTest('explicit local cross-repository stock fixture')
        root=self.base/'stock-source-wait';root.mkdir()
        fixture=Path(source)/'fortis_approvals/tests/ordinary_source_wait_fixture.ps1'
        result=subprocess.run([ps,'-NoProfile','-NonInteractive','-File',str(fixture),
            '-Area',str(root),'-ReleaseId',self.job['releaseId'],'-ActionId',self.job['actionId']],
            capture_output=True,text=True,timeout=60)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertIn('STOCK_WAIT_SOURCE_EXACT_RESUME_PASS',result.stdout)
        rows=[json.loads(line) for line in result.stdout.splitlines() if line.startswith('{')]
        self.assertEqual([r['sourceWait']['condition'] for r in rows[:-2]],
            ['STALE','UNKNOWN','DIRTY','OFF_MAIN','ORIGIN_CHANGED','PIN_CHANGED','UNKNOWN'])
        self._poll_wait_source(rows)
        print(result.stdout,flush=True)
        print('STOCK_WAIT_SOURCE_POLL_LINK_PASS',flush=True)

    def test_explicit_startup_existing_status_and_manual(self):
        with self.assertRaisesRegex(owner_shell.ShellDenied,'RELEASE_PROTECTED_MODE_REQUIRED'):
            self.open(enabled=False)
        server=self.open()
        self.assertEqual(self.oldreceipt,server.worker.status(self.oldid))
        self.assertEqual(self.machine_receipt,server.worker.machine_status(self.machine_id,actor='fortis-repo',target='owner-host'))
        self.assertEqual(server.worker.machine_status(self.oldid,actor='fortis-repo',target='owner-host')['state'],'NOT_FOUND')
        with server.worker._db() as db:
            with self.assertRaises(sqlite3.OperationalError):db.execute('CREATE TABLE forbidden (x)')
        from http.client import HTTPConnection
        from threading import Thread
        listener=Thread(target=server.handle_request,daemon=True);listener.start()
        connection=HTTPConnection('127.0.0.1',server.server_port,timeout=5)
        try:
            connection.request('GET','/owner-shell/v1/capabilities',headers={
                'Host':server.expected_host,'Authorization':'Bearer '+server.secret})
            response=connection.getresponse();self.assertEqual(response.status,200)
            self.assertIs(json.loads(response.read())['oneShot'],False)
        finally:connection.close();listener.join(5)
        with self.assertRaisesRegex(owner_shell.ShellDenied,'RELEASE_HOST_EFFECT_DENIED'):
            server.worker.run({'requestId':uid(),'command':'fixture-only'})
        with server.release_handoff.host.boundary.hold():
            self.assertEqual(self.manual(),'FORTIS_RELEASE_MANUAL_ADMISSION_PASS')
        p=self.proof()
        store=server.release_handoff.store
        row=store.accept(self.job,p)
        self.assertEqual('HELD',row['state'])
        server.server_close()
        second=self.open()
        self.assertEqual(row,second.release_handoff.store.status(self.job['actionId'],owner=OWNER,actor=ACTOR))
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_HANDOFF_UNRESOLVED'):self.manual()
        self.assertEqual(self.oldreceipt,second.worker.status(self.oldid))
        self.assertEqual(self.profile['ledgerPins']['legacy'],ExistingLedger.observe(self.legacy,readonly=True))
        print('PROTECTED_STARTUP_ORIGINAL_LEDGER_PASS',self.job['releaseId'],self.job['actionId'],self.oldid,flush=True)

    def test_maintenance_admission_ignores_controller_revision_and_acl(self):
        self.open()
        original=self.controller.read_bytes()
        original_private=host.private
        def deny_controller(path):
            if Path(path)==self.controller:raise ReleaseDenied('RELEASE_PROTECTED_HOST_REQUIRED')
            return original_private(path)
        with patch.object(host,'private',side_effect=deny_controller):
            with self.assertRaises(ReleaseDenied):self.manual()
            self.assertEqual(self.manual_maintenance(),'FORTIS_RELEASE_MANUAL_ADMISSION_PASS')
        self.controller.write_text('# evolved controller fixture')
        with self.assertRaises(ReleaseDenied):self.manual()
        self.assertEqual(self.manual_maintenance(),'FORTIS_RELEASE_MANUAL_ADMISSION_PASS')
        self.controller.write_bytes(original)

    def test_maintenance_admission_preserves_unresolved_delivery_guard(self):
        server=self.open()
        server.release_handoff.store.accept(self.job,self.proof())
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_HANDOFF_UNRESOLVED'):
            self.manual_maintenance()

    def test_legacy_loss_replacement_and_no_recreation(self):
        server=self.open()
        original=self.legacy.with_suffix('.retained');self.legacy.rename(original)
        with self.assertRaises(owner_shell.ShellDenied):server.worker.status(self.oldid)
        with self.assertRaises((ValueError,OSError)):self.open()
        self.assertFalse(self.legacy.exists())
        shutil.copyfile(original,self.legacy)
        with self.assertRaisesRegex(owner_shell.ShellDenied,'RELEASE_LEDGER_IDENTITY_CHANGED'):
            server.worker.status(self.oldid)
        with self.assertRaisesRegex(LedgerDenied,'RELEASE_LEDGER_IDENTITY_CHANGED'):self.open()
        with self.assertRaisesRegex(LedgerDenied,'RELEASE_LEDGER_IDENTITY_CHANGED'):self.manual()

    def test_release_same_key_instance_loss_and_corruption(self):
        server=self.open();store=server.release_handoff.store
        row=store.accept(self.job,self.proof())
        original=self.release.with_suffix('.retained');self.release.rename(original)
        with self.assertRaises(ReleaseDenied):store.status(self.job['actionId'],owner=OWNER,actor=ACTOR)
        self.assertFalse(self.release.exists())
        ReleaseHandoffStore(self.release,key=KEY,admission=self.allowed,initialize=True)
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_LEDGER_IDENTITY_CHANGED'):self.open()
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_LEDGER_IDENTITY_CHANGED'):self.manual()
        self.release.unlink();original.rename(self.release)
        self.assertEqual(row,store.status(self.job['actionId'],owner=OWNER,actor=ACTOR))
        with closing(sqlite3.connect(self.release)) as db, db:db.execute('DELETE FROM release_approvals')
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_LEDGER_HISTORY_UNCONFIRMED'):
            store.status(self.job['actionId'],owner=OWNER,actor=ACTOR)
        with self.assertRaises(ReleaseDenied):self.open()

    def test_release_fresh_image_over_original_file_is_not_same_instance(self):
        server=self.open()
        server.release_handoff.store.accept(self.job,self.proof())
        other=self.root/'other.sqlite'
        ReleaseHandoffStore(other,key=KEY,admission=self.allowed,initialize=True)
        self.assertNotEqual(ExistingLedger.observe(other,readonly=False)['instanceId'],
                            self.profile['ledgerPins']['release']['instanceId'])
        # Same inode, different logically initialized instance. This is
        # deliberately corrupting only disposable test storage.
        self.release.write_bytes(other.read_bytes())
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_LEDGER_INSTANCE_CHANGED'):
            server.release_handoff.store.status(self.job['actionId'],owner=OWNER,actor=ACTOR)
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_LEDGER_INSTANCE_CHANGED'):self.open()
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_LEDGER_INSTANCE_CHANGED'):self.manual()

    def test_legacy_unresolved_or_modified_history_denies_startup_and_admission(self):
        server=self.open()
        with closing(sqlite3.connect(self.legacy)) as db, db:
            db.execute("INSERT INTO shell_receipts VALUES (?,?,?,NULL)",(uid(),'3'*64,'DISPATCHED'))
        with self.assertRaisesRegex(owner_shell.ShellDenied,'RELEASE_LEGACY_LEDGER_CHANGED'):
            server.release_handoff.store.accept(self.job,self.proof())
        with self.assertRaises(LedgerDenied):self.open()
        # Even the correctly observed bytes of an unresolved old ledger
        # do not authorize a protected startup.
        self.profile['ledgerPins']['legacy']=ExistingLedger.observe(self.legacy,readonly=True)
        self.write('profile.json',self.profile)
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_LEGACY_UNRESOLVED'):self.open()

    def test_probe_does_not_launch_on_ledger_failure_or_unresolved_action(self):
        server=self.open();h=server.release_handoff.host
        with patch.object(h,'_call',side_effect=AssertionError('unexpected host launch')) as call:
            old=self.legacy.with_suffix('.retained');self.legacy.rename(old)
            self.assertEqual(h.readiness(self.job['actionId']),{'job':self.job,'shellConflict':{'reason':'SHELL_EFFECT_UNKNOWN'}})
            old.rename(self.legacy)
            old=self.release.with_suffix('.retained');self.release.rename(old)
            with self.assertRaises(ReleaseDenied):h.readiness(self.job['actionId'])
            self.assertFalse(self.release.exists())
            old.rename(self.release)
            proof=self.proof();h.store.accept(self.job,proof)
            h.store.release(self.job,signed(proof['claims'],'release'))
            self.assertEqual(h.readiness(self.job['actionId']),{'job':self.job,'releasedWait':True})
            def interrupt():raise InterruptedError('fixture claimed before launch')
            with self.assertRaises(InterruptedError):
                h.worker.run_once(self.job['actionId'],before_launch=interrupt)
            with self.assertRaisesRegex(ReleaseDenied,'RELEASE_HANDOFF_UNRESOLVED'):h.readiness(self.job['actionId'])
            call.assert_not_called()

    def test_existing_corrupt_legacy_receipt_not_rebound(self):
        with closing(sqlite3.connect(self.legacy)) as db, db:
            db.execute("UPDATE shell_receipts SET result='{}' WHERE request_id=?",(self.oldid,))
        # Even a new observation of damaged bytes is not a valid history.
        self.profile['ledgerPins']['legacy']=ExistingLedger.observe(self.legacy,readonly=True)
        self.write('profile.json',self.profile)
        with self.assertRaises(LedgerDenied):self.open()

    def test_missing_legacy_directory_and_untrusted_pin_never_created(self):
        path=self.base/'absent'/'legacy.sqlite'
        guard=ExistingLedger(path,self.profile['ledgerPins']['legacy'],readonly=True,validate=legacy_history)
        boundary=host.HostEffectBoundary(self.root/'host.lock',trusted=lambda _:True,normal=lambda:True,shell_disabled=True)
        with self.assertRaises(owner_shell.ShellDenied):
            owner_shell.ShellWorker(path,release_boundary=boundary,existing_ledger=guard)
        self.assertFalse(path.parent.exists())
        self.profile['ledgerPins']['release']['file']='0'
        self.write('profile.json',self.profile)
        with self.assertRaises(LedgerDenied):self.open()

    def test_dispatch_loss_never_relaunches_original(self):
        server=self.open();h=server.release_handoff.host;store=h.store
        proof=self.proof()
        store.accept(self.job,proof)
        store.release(self.job,signed(proof['claims'],'release'))
        def die():raise RuntimeError('fixture worker loss after dispatch')
        with self.assertRaisesRegex(RuntimeError,'fixture worker loss'):
            h.worker.run_once(self.job['actionId'],after_dispatch=die)
        row=store.status(self.job['actionId'],owner=OWNER,actor=ACTOR)
        self.assertEqual('DISPATCHED',row['state'])
        self.assertEqual({'state':'UNKNOWN'},row['controllerOutcome'])
        server.server_close()
        second=self.open();h=second.release_handoff.host
        with patch.object(h,'invoke',side_effect=AssertionError('dispatch must not replay')) as invoke, \
             patch.object(h,'readback',return_value=None),patch.object(h,'settle_pending',return_value=None):
            h.worker.run_once(self.job['actionId'])
            invoke.assert_not_called()
        self.assertEqual(row,h.store.status(self.job['actionId'],owner=OWNER,actor=ACTOR))
        with self.assertRaises(ReleaseDenied):self.manual()
        print('PROTECTED_RESTART_UNKNOWN_NO_REPLAY_PASS',self.job['actionId'],row['contextBinding']['attemptId'],flush=True)

if __name__=='__main__':unittest.main()
