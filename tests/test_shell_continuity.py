"""Existing-only receipt continuity, scoped machine binding and modeled process observation."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid
from fortis_powershell_executor.owner_shell import ShellWorker
from fortis_powershell_executor.existing_ledger import ExistingLedger,ContinuingLegacyLedger,LedgerDenied
from fortis_powershell_executor.shell_effect_observation import ShellEffectObservation
from fortis_powershell_executor.release_effect_boundary import HostEffectBoundary
from fortis_powershell_executor.release_handoff import ReleaseHandoffStore
from contextlib import contextmanager

def uid():return str(uuid.uuid4())

class Job:
    active=[]
    def __init__(self,name,existing=False):self.name=name
    def attach(self,process):return {'pid':123,'creationFileTime':456}
    def start_drain_witness(self,path,identity,key):pass
    def release(self):pass
    def observe(self):return list(self.active)
    def close(self):pass

class ContinuityTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.path=self.root/'shell.sqlite';self.journal=self.root/'continuity'
        original=ShellWorker(self.path,runner=lambda _:dict(exitCode=0,stdout='old',stderr=''))
        self.old=original.run({'requestId':uid(),'command':'old'})
        self.pin=ExistingLedger.observe(self.path,readonly=True);self.journal.touch()
        self.normal=True;self.admitted=True;self.key=b'k'*32
        self.lock=self.root/'host.lock';self.lock.touch(mode=0o600)
        self.trusted=lambda p:p.exists() and not p.is_symlink()
        self.ledger=ContinuingLegacyLedger(self.path,self.pin,self.journal,key=self.key,trusted=self.trusted)
        self.obs=ShellEffectObservation(self.root,key=self.key,trusted=self.trusted,ledger=self.ledger,job_factory=Job)
        self.boundary=HostEffectBoundary(self.lock,trusted=self.trusted,normal=lambda:self.normal,
                                        shell_admission=lambda _:self.admitted)
        self.store=ReleaseHandoffStore(self.root/'release.sqlite',key=self.key,admission=self.allow,
                                       initialize=True,boundary=self.boundary)
        self.calls=[]
        def runner(command,*,observation):
            self.calls.append(command);observation[1](object())
            return dict(exitCode=0,stdout=command,stderr='')
        self.shell=ShellWorker(self.path,runner=runner,release_boundary=self.boundary,existing_ledger=self.ledger,observation=self.obs)
        self.boundary.bind(self.store,self.shell)
        Job.active=[]

    @contextmanager
    def allow(self,*_):yield True

    def test_normal_maintenance_reentry_preserves_history_and_machine_scope(self):
        owner={'requestId':uid(),'command':'owner'}
        receipt=self.shell.run(owner)
        self.assertEqual(receipt['state'],'EXECUTED')
        self.assertEqual(self.shell.run(owner),receipt)
        machine={'requestId':uid(),'command':'machine'}
        claims={'requestId':machine['requestId'],'commandSha256':hashlib.sha256(b'machine').hexdigest(),
                'actor':'fortis-repo','target':'owner-host','coreFingerprint':'4'*64}
        Job.active=[{'pid':789,'creationFileTime':456}]
        m=self.shell.run(machine,machine_claims=claims)
        self.assertEqual(m['state'],'EXECUTED')
        with self.boundary.hold():self.assertFalse(self.boundary.no_unresolved_shell())
        self.assertEqual(self.obs.conflict()['requestId'],machine['requestId'])
        self.normal=False
        with self.assertRaises(ValueError):self.shell.run({'requestId':uid(),'command':'denied'})
        self.normal=True;self.admitted=False
        with self.assertRaises(ValueError):self.shell.run({'requestId':uid(),'command':'other hold'})
        self.admitted=True;Job.active=[]
        with self.boundary.hold():self.assertTrue(self.boundary.no_unresolved_shell())
        self.assertEqual(self.shell.machine_status(machine['requestId'],actor='fortis-repo',target='owner-host'),m)
        self.assertEqual(self.shell.machine_status(owner['requestId'],actor='fortis-repo',target='owner-host')['state'],'NOT_FOUND')
        after=ExistingLedger.observe(self.path,readonly=True)
        self.assertEqual({k:v for k,v in after.items() if k!='sha256'},{k:v for k,v in self.pin.items() if k!='sha256'})
        self.assertNotEqual(after['sha256'],self.pin['sha256'])
        restored=ContinuingLegacyLedger(self.path,self.pin,self.journal,key=self.key,trusted=self.trusted)
        with restored.connect() as db:self.assertEqual(db.execute('SELECT COUNT(*) FROM shell_receipts').fetchone()[0],3)
        self.assertEqual(self.shell.status(self.old['requestId']),self.old)
        self.assertEqual(self.calls,['owner','machine'])
        self.obs.path(machine['requestId']).unlink() # disposable negative only
        with self.boundary.hold():self.assertFalse(self.boundary.no_unresolved_shell())

    def test_restart_requires_positive_original_job_drain(self):
        from fortis_powershell_executor.shell_effect_observation import drain_identity,drain_key,drain_record
        ident=uid();sha=hashlib.sha256(b'owner').hexdigest()
        Job.active=[{'pid':789,'creationFileTime':456}]
        receipt=self.shell.run({'requestId':ident,'command':'owner'})
        self.assertEqual(receipt['state'],'EXECUTED')
        row=self.obs.load(ident,sha)
        def lost(*a,**kw):raise OSError('named Job gone')
        restart=ShellEffectObservation(self.root,key=self.key,trusted=self.trusted,ledger=self.ledger,job_factory=lost)
        self.shell.observation=restart
        self.assertEqual(restart.conflict()['reason'],'SHELL_EFFECT_UNKNOWN')
        identity=drain_identity(row)
        path=restart.drain_path(ident)
        path.write_bytes(drain_record({**identity,'job':'wrong'},drain_key(self.key,identity)))
        self.assertEqual(restart.conflict()['reason'],'SHELL_EFFECT_UNKNOWN')
        path.write_bytes(drain_record(identity,drain_key(self.key,identity)))
        self.assertIsNone(restart.conflict(refresh=False))
        self.assertEqual(restart.load(ident,sha)['state'],'ACTIVE')
        with self.boundary.hold():self.assertTrue(self.boundary.no_unresolved_shell())
        self.assertEqual(restart.load(ident,sha)['state'],'DRAINED')
        self.assertEqual(self.shell.status(ident),receipt)
        self.admitted=False
        with self.assertRaises(ValueError):self.shell.run({'requestId':uid(),'command':'daemon conflict'})

    def test_commit_ack_loss_only_exact_original_transition(self):
        ident=uid();sha=hashlib.sha256(b'new').hexdigest()
        append=self.ledger._append
        def fail(entry,tip):
            if entry['kind']=='COMMITTED':raise OSError('fixture lost ack')
            return append(entry,tip)
        with self.boundary.hold(),patch.object(self.ledger,'_append',side_effect=fail):
            with self.assertRaises(OSError):
                with self.ledger.mutate(ident,sha,stage='RESERVE') as db:
                    db.execute('INSERT INTO shell_receipts VALUES (?,?,?,NULL)',(ident,sha,'DISPATCHED'))
        with self.assertRaises(LedgerDenied):
            with self.ledger.connect():pass
        with self.boundary.hold():self.ledger.settle_pending()
        self.assertEqual(self.shell.status(ident)['state'],'DISPATCHED')
        with self.boundary.hold():self.assertFalse(self.boundary.no_unresolved_shell())
        self.assertEqual(self.calls,[])
