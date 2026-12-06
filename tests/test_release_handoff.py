"""One typed release action, inert admission/claim, no actual Windows launch."""
from contextlib import closing,contextmanager
import hashlib
import hmac
import json
from pathlib import Path
import tempfile
import unittest
import uuid

from fortis_powershell_executor.release_handoff import (
    ReleaseHandoffStore, ReleaseDenied, AUDIENCE, DOMAIN, canonical, digest)

KEY=b'fixture-release-proof-key-32-bytes-only'
OWNER='fixture-owner'
ACTOR='fixture-owner-actor'


def ident():
    return str(uuid.uuid4())


def job():
    return {'schemaVersion':1,'releaseId':ident(),'actionId':ident(),'action':'CHECK',
            'repository':'AlexPastukhh/fortis-approvals','sourceSha':'a'*40,
            'manifestDigest':'b'*64,'controllerSha256':'c'*64,'expectedPhase':'NORMAL'}


def claims(j,*,approval=None,now=100):
    return {'schemaVersion':1,'audience':AUDIENCE,'jobDigest':digest(j),
            'owner':OWNER,'actor':ACTOR,'approvalId':approval or ident(),
            'admissionDigest':'d'*64,'decisionDigest':'e'*64,'issuedAt':now,'expiresAt':now+60}


def signed(c,stage):
    value=dict(c,stage=stage)
    return {'claims':value,'mac':hmac.new(KEY,DOMAIN+canonical(value),hashlib.sha256).hexdigest()}


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'release.sqlite'
        self.now=100
        self.allowed=True
        self.stages=[]
        self.j=job();self.c=claims(self.j)
        self.store=self.open(initialize=True)

    @contextmanager
    def admission(self,j,c,stage):
        self.stages.append(stage)
        yield self.allowed

    def open(self,*,initialize=False):
        return ReleaseHandoffStore(self.path,key=KEY,admission=self.admission,clock=lambda:self.now,initialize=initialize)

    def accept(self):
        return self.store.accept(self.j,signed(self.c,'accept'))

    def release(self):
        return self.store.release(self.j,signed(self.c,'release'))

    def status(self):
        return self.store.status(self.j['actionId'],owner=OWNER,actor=ACTOR)

    def test_exact_held_release_claim_reopen_and_no_replay(self):
        held=self.accept()
        self.assertEqual('HELD',held['state'])
        self.assertIsNone(self.store.claim(self.j['actionId']))
        self.assertEqual(held,self.accept())
        self.store=self.open()
        self.assertEqual(held,self.status())
        self.assertEqual('RELEASED',self.release()['state'])
        self.assertEqual(self.j,self.store.claim(self.j['actionId'])['job'])
        self.store=self.open()
        self.assertEqual('DISPATCHED',self.status()['state'])
        self.assertEqual(self.status(),self.store.status_release(self.j['releaseId'],owner=OWNER,actor=ACTOR))
        self.assertEqual({'releaseId':self.j['releaseId'],'state':'NOT_FOUND'},
                         self.store.status_release(self.j['releaseId'],owner='other',actor=ACTOR))
        other={**self.j,'actionId':ident()}
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_ORIGINAL_ACTION_REQUIRED'):
            self.store.accept(other,signed(claims(other),'accept'))
        self.assertIsNone(self.store.claim(self.j['actionId']))
        self.assertEqual(self.status(),self.release())
        self.assertEqual(self.status(),self.accept())

    def test_reject_wrong_proof_job_scope_and_replay_old_approval(self):
        with self.assertRaises(ReleaseDenied):
            self.store.accept({**self.j,'argv':['anything']},signed(self.c,'accept'))
        with self.assertRaises(ReleaseDenied):
            self.store.accept(self.j,signed(self.c,'release'))
        with self.assertRaises(ReleaseDenied):
            self.release()
        self.assertEqual('NOT_FOUND',self.status()['state'])
        self.accept()
        changed={**self.j,'manifestDigest':'f'*64}
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_ACTION_CONFLICT'):
            self.store.accept(changed,signed(claims(changed),'accept'))
        self.assertEqual('NOT_FOUND',self.store.status(self.j['actionId'],owner='other',actor=ACTOR)['state'])
        old=self.c
        self.c=claims(self.j)
        self.accept()
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_APPROVAL_REPLAY'):
            self.store.accept(self.j,signed(old,'accept'))
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_APPROVAL_CHANGED'):
            self.store.release(self.j,signed(old,'release'))
        self.assertEqual('HELD',self.status()['state'])

    def test_drift_at_release_and_claim_and_expiry(self):
        self.accept()
        self.allowed=False
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_ADMISSION_DENIED'):
            self.release()
        self.assertEqual('HELD',self.status()['state'])
        self.allowed=True
        self.release()
        self.now=160
        self.assertIsNone(self.store.claim(self.j['actionId']))
        self.assertEqual('STOP_BEFORE_EFFECT',self.status()['state'])
        self.assertIsNone(self.open().claim(self.j['actionId']))

    def test_unresolved_action_blocks_another(self):
        self.accept()
        other=job()
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_OTHER_ACTION_UNRESOLVED'):
            self.store.accept(other,signed(claims(other),'accept'))

    def test_claim_admission_drift(self):
        self.accept();self.release();self.allowed=False
        self.assertIsNone(self.store.claim(self.j['actionId']))
        self.assertEqual('STOP_BEFORE_EFFECT',self.status()['state'])

    def test_shell_receipt_db_cannot_be_used(self):
        from fortis_powershell_executor.owner_shell import ShellWorker
        path=Path(self.temp.name)/'shell.sqlite'
        ShellWorker(path,runner=lambda _:None)
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_HANDOFF_SHELL_STORE_DENIED'):
            ReleaseHandoffStore(path,key=KEY,admission=self.admission)

    def test_stock_legacy_shell_cannot_bind_release_effect_boundary(self):
        from fortis_powershell_executor.owner_shell import ShellWorker, ShellDenied
        from fortis_powershell_executor.release_effect_boundary import HostEffectBoundary
        root=Path(self.temp.name)
        boundary=HostEffectBoundary(root/'effect.lock',trusted=lambda p:True,normal=lambda:True)
        store=ReleaseHandoffStore(root/'opt-in.sqlite',key=KEY,admission=self.admission,
                                  boundary=boundary,initialize=True)
        shell=ShellWorker(root/'legacy.sqlite',release_boundary=boundary)
        self.assertIs(shell.runner,ShellWorker._powershell)
        self.assertIsNone(shell.release_boundary.store)
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_LEGACY_SHELL_LIFETIME_UNVERIFIED'):
            boundary.bind(store,shell)
        self.assertIsNone(boundary.store)
        self.assertFalse(boundary.release_allowed())
        with self.assertRaises(ShellDenied):
            shell.run({'requestId':ident(),'command':'Get-Date'})
        # The opt-in guard has no effect on the existing default shell mode.
        self.assertIsNone(ShellWorker(root/'default.sqlite').release_boundary)

    def test_epoch_pinned_before_first_accept_and_after_restart(self):
        expected=hashlib.sha256(KEY).hexdigest()
        with self.store.db() as d:
            self.assertEqual((1,1,expected),tuple(d.execute(
                'SELECT id,version,key_digest FROM release_key_epoch').fetchone()))
        self.accept()
        self.assertEqual('HELD',self.open().status(self.j['actionId'],owner=OWNER,actor=ACTOR)['state'])
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_KEY_EPOCH_CHANGED'):
            ReleaseHandoffStore(self.path,key=b'fixture-other-epoch-key-32bytes-only',
                historical_keys={expected:KEY},admission=self.admission)
        self.release()
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_KEY_EPOCH_CHANGED'):
            ReleaseHandoffStore(self.path,key=b'fixture-other-epoch-key-32bytes-only',
                admission=self.admission)
        self.assertEqual('RELEASED',self.status()['state'])
        self.assertEqual('DISPATCHED',self.store.claim(self.j['actionId']) and self.status()['state'])
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_KEY_EPOCH_CHANGED'):
            ReleaseHandoffStore(self.path,key=b'fixture-other-epoch-key-32bytes-only',
                admission=self.admission)

    def test_missing_epoch_is_not_recreated_over_existing_history(self):
        import sqlite3
        self.accept()
        with closing(sqlite3.connect(self.path)) as d, d:
            d.execute('DROP TABLE release_key_epoch')
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_KEY_EPOCH_HISTORY_UNBOUND'):
            self.open()
        with closing(sqlite3.connect(self.path)) as d, d:
            self.assertEqual(0,d.execute("SELECT COUNT(*) FROM sqlite_master WHERE name='release_key_epoch'").fetchone()[0])
            self.assertEqual(1,d.execute('SELECT COUNT(*) FROM release_actions').fetchone()[0])

    def test_missing_history_table_is_not_recreated(self):
        import sqlite3
        self.accept()
        with closing(sqlite3.connect(self.path)) as d, d:
            d.execute('DROP TABLE release_action_history')
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_KEY_EPOCH_SCHEMA_CHANGED'):
            self.open()
        with closing(sqlite3.connect(self.path)) as d, d:
            self.assertEqual(0,d.execute("SELECT COUNT(*) FROM sqlite_master WHERE name='release_action_history'").fetchone()[0])

    def test_missing_store_never_reinitialized_on_restart(self):
        self.accept()
        missing=self.path.with_name('missing.sqlite')
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_KEY_EPOCH_STORE_MISSING'):
            ReleaseHandoffStore(missing,key=KEY,admission=self.admission)
        self.assertFalse(missing.exists())
        with self.assertRaisesRegex(ReleaseDenied,'RELEASE_KEY_EPOCH_ALREADY_INITIALIZED'):
            self.open(initialize=True)
        self.assertEqual('HELD',self.status()['state'])
