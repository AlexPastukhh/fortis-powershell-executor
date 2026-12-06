"""Release-specific durable handoff. Not a PowerShell command or launch API.

The host composition must supply a trusted, current admission and stock
controller/readback binding. There is deliberately no default runner or
configuration that activates this route. Never infer a host effect from a claim.
"""
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
import time
import uuid

from .machine_proof import canonical

AUDIENCE = 'fortis-windows-release:handoff:v1'
DOMAIN = b'fortis:windows-release:handoff:v1\n'
UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z')
HEX = re.compile(r'[0-9a-f]{64}\Z')
SHA = re.compile(r'[0-9a-f]{40}\Z')
NAME = re.compile(r'[a-z0-9][a-z0-9._-]{0,127}\Z')
# These terminal states establish only that the worker did not launch.
# Recovery still needs the exact stock revoked/expired intent and readback.
PRELAUNCH_STOPS=frozenset(('APPROVAL_EXPIRED_UNUSED','ADMISSION_DENIED',
                           'PINS_OR_ADMISSION_CHANGED','WORKER_INTERRUPTED_BEFORE_LAUNCH'))

JOB_FIELDS = {'schemaVersion','releaseId','actionId','action','repository',
              'sourceSha','manifestDigest','controllerSha256','expectedPhase'}
CLAIM_FIELDS = {'schemaVersion','audience','stage','jobDigest','owner','actor',
                'approvalId','admissionDigest','decisionDigest','issuedAt','expiresAt'}


class ReleaseDenied(ValueError):
    pass


def need(ok, code='RELEASE_HANDOFF_INVALID'):
    if not ok:
        raise ReleaseDenied(code)


def matches(regex, value):
    return type(value) is str and regex.fullmatch(value) is not None


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def exact_job(job):
    # A local, protected resolver owns all manifest fields, paths and arguments.
    # No arbitrary paths/argv/script or general job action are accepted.
    need(type(job) is dict and set(job)==JOB_FIELDS)
    need(type(job['schemaVersion']) is int and job['schemaVersion']==1
         and job['action']=='CHECK' and job['expectedPhase']=='NORMAL'
         and job['repository']=='AlexPastukhh/fortis-approvals'
         and matches(UUID,job['releaseId']) and matches(UUID,job['actionId'])
         and matches(SHA,job['sourceSha'])
         and matches(HEX,job['manifestDigest'])
         and matches(HEX,job['controllerSha256']))
    return json.loads(canonical(job))


def verify_proof(job, proof, key, *, stage, now):
    need(type(key) is bytes and 32<=len(key)<=4096, 'RELEASE_PROOF_CONFIG')
    need(type(proof) is dict and set(proof)=={'claims','mac'} and matches(HEX,proof['mac']),
         'RELEASE_PROOF_INVALID')
    c=proof['claims']
    need(type(c) is dict and set(c)==CLAIM_FIELDS
         and type(c['schemaVersion']) is int and c['schemaVersion']==1
         and c['audience']==AUDIENCE and c['stage']==stage
         and c['jobDigest']==digest(job)
         and matches(NAME,c['actor']) and type(c['owner']) is str and 0<len(c['owner'])<=128
         and matches(UUID,c['approvalId']) and matches(HEX,c['admissionDigest']) and matches(HEX,c['decisionDigest'])
         and type(c['issuedAt']) is int and type(c['expiresAt']) is int
         and c['issuedAt']<=now<c['expiresAt'] and 0<c['expiresAt']-c['issuedAt']<=(300 if stage=='effect' else 60),
         'RELEASE_PROOF_INVALID')
    expected=hmac.new(key,DOMAIN+canonical(c),hashlib.sha256).hexdigest()
    need(hmac.compare_digest(expected,proof['mac']), 'RELEASE_PROOF_INVALID')
    return c


def binding(claims):
    return digest({k:v for k,v in claims.items() if k!='stage'})


class ReleaseHandoffStore:
    """One action, immutable job, two durable transitions, no replay of dispatch.

    admission(job, claims, stage) is a mandatory owner-private context manager:
    it must hold the actual host admission/exclusion boundary and yield True
    only with verified fresh pins, scope and authority. The caller of claim
    receives a durable dispatch intent, NOT permission to start arbitrary code.
    No production admission implementation is installed by this module.
    """
    def __init__(self, path, *, key, admission, clock=time.time, boundary=None, historical_keys=None, initialize=False, ledger_pin=None, inspect_only=False):
        need(type(key) is bytes and 32<=len(key)<=4096 and callable(admission) and callable(clock),
             'RELEASE_HANDOFF_CONFIG_REQUIRED')
        # Retired keys are verification-only. Current signed accept/release/
        # recover still use self.key, never the history ring.
        historical_keys={} if historical_keys is None else historical_keys
        need(type(historical_keys) is dict and len(historical_keys)<=32
             and all(matches(HEX,k) and type(v) is bytes and 32<=len(v)<=4096
                     and hashlib.sha256(v).hexdigest()==k for k,v in historical_keys.items()),
             'RELEASE_HISTORY_KEY_CONFIG')
        self.key_digest=hashlib.sha256(key).hexdigest()
        self._history_keys={**historical_keys,self.key_digest:key}
        self.path=Path(path)
        # Caller must supply a protected independent DB, not the shell DB.
        need(self.path.is_absolute() and self.path.parent.is_dir() and not self.path.is_symlink(),
             'RELEASE_HANDOFF_PRIVATE_STORE_REQUIRED')
        self.key,self.admission,self.clock=key,admission,clock
        self.boundary=boundary
        self.drift_predecessor=None # protected host resolver, before SQLite write
        self.existing_ledger=None
        self.inspect_only=inspect_only
        need(type(inspect_only) is bool and (not inspect_only or ledger_pin is not None)
             and not (initialize and ledger_pin is not None),'RELEASE_LEDGER_PIN_INVALID')
        if ledger_pin is not None:
            from .existing_ledger import ExistingLedger
            self.existing_ledger=ExistingLedger(self.path,ledger_pin,readonly=False,validate=self._protected_history)
        need(type(initialize) is bool,'RELEASE_KEY_EPOCH_CONFIG')
        if initialize:
            # First enrollment is a distinct, explicit local provisioning
            # operation. A restart can never recreate a missing ledger.
            need(not self.path.exists(),'RELEASE_KEY_EPOCH_ALREADY_INITIALIZED')
            fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            os.close(fd)
        else:
            need(self.path.is_file(),'RELEASE_KEY_EPOCH_STORE_MISSING')
        with self._connect(readonly=not initialize) as d:
            d.execute('BEGIN IMMEDIATE' if initialize else 'BEGIN')
            names={r[0] for r in d.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            need('shell_receipts' not in names,'RELEASE_HANDOFF_SHELL_STORE_DENIED')
            # The first key epoch belongs to this exact newly created store.
            # Do not silently label an older or incomplete history with the
            # current key. An explicit verified migration is a separate task.
            expected=set(self._schema_columns())
            if 'release_key_epoch' in names:
                self._check_epoch(d)
                need(names==expected,'RELEASE_KEY_EPOCH_SCHEMA_CHANGED')
            else:
                need(initialize and not names,'RELEASE_KEY_EPOCH_HISTORY_UNBOUND')
            schema='''CREATE TABLE IF NOT EXISTS release_actions (
                id TEXT PRIMARY KEY, release_id TEXT UNIQUE NOT NULL, job TEXT NOT NULL, digest TEXT NOT NULL,
                owner TEXT NOT NULL, actor TEXT NOT NULL, claims TEXT NOT NULL,
                binding TEXT NOT NULL, state TEXT NOT NULL, stop_reason TEXT);
                CREATE TABLE IF NOT EXISTS release_action_history (
                id TEXT PRIMARY KEY, release_id TEXT NOT NULL, job TEXT NOT NULL, digest TEXT NOT NULL,
                owner TEXT NOT NULL, actor TEXT NOT NULL, claims TEXT NOT NULL,
                binding TEXT NOT NULL, state TEXT NOT NULL, stop_reason TEXT);
                CREATE TABLE IF NOT EXISTS release_approvals (
                id TEXT PRIMARY KEY, action_id TEXT NOT NULL, binding TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS release_check_execution (
                action_id TEXT PRIMARY KEY, context TEXT NOT NULL, context_digest TEXT NOT NULL,
                outcome TEXT);
                CREATE TABLE IF NOT EXISTS release_recoveries (
                action_id TEXT NOT NULL, claims TEXT NOT NULL, binding TEXT NOT NULL UNIQUE, proof TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS release_recovery_key_ids (
                binding TEXT PRIMARY KEY, key_digest TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS release_replacements (
                action_id TEXT PRIMARY KEY, prior_action_id TEXT UNIQUE NOT NULL,
                proof TEXT NOT NULL, proof_digest TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS release_key_epoch (
                id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL,
                key_digest TEXT NOT NULL, instance_id TEXT NOT NULL);'''
            if not names:
                for statement in schema.split(';'):
                    if statement.strip():d.execute(statement)
                d.execute('INSERT INTO release_key_epoch VALUES (1,1,?,?)',(self.key_digest,str(uuid.uuid4())))
            self._check_epoch(d)

    @staticmethod
    def _schema_columns():
        actions=('id','release_id','job','digest','owner','actor','claims','binding','state','stop_reason')
        return {'release_actions':actions,'release_action_history':actions,
            'release_approvals':('id','action_id','binding'),
            'release_check_execution':('action_id','context','context_digest','outcome'),
            'release_recoveries':('action_id','claims','binding','proof'),
            'release_recovery_key_ids':('binding','key_digest'),
            'release_replacements':('action_id','prior_action_id','proof','proof_digest'),
            'release_key_epoch':('id','version','key_digest','instance_id')}

    def _protected_history(self,d):
        schema=self._schema_columns()
        tables={r[0] for r in d.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        need(tables==set(schema),'RELEASE_KEY_EPOCH_SCHEMA_CHANGED')
        for table,columns in schema.items():
            need(tuple(r[1] for r in d.execute('PRAGMA table_info('+table+')'))==columns,
                 'RELEASE_KEY_EPOCH_SCHEMA_CHANGED')
        self._check_epoch(d)
        return self.ledger_complete(d)

    def _check_epoch(self,d):
        need(tuple(r[1] for r in d.execute('PRAGMA table_info(release_key_epoch)'))==
             self._schema_columns()['release_key_epoch'],'RELEASE_KEY_EPOCH_SCHEMA_CHANGED')
        rows=d.execute('SELECT id,version,key_digest,instance_id FROM release_key_epoch').fetchall()
        need(len(rows)==1 and rows[0]['id']==1 and rows[0]['version']==1
             and matches(HEX,rows[0]['key_digest']) and matches(UUID,rows[0]['instance_id']),'RELEASE_KEY_EPOCH_INVALID')
        # No implicit rotation, even on a terminal store. Until a reviewed
        # migration exists this also prevents overlapping old/new workers.
        need(rows[0]['key_digest']==self.key_digest,'RELEASE_KEY_EPOCH_CHANGED')
        if self.existing_ledger is not None:
            need(rows[0]['instance_id']==self.existing_ledger.pin['instanceId'],
                 'RELEASE_LEDGER_INSTANCE_CHANGED')

    @contextmanager
    def db(self,*,readonly=False):
        with self._connect(readonly=readonly or self.inspect_only) as d:
            self._check_epoch(d)
            yield d

    @contextmanager
    def _connect(self,*,readonly=False):
        if self.existing_ledger is not None:
            from .existing_ledger import LedgerDenied
            try:
                with self.existing_ledger.connect(readonly=readonly or self.inspect_only) as d:yield d
            except LedgerDenied as exc:raise ReleaseDenied(str(exc)) from exc
            return
        # SQLite's default would create an empty DB if the original
        # disappears after startup. Never let a status/effect do that.
        need(self.path.is_file() and not self.path.is_symlink(),'RELEASE_KEY_EPOCH_STORE_MISSING')
        d=sqlite3.connect(self.path.as_uri()+'?mode='+('ro' if readonly else 'rw'),uri=True,timeout=10)
        d.row_factory=sqlite3.Row
        try:
            if readonly:d.execute('PRAGMA query_only=ON')
            else:d.execute('PRAGMA synchronous=FULL')
            with d: yield d
        finally:d.close()

    @staticmethod
    def row(d, ident):
        return d.execute('SELECT * FROM release_actions WHERE id=?',(ident,)).fetchone()

    @staticmethod
    def public(row):
        return {'releaseId':row['release_id'],'actionId':row['id'],
                'jobDigest':row['digest'],'state':row['state'],
                'approvalId':json.loads(row['claims'])['approvalId']}

    @staticmethod
    def exact_row(row, job, c):
        need(row['digest']==digest(job) and row['owner']==c['owner'] and row['actor']==c['actor'],
             'RELEASE_ACTION_CONFLICT')

    def ledger_complete(self,d):
        # Check both directions: orphaned rows and missing mandatory links.
        # Corrupt/incomplete protected storage cannot authorize new effects.
        try:
            for table in ('release_approvals','release_check_execution','release_recoveries','release_replacements'):
                if d.execute(f'SELECT 1 FROM {table} AS e WHERE NOT EXISTS '
                             '(SELECT 1 FROM release_actions a WHERE a.id=e.action_id) AND NOT EXISTS '
                             '(SELECT 1 FROM release_action_history h WHERE h.id=e.action_id) LIMIT 1').fetchone():
                    return False
            if d.execute('SELECT 1 FROM release_recovery_key_ids k WHERE NOT EXISTS '
                         '(SELECT 1 FROM release_recoveries r WHERE r.binding=k.binding) LIMIT 1').fetchone():
                return False
            for r in d.execute('SELECT * FROM release_recoveries'):
                self.historical_recovery(d,r)
            for table in ('release_actions','release_action_history'):
                for r in d.execute(f'SELECT * FROM {table}'):
                    c=json.loads(r['claims']);job=exact_job(json.loads(r['job']))
                    if (r['id']!=job['actionId'] or r['release_id']!=job['releaseId']
                            or r['digest']!=digest(job) or r['binding']!=binding(c)
                            or c['jobDigest']!=r['digest'] or c['owner']!=r['owner'] or c['actor']!=r['actor']
                            or r['state'] not in ('HELD','RELEASED','CLAIMED','DISPATCHED','RECOVERY_REQUIRED',
                                                  'STOP_BEFORE_EFFECT','CHECK_SEALED')):
                        return False
                    if c['stage']=='accept':
                        if not d.execute('SELECT 1 FROM release_approvals WHERE id=? AND action_id=? AND binding=?',
                                         (c['approvalId'],r['id'],r['binding'])).fetchone():return False
                    elif c['stage']=='recover':
                        if not d.execute('SELECT 1 FROM release_recoveries WHERE action_id=? AND binding=?',
                                         (r['id'],r['binding'])).fetchone():return False
                    else:return False
                    if self.boundary is not None:
                        mapping=d.execute('SELECT * FROM release_check_execution WHERE action_id=?',(r['id'],)).fetchone()
                        if (r['state'] in ('DISPATCHED','CHECK_SEALED')
                                or r['stop_reason'] in ('PROTECTED_UNUSED','LOCKED_EFFECT_DENIED')) and not mapping:
                            return False
                        if r['state'] in ('HELD','RELEASED','CLAIMED') and mapping:return False
                        if mapping and self.existing_ledger is not None:
                            from .release_check_worker import context_checked,OUTCOME_FIELDS,delivery_checked
                            ctx=context_checked(json.loads(mapping['context']),job)
                            if digest(ctx)!=mapping['context_digest']:return False
                            outcome=json.loads(mapping['outcome']) if mapping['outcome'] else None
                            if r['state']=='CHECK_SEALED' and (not outcome or outcome.get('state')!='CHECK_SEALED'):
                                return False
                            if outcome and r['stop_reason']!='PROTECTED_UNUSED':
                                if (set(outcome)-{'delivery'}!=OUTCOME_FIELDS
                                    or outcome['state'] not in ('BEGIN_RECEIPTS_VERIFIED','CHECK_SEALED')
                                    or (outcome['state']=='CHECK_SEALED')!=(r['state']=='CHECK_SEALED')
                                    or any(outcome[k]!=ctx[k] for k in ('attemptId','intentDigest','pairDigest'))
                                    or not matches(HEX,outcome['receiptDigest'])):return False
                                if 'delivery' in outcome:
                                    if outcome['state']!='CHECK_SEALED':return False
                                    delivery_checked(outcome['delivery'],ctx,outcome['receiptDigest'])
                    if r['state']=='STOP_BEFORE_EFFECT' and r['stop_reason']=='PROTECTED_UNUSED':
                        self.protected_stop(d,r)
                    self.replacement_for(d,r)
            links={r[0]:r[1] for r in d.execute('SELECT action_id,prior_action_id FROM release_replacements')}
            # Every archived action has a single retained successor, even
            # when the successor belongs to a different registered release.
            need(all(r[0] in links.values() for r in d.execute('SELECT id FROM release_action_history')),
                 'RELEASE_REPLACEMENT_HISTORY_CHANGED')
            for ident in links:
                seen=set()
                while ident in links:
                    need(ident not in seen,'RELEASE_REPLACEMENT_HISTORY_CHANGED')
                    seen.add(ident);ident=links[ident]
            return True
        except (ReleaseDenied,ValueError,TypeError,KeyError,AttributeError,sqlite3.Error):
            return False

    @staticmethod
    def delivery_unresolved(d):
        # No new CHECK or ordinary shell effect while a retained delivery
        # has not reached a positively confirmed NORMAL.
        # A seal without delivery history is also unresolved (older cut or
        # crash before the continuation started). Never infer completion
        # from CHECK being terminal for its own authorization.
        return any(raw is None or len(json.loads(raw).get('delivery',{}).get('confirmed',[]))!=4
                   for (raw,) in d.execute(
                       "SELECT e.outcome FROM release_actions a LEFT JOIN release_check_execution e "
                       "ON e.action_id=a.id WHERE a.state='CHECK_SEALED'"))

    @staticmethod
    def history(d,ident):
        return d.execute('SELECT * FROM release_action_history WHERE id=?',(ident,)).fetchone()

    def historical_recovery(self,d,r):
        row=self.row(d,r['action_id']) or self.history(d,r['action_id'])
        key_row=d.execute('SELECT key_digest FROM release_recovery_key_ids WHERE binding=?',
                          (r['binding'],)).fetchone()
        need(row is not None and key_row is not None
             and key_row['key_digest'] in self._history_keys,'RELEASE_HISTORY_KEY_UNAVAILABLE')
        job=exact_job(json.loads(row['job']));c=json.loads(r['claims'])
        original=json.loads(row['claims'])
        checked=verify_proof(job,json.loads(r['proof']),self._history_keys[key_row['key_digest']],
                             stage='recover',now=c['issuedAt'])
        need(checked==c and r['binding']==binding(c)
             and all(c[k]==original[k] for k in ('owner','actor','approvalId','jobDigest',
                                                 'admissionDigest','decisionDigest')),
             'RELEASE_RECOVERY_EVIDENCE_CHANGED')
        return c

    def protected_stop(self,d,row):
        need(row['state']=='STOP_BEFORE_EFFECT' and row['stop_reason']=='PROTECTED_UNUSED',
             'RELEASE_ORIGINAL_ACTION_REQUIRED')
        execution=d.execute('SELECT context,context_digest,outcome FROM release_check_execution WHERE action_id=?',
                            (row['id'],)).fetchone()
        need(execution is not None and execution['outcome'] is not None,'RELEASE_RECOVERY_EVIDENCE_CHANGED')
        context=json.loads(execution['context']);outcome=json.loads(execution['outcome']);proof=outcome['absence']
        recoveries=d.execute('SELECT * FROM release_recoveries WHERE action_id=?',
                             (row['id'],)).fetchall()
        need(bool(recoveries),'RELEASE_RECOVERY_EVIDENCE_CHANGED')
        for r in recoveries:self.historical_recovery(d,r)
        need(digest(context)==execution['context_digest']
             and context['manifestDigest']==json.loads(row['job'])['manifestDigest']
             and outcome['state']=='STOP_BEFORE_EFFECT'
             and all(outcome[k]==context[k] for k in ('attemptId','intentDigest','pairDigest'))
             and digest(proof)==outcome['receiptDigest'] and matches(HEX,outcome.get('archiveDigest'))
             and proof['result']=='PROTECTED_PAIR_BEGIN_NOT_APPLIED'
             and proof['intentDigest']==context['intentDigest']
             and proof['receipts'] is None
             and proof['revoked'] is True and proof['expired'] is True,
             'RELEASE_RECOVERY_EVIDENCE_CHANGED')
        from .release_check_worker import unused_absence_checked
        unused_absence_checked(proof,context)
        return context,outcome

    def replacement_for(self,d,row):
        # The previous action is retained transactionally. A missing link
        # is NOT treated as an ordinary first action if history exists.
        archived=d.execute('SELECT rowid FROM release_action_history WHERE id=?',(row['id'],)).fetchone()
        prior=d.execute('SELECT * FROM release_action_history WHERE release_id=? AND (? IS NULL OR rowid<?) '
                        'ORDER BY rowid DESC LIMIT 1',(row['release_id'],archived[0] if archived else None,
                                                       archived[0] if archived else None)).fetchone()
        link=d.execute('SELECT * FROM release_replacements WHERE action_id=?',(row['id'],)).fetchone()
        stored=json.loads(link['proof']) if link is not None else None
        drift=stored is not None and 'retirementDigest' in stored
        if drift:
            linked=self.row(d,link['prior_action_id']) or self.history(d,link['prior_action_id'])
            need(linked is not None and linked['id']!=row['id']
                 and (prior is None or prior['id']==linked['id'])
                 and (linked['release_id']!=row['release_id'] or prior is not None)
                 and matches(HEX,stored['retirementDigest']),'RELEASE_REPLACEMENT_HISTORY_CHANGED')
            prior=linked
        elif prior is None:
            need(link is None,'RELEASE_REPLACEMENT_HISTORY_CHANGED')
            return None
        need(link is not None and link['prior_action_id']==prior['id']
             and prior['owner']==row['owner'] and prior['actor']==row['actor'],
             'RELEASE_REPLACEMENT_HISTORY_CHANGED')
        context,outcome=self.protected_stop(d,prior)
        need(drift or outcome['absence']['exactPredecessor'] is True,'RELEASE_REPLACEMENT_HISTORY_CHANGED')
        proof={'releaseId':row['release_id'],'actionId':row['id'],'jobDigest':row['digest'],
               'priorActionId':prior['id'],'priorJobDigest':prior['digest'],
               'priorAttemptId':context['attemptId'],'priorReceiptDigest':outcome['receiptDigest'],
               'priorArchiveDigest':outcome['archiveDigest']}
        if drift:proof['retirementDigest']=stored['retirementDigest']
        need(stored==proof and link['proof_digest']==digest(proof),
             'RELEASE_REPLACEMENT_HISTORY_CHANGED')
        return proof

    def _archive_predecessor(self,d,job,c,drift=None):
        current=d.execute('SELECT * FROM release_actions WHERE release_id=?',(job['releaseId'],)).fetchone()
        if drift is not None:
            need(type(drift) is dict and set(drift)=={'priorActionId','priorAttemptId','retirementDigest'}
                 and matches(HEX,drift['retirementDigest']),'RELEASE_REPLACEMENT_HISTORY_CHANGED')
            prior=self.row(d,drift['priorActionId']) or self.history(d,drift['priorActionId'])
            need(prior is not None and self.row(d,prior['id']) is not None
                 and (current is None or current['id']==prior['id'])
                 and (prior['release_id']!=job['releaseId'] or current is not None),
                 'RELEASE_REPLACEMENT_HISTORY_CHANGED')
        else:prior=current
        if prior is None:return
        old=json.loads(prior['job'])
        context,outcome=self.protected_stop(d,prior)
        self.replacement_for(d,prior)
        need(prior['owner']==c['owner'] and prior['actor']==c['actor']
             and job['controllerSha256']==old['controllerSha256']
             and job['manifestDigest']!=old['manifestDigest'],'RELEASE_ORIGINAL_ACTION_REQUIRED')
        if drift is None:
            need(outcome['absence']['exactPredecessor'] is True and job['sourceSha']==old['sourceSha'],
                 'RELEASE_ORIGINAL_ACTION_REQUIRED')
        else:need(drift['priorAttemptId']==context['attemptId'],'RELEASE_REPLACEMENT_HISTORY_CHANGED')
        # Both routes retain the original row. Moving a cross-release
        # predecessor as well makes a missing successor link detectable by
        # ledger_complete without depending on an external inventory read.
        need(d.execute('INSERT INTO release_action_history SELECT * FROM release_actions WHERE id=?',
                       (prior['id'],)).rowcount==1,'RELEASE_HISTORY_CHANGED')
        need(d.execute('DELETE FROM release_actions WHERE id=?',(prior['id'],)).rowcount==1,
             'RELEASE_HISTORY_CHANGED')
        link={'releaseId':job['releaseId'],'actionId':job['actionId'],'jobDigest':digest(job),
              'priorActionId':prior['id'],'priorJobDigest':prior['digest'],
              'priorAttemptId':context['attemptId'],'priorReceiptDigest':outcome['receiptDigest'],
               'priorArchiveDigest':outcome['archiveDigest']}
        if drift is not None:link['retirementDigest']=drift['retirementDigest']
        d.execute('INSERT INTO release_replacements VALUES (?,?,?,?)',
                  (job['actionId'],prior['id'],canonical(link).decode(),digest(link)))

    def accept(self,job,proof):
        job=exact_job(job);c=verify_proof(job,proof,self.key,stage='accept',now=int(self.clock()))
        with self.admission(job,c,'accept') as allowed:
            need(allowed is True,'RELEASE_ADMISSION_DENIED')
            drift=self.drift_predecessor(job) if self.drift_predecessor is not None else None
            with self.db() as d:
                d.execute('BEGIN IMMEDIATE')
                # An unresolved release is not a generic job queue.
                verify_proof(job,proof,self.key,stage='accept',now=int(self.clock()))
                need(self.ledger_complete(d),'RELEASE_RECOVERY_STORE_UNCONFIRMED')
                row=self.row(d,job['actionId'])
                if row is None:
                    historical=self.history(d,job['actionId'])
                    if historical is not None:
                        self.exact_row(historical,job,c)
                        self.protected_stop(d,historical)
                        return self.public(historical)
                    predecessor=d.execute('SELECT * FROM release_actions WHERE release_id=?',(job['releaseId'],)).fetchone()
                    if predecessor is not None:self.protected_stop(d,predecessor)
                    need(not self.delivery_unresolved(d) and not d.execute("SELECT 1 FROM release_actions WHERE state IN ('HELD','RELEASED','CLAIMED','DISPATCHED','RECOVERY_REQUIRED') LIMIT 1").fetchone(),
                         'RELEASE_OTHER_ACTION_UNRESOLVED')
                    self._archive_predecessor(d,job,c,drift)
                if row:
                    self.exact_row(row,job,c)
                    if row['state']!='HELD':
                        return self.public(row)
                prior=d.execute('SELECT * FROM release_approvals WHERE id=?',(c['approvalId'],)).fetchone()
                b=binding(c)
                if prior:
                    need(row is not None and prior['action_id']==job['actionId']
                         and prior['binding']==b and row['binding']==b,
                         'RELEASE_APPROVAL_REPLAY')
                    return self.public(row)
                # A HELD action may be reapproved; old proof cannot replace it.
                d.execute('INSERT INTO release_approvals VALUES (?,?,?)',
                          (c['approvalId'],job['actionId'],b))
                if row:
                    d.execute('UPDATE release_actions SET claims=?,binding=? WHERE id=?',
                              (canonical(c).decode(),b,job['actionId']))
                else:
                    d.execute('INSERT INTO release_actions(id,release_id,job,digest,owner,actor,claims,binding,state) VALUES (?,?,?,?,?,?,?,?,?)',
                              (job['actionId'],job['releaseId'],canonical(job).decode(),digest(job),c['owner'],c['actor'],
                               canonical(c).decode(),b,'HELD'))
                return self.public(self.row(d,job['actionId']))

    def request_recovery(self,job,proof):
        """Fence the exact original action, never issue a launch permission.

        Only the authenticated historical decision can request recovery.
        Missing row plus an orphaned acceptance/execution record is not a
        pristine store: leave UNKNOWN. The independent worker must still
        prove the original outcome from the stock controller.
        """
        job=exact_job(job);c=verify_proof(job,proof,self.key,stage='recover',now=int(self.clock()))
        need(self.boundary is not None,'RELEASE_WORKER_REQUIRED')
        with self.admission(job,c,'recover') as allowed:
            need(allowed is True,'RELEASE_RECOVERY_DENIED')
            drift=self.drift_predecessor(job) if self.drift_predecessor is not None else None
            with self.db() as d:
                d.execute('BEGIN IMMEDIATE')
                verify_proof(job,proof,self.key,stage='recover',now=int(self.clock()))
                need(self.ledger_complete(d),'RELEASE_RECOVERY_STORE_UNCONFIRMED')
                row=self.row(d,job['actionId'])
                if row is not None:
                    self.exact_row(row,job,c)
                    original=json.loads(row['claims'])
                    need(all(original[k]==c[k] for k in ('approvalId','jobDigest','owner','actor',
                                                         'admissionDigest','decisionDigest')),
                         'RELEASE_RECOVERY_APPROVAL_CHANGED')
                    if row['state'] in ('HELD','RELEASED') or (row['state']=='STOP_BEFORE_EFFECT' and row['stop_reason'] in PRELAUNCH_STOPS):
                        # An explicit original owner recovery may fence an
                        # accepted but not dispatched action. Late release
                        # and claim cannot win after this transaction.
                        # A prelaunch stop alone grants nothing. Re-open only
                        # reconciliation, never dispatch, and require the
                        # same protected stock absence as a DISPATCHED job.
                        need(not d.execute('SELECT 1 FROM release_check_execution WHERE action_id=?',(row['id'],)).fetchone()
                             and not d.execute("SELECT 1 FROM release_actions WHERE id!=? AND state IN "
                                               "('HELD','RELEASED','CLAIMED','DISPATCHED','RECOVERY_REQUIRED') LIMIT 1",
                                               (row['id'],)).fetchone(),
                             'RELEASE_RECOVERY_STORE_UNCONFIRMED')
                        d.execute("UPDATE release_actions SET state='RECOVERY_REQUIRED' WHERE id=?",(row['id'],))
                    elif row['state'] in ('STOP_BEFORE_EFFECT','CHECK_SEALED'):
                        return self.public(row)
                    else:
                        need(row['state'] in ('DISPATCHED','RECOVERY_REQUIRED'),
                             'RELEASE_RECOVERY_STATE_CHANGED')
                else:
                    historical=self.history(d,job['actionId'])
                    if historical is not None:
                        self.exact_row(historical,job,c);self.protected_stop(d,historical)
                        return self.public(historical)
                    need(not d.execute('SELECT 1 FROM release_approvals WHERE action_id=? OR id=?',
                                           (job['actionId'],c['approvalId'])).fetchone()
                         and not d.execute('SELECT 1 FROM release_check_execution WHERE action_id=?',(job['actionId'],)).fetchone()
                         and not d.execute('SELECT 1 FROM release_recoveries WHERE action_id=?',(job['actionId'],)).fetchone(),
                         'RELEASE_RECOVERY_STORE_UNCONFIRMED')
                    need(not d.execute("SELECT 1 FROM release_actions WHERE state IN "
                                       "('HELD','RELEASED','CLAIMED','DISPATCHED','RECOVERY_REQUIRED') LIMIT 1").fetchone(),
                         'RELEASE_OTHER_ACTION_UNRESOLVED')
                    self._archive_predecessor(d,job,c,drift)
                    # The tombstone wins against late accept/release under
                    # the same SQLite writer transaction. It is not STOP.
                    d.execute('INSERT INTO release_actions(id,release_id,job,digest,owner,actor,claims,binding,state) '
                              'VALUES (?,?,?,?,?,?,?,?,?)',
                              (job['actionId'],job['releaseId'],canonical(job).decode(),digest(job),
                               c['owner'],c['actor'],canonical(c).decode(),binding(c),'RECOVERY_REQUIRED'))
                prior=d.execute('SELECT * FROM release_recoveries WHERE binding=?',(binding(c),)).fetchone()
                if prior is None:
                    d.execute('INSERT INTO release_recoveries VALUES (?,?,?,?)',
                              (job['actionId'],canonical(c).decode(),binding(c),canonical(proof).decode()))
                    d.execute('INSERT INTO release_recovery_key_ids VALUES (?,?)',(binding(c),self.key_digest))
                else:
                    # Identical requests may read their existing receipt; a
                    # new key never silently changes a historical signature.
                    need(json.loads(prior['proof'])==proof,'RELEASE_RECOVERY_KEY_CHANGED')
                    self.historical_recovery(d,prior)
                return self.public(self.row(d,job['actionId']))

    def issue_check_effect(self,job,context):
        """One short permit for the positively durable RELEASED->DISPATCHED
        mapping. The caller retains the original permit before launching.
        No HTTP route or generic proof signer. Current Core authority is
        independently mandatory inside the stock controller.
        """
        from .release_check_worker import context_checked
        job=exact_job(job);context=context_checked(context,job)
        need(self.boundary is not None,'RELEASE_WORKER_REQUIRED')
        with self.boundary.hold(),self.db(readonly=True) as db:
            need(self.ledger_complete(db),'RELEASE_RECOVERY_STORE_UNCONFIRMED')
            row=self.row(db,job['actionId'])
            saved=db.execute('SELECT context,context_digest,outcome FROM release_check_execution WHERE action_id=?',(job['actionId'],)).fetchone()
            need(row is not None and row['state']=='DISPATCHED' and row['digest']==digest(job)
                 and saved is not None and saved['outcome'] is None and json.loads(saved['context'])==context
                 and saved['context_digest']==digest(context),'RELEASE_STATE_CHANGED')
            original=json.loads(row['claims'])
            need(original['stage']=='accept' and row['binding']==binding(original),'RELEASE_APPROVAL_CHANGED')
            now=int(self.clock())
            claims={**original,'stage':'effect','issuedAt':now,'expiresAt':now+300}
            return {'claims':claims,'mac':hmac.new(self.key,DOMAIN+canonical(claims),hashlib.sha256).hexdigest()}

    def release(self,job,proof):
        job=exact_job(job)
        stage=proof.get('claims',{}).get('stage') if type(proof) is dict else None
        need(stage=='release' or stage=='continue-release' and self.boundary is not None,'RELEASE_PROOF_INVALID')
        c=verify_proof(job,proof,self.key,stage=stage,now=int(self.clock()))
        with self.admission(job,c,stage) as allowed:
            need(allowed is True,'RELEASE_ADMISSION_DENIED')
            with self.db() as d:
                d.execute('BEGIN IMMEDIATE')
                verify_proof(job,proof,self.key,stage=stage,now=int(self.clock()))
                need(self.ledger_complete(d),'RELEASE_RECOVERY_STORE_UNCONFIRMED')
                row=self.row(d,job['actionId'])
                need(row is not None,'RELEASE_ACCEPT_REQUIRED')
                self.exact_row(row,job,c)
                original=json.loads(row['claims'])
                # Explicit same-decision continuation is accepted only by
                # the v2 protected composition. Preserve the old immutable
                # acceptance and all audit records; do not renew them.
                need(original['stage']=='accept' and
                     (row['binding']==binding(c) if stage=='release' else
                      row['state'] in ('HELD','RELEASED') and all(original[k]==c[k] for k in
                       ('approvalId','jobDigest','owner','actor','admissionDigest','decisionDigest'))),
                     'RELEASE_APPROVAL_CHANGED')
                if row['state']=='HELD':
                    d.execute("UPDATE release_actions SET state='RELEASED' WHERE id=?",(job['actionId'],))
                return self.public(self.row(d,job['actionId']))

    def claim(self,ident):
        """Independent trusted worker only. Never exposed by HTTP.
        An ambiguous DISPATCHED intent is NOT reclaimed, including after restart.
        Host must reconcile original protected context before any continuation.
        """
        need(self.boundary is None,'RELEASE_WORKER_REQUIRED')
        need(matches(UUID,ident))
        with self.db() as d:
            row=self.row(d,ident)
        if row is None or row['state']!='RELEASED':
            return None
        job=json.loads(row['job']);c=json.loads(row['claims'])
        with self.admission(job,c,'claim') as allowed:
            with self.db() as d:
                d.execute('BEGIN IMMEDIATE')
                current=self.row(d,ident)
                if current is None or current['state']!='RELEASED' or current['binding']!=row['binding']:
                    return None
                if allowed is not True or not c['issuedAt']<=int(self.clock())<c['expiresAt']:
                    d.execute("UPDATE release_actions SET state='STOP_BEFORE_EFFECT' WHERE id=?",(ident,))
                    return None
                d.execute("UPDATE release_actions SET state='DISPATCHED' WHERE id=?",(ident,))
                return {'job':job,'approvalId':c['approvalId'],'jobDigest':row['digest']}

    def status(self,ident,*,owner,actor):
        return self._status(ident,owner=owner,actor=actor,by_release=False)

    def status_release(self,ident,*,owner,actor):
        return self._status(ident,owner=owner,actor=actor,by_release=True)

    def _status(self,ident,*,owner,actor,by_release):
        need(matches(UUID,ident) and type(owner) is str and matches(NAME,actor))
        with self.db(readonly=True) as d:
            d.execute('BEGIN')
            if self.existing_ledger is not None:need(self.ledger_complete(d),'RELEASE_RECOVERY_STORE_UNCONFIRMED')
            if by_release:
                row=d.execute('SELECT * FROM release_actions WHERE release_id=?',(ident,)).fetchone()
            else:
                row=self.row(d,ident) or self.history(d,ident)
            if row is None or row['owner']!=owner or row['actor']!=actor:
                return {('releaseId' if by_release else 'actionId'):ident,'state':'NOT_FOUND'}
            result=self.public(row)
            link=self.replacement_for(d,row)
            if link is not None and row['state'] in ('DISPATCHED','RECOVERY_REQUIRED','STOP_BEFORE_EFFECT','CHECK_SEALED'):
                result['replacementBinding']=link
            if row['state']=='STOP_BEFORE_EFFECT':
                result['stopReason']=row['stop_reason'] or 'ADMISSION_DENIED'
                if result['stopReason']=='PROTECTED_UNUSED':self.protected_stop(d,row)
            execution=d.execute('SELECT context,context_digest,outcome FROM release_check_execution WHERE action_id=?',(row['id'],)).fetchone()
            recovery=d.execute('SELECT 1 FROM release_recoveries WHERE action_id=?',(row['id'],)).fetchone()
            if recovery is not None and row['state'] in ('DISPATCHED','RECOVERY_REQUIRED'):
                result['recoveryRequested']=True
        if execution is not None:
            context=json.loads(execution['context'])
            need(digest(context)==execution['context_digest'],'RELEASE_CONTEXT_CHANGED')
            result['contextBinding']=context
            outcome=json.loads(execution['outcome']) if execution['outcome'] else {'state':'UNKNOWN'}
            if outcome.get('state')=='STOP_BEFORE_EFFECT':
                proof=outcome['absence']
                need(digest(proof)==outcome['receiptDigest']
                     and proof['result']=='PROTECTED_PAIR_BEGIN_NOT_APPLIED'
                     and proof['intentDigest']==context['intentDigest']
                     and proof['receipts'] is None and type(proof['exactPredecessor']) is bool
                     and proof['revoked'] is True and proof['expired'] is True,
                     'RELEASE_RECOVERY_EVIDENCE_CHANGED')
                outcome={k:outcome[k] for k in ('state','attemptId','intentDigest','pairDigest','receiptDigest','archiveDigest')}
            if 'delivery' in outcome:
                from .release_check_worker import delivery_checked,delivery_summary
                result['deliveryOutcome']=delivery_summary(delivery_checked(
                    outcome.pop('delivery'),context,outcome['receiptDigest']))
            result['controllerOutcome']=outcome
        return result
