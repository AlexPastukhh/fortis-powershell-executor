"""Existing-only identity pin for the two protected host SQLite ledgers.

The owner-private profile pins the original volume/file identity across
process restarts. Windows holds a native no-delete lease across each SQLite
connection. POSIX is a local fixture of the identity checks, not a Windows
ACL/lifetime proof. An immutable legacy snapshot is also pinned by digest.
No enrollment, migration, repair, or creation is performed here.
"""
from contextlib import ExitStack, contextmanager
import hashlib
import os
from pathlib import Path
import sqlite3
import stat
import re
import json
import uuid


class LedgerDenied(ValueError):
    pass


def require(ok,code='RELEASE_LEDGER_UNCONFIRMED'):
    if not ok:raise LedgerDenied(code)


@contextmanager
def file_lease(path):
    path=Path(path)
    require(path.is_absolute(),'RELEASE_LEDGER_PATH_INVALID')
    if os.name=='nt':
        from .windows_release_lifetime import ledger_file
        from .release_handoff import ReleaseDenied
        with ExitStack() as stack:
            try:pair=stack.enter_context(ledger_file(path))
            except ReleaseDenied as exc:raise LedgerDenied(str(exc)) from exc
            # Only acquisition errors belong to the ledger adapter. Preserve
            # the caller's own domain exception and release the native lease.
            yield pair
        return
    require(os.name=='posix','RELEASE_LEDGER_IDENTITY_UNSUPPORTED')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_ino>0)
        yield fd,{'volume':str(info.st_dev),'file':str(info.st_ino),'created':'0'}
    finally:os.close(fd)


def file_digest(fd):
    h=hashlib.sha256()
    os.lseek(fd,0,os.SEEK_SET)
    while True:
        block=os.read(fd,1024*1024)
        if not block:break
        h.update(block)
    return h.hexdigest()


class ExistingLedger:
    def __init__(self,path,pin,*,readonly,validate):
        self.path=Path(path)
        self.readonly=readonly
        self.validate=validate
        fields={'volume','file','created'}|({'sha256'} if readonly else {'instanceId'})
        require(type(pin) is dict and set(pin)==fields and type(readonly) is bool
                and all(type(pin[k]) is str and pin[k].isdigit() and len(pin[k])<=40
                        for k in ('volume','file','created'))
                and int(pin['file'])>0 and callable(validate),'RELEASE_LEDGER_PIN_INVALID')
        if readonly:
            require(type(pin['sha256']) is str and len(pin['sha256'])==64
                    and all(c in '0123456789abcdef' for c in pin['sha256']),'RELEASE_LEDGER_PIN_INVALID')
        else:
            require(type(pin['instanceId']) is str,'RELEASE_LEDGER_PIN_INVALID')
            try:valid=str(uuid.UUID(pin['instanceId']))==pin['instanceId']
            except ValueError:valid=False
            require(valid,'RELEASE_LEDGER_PIN_INVALID')
        self.pin=dict(pin)

    @staticmethod
    def observe(path,*,readonly):
        """Read-only observation for a separately authorized owner preflight.
        Never called to replace a missing or mismatched startup pin.
        """
        with file_lease(path) as (fd,identity):
            if readonly:return {**identity,'sha256':file_digest(fd)}
            db=sqlite3.connect(Path(path).as_uri()+'?mode=ro',uri=True)
            try:
                db.execute('PRAGMA query_only=ON')
                rows=db.execute('SELECT instance_id FROM release_key_epoch').fetchall()
                require(len(rows)==1,'RELEASE_LEDGER_INSTANCE_UNCONFIRMED')
                return {**identity,'instanceId':rows[0][0]}
            finally:db.close()

    def _match(self,fd,identity):
        expected={k:v for k,v in self.pin.items() if k not in ('sha256','instanceId')}
        require(identity==expected,'RELEASE_LEDGER_IDENTITY_CHANGED')
        if self.readonly:
            require(file_digest(fd)==self.pin['sha256'],'RELEASE_LEGACY_LEDGER_CHANGED')
        # A retained WAL or rollback journal is not a proven frozen legacy
        # snapshot. Do not recover it or create sidecars on a RO read.
        if self.readonly:
            require(not any(Path(str(self.path)+suffix).exists() for suffix in ('-wal','-shm','-journal')),
                    'RELEASE_LEGACY_LEDGER_NOT_QUIESCENT')

    @contextmanager
    def connect(self,*,readonly=None):
        mode=self.readonly if readonly is None else readonly
        require(not self.readonly or mode,'RELEASE_LEGACY_LEDGER_READONLY')
        try:
            with file_lease(self.path) as (fd,identity):
                self._match(fd,identity)
                db=sqlite3.connect(self.path.as_uri()+'?mode='+('ro' if mode else 'rw'),uri=True,timeout=10)
                db.row_factory=sqlite3.Row
                try:
                    if mode:db.execute('PRAGMA query_only=ON')
                    else:db.execute('PRAGMA synchronous=FULL')
                    with db:
                        # Validate a consistent read snapshot before exposing
                        # the connection. Mutating callers still check their
                        # current admission/history in their own transaction.
                        db.execute('BEGIN')
                        require([r[0] for r in db.execute('PRAGMA quick_check')]==['ok'],'RELEASE_LEDGER_CORRUPT')
                        require(self.validate(db) is True,'RELEASE_LEDGER_HISTORY_UNCONFIRMED')
                        db.rollback()
                        with file_lease(self.path) as (current,current_id):self._match(current,current_id)
                        yield db
                        # Check before transaction commit, not only after
                        # the caller receives a status or effect result.
                        with file_lease(self.path) as (current,current_id):self._match(current,current_id)
                finally:db.close()
        except (OSError,sqlite3.Error) as exc:
            raise LedgerDenied('RELEASE_LEDGER_UNCONFIRMED') from exc


def legacy_history(db):
    """Preserve both legacy tables and receipt relationships, no DDL."""
    tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if tables not in ({'shell_receipts'},{'shell_receipts','shell_machine_bindings'}):return False
    if [r[1] for r in db.execute('PRAGMA table_info(shell_receipts)')]!=['request_id','command_sha256','state','result']:return False
    if 'shell_machine_bindings' in tables:
        if [r[1] for r in db.execute('PRAGMA table_info(shell_machine_bindings)')]!=['request_id','actor','target','core_fingerprint','binding_sha256']:return False
        if db.execute('SELECT 1 FROM shell_machine_bindings b LEFT JOIN shell_receipts r ON r.request_id=b.request_id WHERE r.request_id IS NULL LIMIT 1').fetchone():return False
    from .owner_shell import UUID
    if 'shell_machine_bindings' in tables:
        from .machine_proof import canonical
        for row in db.execute('SELECT b.*,r.command_sha256 FROM shell_machine_bindings b '
                              'JOIN shell_receipts r ON r.request_id=b.request_id'):
            ident,actor,target,fingerprint,binding,sha=tuple(row)
            if (not all(type(v) is str for v in (ident,actor,target,fingerprint,binding,sha))
                    or not re.fullmatch(r'[0-9a-f]{64}',fingerprint)
                    or not re.fullmatch(r'[a-z][a-z0-9-]{0,63}',actor)
                    or not re.fullmatch(r'[a-z][a-z0-9-]{0,63}',target)
                    or binding!=hashlib.sha256(canonical({
                        'requestId':ident,'commandSha256':sha,'actor':actor,
                        'target':target,'coreFingerprint':fingerprint})).hexdigest()):return False
    for row in db.execute('SELECT * FROM shell_receipts'):
        ident,sha,state,raw=tuple(row)
        if (not isinstance(ident,str) or not UUID.fullmatch(ident)
                or not isinstance(sha,str) or not re.fullmatch(r'[0-9a-f]{64}',sha)
                or state not in ('DISPATCHED','UNCERTAIN','EXECUTED','FAILED')):return False
        if raw is None:
            if state!='DISPATCHED':return False
        else:
            try:receipt=json.loads(raw)
            except (TypeError,ValueError):return False
            if (not isinstance(receipt,dict) or receipt.get('requestId')!=ident
                    or receipt.get('state')!=state or receipt.get('commandSha256')!=sha
                    or type(receipt.get('checkedAt')) is not str):return False
            common={'requestId','state','commandSha256','checkedAt'}
            if state=='UNCERTAIN':
                if set(receipt)!=common|{'error'} or receipt['error']!='SHELL_OUTCOME_UNCONFIRMED':return False
            elif state in ('EXECUTED','FAILED'):
                if (set(receipt)!=common|{'exitCode','stdout','stderr','stdoutTruncated','stderrTruncated'}
                        or type(receipt['exitCode']) is not int
                        or (receipt['exitCode']==0)!=(state=='EXECUTED')
                        or any(type(receipt[k]) is not str for k in ('stdout','stderr'))
                        or any(type(receipt[k]) is not bool for k in ('stdoutTruncated','stderrTruncated'))):return False
            else:return False
    return True


def legacy_quiescent(db):
    return legacy_history(db) and db.execute("SELECT 1 FROM shell_receipts WHERE state NOT IN ('EXECUTED','FAILED') LIMIT 1").fetchone() is None


class ContinuingLegacyLedger:
    """Controlled append-only transition from the exact adopted legacy pin.

    The external owner-private journal contains only digests and scoped
    receipt identity, never command/output bytes. Each committed transition
    changes exactly one admitted receipt (and its exact machine binding).
    A pending transition survives loss of acknowledgement; only its exact
    old or exact intended new logical history can settle it. No arbitrary
    re-pin, database recreation, or automatic SQLite crash recovery.
    """
    DOMAIN=b'fortis:shell-ledger-continuity:v1\n'

    def __init__(self,path,pin,journal,*,key,trusted):
        self.path=Path(path);self.pin=dict(pin);self.journal=Path(journal)
        self.key=key;self.trusted=trusted
        self.readonly=True
        ExistingLedger(self.path,self.pin,readonly=True,validate=legacy_history)
        require(type(key) is bytes and len(key)>=32 and callable(trusted),'RELEASE_LEDGER_PIN_INVALID')
        require(self.journal.is_absolute() and self.trusted(self.journal) is True,
                'RELEASE_SHELL_CONTINUITY_REQUIRED')
        with file_lease(self.journal) as (_,identity):self.journal_identity=identity
        self._chain()

    @staticmethod
    def _canonical(value):
        return json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(',',':'),allow_nan=False).encode('ascii')

    @classmethod
    def _digest(cls,value):return hashlib.sha256(cls._canonical(value)).hexdigest()

    def _mac(self,value):
        import hmac
        return hmac.new(self.key,self.DOMAIN+self._canonical(value),hashlib.sha256).hexdigest()

    def _chain(self,*,tracked=None):
        import hmac
        require(self.trusted(self.journal) is True,'RELEASE_SHELL_CONTINUITY_REQUIRED')
        with file_lease(self.journal) as (fd,identity):
            require(identity==self.journal_identity,'RELEASE_SHELL_CONTINUITY_IDENTITY_CHANGED')
            require(os.fstat(fd).st_size<=64*1024*1024,'RELEASE_SHELL_CONTINUITY_LIMIT')
            with os.fdopen(os.dup(fd),'rb') as stream:raw=stream.read(64*1024*1024+1)
        require(not raw or raw.endswith(b'\n'),'RELEASE_SHELL_CONTINUITY_TORN')
        pin=dict(self.pin);tip=self._digest({'base':self.pin});pending=None
        for line in raw.splitlines():
            try:row=json.loads(line)
            except ValueError as exc:raise LedgerDenied('RELEASE_SHELL_CONTINUITY_TORN') from exc
            require(type(row) is dict and set(row)=={'entry','mac'} and self._canonical(row)==line
                    and hmac.compare_digest(self._mac(row['entry']),row['mac']),
                    'RELEASE_SHELL_CONTINUITY_CHANGED')
            entry=row['entry']
            require(entry['previous']==tip and entry['base']==self._digest(self.pin),'RELEASE_SHELL_CONTINUITY_CHANGED')
            if entry['kind']=='PENDING':
                require(pending is None and entry['beforePin']==pin,'RELEASE_SHELL_CONTINUITY_CHANGED')
                pending=entry
            else:
                require(pending is not None and entry['pendingDigest']==self._digest(pending)
                        and entry['kind'] in ('COMMITTED','NO_DB_EFFECT'),'RELEASE_SHELL_CONTINUITY_CHANGED')
                after=entry['afterPin']
                require(set(after)==set(pin) and all(after[k]==pin[k] for k in ('volume','file','created'))
                        and re.fullmatch(r'[0-9a-f]{64}',after['sha256']) is not None
                        and (entry['kind']!='NO_DB_EFFECT' or after==pin),'RELEASE_SHELL_CONTINUITY_CHANGED')
                if tracked is not None and entry['kind']=='COMMITTED' and pending['stage']=='RESERVE':
                    require(pending['before']['receipt'] is None,'RELEASE_SHELL_CONTINUITY_CHANGED')
                    tracked[pending['requestId']]=pending['after']['receipt'][1]
                pin=after;pending=None
            tip=self._digest(row)
        return pin,tip,pending

    def _append(self,entry,tip):
        require(self.trusted(self.journal) is True,'RELEASE_SHELL_CONTINUITY_REQUIRED')
        value={**entry,'previous':tip,'base':self._digest(self.pin)}
        row={'entry':value,'mac':self._mac(value)}
        # The existing host exclusion is mandatory at all mutation callers.
        # No truncation, replacement, or creation of this adopted file.
        with file_lease(self.journal) as (_,identity):
            require(identity==self.journal_identity,'RELEASE_SHELL_CONTINUITY_IDENTITY_CHANGED')
            fd=os.open(self.journal,os.O_WRONLY|os.O_APPEND|getattr(os,'O_BINARY',0)|getattr(os,'O_NOFOLLOW',0))
            with os.fdopen(fd,'ab') as stream:
                stream.write(self._canonical(row)+b'\n');stream.flush();os.fsync(stream.fileno())
        return value,self._digest(row)

    @classmethod
    def _snapshot(cls,db,ident):
        require(legacy_history(db) and db.execute('PRAGMA quick_check').fetchall()[0][0]=='ok',
                'RELEASE_LEDGER_HISTORY_UNCONFIRMED')
        tables=sorted(r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'"))
        prefix=hashlib.sha256()
        receipt=None;binding=None
        for table in tables:
            for row in db.execute('SELECT * FROM '+table+' ORDER BY request_id'):
                r=list(row)
                if table=='shell_receipts' and r[3] is not None:
                    r[3]=hashlib.sha256(r[3].encode('utf-8')).hexdigest()
                if r[0]==ident:
                    if table=='shell_receipts':receipt=r
                    else:binding=r
                else:prefix.update(cls._canonical([table,r])+b'\n')
        return {'tables':tables,'prefixDigest':prefix.hexdigest(),'receipt':receipt,'binding':binding}

    def _observe(self,ident):
        # No WAL/journal recovery or implicit creation; verify original
        # physical identity before reading the known exact logical history.
        require(not any(Path(str(self.path)+s).exists() for s in ('-wal','-shm','-journal')),
                'RELEASE_LEGACY_LEDGER_NOT_QUIESCENT')
        with file_lease(self.path) as (fd,identity):
            require(identity=={k:self.pin[k] for k in ('volume','file','created')},'RELEASE_LEDGER_IDENTITY_CHANGED')
            before=file_digest(fd)
            db=sqlite3.connect(self.path.as_uri()+'?mode=ro',uri=True)
            try:
                db.execute('PRAGMA query_only=ON');db.execute('BEGIN')
                snap=self._snapshot(db,ident)
            finally:db.close()
            require(file_digest(fd)==before,'RELEASE_LEGACY_LEDGER_CHANGED')
        return {**identity,'sha256':before},snap

    def settle_pending(self):
        """Under the original host exclusion. No shell dispatch here."""
        pin,tip,pending=self._chain()
        if pending is None:
            actual,_=self._observe('')
            require(actual==pin,'RELEASE_LEGACY_LEDGER_CHANGED')
            return
        actual,snap=self._observe(pending['requestId'])
        if actual==pin and snap==pending['before']:
            kind='NO_DB_EFFECT'
        elif actual!=pin and snap==pending['after']:
            kind='COMMITTED'
        else:raise LedgerDenied('RELEASE_SHELL_CONTINUITY_ORIGINAL_UNCONFIRMED:'+pending['requestId'])
        self._append({'kind':kind,'pendingDigest':self._digest(pending),'afterPin':actual},tip)

    def tracked(self):
        result={}
        _,_,pending=self._chain(tracked=result)
        require(pending is None,'RELEASE_SHELL_CONTINUITY_PENDING')
        return result

    @contextmanager
    def connect(self,*,readonly=None):
        require(readonly is not False,'RELEASE_LEGACY_LEDGER_READONLY')
        pin,_,pending=self._chain()
        require(pending is None,'RELEASE_SHELL_CONTINUITY_PENDING')
        with ExistingLedger(self.path,pin,readonly=True,validate=legacy_history).connect() as db:
            yield db

    @contextmanager
    def mutate(self,ident,sha,*,stage,binding=None,receipt=None):
        """Exact two existing ShellWorker writes, not a general rw handle."""
        require(stage in ('RESERVE','RESULT'),'RELEASE_SHELL_CONTINUITY_STAGE')
        self.settle_pending()
        pin,tip,pending=self._chain()
        require(pending is None,'RELEASE_SHELL_CONTINUITY_PENDING')
        actual,before=self._observe(ident)
        require(actual==pin,'RELEASE_LEGACY_LEDGER_CHANGED')
        expected={**before}
        if stage=='RESERVE':
            if before['receipt'] is None:
                expected['receipt']=[ident,sha,'DISPATCHED',None]
                expected['binding']=binding
                if binding is not None:expected['tables']=sorted(set(before['tables'])|{'shell_machine_bindings'})
            # Existing UUID is readback only; not a new receipt or DDL.
        else:
            require(before['receipt']==[ident,sha,'DISPATCHED',None] and type(receipt) is str,
                    'RELEASE_SHELL_CONTINUITY_RESULT_CHANGED')
            state=json.loads(receipt)['state']
            expected['receipt']=[ident,sha,state,hashlib.sha256(receipt.encode('utf-8')).hexdigest()]
        with file_lease(self.path) as (fd,identity):
            require(identity=={k:pin[k] for k in ('volume','file','created')} and file_digest(fd)==pin['sha256'],
                    'RELEASE_LEGACY_LEDGER_CHANGED')
            db=sqlite3.connect(self.path.as_uri()+'?mode=rw',uri=True,timeout=10)
            try:
                db.execute('PRAGMA synchronous=FULL')
                db.execute('BEGIN IMMEDIATE')
                require(self._snapshot(db,ident)==before,'RELEASE_LEGACY_LEDGER_CHANGED')
                yield db
                require(db.in_transaction,'RELEASE_SHELL_CONTINUITY_TRANSACTION_LOST')
                require(self._snapshot(db,ident)==expected,'RELEASE_SHELL_CONTINUITY_DELTA_CHANGED')
                if expected==before:
                    db.rollback()
                    return
                # Durable exact intent precedes SQLite commit.
                prepared,new_tip=self._append({'kind':'PENDING','requestId':ident,'stage':stage,
                    'beforePin':pin,'before':before,'after':expected},tip)
                db.commit()
            finally:db.close()
            actual,snap=self._observe(ident)
            require(snap==expected and actual!=pin,'RELEASE_SHELL_CONTINUITY_DELTA_CHANGED')
            self._append({'kind':'COMMITTED','pendingDigest':self._digest(prepared),'afterPin':actual},new_tip)
