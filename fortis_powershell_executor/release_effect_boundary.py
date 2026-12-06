"""One host-side exclusion for release and both ordinary shell effect paths.

This lock is separate from the stock controller.lock (which the controller
itself acquires). A protected host installation must validate identity/ACL
and ensure every effect entrypoint shares it. No default activation.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import stat

from .release_handoff import ReleaseDenied


class HostEffectBoundary:
    def __init__(self,path,*,trusted,normal,shell_disabled=False,shell_admission=None):
        self.path=Path(path)
        if (not self.path.is_absolute() or not all(callable(f) for f in (trusted,normal))):
            raise ReleaseDenied('RELEASE_BOUNDARY_CONFIG')
        self.trusted,self.normal=trusted,normal
        self.store=self.shell=None
        import threading
        self._local=threading.local()
        if type(shell_disabled) is not bool:raise ReleaseDenied('RELEASE_BOUNDARY_CONFIG')
        self.shell_disabled=shell_disabled
        self.shell_admission=shell_admission

    def bind(self,store,shell):
        from .release_handoff import ReleaseHandoffStore
        from .owner_shell import ShellWorker
        if (self.store is not None or type(store) is not ReleaseHandoffStore
                or type(shell) is not ShellWorker or store.boundary is not self
                or shell.release_boundary is not self):
            raise ReleaseDenied('RELEASE_BOUNDARY_CONFIG')
        # The shipped generic PowerShell runner returns a terminal receipt
        # on completion of its immediate process. It cannot attest that a
        # detached child or Docker-daemon helper has stopped mutating. Do
        # not expose an opt-in release boundary with that legacy writer,
        # even if every shell receipt is terminal. Injected POSIX fixtures
        # exercise the boundary, not a production lifetime implementation.
        if shell.runner is ShellWorker._powershell and not self.shell_disabled and (shell.observation is None or not callable(self.shell_admission)):
            raise ReleaseDenied('RELEASE_LEGACY_SHELL_LIFETIME_UNVERIFIED')
        self.store,self.shell=store,shell

    def shell_allowed(self):
        if self.shell_disabled or self.store is None or self.normal() is not True:
            return False
        with self.store.db() as d:
            ready=self.store.ledger_complete(d) and not self.store.delivery_unresolved(d) and d.execute("SELECT 1 FROM release_actions WHERE state IN "
                             "('HELD','RELEASED','CLAIMED','DISPATCHED','RECOVERY_REQUIRED') LIMIT 1").fetchone() is None
        return ready and (self.shell_admission is None or self.shell_admission(self._local.fd) is True)

    def ledger_complete(self):
        if self.store is None:return False
        with self.store.db() as d:return self.store.ledger_complete(d)

    def release_allowed(self):
        return self.normal() is True and self.ledger_complete() and self.no_unresolved_shell()

    def shell_conflict(self):
        # Caller holds the same host lease; read-only, no execution or
        # credential/raw command/output disclosure. Ledger UUID is the
        # stable join key to the original owner/machine receipt.
        if self.shell is None:return {'reason':'SHELL_EFFECT_UNKNOWN'}
        try:
            from .existing_ledger import legacy_history
            with self.shell._db() as db:
                if not legacy_history(db):return {'reason':'SHELL_EFFECT_UNKNOWN'}
                pending=db.execute("SELECT request_id FROM shell_receipts WHERE state NOT IN ('EXECUTED','FAILED') ORDER BY request_id LIMIT 1").fetchone()
                observation=self.shell.observation
                conflict=({'requestId':pending[0],'reason':'SHELL_OUTCOME_UNKNOWN'} if pending
                          else observation.conflict(refresh=False) if observation is not None else None)
                if conflict is None:return None
                ident=conflict['requestId']
                row=db.execute('SELECT command_sha256,state FROM shell_receipts WHERE request_id=?',(ident,)).fetchone()
                if row is None:return {'reason':'SHELL_EFFECT_UNKNOWN'}
                result={**conflict,'commandSha256':row[0],'receiptState':row[1]}
                if db.execute("SELECT 1 FROM sqlite_master WHERE name='shell_machine_bindings' AND type='table'").fetchone():
                    bound=db.execute('SELECT actor,target FROM shell_machine_bindings WHERE request_id=?',(ident,)).fetchone()
                    if bound:result.update(actor=bound[0],target=bound[1])
                if observation is not None:
                    try:
                        observed=observation.load(ident,row[0])
                        result.update({k:observed[k] for k in ('startedAt','observedAt','process')})
                    except Exception:pass
                return result
        except Exception:return {'reason':'SHELL_EFFECT_UNKNOWN'}

    def no_unresolved_shell(self):
        if self.shell is None:
            return False
        with self.shell._db() as d:
            from .existing_ledger import legacy_quiescent
            return legacy_quiescent(d) and (self.shell.observation is None or self.shell.observation.conflict() is None)

    @contextmanager
    def hold(self):
        # The trusted host check must prove private directory/file identity.
        # In local tests this is a POSIX private fixture; no Windows ACL claim.
        if self.store is None or self.shell is None:
            raise ReleaseDenied('RELEASE_BOUNDARY_UNTRUSTED')
        if getattr(self._local,'fd',None) is not None:
            # The outer acquisition owns this very handle. In particular
            # never reopen a share-none Windows file on nested admission.
            yield self._local.fd
            return
        if self.trusted(self.path) is not True:
            raise ReleaseDenied('RELEASE_BOUNDARY_UNTRUSTED')
        if os.name=='nt':
            from .windows_release_lifetime import exclusive_file
            with exclusive_file(self.path) as fd:
                self._local.fd=fd
                try:yield fd
                finally:del self._local.fd
            return
        if os.name!='posix':raise ReleaseDenied('RELEASE_BOUNDARY_UNSUPPORTED')
        import fcntl
        fd=os.open(self.path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
        try:
            s=os.fstat(fd)
            if (not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_mode&0o077
                    or s.st_uid!=os.geteuid()):
                raise ReleaseDenied('RELEASE_BOUNDARY_UNTRUSTED')
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError as exc:raise ReleaseDenied('RELEASE_HOST_BUSY') from exc
            current=self.path.lstat()
            if (current.st_dev,current.st_ino)!=(s.st_dev,s.st_ino) or self.trusted(self.path) is not True:
                raise ReleaseDenied('RELEASE_BOUNDARY_CHANGED')
            # The stock child must inherit this open-file-description lease
            # (pass_fds on POSIX). Parent death must not release exclusion
            # while the child can still perform effects or acquire its lock.
            self._local.fd=fd
            try:yield fd
            finally:del self._local.fd
        finally:os.close(fd)
