"""Opt-in owner-only Windows PowerShell executor (NOT a browser or AI route).

This is intentionally a separate TLS/mTLS listener and receipt DB. A trusted
Owner Portal server may forward an authenticated owner's exact one-shot script.
No remote executor is enabled by the ordinary Mirror launcher.

WARNING: Arbitrary PowerShell runs with this service process's Windows user
permissions. This is not a sandbox, and a compromised mTLS client AND bearer
secret grants remote code execution. Never run the process as Administrator.
"""
import argparse
import base64
import ctypes
from contextlib import contextmanager
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import ssl
import subprocess
import threading
from datetime import datetime, timezone

from .machine_proof import MachineProofDenied, verify as verify_machine_proof

UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z')
MAX_COMMAND_BYTES = 8192
MAX_CAPTURE_BYTES = 65536


class ShellDenied(ValueError):
    pass


def exact_request(payload):
    if (type(payload) is not dict or set(payload) != {'requestId', 'command'} or
            type(payload['requestId']) is not str or not UUID.fullmatch(payload['requestId']) or
            type(payload['command']) is not str or not payload['command'].strip() or
            '\x00' in payload['command'] or
            len(payload['command'].encode('utf-8')) > MAX_COMMAND_BYTES):
        raise ShellDenied('SHELL_REQUEST_INVALID')
    return payload


class ShellWorker:
    """Durable no-retry receipts for one-shot PowerShell operations."""
    def __init__(self, receipt_db, *, runner=None, release_boundary=None, existing_ledger=None, observation=None):
        self.release_boundary=release_boundary
        self.path = Path(receipt_db)
        self.existing_ledger=existing_ledger
        self.observation=observation
        self.lock = threading.Lock()
        self.runner = runner or self._powershell
        if existing_ledger is not None:
            from .existing_ledger import ExistingLedger,ContinuingLegacyLedger
            if (type(existing_ledger) not in (ExistingLedger,ContinuingLegacyLedger) or not existing_ledger.readonly
                    or existing_ledger.path!=self.path or release_boundary is None
                    or release_boundary.shell_disabled!=(type(existing_ledger) is ExistingLedger)
                    or (type(existing_ledger) is ContinuingLegacyLedger and observation is None)):
                raise ShellDenied('RELEASE_LEGACY_LEDGER_CONFIG')
            if release_boundary.shell_disabled:
                with self._db():pass
        else:
            if release_boundary is not None and release_boundary.shell_disabled:
                raise ShellDenied('RELEASE_LEGACY_LEDGER_REQUIRED')
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self._db() as db:
                db.execute('CREATE TABLE IF NOT EXISTS shell_receipts ('
                           'request_id TEXT PRIMARY KEY, command_sha256 TEXT NOT NULL, '
                           'state TEXT NOT NULL, result TEXT)')

    @contextmanager
    def _db(self):
        # sqlite3.Connection.__exit__ commits or rolls back, but does NOT
        # close the file handle. Close deterministically: Windows refuses
        # temporary DB cleanup / controlled migration with an open handle.
        if self.existing_ledger is not None:
            from .existing_ledger import LedgerDenied
            try:
                with self.existing_ledger.connect() as db:yield db
            except LedgerDenied as exc:raise ShellDenied(str(exc)) from exc
            return
        db = sqlite3.connect(str(self.path), timeout=15)
        try:
            db.execute('PRAGMA synchronous=FULL')
            with db:
                yield db
        finally:
            db.close()

    @contextmanager
    def _mutation(self,ident,sha,**kwargs):
        from .existing_ledger import ContinuingLegacyLedger,LedgerDenied
        if type(self.existing_ledger) is ContinuingLegacyLedger:
            try:
                with self.existing_ledger.mutate(ident,sha,**kwargs) as db:yield db
            except LedgerDenied as exc:raise ShellDenied(str(exc)) from exc
        else:
            with self._db() as db:
                if kwargs['stage']=='RESERVE':db.execute('BEGIN IMMEDIATE')
                yield db

    @staticmethod
    def _powershell(command,*,observation=None):
        if os.name != 'nt':
            raise ShellDenied('WINDOWS_REQUIRED')
        # Use UTF-8 for PowerShell's redirected stdout/stderr on Windows.
        wrapped = '[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)\n' + command
        if observation is not None:
            event,attached=observation
            if re.fullmatch(r'Local\\FortisShell-[0-9a-f]{32}-start',event) is None:
                raise ShellDenied('SHELL_JOB_IDENTITY_INVALID')
            # Parse the caller's command only AFTER assignment and durable
            # identity. A using-module directive must not run at startup.
            payload=base64.b64encode(wrapped.encode('utf-16le')).decode('ascii')
            wrapped=("try{$gate=[Threading.EventWaitHandle]::OpenExisting('"+event+"');"
                     "if(-not $gate.WaitOne(30000)){exit 125};$gate.Dispose()}catch{exit 125};"
                     "$payload=$env:FORTIS_SHELL_PAYLOAD;Remove-Item Env:FORTIS_SHELL_PAYLOAD;"
                     "& ([ScriptBlock]::Create([Text.Encoding]::Unicode.GetString("
                     "[Convert]::FromBase64String($payload))))")
        encoded = base64.b64encode(wrapped.encode('utf-16le')).decode('ascii')
        # Fixed argv; never use shell=True or prepend interpreter code supplied
        # from the network. Script runs without a PowerShell profile or stdin.
        argv = ['powershell.exe', '-NoLogo', '-NoProfile', '-NonInteractive',
                '-EncodedCommand', encoded]
        # Do not inherit Gateway/Owner Portal environment variables or secrets.
        env = {key: value for key, value in os.environ.items()
               if not any(part in key.upper() for part in (
                   'TOKEN', 'SECRET', 'PASSWORD', 'FORTIS_', 'GITHUB_', 'GH_', 'AUTH', 'KEY'))}
        if observation is not None:env['FORTIS_SHELL_PAYLOAD']=payload
        # A caller may still read files or launch children under this account.
        # This intentionally does not claim isolation or a security sandbox.
        # Limit captured output while actively draining both pipes. On large
        # output/timeout abort and mark outcome UNCERTAIN, never auto-retry.
        chunks = [[], []]
        counts = [0, 0]
        excessive = threading.Event()
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env=env, cwd=str(Path.home()),
                                   creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        if observation is not None:attached(process)
        def drain(stream, index):
            try:
                while True:
                    block = stream.read(4096)
                    if not block:
                        break
                    counts[index] += len(block)
                    if counts[index] > MAX_CAPTURE_BYTES:
                        excessive.set()
                        process.kill()
                        break
                    chunks[index].append(block)
            except (OSError, ValueError):
                excessive.set()
        readers = [threading.Thread(target=drain, args=(stream,index), daemon=True)
                   for index,stream in enumerate((process.stdout, process.stderr))]
        for reader in readers:
            reader.start()
        try:
            code = process.wait(timeout=60)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)
            raise ShellDenied('SHELL_TIMEOUT_UNCERTAIN')
        finally:
            for reader in readers:
                reader.join(timeout=5)
            for stream in (process.stdout,process.stderr):
                stream.close()
        if excessive.is_set() or any(reader.is_alive() for reader in readers):
            raise ShellDenied('SHELL_OUTPUT_LIMIT_UNCERTAIN')
        return {'exitCode': code,
                'stdout': b''.join(chunks[0]).decode('utf-8-sig', errors='replace'),
                'stderr': b''.join(chunks[1]).decode('utf-8-sig', errors='replace'),
                'stdoutTruncated': False, 'stderrTruncated': False}

    def status(self, request_id):
        if type(request_id) is not str or not UUID.fullmatch(request_id):
            raise ShellDenied('REQUEST_ID_INVALID')
        with self._db() as db:
            row = db.execute('SELECT state,result FROM shell_receipts WHERE request_id=?', (request_id,)).fetchone()
        if row is None:
            return {'requestId': request_id, 'state': 'NOT_FOUND'}
        return json.loads(row[1]) if row[1] else {'requestId': request_id, 'state': row[0]}

    def machine_status(self, request_id, *, actor, target):
        # Machine GET is scoped to machine-originated rows only. The legacy
        # owner receipt DB is shared, but owner-only UUIDs must NOT leak
        # through machine credentials.
        if type(request_id) is not str or not UUID.fullmatch(request_id):
            raise ShellDenied('REQUEST_ID_INVALID')
        with self._db() as db:
            installed = db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='shell_machine_bindings'"
            ).fetchone()
            if installed is None:
                return {'requestId': request_id, 'state': 'NOT_FOUND'}
            found = db.execute(
                'SELECT 1 FROM shell_machine_bindings WHERE request_id=? AND actor=? AND target=?',
                (request_id, actor, target)).fetchone()
            if found is None:
                return {'requestId': request_id, 'state': 'NOT_FOUND'}
            row = db.execute(
                'SELECT state,result FROM shell_receipts WHERE request_id=?',
                (request_id,)).fetchone()
        if row is None:
            return {'requestId': request_id, 'state': 'NOT_FOUND'}
        return json.loads(row[1]) if row[1] else {
            'requestId': request_id, 'state': row[0]}

    def run(self, payload, *, machine_claims=None):
        if self.release_boundary is None:
            return self._run(payload,machine_claims=machine_claims)
        from .release_effect_boundary import HostEffectBoundary
        from .release_handoff import ReleaseDenied
        try:
            if type(self.release_boundary) is not HostEffectBoundary:
                raise ReleaseDenied('RELEASE_BOUNDARY_CONFIG')
            with self.release_boundary.hold():
                if self.release_boundary.shell_allowed() is not True:
                    raise ReleaseDenied('RELEASE_HOST_EFFECT_DENIED')
                return self._run(payload,machine_claims=machine_claims)
        except ReleaseDenied as exc:
            raise ShellDenied(str(exc)) from exc

    def _run(self, payload, *, machine_claims=None):
        # machine_claims may only come from the verified machine HTTP route.
        # Owner-only callers continue using the unchanged two-field contract.
        checked = exact_request(payload)
        request_id, command = checked['requestId'], checked['command']
        sha = hashlib.sha256(command.encode('utf-8')).hexdigest()
        binding = None
        if machine_claims is not None:
            if (type(machine_claims) is not dict or
                    machine_claims.get('requestId') != request_id or
                    machine_claims.get('commandSha256') != sha):
                raise ShellDenied('MACHINE_RECEIPT_BINDING_DENIED')
            binding = hashlib.sha256(json.dumps({
                'requestId': request_id, 'commandSha256': sha,
                'actor': machine_claims['actor'], 'target': machine_claims['target'],
                'coreFingerprint': machine_claims['coreFingerprint']},
                sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()
        binding_row=None if binding is None else [request_id,machine_claims['actor'],machine_claims['target'],
                                                machine_claims['coreFingerprint'],binding]
        with self.lock:
            with self._mutation(request_id,sha,stage='RESERVE',binding=binding_row) as db:
                prior = db.execute('SELECT command_sha256,state,result FROM shell_receipts WHERE request_id=?',
                                   (request_id,)).fetchone()
                if prior is not None:
                    if binding is not None:
                        exists=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='shell_machine_bindings'").fetchone()
                        found = db.execute(
                            'SELECT binding_sha256 FROM shell_machine_bindings WHERE request_id=?',
                            (request_id,)).fetchone() if exists else None
                        if found is None or not hmac.compare_digest(found[0], binding):
                            raise ShellDenied('MACHINE_RECEIPT_BINDING_DENIED')
                    if prior[0] != sha:
                        raise ShellDenied('REQUEST_ID_CONFLICT')
                    return json.loads(prior[2]) if prior[2] else {'requestId':request_id,'state':prior[1]}
                # Prevent a concurrent separate process using the same receipt
                # store from dispatching another execution while a prior result
                # remains pending or ambiguous.
                unfinished = db.execute("SELECT count(*) FROM shell_receipts WHERE state IN ('DISPATCHED','UNCERTAIN')").fetchone()[0]
                if unfinished:
                    raise ShellDenied('SHELL_OPERATION_UNRESOLVED')
                db.execute('INSERT INTO shell_receipts VALUES (?,?,?,NULL)',
                           (request_id, sha, 'DISPATCHED'))
                if binding is not None:
                    db.execute('CREATE TABLE IF NOT EXISTS shell_machine_bindings ('
                               'request_id TEXT PRIMARY KEY, actor TEXT NOT NULL, '
                               'target TEXT NOT NULL, core_fingerprint TEXT NOT NULL, '
                               'binding_sha256 TEXT NOT NULL)')
                    db.execute('INSERT INTO shell_machine_bindings VALUES (?,?,?,?,?)',
                               (request_id, machine_claims['actor'],
                                machine_claims['target'], machine_claims['coreFingerprint'],
                                binding))
            try:
                result = (self.observation.run(request_id,sha,command,self.runner)
                          if self.observation is not None else self.runner(command))
                if (type(result) is not dict or type(result.get('exitCode')) is not int or
                        type(result.get('stdout')) is not str or type(result.get('stderr')) is not str):
                    raise ValueError('INVALID_RUNNER_RESULT')
                receipt = {'requestId': request_id, 'state': 'EXECUTED' if result['exitCode'] == 0 else 'FAILED',
                           'commandSha256': sha, 'exitCode': result['exitCode'],
                           'stdout': result['stdout'][:MAX_CAPTURE_BYTES],
                           'stderr': result['stderr'][:MAX_CAPTURE_BYTES],
                           'stdoutTruncated': bool(result.get('stdoutTruncated', False)),
                           'stderrTruncated': bool(result.get('stderrTruncated', False)),
                           'checkedAt': datetime.now(timezone.utc).isoformat(timespec='seconds')}
            except Exception:
                # Timeout can leave detached child processes; do not re-run.
                receipt = {'requestId': request_id, 'state': 'UNCERTAIN',
                           'commandSha256': sha, 'error': 'SHELL_OUTCOME_UNCONFIRMED',
                           'checkedAt': datetime.now(timezone.utc).isoformat(timespec='seconds')}
            raw=json.dumps(receipt)
            with self._mutation(request_id,sha,stage='RESULT',receipt=raw) as db:
                db.execute('UPDATE shell_receipts SET state=?,result=? WHERE request_id=?',
                           (receipt['state'], raw, request_id))
            return receipt


class ShellHandler(BaseHTTPRequestHandler):
    server_version = 'FortisOwnerShell/0.1'

    def log_message(self, *args):
        # Never log URLs, commands, credentials or outputs.
        return

    def reply(self, code, value):
        body = json.dumps(value, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        for key, value in [('Content-Type', 'application/json; charset=utf-8'),
                           ('Cache-Control', 'no-store'), ('X-Content-Type-Options', 'nosniff'),
                           ('Content-Length', str(len(body)))]:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def machine_authorized(self):
        if (not getattr(self.server, 'machine_enabled', False) or
                self.headers.get('Host') != self.server.expected_host):
            return False
        token = self.headers.get('Authorization', '')
        return hmac.compare_digest(token, 'Bearer ' + self.server.machine_bearer)

    def machine_post(self):
        if not self.machine_authorized():
            self.reply(HTTPStatus.UNAUTHORIZED, {'error': 'MACHINE_SHELL_AUTH_REQUIRED'})
            return
        if (self.headers.get('Content-Type') != 'application/json' or
                self.headers.get('Transfer-Encoding')):
            self.reply(HTTPStatus.BAD_REQUEST, {'error': 'MACHINE_SHELL_JSON_REQUIRED'})
            return
        try:
            n = int(self.headers.get('Content-Length', '0'))
            if not 0 < n <= 16000:
                raise ValueError()
            body = self.rfile.read(n)
            if len(body) != n:
                raise ValueError()
            def unique(pairs):
                value = {}
                for k, v in pairs:
                    if k in value:
                        raise ValueError()
                    value[k] = v
                return value
            obj = json.loads(body, object_pairs_hook=unique)
            if type(obj) is not dict or set(obj) != {'requestId', 'command', 'proof'}:
                raise ValueError()
            checked = exact_request({'requestId': obj['requestId'], 'command': obj['command']})
            if checked['requestId'] != self.headers.get('Idempotency-Key'):
                raise ValueError()
        except (ValueError, TypeError, UnicodeError, KeyError):
            self.reply(HTTPStatus.BAD_REQUEST, {'error': 'MACHINE_SHELL_REQUEST_INVALID'})
            return
        digest = hashlib.sha256(checked['command'].encode('utf-8')).hexdigest()
        try:
            claims = verify_machine_proof(
                obj['proof'], self.server.machine_proof_key,
                actor=self.server.machine_actor, target=self.server.machine_target,
                request_id=checked['requestId'], command_sha256=digest)
        except MachineProofDenied:
            self.reply(HTTPStatus.FORBIDDEN, {'error': 'MACHINE_SHELL_PROOF_DENIED'})
            return
        try:
            self.reply(HTTPStatus.OK,
                       self.server.worker.run(checked, machine_claims=claims))
        except ShellDenied as exc:
            self.reply(HTTPStatus.CONFLICT, {'error': str(exc)})

    def authorized(self):
        if self.headers.get('Host') != self.server.expected_host:
            return False
        actual = self.headers.get('Authorization', '')
        return hmac.compare_digest(actual, 'Bearer ' + self.server.secret)

    def do_GET(self):
        from .release_handoff_http import dispatch
        if dispatch(self,'GET'):
            return
        machine_match = re.fullmatch(r'/machine-shell/v1/results/([0-9a-f-]{36})',
                                     self.path)
        if machine_match:
            if not self.machine_authorized():
                self.reply(HTTPStatus.UNAUTHORIZED, {'error': 'MACHINE_SHELL_AUTH_REQUIRED'})
                return
            try:
                result = self.server.worker.machine_status(
                    machine_match.group(1),
                    actor=self.server.machine_actor, target=self.server.machine_target)
                self.reply(HTTPStatus.OK, result)
            except ShellDenied as exc:
                self.reply(HTTPStatus.BAD_REQUEST, {'error': str(exc)})
            return
        if not self.authorized():
            self.reply(HTTPStatus.UNAUTHORIZED, {'error': 'OWNER_SHELL_AUTH_REQUIRED'})
            return
        if self.path == '/owner-shell/v1/capabilities':
            boundary=self.server.worker.release_boundary
            self.reply(HTTPStatus.OK, {'schemaVersion': 1,
                                       'oneShot': boundary is None or not boundary.shell_disabled, 'windows': True,
                                       'analyzer': False, 'externalAI': False})
            return
        match = re.fullmatch(r'/owner-shell/v1/results/([0-9a-f-]{36})', self.path)
        if match:
            try:
                self.reply(HTTPStatus.OK, self.server.worker.status(match.group(1)))
            except ShellDenied as exc:
                self.reply(HTTPStatus.BAD_REQUEST, {'error': str(exc)})
            return
        self.reply(HTTPStatus.NOT_FOUND, {'error': 'ROUTE_NOT_FOUND'})

    def do_POST(self):
        from .release_handoff_http import dispatch
        if dispatch(self,'POST'):
            return
        if self.path == '/machine-shell/v1/execute':
            return self.machine_post()
        if not self.authorized():
            self.reply(HTTPStatus.UNAUTHORIZED, {'error': 'OWNER_SHELL_AUTH_REQUIRED'})
            return
        if self.path != '/owner-shell/v1/execute':
            self.reply(HTTPStatus.NOT_FOUND, {'error': 'ROUTE_NOT_FOUND'})
            return
        if (self.headers.get('Content-Type') != 'application/json' or
                self.headers.get('Transfer-Encoding')):
            self.reply(HTTPStatus.BAD_REQUEST, {'error': 'SHELL_JSON_REQUIRED'})
            return
        try:
            n = int(self.headers.get('Content-Length', '0'))
            if not 0 < n <= 16000:
                raise ValueError()
            body = self.rfile.read(n)
            if len(body) != n:
                raise ValueError()
            def unique(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError()
                    result[key] = value
                return result
            payload = exact_request(json.loads(body, object_pairs_hook=unique))
            if payload['requestId'] != self.headers.get('Idempotency-Key'):
                raise ValueError()
        except (ValueError, TypeError, UnicodeError):
            self.reply(HTTPStatus.BAD_REQUEST, {'error': 'SHELL_REQUEST_INVALID'})
            return
        try:
            self.reply(HTTPStatus.OK, self.server.worker.run(payload))
        except ShellDenied as exc:
            self.reply(HTTPStatus.CONFLICT, {'error': str(exc)})

    def do_PUT(self):
        self.reply(HTTPStatus.METHOD_NOT_ALLOWED, {'error': 'METHOD_DENIED'})
    do_PATCH = do_DELETE = do_PUT


def require_owner_windows():
    if os.name != 'nt':
        raise ShellDenied('WINDOWS_REQUIRED')
    if ctypes.windll.shell32.IsUserAnAdmin():
        raise ShellDenied('OWNER_SHELL_ELEVATED_DENIED')


def start_owner_shell(bind, port, cert, key, client_ca, secret_file, receipt_db,
                      *, machine_bearer_file=None, machine_proof_file=None,
                      machine_actor=None, machine_target=None, release_handoff=False, start_consumer=True):
    require_owner_windows()
    if not all((cert, key, client_ca, secret_file, receipt_db)):
        raise ShellDenied('OWNER_SHELL_TLS_CONFIG_REQUIRED')
    secret = Path(secret_file).read_text(encoding='ascii').strip()
    if (not 32 <= len(secret) <= 256 or
            any(ord(c) < 33 or ord(c) > 126 for c in secret)):
        raise ShellDenied('OWNER_SHELL_SECRET_INVALID')
    supplied = (machine_bearer_file, machine_proof_file, machine_actor, machine_target)
    if any(x is not None for x in supplied) and not all(supplied):
        raise ShellDenied('MACHINE_SHELL_CONFIG_INCOMPLETE')
    if all(supplied):
        from .machine_proof import _ID
        if (_ID.fullmatch(machine_actor) is None or
                _ID.fullmatch(machine_target) is None or
                machine_bearer_file == secret_file or
                machine_bearer_file == machine_proof_file or
                machine_proof_file == secret_file):
            raise ShellDenied('MACHINE_SHELL_CONFIG_INVALID')
        protected = Path(os.environ['LOCALAPPDATA']) / 'Fortis' / 'OwnerShell'
        parent = protected.resolve(strict=True)
        files = [Path(machine_bearer_file), Path(machine_proof_file)]
        resolved = [file.resolve(strict=True) for file in files]
        for file, real in zip(files, resolved):
            if file.is_symlink() or parent not in real.parents:
                raise ShellDenied('MACHINE_SHELL_PROTECTED_FILE_REQUIRED')
        if len(set(resolved + [Path(secret_file).resolve(strict=True)])) != 3:
            raise ShellDenied('MACHINE_SHELL_CREDENTIAL_REUSE_DENIED')
        machine_bearer = files[0].read_text(encoding='ascii').strip()
        machine_key = Path(machine_proof_file).read_bytes()
        if (not 32 <= len(machine_bearer) <= 256 or
                any(ord(c) < 33 or ord(c) > 126 for c in machine_bearer) or
                not 32 <= len(machine_key) <= 4096 or
                hmac.compare_digest(machine_bearer, secret) or
                machine_key == machine_bearer.encode('ascii')):
            raise ShellDenied('MACHINE_SHELL_CONFIG_INVALID')
    from .protected_release_host import host_root,ProtectedHost
    release_root=host_root()
    if type(release_handoff) is not bool or (not release_handoff and (release_root.exists() or release_root.is_symlink())):
        raise ShellDenied('RELEASE_PROTECTED_MODE_REQUIRED')
    host=ProtectedHost(release_root,receipt_db) if release_handoff else None
    if host is not None:
        if (host.bearer==secret or host.key==secret.encode('ascii') or
            (all(supplied) and (host.bearer==machine_bearer or host.key==machine_key
                              or host.key==machine_bearer.encode('ascii') or host.bearer.encode('ascii')==machine_key))):
            raise ShellDenied('RELEASE_CREDENTIAL_REUSE_DENIED')
    worker = ShellWorker(receipt_db,release_boundary=host.boundary if host else None,
                         existing_ledger=host.legacy_ledger if host else None,
                         observation=host.shell_observation if host else None)
    release_binding=host.bind(worker) if host is not None else None
    listener = ThreadingHTTPServer((bind, port), ShellHandler)
    listener.daemon_threads = True
    listener.machine_enabled = bool(all(supplied))
    if listener.machine_enabled:
        listener.machine_bearer = machine_bearer
        listener.machine_proof_key = machine_key
        listener.machine_actor = machine_actor
        listener.machine_target = machine_target
    listener.worker = worker
    if host is not None:
        listener.release_handoff=release_binding
        listener.release_stop=threading.Event()
        listener.release_consumer=threading.Thread(target=host.consume,args=(listener.release_stop,),
            daemon=True,name='ordinary-check-worker')
    else:listener.release_handoff=None
    listener.expected_host = 'host.docker.internal:' + str(port)
    listener.secret = secret
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=cert, keyfile=key)
    context.load_verify_locations(cafile=client_ca)
    context.verify_mode = ssl.CERT_REQUIRED
    listener.socket = context.wrap_socket(listener.socket, server_side=True)
    if host is not None and start_consumer:listener.release_consumer.start()
    return listener


def main(argv=None):
    parser = argparse.ArgumentParser(description='Opt-in dedicated Windows owner PowerShell executor')
    for name in ('bind', 'port', 'cert', 'key', 'client-ca', 'secret-file', 'receipt-db'):
        parser.add_argument('--' + name, required=True)
    for name in ('machine-bearer-file', 'machine-proof-file', 'machine-actor',
                 'machine-target'):
        parser.add_argument('--' + name, required=False, default=None)
    parser.add_argument('--release-handoff',action='store_true')
    parser.add_argument('--resume-original')
    args = parser.parse_args(argv)
    if args.resume_original and not args.release_handoff:parser.error('RELEASE_RESUME_REQUIRES_PROTECTED_MODE')
    if not 1024 <= int(args.port) <= 65535:
        parser.error('PORT_INVALID')
    with start_owner_shell(
            args.bind, int(args.port), args.cert, args.key, args.client_ca,
            args.secret_file, args.receipt_db,
            machine_bearer_file=args.machine_bearer_file,
            machine_proof_file=args.machine_proof_file,
            machine_actor=args.machine_actor, machine_target=args.machine_target,release_handoff=args.release_handoff,start_consumer=not args.resume_original) as server:
        if server.machine_enabled:
            print('OWNER_SHELL_MTLS_READY (machine ASK proof verifier enabled; non-admin)', flush=True)
        else:
            print('OWNER_SHELL_MTLS_READY (no browser or machine API; do not run elevated)', flush=True)
        try:
            if args.resume_original:
                host=server.release_handoff.host
                if args.resume_original=='preparation':
                    from .release_handoff import need
                    if host._preparation_candidate() is not None:
                        need(host.settle_materials() is not False,'RELEASE_PREPARATION_WAIT')
                    else:
                        need(host._resource_candidate() is not None,'RELEASE_PREPARATION_ORIGINAL_UNRESOLVED')
                        host.prepare_registered()
                else:host.worker.continue_original(args.resume_original)
            else:server.serve_forever()
        finally:
            if getattr(server,'release_handoff',None) is not None:
                server.release_stop.set()
                # Never kill an original controller or mark it unused on
                # listener shutdown. The child owns its inherited lease.
                if server.release_consumer.is_alive():server.release_consumer.join(timeout=1)


if __name__ == '__main__':
    main()
