"""Owner-private observations of actual admitted shell executions.

Windows job membership is used only for lifetime observation, not command
classification, privilege isolation, or a guarantee about external daemons.
Unknown/missing observations cannot be used to admit a conflicting release.
"""
import ctypes
from ctypes import wintypes as w
import hashlib
import hmac
import json
import os
import subprocess
import sys
from pathlib import Path
import time
import uuid
from .release_handoff import ReleaseDenied,need,canonical,UUID,matches
from .existing_ledger import file_lease

DOMAIN=b'fortis:shell-effect:v1\n'
DRAIN_DOMAIN=b'fortis:shell-drain:v1\n'
DRAIN_LIMIT_SECONDS=3600
DRAIN_FIELDS=('requestId','commandSha256','job','startedAt','process')


def drain_identity(row):
    return {k:row[k] for k in DRAIN_FIELDS}


def drain_key(key,identity):
    # A per-request witness key is not a transport/ledger authority.
    return hmac.new(key,DRAIN_DOMAIN+canonical(identity),hashlib.sha256).digest()


def drain_record(identity,key):
    row={'identity':identity,'state':'JOB_DRAINED','observedAt':int(time.time())}
    return canonical({'row':row,'mac':hmac.new(key,DRAIN_DOMAIN+canonical(row),hashlib.sha256).hexdigest()})


def observe_inherited_job():
    # Fixed local helper: no shell, provider, credentials on argv, new
    # service, global process scan or process termination. The inherited
    # handle identifies the actual job even if its original worker exits.
    request=json.loads(sys.stdin.buffer.read(8193))
    need(set(request)=={'handle','path','identity','key'},'SHELL_DRAIN_INPUT_INVALID')
    handle=request['handle'];path=Path(request['path']);identity=request['identity']
    key=bytes.fromhex(request['key'])
    need(os.name=='nt' and type(handle) is int and handle>0 and len(key)==32
         and set(identity)==set(DRAIN_FIELDS) and matches(UUID,identity['requestId'])
         and path.is_absolute() and path.name=='shell-drain-'+identity['requestId']+'.json',
         'SHELL_DRAIN_INPUT_INVALID')
    k=ctypes.WinDLL('kernel32',use_last_error=True)
    k.QueryInformationJobObject.argtypes=[w.HANDLE,ctypes.c_int,ctypes.c_void_p,w.DWORD,ctypes.POINTER(w.DWORD)]
    k.QueryInformationJobObject.restype=w.BOOL
    k.CloseHandle.argtypes=[w.HANDLE];k.CloseHandle.restype=w.BOOL
    class Accounting(ctypes.Structure):
        _fields_=[('totalUser',ctypes.c_longlong),('totalKernel',ctypes.c_longlong),
                  ('periodUser',ctypes.c_longlong),('periodKernel',ctypes.c_longlong),
                  ('pageFaults',w.DWORD),('totalProcesses',w.DWORD),
                  ('activeProcesses',w.DWORD),('terminatedProcesses',w.DWORD)]
    try:
        until=time.monotonic()+DRAIN_LIMIT_SECONDS
        while time.monotonic()<until:
            a=Accounting()
            need(k.QueryInformationJobObject(handle,1,ctypes.byref(a),ctypes.sizeof(a),None)
                 and a.totalProcesses>0,'SHELL_JOB_LIFETIME_UNKNOWN')
            if a.activeProcesses==0:
                # The handle remains live through durable publication;
                # no inference from a missing Job/PID after restart.
                raw=drain_record(identity,key)
                temp=path.with_name(path.name+'.'+uuid.uuid4().hex+'.tmp')
                fd=os.open(temp,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_BINARY,0o600)
                try:
                    with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
                    os.rename(temp,path) # Windows fails rather than overwrite existing witness
                finally:
                    if temp.exists():temp.unlink()
                return
            time.sleep(.25)
        # Timeout produces no witness, never an inferred drain.
    finally:k.CloseHandle(handle)


class WindowsJob:
    def __init__(self,name,*,existing=False):
        need(os.name=='nt','WINDOWS_REQUIRED')
        self.k=ctypes.WinDLL('kernel32',use_last_error=True)
        k=self.k
        k.CreateJobObjectW.argtypes=[ctypes.c_void_p,w.LPCWSTR];k.CreateJobObjectW.restype=w.HANDLE
        k.OpenJobObjectW.argtypes=[w.DWORD,w.BOOL,w.LPCWSTR];k.OpenJobObjectW.restype=w.HANDLE
        k.AssignProcessToJobObject.argtypes=[w.HANDLE,w.HANDLE];k.AssignProcessToJobObject.restype=w.BOOL
        k.QueryInformationJobObject.argtypes=[w.HANDLE,ctypes.c_int,ctypes.c_void_p,w.DWORD,ctypes.POINTER(w.DWORD)]
        k.QueryInformationJobObject.restype=w.BOOL
        k.CreateEventW.argtypes=[ctypes.c_void_p,w.BOOL,w.BOOL,w.LPCWSTR];k.CreateEventW.restype=w.HANDLE
        k.SetEvent.argtypes=[w.HANDLE];k.SetEvent.restype=w.BOOL
        k.CloseHandle.argtypes=[w.HANDLE];k.CloseHandle.restype=w.BOOL
        k.GetProcessTimes.argtypes=[w.HANDLE,*([ctypes.POINTER(w.FILETIME)]*4)];k.GetProcessTimes.restype=w.BOOL
        k.OpenProcess.argtypes=[w.DWORD,w.BOOL,w.DWORD];k.OpenProcess.restype=w.HANDLE
        self.job=None;self.event=None;self.name=name
        try:
            if existing:self.job=k.OpenJobObjectW(0x0004,False,name)
            else:
                self.job=k.CreateJobObjectW(None,name)
                need(self.job and ctypes.get_last_error()!=183,'SHELL_JOB_IDENTITY_CHANGED')
                self.event=k.CreateEventW(None,True,False,name+'-start')
                need(self.event and ctypes.get_last_error()!=183,'SHELL_JOB_IDENTITY_CHANGED')
            need(self.job,'SHELL_JOB_LIFETIME_UNKNOWN')
        except BaseException:
            self.close();raise

    def close(self):
        for key in ('event','job'):
            value=getattr(self,key,None)
            if value:self.k.CloseHandle(value);setattr(self,key,None)

    def creation(self,handle):
        a,b,c,d=(w.FILETIME() for _ in range(4))
        need(self.k.GetProcessTimes(handle,ctypes.byref(a),ctypes.byref(b),ctypes.byref(c),ctypes.byref(d)),
             'SHELL_PROCESS_IDENTITY_UNKNOWN')
        return (a.dwHighDateTime<<32)|a.dwLowDateTime

    def attach(self,process):
        need(self.k.AssignProcessToJobObject(self.job,int(process._handle)),'SHELL_JOB_ATTACH_FAILED')
        return {'pid':process.pid,'creationFileTime':self.creation(int(process._handle))}

    def start_drain_witness(self,path,identity,key):
        need(self.job and self.event,'SHELL_JOB_LIFETIME_UNKNOWN')
        handle=int(self.job)
        request=canonical({'handle':handle,'path':str(path),'identity':identity,'key':key.hex()})
        need(len(request)<=4096 and not path.exists(),'SHELL_DRAIN_INPUT_INVALID')
        info=subprocess.STARTUPINFO()
        info.lpAttributeList={'handle_list':[handle]}
        root=str(Path(__file__).resolve().parents[1])
        code=('import sys;sys.path.insert(0,'+repr(root)+');'
              'from fortis_powershell_executor.shell_effect_observation import observe_inherited_job;'
              'observe_inherited_job()')
        env={k:v for k,v in os.environ.items() if not any(x in k.upper() for x in
              ('TOKEN','SECRET','PASSWORD','FORTIS_','GITHUB_','GH_','AUTH','KEY'))}
        os.set_handle_inheritable(handle,True)
        try:
            process=subprocess.Popen([sys.executable,'-I','-B','-c',code],stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,close_fds=True,
                startupinfo=info,creationflags=subprocess.CREATE_NO_WINDOW,env=env)
        finally:os.set_handle_inheritable(handle,False)
        with process.stdin as pipe:
            pipe.write(request);pipe.flush()
        # Do not wait for descendants here; ordinary shell can return its
        # original receipt while this one-request witness owns the handle.
        return process

    def release(self):need(self.k.SetEvent(self.event),'SHELL_JOB_START_UNKNOWN')

    def observe(self):
        # JobObjectBasicProcessIdList. Bounded query, no process termination.
        class Pids(ctypes.Structure):
            _fields_=[('assigned',w.DWORD),('count',w.DWORD),('ids',ctypes.c_size_t*1024)]
        p=Pids()
        need(self.k.QueryInformationJobObject(self.job,3,ctypes.byref(p),ctypes.sizeof(p),None)
             and p.assigned==p.count and p.count<=1024,'SHELL_JOB_LIFETIME_UNKNOWN')
        rows=[]
        for pid in p.ids[:p.count]:
            h=self.k.OpenProcess(0x1000,False,pid)
            if not h:
                # A process exiting during the read is not proof of zero.
                rows.append({'pid':pid,'creationFileTime':None});continue
            try:rows.append({'pid':pid,'creationFileTime':self.creation(h)})
            finally:self.k.CloseHandle(h)
        return rows


class ShellEffectObservation:
    def __init__(self,root,*,key,trusted,ledger,job_factory=WindowsJob):
        self.root=Path(root);self.key=key;self.trusted=trusted
        self.ledger=ledger;self.job_factory=job_factory
        self.jobs={}

    def path(self,ident):
        need(matches(UUID,ident),'SHELL_EFFECT_ID_INVALID')
        return self.root/('shell-effect-'+ident+'.json')

    def save(self,row):
        path=self.path(row['requestId'])
        need(self.trusted(self.root) is True,'SHELL_EFFECT_ROOT_CHANGED')
        if path.exists():need(self.trusted(path) is True,'SHELL_EFFECT_RECORD_CHANGED')
        raw=canonical({'row':row,'mac':hmac.new(self.key,DOMAIN+canonical(row),hashlib.sha256).hexdigest()})
        temp=path.with_name(path.name+'.'+uuid.uuid4().hex+'.tmp')
        fd=os.open(temp,os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,'O_BINARY',0),0o600)
        try:
            with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
            os.replace(temp,path)
            need(self.trusted(path) is True,'SHELL_EFFECT_RECORD_CHANGED')
        finally:
            if temp.exists():temp.unlink()

    def load(self,ident,sha):
        path=self.path(ident)
        need(self.trusted(path) is True,'SHELL_EFFECT_RECORD_MISSING')
        with file_lease(path) as (fd,_):
            need(0<os.fstat(fd).st_size<=262144,'SHELL_EFFECT_RECORD_CHANGED')
            with os.fdopen(os.dup(fd),'rb') as f:raw=f.read(262145)
        obj=json.loads(raw);row=obj['row']
        need(canonical(obj)==raw and hmac.compare_digest(obj['mac'],hmac.new(self.key,DOMAIN+canonical(row),hashlib.sha256).hexdigest())
             and row['requestId']==ident and row['commandSha256']==sha
             and row['state'] in ('RESERVED','ATTACHED','ACTIVE','DRAINED'),'SHELL_EFFECT_RECORD_CHANGED')
        return row

    def drain_path(self,ident):
        need(matches(UUID,ident),'SHELL_EFFECT_ID_INVALID')
        return self.root/('shell-drain-'+ident+'.json')

    def positive_drain(self,row):
        path=self.drain_path(row['requestId'])
        if not path.exists():return False
        need(self.trusted(path) is True,'SHELL_DRAIN_RECORD_CHANGED')
        with file_lease(path) as (fd,_):
            need(0<os.fstat(fd).st_size<=8192,'SHELL_DRAIN_RECORD_CHANGED')
            with os.fdopen(os.dup(fd),'rb') as f:raw=f.read(8193)
        obj=json.loads(raw);witness=obj['row'];identity=drain_identity(row)
        key=drain_key(self.key,identity)
        need(canonical(obj)==raw and set(obj)=={'row','mac'}
             and set(witness)=={'identity','state','observedAt'}
             and witness['identity']==identity and witness['state']=='JOB_DRAINED'
             and type(witness['observedAt']) is int and witness['observedAt']>=row['startedAt']
             and hmac.compare_digest(obj['mac'],hmac.new(key,DRAIN_DOMAIN+canonical(witness),hashlib.sha256).hexdigest()),
             'SHELL_DRAIN_RECORD_CHANGED')
        return True

    def run(self,ident,sha,command,runner):
        name='Local\\FortisShell-'+uuid.uuid4().hex
        row={'requestId':ident,'commandSha256':sha,'job':name,'state':'RESERVED',
             'startedAt':int(time.time()),'observedAt':int(time.time()),'process':None,'active':[]}
        need(not self.path(ident).exists(),'SHELL_EFFECT_RECORD_EXISTS')
        self.save(row)
        job=self.job_factory(name);self.jobs[ident]=job
        def attached(process):
            row.update(process=job.attach(process),state='ATTACHED',observedAt=int(time.time()))
            self.save(row)
            identity=drain_identity(row)
            job.start_drain_witness(self.drain_path(ident),identity,drain_key(self.key,identity))
            job.release()
        try:
            # Event wait precedes the caller's command. No script is allowed
            # to execute before durable process identity and job assignment.
            return runner(command,observation=(name+'-start',attached))
        finally:
            if row['state']=='ATTACHED':
                active=job.observe()
                row.update(active=active,state='ACTIVE' if active else 'DRAINED',observedAt=int(time.time()))
                self.save(row)
                if not active:job.close();self.jobs.pop(ident,None)

    def conflict(self,*,refresh=True):
        # Historical adopted receipts have no observation: their original
        # reviewed legacy-quiescent pin is retained. Every *new* reservation
        # must have its own observation, including lost launch ACK.
        for ident,sha in self.ledger.tracked().items():
            try:
                row=self.load(ident,sha)
                if row['state']=='DRAINED':continue
                if row['state']=='RESERVED':return {'requestId':ident,'reason':'SHELL_LAUNCH_UNKNOWN'}
                if self.positive_drain(row):
                    # Only process membership is settled. The original
                    # receipt/continuity and stock daemon/resource checks
                    # remain independent mandatory admission conditions.
                    if refresh:
                        row.update(active=[],state='DRAINED',observedAt=int(time.time()))
                        self.save(row)
                        owned=self.jobs.pop(ident,None)
                        if owned is not None:owned.close()
                    continue
                job=self.jobs.get(ident)
                opened=job is None
                if opened:job=self.job_factory(row['job'],existing=True)
                try:
                    active=job.observe()
                    if refresh:
                        row.update(active=active,state='ACTIVE' if active else 'DRAINED',observedAt=int(time.time()))
                        self.save(row)
                    if active:return {'requestId':ident,'reason':'SHELL_DESCENDANTS_ACTIVE','active':active}
                finally:
                    if opened:job.close()
                if not active and not opened:job.close();self.jobs.pop(ident,None)
            except Exception:
                return {'requestId':ident,'reason':'SHELL_EFFECT_UNKNOWN'}
        return None
