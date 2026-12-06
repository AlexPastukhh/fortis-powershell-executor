"""Windows-only native lifetime exclusion for the fixed stock CHECK child.

An existing private file is opened with share mode zero. The same kernel
handle is inherited by the child (not a second open, not a mutex owned by
the parent thread). The DISPATCHED ledger remains unresolved after any
unknown outcome, including Docker daemon effects outside the process tree.
No claim of sandboxing or arbitrary detached-child quiescence.
"""
from contextlib import contextmanager
import os
import subprocess
import threading
from .release_handoff import ReleaseDenied,need

_INHERIT=threading.Lock()

@contextmanager
def _existing_file(path,*,writable,share):
    need(os.name=='nt','WINDOWS_REQUIRED')
    import ctypes as c
    from ctypes import wintypes as w
    import msvcrt
    k=c.WinDLL('kernel32',use_last_error=True)
    create=k.CreateFileW
    create.argtypes=[w.LPCWSTR,w.DWORD,w.DWORD,c.c_void_p,w.DWORD,w.DWORD,w.HANDLE]
    create.restype=w.HANDLE
    close=k.CloseHandle;close.argtypes=[w.HANDLE];close.restype=w.BOOL
    access=0x80000000|(0x40000000 if writable else 0)
    handle=create(str(path),access,share,None,3,0x00200000,None)
    if handle==c.c_void_p(-1).value:raise ReleaseDenied('RELEASE_HOST_BUSY_OR_LOCK_UNAVAILABLE')
    try:
        # BY_HANDLE_FILE_INFORMATION: reject directory/reparse/hardlink.
        class Info(c.Structure):
            _fields_=[('attributes',w.DWORD),('creation',w.FILETIME),('access',w.FILETIME),
                      ('write',w.FILETIME),('volume',w.DWORD),('sizeHigh',w.DWORD),
                      ('sizeLow',w.DWORD),('links',w.DWORD),('indexHigh',w.DWORD),('indexLow',w.DWORD)]
        get=k.GetFileInformationByHandle;get.argtypes=[w.HANDLE,c.POINTER(Info)];get.restype=w.BOOL
        info=Info()
        need(get(handle,c.byref(info)) and not info.attributes & (0x10|0x400)
             and info.links==1,'RELEASE_BOUNDARY_UNTRUSTED')
        identity={"volume":str(info.volume),"file":str((info.indexHigh<<32)|info.indexLow),
                  "created":str((info.creation.dwHighDateTime<<32)|info.creation.dwLowDateTime)}
        need(int(identity["file"])>0,"RELEASE_FILE_IDENTITY_UNAVAILABLE")
        fd=msvcrt.open_osfhandle(handle,(os.O_RDWR if writable else os.O_RDONLY)|os.O_BINARY)
        handle=None
        try:yield fd,identity
        finally:os.close(fd)
    finally:
        if handle is not None:close(handle)

@contextmanager
def exclusive_file(path):
    with _existing_file(path,writable=True,share=0) as (fd,_):
        yield fd

@contextmanager
def ledger_file(path):
    # Share read and write with SQLite, never delete/rename while its
    # connection is open. The identity is from the actual kernel handle.
    with _existing_file(path,writable=False,share=3) as pair:
        yield pair

def console_available():
    if os.name!='nt':return False
    import ctypes as c
    from ctypes import wintypes as w
    k=c.WinDLL('kernel32',use_last_error=True)
    get=k.GetStdHandle;get.argtypes=[w.DWORD];get.restype=w.HANDLE
    mode=k.GetConsoleMode;mode.argtypes=[w.HANDLE,c.POINTER(w.DWORD)];mode.restype=w.BOOL
    return all(mode(get(n & 0xffffffff),c.byref(w.DWORD())) for n in (-10,-11))

def launch(argv,*,lifetime,env,cwd,interactive):
    need(os.name=='nt' and type(lifetime) is int,'RELEASE_WINDOWS_LIFETIME_REQUIRED')
    if interactive:need(console_available(),'RELEASE_OWNER_GATE_UNAVAILABLE')
    import msvcrt
    handle=msvcrt.get_osfhandle(lifetime)
    startup=subprocess.STARTUPINFO()
    startup.lpAttributeList={'handle_list':[handle]}
    child_env={**env,'FORTIS_CHECK_LIFETIME_HANDLE':str(handle)}
    # Scope inheritability to this one spawn. Never leave a globally
    # inheritable handle while waiting for the interactive controller.
    with _INHERIT:
        os.set_handle_inheritable(handle,True)
        try:
            return subprocess.Popen(argv,cwd=cwd,env=child_env,startupinfo=startup,close_fds=True,
                stdin=None if interactive else subprocess.DEVNULL,
                stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        finally:os.set_handle_inheritable(handle,False)
