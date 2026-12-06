"""Native Windows identity and child-lifetime checks on disposable files.

No production profile, credentials, Docker, real release or owner decisions.
The child is an inert Python process; only the real Windows handle mechanism
is tested. The separate controlled host gate must still prove PS5.1 console,
actual protected ACL, mTLS and installed stock-controller admission.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from fortis_powershell_executor.release_handoff import ReleaseDenied
from fortis_powershell_executor.windows_release_lifetime import exclusive_file,ledger_file


@unittest.skipUnless(os.name=='nt','native Windows handle boundary')
class WindowsReleaseNativeTests(unittest.TestCase):
    def test_existing_ledger_native_identity_and_no_delete(self):
        with tempfile.TemporaryDirectory() as area:
            path=Path(area)/'ledger';path.write_bytes(b'fixture')
            with ledger_file(path) as (_,identity):
                self.assertGreater(int(identity['file']),0)
                self.assertGreater(int(identity['created']),0)
                with self.assertRaises(OSError):path.rename(path.with_suffix('.moved'))
                with self.assertRaises(OSError):path.unlink()
            with ledger_file(path) as (_,again):self.assertEqual(identity,again)
            path.rename(path.with_suffix('.retained'));path.write_bytes(b'fixture')
            with ledger_file(path) as (_,other):self.assertNotEqual(identity,other)
            path.unlink()
            with self.assertRaises(ReleaseDenied):
                with ledger_file(path):self.fail('missing file opened')
            self.assertFalse(path.exists())

    def test_child_keeps_stock_exclusion_after_parent_exit(self):
        child_code="""
import os,sys,time,msvcrt
from pathlib import Path
root=Path(sys.argv[1])
fd=msvcrt.open_osfhandle(int(os.environ['FORTIS_CHECK_LIFETIME_HANDLE']),os.O_RDWR)
os.fstat(fd)
(root/'child-ready').write_text('ready')
try:
    end=time.monotonic()+15
    while not (root/'stop').exists() and time.monotonic()<end:time.sleep(.02)
finally:
    os.close(fd)
    (root/'child-exit').write_text('closed')
"""
        parent_code="""
import os,sys,time
from pathlib import Path
from fortis_powershell_executor.windows_release_lifetime import exclusive_file,launch
root=Path(sys.argv[1])
with exclusive_file(root/'host.lock') as lease:
    process=launch([sys.executable,'-c',sys.argv[2],str(root)],lifetime=lease,
                   env=dict(os.environ),cwd=str(root),interactive=False)
    end=time.monotonic()+8
    while not (root/'child-ready').exists() and time.monotonic()<end:
        if process.poll() is not None:sys.exit(2)
        time.sleep(.02)
    if not (root/'child-ready').exists():sys.exit(3)
    os._exit(0)
"""
        with tempfile.TemporaryDirectory() as area:
            root=Path(area);lock=root/'host.lock';lock.touch()
            try:
                subprocess.run([sys.executable,'-B','-c',parent_code,str(root),child_code],
                               cwd=Path(__file__).resolve().parents[1],check=True,timeout=12)
                self.assertTrue((root/'child-ready').is_file())
                with self.assertRaises(ReleaseDenied):
                    with exclusive_file(lock):self.fail('child lost lifetime exclusion')
            finally:
                (root/'stop').write_text('stop')
                end=time.monotonic()+17
                while (root/'child-ready').exists() and not (root/'child-exit').exists() and time.monotonic()<end:
                    time.sleep(.02)
            self.assertTrue((root/'child-exit').is_file())
            with exclusive_file(lock):pass
            print('FORTIS_WINDOWS_CHILD_LIFETIME_PASS',flush=True)

    def test_native_shell_job_tracks_child_after_parent(self):
        import uuid
        from fortis_powershell_executor.shell_effect_observation import WindowsJob
        job=WindowsJob('Local\\FortisShell-'+uuid.uuid4().hex)
        code="""import ctypes,sys,subprocess
k=ctypes.WinDLL('kernel32',use_last_error=True)
k.OpenEventW.restype=ctypes.c_void_p
k.OpenEventW.argtypes=[ctypes.c_uint,ctypes.c_int,ctypes.c_wchar_p]
k.WaitForSingleObject.argtypes=[ctypes.c_void_p,ctypes.c_uint]
h=k.OpenEventW(0x100000,False,sys.argv[1])
if not h or k.WaitForSingleObject(h,10000)!=0:sys.exit(2)
subprocess.Popen([sys.executable,'-c','import time;time.sleep(3)'])
"""
        try:
            process=subprocess.Popen([sys.executable,'-c',code,job.name+'-start'])
            identity=job.attach(process)
            self.assertEqual(identity['pid'],process.pid)
            self.assertGreater(identity['creationFileTime'],0)
            job.release()
            self.assertEqual(process.wait(timeout=12),0)
            active=job.observe()
            self.assertTrue(active)
            self.assertNotIn(process.pid,[r['pid'] for r in active])
            again=WindowsJob(job.name,existing=True)
            try:
                self.assertEqual(again.observe(),active)
            finally:again.close()
            until=time.monotonic()+10
            while job.observe() and time.monotonic()<until:time.sleep(.05)
            self.assertEqual(job.observe(),[])
        finally:job.close()

        # True worker exit with a live descendant; the independently
        # inherited original Job handle is the witness, not a named lookup.
        parent_code="""
import hashlib,os,sys,subprocess,uuid,time
from pathlib import Path
from fortis_powershell_executor.shell_effect_observation import WindowsJob,drain_key
from fortis_powershell_executor.release_handoff import canonical
root=Path(sys.argv[1]);job=WindowsJob('Local\\\\FortisShell-'+uuid.uuid4().hex)
p=subprocess.Popen([sys.executable,'-c',sys.argv[2],job.name+'-start'])
identity={'requestId':str(uuid.uuid4()),'commandSha256':hashlib.sha256(b'fixture').hexdigest(),
          'job':job.name,'startedAt':int(time.time()),'process':job.attach(p)}
(root/'identity').write_bytes(canonical(identity))
job.start_drain_witness(root/('shell-drain-'+identity['requestId']+'.json'),identity,drain_key(b'k'*32,identity))
job.release()
if p.wait(timeout=12)!=0:sys.exit(2)
if not job.observe():sys.exit(3)
os._exit(0)
"""
        import json
        from fortis_powershell_executor.shell_effect_observation import ShellEffectObservation
        with tempfile.TemporaryDirectory() as area:
            root=Path(area)
            subprocess.run([sys.executable,'-B','-c',parent_code,str(root),code],
                cwd=Path(__file__).resolve().parents[1],check=True,timeout=16)
            identity=json.loads((root/'identity').read_bytes())
            observer=ShellEffectObservation(root,key=b'k'*32,trusted=lambda p:p.is_file(),ledger=None)
            end=time.monotonic()+15
            while not observer.drain_path(identity['requestId']).exists() and time.monotonic()<end:
                time.sleep(.05)
            self.assertTrue(observer.positive_drain(identity))
            until=time.monotonic()+5
            gone=False
            while time.monotonic()<until:
                try:again=WindowsJob(identity['job'],existing=True)
                except ReleaseDenied:
                    gone=True;break
                else:again.close()
                time.sleep(.05)
            self.assertTrue(gone,'original named Job did not disappear')
            self.assertTrue(observer.positive_drain(identity))
            print('FORTIS_WINDOWS_ORIGINAL_JOB_DRAIN_WITNESS_PASS',flush=True)
