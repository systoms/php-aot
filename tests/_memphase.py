import subprocess, sys, time, ctypes, ctypes.wintypes as wt
class PMC(ctypes.Structure):
    _fields_=[('cb',wt.DWORD),('PageFaultCount',wt.DWORD),('PeakWorkingSetSize',ctypes.c_size_t),('WorkingSetSize',ctypes.c_size_t),('QuotaPeakPagedPoolUsage',ctypes.c_size_t),('QuotaPagedPoolUsage',ctypes.c_size_t),('QuotaPeakNonPagedPoolUsage',ctypes.c_size_t),('QuotaNonPagedPoolUsage',ctypes.c_size_t),('PagefileUsage',ctypes.c_size_t),('PeakPagefileUsage',ctypes.c_size_t),('PrivateUsage',ctypes.c_size_t)]
k32=ctypes.windll.kernel32
k32.K32GetProcessMemoryInfo.argtypes=[wt.HANDLE, ctypes.c_void_p, wt.DWORD]
k32.K32GetProcessMemoryInfo.restype=wt.BOOL
t0=time.time(); last=[None]
p=subprocess.Popen(sys.argv[1:],stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
peak=0
import threading
def reader():
    for line in iter(p.stdout.readline,b''):
        print("%.2f %s"%(time.time()-t0,line.decode('latin1','replace').rstrip()),flush=True)
th=threading.Thread(target=reader,daemon=True); th.start()
while p.poll() is None:
    h=k32.OpenProcess(0x1000,False,p.pid)
    if h:
        pmc=PMC(); pmc.cb=ctypes.sizeof(PMC)
        if k32.K32GetProcessMemoryInfo(h,ctypes.byref(pmc),pmc.cb):
            peak=max(peak,pmc.PeakWorkingSetSize/1048576.0)
        k32.CloseHandle(h)
    time.sleep(0.1)
th.join(timeout=3)
print("rc=%d elapsed=%.2f peak=%.0fMB"%(p.returncode,time.time()-t0,peak))
