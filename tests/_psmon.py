import subprocess, sys, time, ctypes, ctypes.wintypes as wt
class PMC(ctypes.Structure):
    _fields_=[('cb',wt.DWORD),('PageFaultCount',wt.DWORD),('PeakWorkingSetSize',ctypes.c_size_t),('WorkingSetSize',ctypes.c_size_t),('QuotaPeakPagedPoolUsage',ctypes.c_size_t),('QuotaPagedPoolUsage',ctypes.c_size_t),('QuotaPeakNonPagedPoolUsage',ctypes.c_size_t),('QuotaNonPagedPoolUsage',ctypes.c_size_t),('PagefileUsage',ctypes.c_size_t),('PeakPagefileUsage',ctypes.c_size_t),('PrivateUsage',ctypes.c_size_t)]
k32=ctypes.windll.kernel32
k32.K32GetProcessMemoryInfo.argtypes=[wt.HANDLE, ctypes.c_void_p, wt.DWORD]
k32.K32GetProcessMemoryInfo.restype=wt.BOOL
def ws(pid):
    h=k32.OpenProcess(0x1000, False, pid)
    if not h: return 0
    pmc=PMC(); pmc.cb=ctypes.sizeof(PMC)
    ok=k32.K32GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb)
    k32.CloseHandle(h)
    return pmc.WorkingSetSize/1048576.0 if ok else 0
def run(cmd, maxsec=120, maxmb=6000):
    t0=time.time()
    p=subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    peak=0; last=0
    while p.poll() is None:
        m=ws(p.pid)
        if m>peak: peak=m
        el=time.time()-t0
        if el-last>=10 or m>maxmb:
            print(f"  t={el:.0f}s ws={m:.0f}MB peak={peak:.0f}MB", flush=True); last=el
        if el>maxsec or m>maxmb:
            p.kill(); print(f"  KILLED t={el:.0f}s peak={peak:.0f}MB", flush=True); break
        time.sleep(0.5)
    out=p.stdout.read().decode('latin1', 'replace')
    print(f"  rc={p.returncode} elapsed={time.time()-t0:.1f}s peak={peak:.0f}MB out={out[:120]!r}", flush=True)
    return p.returncode, out
if __name__=='__main__':
    maxsec=int(sys.argv[1]); maxmb=float(sys.argv[2]); run(sys.argv[3:], maxsec, maxmb)
