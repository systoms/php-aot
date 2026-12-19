import ctypes, ctypes.wintypes as wt, sys, struct, time, bisect, re, subprocess, collections

kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
class CONTEXT64(ctypes.Structure):
    _fields_ = [
        ('P1Home', ctypes.c_uint64), ('P2Home', ctypes.c_uint64), ('P3Home', ctypes.c_uint64),
        ('P4Home', ctypes.c_uint64), ('P5Home', ctypes.c_uint64), ('P6Home', ctypes.c_uint64),
        ('ContextFlags', wt.DWORD), ('MxCsr', wt.DWORD),
        ('SegCs', wt.WORD), ('SegDs', wt.WORD), ('SegEs', wt.WORD), ('SegFs', wt.WORD),
        ('SegGs', wt.WORD), ('SegSs', wt.WORD), ('EFlags', wt.DWORD),
        ('Dr0', ctypes.c_uint64), ('Dr1', ctypes.c_uint64), ('Dr2', ctypes.c_uint64),
        ('Dr3', ctypes.c_uint64), ('Dr6', ctypes.c_uint64), ('Dr7', ctypes.c_uint64),
        ('Rax', ctypes.c_uint64), ('Rcx', ctypes.c_uint64), ('Rdx', ctypes.c_uint64),
        ('Rbx', ctypes.c_uint64), ('Rsp', ctypes.c_uint64), ('Rbp', ctypes.c_uint64),
        ('Rsi', ctypes.c_uint64), ('Rdi', ctypes.c_uint64), ('R8', ctypes.c_uint64),
        ('R9', ctypes.c_uint64), ('R10', ctypes.c_uint64), ('R11', ctypes.c_uint64),
        ('R12', ctypes.c_uint64), ('R13', ctypes.c_uint64), ('R14', ctypes.c_uint64),
        ('R15', ctypes.c_uint64), ('Rip', ctypes.c_uint64),
    ]
kernel32.GetThreadContext.argtypes = [wt.HANDLE, ctypes.c_void_p]
kernel32.SuspendThread.argtypes = [wt.HANDLE]
kernel32.ResumeThread.argtypes = [wt.HANDLE]
kernel32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.OpenThread.restype = wt.HANDLE
kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.OpenProcess.restype = wt.HANDLE
kernel32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]

class THREADENTRY32(ctypes.Structure):
    _fields_=[('dwSize', wt.DWORD),('cntUsage', wt.DWORD),('th32ThreadID', wt.DWORD),('th32OwnerProcessID', wt.DWORD),('tpBasePri', wt.LONG),('tpDeltaPri', wt.LONG),('dwFlags', wt.DWORD)]
kernel32.CreateToolhelp32Snapshot.argtypes=[wt.DWORD, wt.DWORD]; kernel32.CreateToolhelp32Snapshot.restype=wt.HANDLE
kernel32.Thread32First.argtypes=[wt.HANDLE, ctypes.POINTER(THREADENTRY32)]
kernel32.Thread32Next.argtypes=[wt.HANDLE, ctypes.POINTER(THREADENTRY32)]

class PMC(ctypes.Structure):
    _fields_=[('cb',wt.DWORD),('PageFaultCount',wt.DWORD),('PeakWorkingSetSize',ctypes.c_size_t),('WorkingSetSize',ctypes.c_size_t),('QuotaPeakPagedPoolUsage',ctypes.c_size_t),('QuotaPagedPoolUsage',ctypes.c_size_t),('QuotaPeakNonPagedPoolUsage',ctypes.c_size_t),('QuotaNonPagedPoolUsage',ctypes.c_size_t),('PagefileUsage',ctypes.c_size_t),('PeakPagefileUsage',ctypes.c_size_t),('PrivateUsage',ctypes.c_size_t)]
kernel32.K32GetProcessMemoryInfo.argtypes=[wt.HANDLE, ctypes.c_void_p, wt.DWORD]
kernel32.K32GetProcessMemoryInfo.restype=wt.BOOL

# labels
offs=[]; names=[]
for line in open('tests/_labels.txt'):
    line=line.rstrip('\n')
    if not line.strip(): continue
    p=line.split(None,1)
    offs.append(int(p[0])); names.append(p[1] if len(p)>1 else '?')
BASE=0x140000000
SUF=re.compile(r'^(.+?)(_arg_have_\d+|_fallthrough_\d+|_epilogue_\d+|_endif_\d+|_fe_(body|inc|cond|end|obj|key|val|next|done)_\d+|_inst_(true|false|end)_\d+|_end_\d+|_loop_\d+|_done_\d+)$')
def routine(label):
    m=SUF.match(label)
    if m: return m.group(1)
    return label

def find_thread(pid):
    snap=kernel32.CreateToolhelp32Snapshot(4,0)
    te=THREADENTRY32(); te.dwSize=ctypes.sizeof(te)
    tid=None
    if kernel32.Thread32First(snap, ctypes.byref(te)):
        while True:
            if te.th32OwnerProcessID==pid:
                tid=te.th32ThreadID; break
            if not kernel32.Thread32Next(snap, ctypes.byref(te)): break
    kernel32.CloseHandle(snap)
    return tid

def readq(h, addr):
    buf=ctypes.create_string_buffer(8); got=ctypes.c_size_t(0)
    if not kernel32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, 8, ctypes.byref(got)) or got.value!=8:
        return None
    return struct.unpack('<Q', buf.raw)[0]

def label_for(rip):
    rva=rip-BASE-0x1000
    if rva<0 or rva>=10000000: return None
    i=bisect.bisect_right(offs, rva)-1
    if i<0: return None
    return names[i]

maxsec=float(sys.argv[1]); cmd=sys.argv[2:]
p=subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
t0=time.time()
# wait for process init
tid=None
while time.time()-t0<5 and p.poll() is None:
    tid=find_thread(p.pid)
    if tid: break
    time.sleep(0.05)
if not tid:
    print("NO THREAD", p.poll()); sys.exit(0)
hthread=kernel32.OpenThread(0x0002|0x0008|0x0040, False, tid)
hproc=kernel32.OpenProcess(0x0400|0x0010|0x1000, False, p.pid)
raw=ctypes.create_string_buffer(ctypes.sizeof(CONTEXT64)+32)
al=(ctypes.addressof(raw)+15)&~15
ctx=CONTEXT64.from_address(al)
self_cnt=collections.Counter(); incl_cnt=collections.Counter(); pair_cnt=collections.Counter()
samples=0; peak=0
next_report=t0+2
while p.poll() is None and time.time()-t0<maxsec:
    kernel32.SuspendThread(hthread)
    ctx.ContextFlags=0x10001F
    ok=kernel32.GetThreadContext(hthread, ctypes.c_void_p(al))
    kernel32.ResumeThread(hthread)
    if ok:
        samples+=1
        rip=ctx.Rip
        stack=[]
        lab=label_for(rip)
        if lab: stack.append(lab)
        rbp=ctx.Rbp; rsp=ctx.Rsp
        for _ in range(12):
            if rbp<0x10000 or (rbp-rsp)>0x2000000: break
            ret=readq(hproc, rbp+8)
            parent=readq(hproc, rbp)
            if ret is None: break
            l=label_for(ret)
            if l: stack.append(l)
            if not parent or parent<rbp or parent-rbp>0x100000: break
            rbp=parent
        if stack:
            inner=routine(stack[0])
            self_cnt[inner]+=1
            seen=set()
            for i,l in enumerate(stack):
                r=routine(l)
                if r in seen: continue
                seen.add(r); incl_cnt[r]+=1
                if i+1 < len(stack):
                    pair_cnt[(r, routine(stack[i+1]))]+=1
    now=time.time()
    if now>=next_report:
        hh=kernel32.OpenProcess(0x1000, False, p.pid)
        pmc=PMC(); pmc.cb=ctypes.sizeof(PMC)
        ctypes.windll.kernel32.K32GetProcessMemoryInfo(hh, ctypes.byref(pmc), pmc.cb)
        ws=pmc.WorkingSetSize/1048576.0; peak=max(peak,pmc.PeakWorkingSetSize/1048576.0)
        kernel32.CloseHandle(hh)
        top=', '.join(f"{k}={v}" for k,v in incl_cnt.most_common(8))
        print(f"t={now-t0:.0f}s ws={ws:.0f}MB samples={samples} top: {top}", flush=True)
        next_report=now+2
    time.sleep(0.002)
print("=== FINAL rc=", p.poll(), "elapsed=%.1f"%(time.time()-t0), "samples=",samples, "peak=%.0fMB"%peak)
print("TOP INCLUSIVE:")
for k,v in incl_cnt.most_common(40): print(f"  {100.0*v/max(1,samples):5.1f}%  {k}")
print("TOP SELF:")
for k,v in self_cnt.most_common(30): print(f"  {100.0*v/max(1,samples):5.1f}%  {k}")
print("TOP CALL EDGES:")
for (a,b),v in pair_cnt.most_common(30): print(f"  {100.0*v/max(1,samples):5.1f}%  {a} <- {b}")
if p.poll() is None:
    p.kill()
