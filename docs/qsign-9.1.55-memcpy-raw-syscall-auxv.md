# qsign 9.1.55 memcpy raw syscall / auxv diff

## Current finding

KQ and Go both detect the 9.1.55 value from the native `memcpy` hook. The
remaining mismatch was upstream VM/JNI environment input, not the
`DetectMemcpy` extraction algorithm.

Final root cause:

```text
QSec reads unused JNIEnv / JavaVM function table slots.
Go filled every slot with a non-zero svc stub.
KQ / ART-style behavior leaves unused slots as 0.
```

The fix is to keep unused JNI function-table slots zero and only install stubs
for implemented slots.

KQ raw `memcpy` bytes:

```text
011d0000000000ff000502000000
```

Go before auxv parity:

```text
extractedHex = 011d0000000000be000502000000
maskVal      = 011d0000000000fe000502000000
```

Go after auxv parity:

```text
extractedHex = 011d0000000000fe000502000000
maskVal      = 011d0000000000fe000502000000
```

Go after JNIEnv / JavaVM unused-slot parity:

```text
extractedHex = 011d0000000000ff000502000000
maskVal      = 011d0000000000ff000502000000
bitVal       = 011d0000000000ff000502000000
```

So the old normalization masked the real issue. The raw delta is split:

```text
be -> fe: fixed by auxv parity, bit 0x40
fe -> ff: still open, bit 0x01
```

The final `fe -> ff` bit was fixed by JNI table unused-slot parity.

## What changed

- Go now exposes a KQ-style auxv through both `getauxval()` and
  `/proc/self/auxv`.
- Go now supports `QSIGN_PID` and passes it through smoke, session manager,
  runtime, syscall `getpid`, and `/proc` directory enumeration.
- Go syscall errno now matches Linux/KQ semantics more closely: failed syscalls
  set errno, successful syscalls do not clear it.
- Go implements `renameat` / `unlinkat` enough for the current native probe.
- KQ has an env-gated `KQ_MEMCPY_TRACE` hook that records raw memcpy detection
  bytes.
- Go now runs the same late native/background proc-probe window before the raw
  memcpy event when the cooperative scheduler yields the main thread:
  `/proc/meminfo`, `/proc/cpuinfo`, and
  `/proc/sys/kernel/random/boot_id`.

## Verified exclusions for the remaining `fe -> ff`

These were tested after `be -> fe` auxv parity:

```text
UID 10272                     no change, still fe
PID 30051                     no change, still fe
/proc/<pid>/cmdline parity    no change, still fe
.android_lq O_CREAT/write     no change, still fe
renameat/unlinkat errno       no change, still fe
getppid = 72                  no change, still fe
success syscall errno sticky  no change, still fe
AT_PHDR/AT_SYSINFO high addr  no change, still fe
AT_RANDOM/PLATFORM/EXECFN stack-ish addr no change, still fe
AT_PLATFORM exact KQ ptr 0x7fc15207f8 no change, still fe
AT_PHDR/AT_ENTRY KQ Memory.LR values no change, still fe
renameat -> same-pointer fstatat placeholder no change, still fe
QSIGN_INIT_THREAD_SLICES=200  no change, still fe
KQ /dev/urandom read trace replay no change, still fe
futex return value -> uaddr       no change, still fe
futex true kernel trace/park      breaks path: worker reaches exit_group(1)
per-fiber tid = pid + fiber id    no change, still fe
UID 10107 after tid parity        no change, still fe
PID/PPID/UID + clear errno        no change, still fe
KQ-style broad time syscall model no change, still fe
```

## 2026-06-30 syscall deep diff notes

The read-content trace shows KQ and Go read the same `/proc/self/maps` fixture
chunks at startup. The raw `fe -> ff` mismatch is not explained by maps bytes.

KQ has late reads that originally did not appear in Go:

```text
/proc/meminfo
/proc/cpuinfo
/proc/sys/kernel/random/boot_id
```

In KQ these appear around syscall 2937-2954, before the final raw memcpy event.
They are produced from a native/background path, not from the main maps scan. Go
now reaches the same file window around syscall 2846-2863 with:

```text
QSIGN_INIT_THREAD_SLICES=10
GONIDBG_MAIN_YIELD_THREAD_SLICES=5
QSIGN_PID=20019
QSIGN_PPID=2032
```

The content is aligned enough for the measured probes:

```text
/proc/meminfo read ret=1233
/proc/cpuinfo read ret=2775
/proc/sys/kernel/random/boot_id read ret=36
boot_id = 64c3a6bf-137c-4736-aaf0-c9686ab91c3f
```

Even with this window aligned, Go remains:

```text
011d0000000000fe000502000000
```

A nearby syscall semantic mismatch was also found and partially matched:

```text
KQ: renameat(same ptr) -> -ENOENT
KQ: newfstatat(same ptr, path shown as "") -> 0
KQ: unlinkat(same ptr) -> -ENOENT

Go before experiment: newfstatat(same ptr) -> -ENOENT
Go after experiment:  newfstatat(same ptr) -> 0 and unlinkat follows
```

This changes the syscall flow but does not flip the raw byte; Go remains:

```text
011d0000000000fe000502000000
```

The remaining likely gap is not file resolver content. The strongest current
diff is thread/syscall scheduling around that background detector:

```text
KQ before proc window:
  futex wake/unlock -> mmap/munmap/mprotect -> futex pulse -> proc files

Go before proc window:
  repeated nanosleep/socket/connect watchdog attempts -> proc files
```

So the remaining bit is more likely tied to native thread progress/timing or a
watchdog branch than to the raw file bytes.

## 2026-06-30 thread id parity pass

Go syscall traces now annotate the scheduler source for each syscall:

```text
thread=main|fiberN tid=<tid> pcsym=<symbol> lrsym=<symbol>
```

This confirmed the late proc window is the same worker path as KQ:

```text
Go: fiber6 tid=20025 open /proc/meminfo, /proc/cpuinfo, boot_id
Go: fiber6 tid=20025 getppid lr=libfekit.so!JNI_OnUnload+0x2445d0
KQ: clone ret=20025 before the same late proc/getppid window
```

The default Go behavior was improved so fibers report Android-like thread ids:

```text
main   -> pid 20019
fiber1 -> tid 20020
...
fiber6 -> tid 20025
```

`pthread_create` now writes the same tid-shaped value, and `gettid` /
`set_tid_address` return the current fiber tid. This is a real parity fix, not
an env-gated workaround. It did not flip the raw byte:

```text
011d0000000000fe000502000000
```

After this tid parity, UID was retested against the current KQ trace value:

```text
KQ final-window getuid ret=10107
Go QSIGN_UID=10107 still -> 011d0000000000fe000502000000
```

So UID is still excluded, even after thread-id parity.

## Current memcpy event comparison

KQ final memcpy event:

```text
lr=0x223cc484
callsite=0x223cc480
caller=libfekit.so+0x5a5480
parentLR=0x22414e98
parentCallsite=0x22414e94
parentCaller=libfekit.so+0x5ede94
data[0]=0x86
bytes=011d0000000000ff000506000000
```

Go final memcpy event after tid parity:

```text
lr=0x189b1484
caller=libfekit.so!.datadiv_decode13341774382312824863+0x1c368
parentLR=0x189f9e98
parentCaller=libfekit.so!.datadiv_decode13341774382312824863+0x64d7c
data[0]=0xf3 or 0x3c depending on UID/input seed
bytes=011d0000000000fe000502000000
```

The KQ trace now includes frame-pointer parent LR. Direct and parent callsites
are the same native builder chain in both engines:

```text
KQ direct caller:  libfekit.so+0x5a5480
KQ parent caller:  libfekit.so+0x5ede94
Go direct caller:  libfekit.so!.datadiv_decode...+0x1c368
Go parent caller:  libfekit.so!.datadiv_decode...+0x64d7c
parent-direct delta in both: 0x48a14
```

The difference was therefore not only the extracted byte 7 low bit. The whole
64-byte payload seed differed, and the detector reduced that difference to the
visible `fe -> ff` bit. The native builder chain was the same; the input
difference came from VM/JNI table layout.

## 2026-06-30 parent-builder syscall pass

The final builder syscall window was aligned against the latest KQ trace:

```text
KQ: renameat -> newfstatat -> unlinkat -> gettimeofday -> clock_gettime
    -> getppid -> getpid -> getuid -> open("v") -> gettimeofday...
    -> getpid -> clock_gettime -> open("/dev/urandom") -> read(4)

Go: same order at the same parent LR path.
```

To remove run-to-run noise, Go was retested with KQ's current final-window
identity values:

```text
QSIGN_PID=7062
QSIGN_PPID=1067
QSIGN_UID=10240
GONIDBG_CLEAR_ERRNO_ON_SUCCESS=true
```

That made the final builder window match the KQ-visible `pid/ppid/uid/errno`
shape, but the raw value stayed:

```text
011d0000000000fe000502000000
```

Go's `clock_gettime` / `gettimeofday` default semantics were then changed closer
to KQ's `System.nanoTime()` offset model:

```text
CLOCK_REALTIME        -> offset nano time split into sec/nsec
CLOCK_MONOTONIC/etc.  -> offset - start + boot-spent time
gettimeofday          -> same offset model used by KQ gettimeofday64
```

This changes the 64-byte seed payload, but the extracted raw byte still remains
`fe`. So `pid/ppid/uid`, sticky errno vs clear-on-success errno, and the broad
time syscall model are now excluded for the remaining low bit.

The next tighter target is JNI/env data immediately before the final memcpy.
Go's last JNI events before the memcpy include:

```text
Dtc.mmQsecKVValue("bootrecord@202407251547") -> ""
Dtc.getApkPath("empty") -> base.apk path
Dtc.mmQsecKVValue("ASSIST-OPENED-20241209") -> "[]"
FEBound.transform(I[B)[B -> 32-byte result
Thread.currentThread()
Thread.getStackTrace()
StackTraceElement.getMethodName/getClassName sequence
ContentResolver.acquireContentProviderClient(...)
```

This JNI-return direction was superseded by the stronger JNIEnv / JavaVM
function-table finding below.

## 2026-06-30 final fix: JNIEnv / JavaVM unused slots

The decisive KQ-side experiment was recorded in:

```text
/Users/doumsg/dev/temp/KQUnidbg/QSEC_MASK_BIT_DETECTION.md
```

In `DalvikVM64.java`, changing unused `JNIEnv.impl` and
`_JNIInvokeInterface` slots from offset values to zero changes QSec detection
bits reproducibly:

```java
impl.setLong(i, i);
_JNIInvokeInterface.setLong(i, i);
// -> maskVal: 011d0001000000fc000502000900

impl.setLong(i, 0);
_JNIInvokeInterface.setLong(i, 0);
// -> maskVal: 011d0001000000fd000502000900
```

Go had the same class of mismatch in `gonidbg/emulator/emulator.go`:

```text
old: every JNIEnv slot was a non-zero svc stub
old: every JavaVM slot was a non-zero svc stub
new: only implemented JNIEnv slots get svc stubs
new: only JavaVM AttachCurrentThread/GetEnv get stubs
new: every unused slot remains zero
```

The supported JNIEnv slot whitelist now lives in
`gonidbg/emulator/jni_dispatch.go`.

Final verification:

```sh
cd /Users/doumsg/dev/project/qsign-scalpel-go/qsign
QSIGN_TRACE_JSON=/tmp/go-9155-jnizero-final-trace.jsonl \
QSIGN_VERSION=9.1.55 \
QSIGN_QUA=V1_AND_SQ_9.1.55_9218_YYB_D \
QSIGN_UID=10240 \
QSIGN_PID=7062 \
QSIGN_PPID=1067 \
QSIGN_INIT_THREAD_SLICES=10 \
GONIDBG_MAIN_YIELD_THREAD_SLICES=5 \
GONIDBG_CLEAR_ERRNO_ON_SUCCESS=true \
GONIDBG_SYSCALL_TRACE=/tmp/go-9155-jnizero-final-syscalls.log \
GONIDBG_UNICORN=/opt/homebrew/Cellar/unicorn/2.1.4/lib/libunicorn.2.dylib \
CGO_ENABLED=1 \
CGO_CFLAGS="-I/opt/homebrew/Cellar/unicorn/2.1.4/include" \
go run -tags unicorn ./cmd/qsign-smoke sign-json > /tmp/go-9155-jnizero-final.json
```

Observed:

```text
ok=true
extractedHex=011d0000000000ff000502000000
maskVal=011d0000000000ff000502000000
bitVal=011d0000000000ff000502000000
```

## 2026-06-30 urandom / auxv / futex experiments

`/dev/urandom` was a plausible real syscall source because KQ's
`RandomFileIO.read()` generates bytes per read, while Go snapshots deterministic
8192-byte chunks per open. A replay experiment fed Go the exact KQ read trace:

```text
QSIGN_URANDOM_TRACE_REPLAY=/tmp/kq-9155-readbytes.log
```

The Go read trace then matched KQ's `/dev/urandom` chunks and `pos=-1` shape,
including:

```text
04c3e6b0
01728d43
e4f61e144398e5ace1ea760968d5a86dd114b3994df4fb311e14f3839d7b414e
```

The raw detection still stayed:

```text
011d0000000000fe000502000000
```

The replay code was removed after the exclusion; it should not become the fix.

Auxv experiments:

```text
AT_RANDOM payload zero          no change, still fe
AT_PLATFORM 0x7fc15207f8       no change, still fe
AT_PHDR 0x800002000            no change, still fe
AT_ENTRY 0x800004000           no change, still fe
AT_BASE 0x20000000             no change, still fe
```

The `AT_PLATFORM`, `AT_PHDR`, `AT_ENTRY`, and `AT_BASE` changes are still closer
to KQ's `Memory` constants and should stay unless later evidence contradicts
them.

Futex experiments:

```text
return uaddr instead of wake count/0 no change, still fe
let futex go through kernel + real park breaks path with exit_group(1)
```

The second experiment proves blindly making futex "more Linux-like" is not safe
for this emulator. The next thread work should compare KQ's thread lifecycle and
Go fiber lifecycle, especially why Go keeps running the nanosleep/socket/connect
watchdog immediately before the proc window.

## Repro commands

KQ raw:

```sh
cd /Users/doumsg/dev/project/qsign-scalpel-go/KQUnidbg
KQ_VERSION=9.1.55 \
KQ_QUA=V1_AND_SQ_9.1.55_9218_YYB_D \
KQ_DETECTION_RESULT=/tmp/kq-9155-raw-detection.txt \
KQ_MEMCPY_TRACE=/tmp/kq-9155-raw-memcpy.jsonl \
KQ_SYSCALL_TRACE=/tmp/kq-9155-raw-syscalls.log \
./gradlew :qsign:test --tests org.open.kqunidbg.DetectionOnceTest.signOnce
```

Go raw:

```sh
cd /Users/doumsg/dev/project/qsign-scalpel-go/qsign
QSIGN_VERSION=9.1.55 \
QSIGN_QUA=V1_AND_SQ_9.1.55_9218_YYB_D \
QSIGN_UID=10272 \
QSIGN_PID=30051 \
GONIDBG_SYSCALL_TRACE=/tmp/go-9155-raw-syscalls.log \
GONIDBG_UNICORN=/opt/homebrew/Cellar/unicorn/2.1.4/lib/libunicorn.2.dylib \
CGO_ENABLED=1 \
CGO_CFLAGS="-I/opt/homebrew/Cellar/unicorn/2.1.4/include" \
go run -tags unicorn ./cmd/qsign-smoke sign-json
```

Optional auxv read trace:

```sh
GONIDBG_AUXV_TRACE=/tmp/go-9155-auxv.log
```

Observed `getauxval()` reads:

```text
AT_SYSINFO_EHDR(33)
AT_PLATFORM(15)
AT_PHDR(3)
```

## Next likely checks

- Compare KQ vs Go thread lifecycle around `pthread_create`, futex wait/wake,
  nanosleep, socket/connect, and the proc-file window.
- Add a lightweight KQ auxv dump that triggers earlier than the slow sign test,
  then compare the exact auxv blob and pointed-to payload bytes.
- Compare loaded module order and map address ranges near the final memcpy
  event; Go still has different heap/mmap addresses in the detector window.
- Compare JNI calls/return values immediately before the raw memcpy event.
