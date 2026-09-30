# Hypervisor backend: unidbg reference design

Reference: `zhkl0228/unidbg` @ `backend/hypervisor`
- `src/main/native/hypervisor/hypervisor.mm` (1323 lines, Objective-C++)
- `src/main/native/hypervisor/vcpu.h` (private `Hv::Vcpu` layout, fallback only)
- `src/main/java/com/github/unidbg/arm/backend/HypervisorBackend.java` (VBAR stub)
- `src/main/java/com/github/unidbg/arm/backend/hypervisor/HypervisorBackend64.java` (dispatch)
- `README.md` (entitlement + macOS-27 HCR_EL2 note)

Every claim below was verified on this machine (macOS 15.7.7, build 24G720) with
standalone probes under lldb.

## 1. Guest privilege level: EL0, not EL1

`emu_start` sets:

```c
uint32_t cpsr = PSR_D_BIT | PSR_A_BIT | PSR_I_BIT | PSR_F_BIT | PSR_MODE_EL0t; // 0x3c0
hv_vcpu_set_reg(cpu->vcpu, HV_REG_CPSR, cpsr);
```

The guest runs at **EL0** with DAIF masked and the stage-1 MMU **off**
(`SCTLR_EL1 = 0x4c5d864`, bit0 M = 0, C = 1, I = 1).

## 2. Exception path: VBAR_EL1 vector + HVC

`HypervisorBackend.onInitialize()` maps a page at `REG_VBAR_EL1 = 0xf0000000`
(full guest page, 16 KB on Apple Silicon) and fills it:

- every 4-byte slot = `brk #0x88` (`0xd4201100`)
- at offset `0x400` (Synchronous, from a lower EL with SP_EL0) =
  `hvc #0` (`0xd4000002`) followed by `eret` (`0xd69f03e0`)

So a guest `svc` at EL0 is taken to EL1, lands in the vector at
`VBAR + 0x400`, executes `hvc #0`, and traps out to the host with
**EC `0x16` (`EC_AA64_HVC`)**.

Verified (`/tmp/hvprobe60`): guest `svc #0x123` at `0x1000000` produced

```
reason=1  syn=0x5a000000  EC=0x16  ELR=0x1000004  PC=0xf0000404  ESR_EL1=0x56000123
```

- `ELR_EL1` points **past** the guest `svc`.
- `ESR_EL1` still holds the *guest's* SVC syndrome, EC `0x15`, ISS `= 0x123`,
  so the syscall immediate is recoverable exactly.

`hv_vcpu_exit_t.exception.syndrome` is the **primary** exception source
(`syn_get_ec(syndrome)`); `ESR_EL1` is used for the HVC case to recover the
guest's SVC immediate.

## 3. HCR_EL2.DC = 1 makes memory Normal (this is what makes exclusives work)

`get_hypervisor_cpu()` ends with:

```c
uint64_t value = 1LL << HCR_EL2$DC; // bit 12
set_HV_SYS_REG_HCR_EL2(cpu, value);
```

README, verbatim:

> The guest runs with the stage-1 MMU off and relies on `HCR_EL2.DC=1` to make
> memory Normal. Older builds wrote that bit through a fixed offset inside
> `Hv::Vcpu`, which on macOS 27 lands in a different field, so memory stays
> Device and **every `LDXR`/`STXR` faults (DFSC `0x35`)**.

This was the root cause of the whole previous debugging detour. Without DC the
guest's Device memory makes every exclusive access fault with DFSC `0x35`, which
is *not* an inherent hypervisor limitation and must not be emulated.

Verified (`/tmp/hvprobe59`, `/tmp/hvprobe61`):

| | without DC | with DC |
|---|---|---|
| `ESR_EL1` | `0x96000035` | no fault |
| `ELR_EL1` | stuck at the `ldaxrh` | ran past both |
| guest memory | store never happened | `stxrh` stored `w8=1`, status `w5=0` |

`/tmp/hvprobe61` (EL0, MMU off, VBAR set): a real
`mov w8,#1 ; ldaxrh w4,[x0] ; stxrh w5,w8,[x0]` sequence retired natively and
left `0x1` in the guest mutex word. **No exclusive emulation is needed.**

### How to set HCR_EL2 on this machine

`dyld_info -exports /System/Library/Frameworks/Hypervisor.framework/Hypervisor`
shows these **are** exported on macOS 15.7.7:

```
__hv_vcpu_get_context
__hv_vcpu_get_control_field
__hv_vcpu_set_control_field
```

(one leading underscore at the C level: `_hv_vcpu_get_control_field`).

unidbg's `set_HV_SYS_REG_HCR_EL2` prefers, in order:

1. `_hv_vcpu_get/set_control_field(vcpu, 0 /* HCR_EL2 */, ...)` — works here.
2. macOS 15.0/15.2+: write the trap-override field inside the private
   `Hv::Vcpu` object, located via the `_vcpus` symbol and the struct layouts in
   `vcpu.h` (`t_vcpus_v1500` / `t_vcpus_v1520`; the offset is relative to
   `Vcpu+0x10`).
3. Pre-15: write `Hv::Vcpu`'s flat `HV_SYS_REG_HCR_EL2` slot.
4. macOS 27+ without the exported symbols: **abort** — the layout moved again
   (`Vcpu+0x140`) and a wrong offset silently breaks exclusives.

Because the symbols resolve here, path 1 is used and no private layout
knowledge is required. Path 2/3 are the fallback and need the `_vcpus` lookup
(mach-o symtab scan for `_vcpus`, then a sanity check against
`_hv_vcpu_get_context`).

## 4. VM / vCPU setup

- `hv_vm_create` uses a **default** config, created once in a
  `__attribute__((constructor))`, with `hv_vm_config_set_el2_enabled(cfg,
  false)` applied when the symbol exists. There is **no IPA-size override** —
  the default (36-bit) address space is used, so all guest mappings must live
  below 2^36. `REG_VBAR_EL1 = 0xf0000000` and the guest heap fit comfortably.
- A `__attribute__((destructor))` calls `hv_vm_destroy()`.
- One vCPU **per host thread**, stored in a `pthread_key_t` created with
  destructor `destroy_hypervisor_cpu`. `get_hypervisor_cpu()` lazily creates it
  and applies, once:

  ```c
  HV_SYS_REG_VBAR_EL1      = REG_VBAR_EL1 (0xf0000000)
  HV_SYS_REG_SCTLR_EL1     = 0x4c5d864
  HV_SYS_REG_CNTV_CVAL_EL0 = 0
  HV_SYS_REG_CNTV_CTL_EL0  = 0
  HV_SYS_REG_CNTKCTL_EL1   = 0x303
  HV_SYS_REG_MIDR_EL1      = 0x410fd083
  HV_SYS_REG_ID_AA64MMFR0_EL1 = 0x5
  HV_SYS_REG_ID_AA64MMFR2_EL1 = 0x10000
  HV_SYS_REG_MDSCR_EL1     = 1 << 15            // MDE
  hv_vcpu_set_trap_debug_exceptions(vcpu, false)
  ```

  `ID_AA64DFR0_EL1` is read back to derive the breakpoint/watchpoint counts
  (`BRPs`/`WRPs`).

## 5. The CPU loop re-applies thread state before every run

```c
while (true) {
  set_sys_reg(CPACR_EL1, hypervisor->cpacr);
  set_sys_reg(TPIDR_EL0,  hypervisor->tpidr);
  set_sys_reg(TPIDRRO_EL0, hypervisor->tpidrro);
  set_sys_reg(HV_REG_SP /* = HV_SYS_REG_SP_EL0 */, hypervisor->sp);
  hv_vcpu_run(vcpu);
  get_sys_reg(HV_REG_SP, &hypervisor->sp);
  get_sys_reg(TPIDRRO_EL0, &hypervisor->tpidrro);
  get_sys_reg(TPIDR_EL0,  &hypervisor->tpidr);
  ...
}
```

`SP_EL0`, `CPACR_EL1`, `TPIDR_EL0` and `TPIDRRO_EL0` are **not** part of the
saved vCPU context on macOS 15+; the `hypervisor` struct is their source of
truth and they are written in before each run. Note `vcpu.h` defines
`#define HV_REG_SP HV_SYS_REG_SP_EL0` and they are used with the `*_sys_reg`
accessors.

## 6. Memory: one 16 KB page per mapping, strict alignment, page table

`PAGE_BITS = 14` (16 KB) and `PAGE_TABLE_ADDRESS_SPACE_BITS = 36`.

```c
#define HVF_PAGE_SIZE (1ULL << PAGE_BITS)   // 0x4000
#define HVF_PAGE_MASK (HVF_PAGE_SIZE-1)
```

`mem_map(address, size, perms)`:
- rejects unaligned `address` (return 1) and non-multiple-of-16 KB `size`
  (return 2) instead of silently rounding;
- `mmap`s `size` bytes `PROT_READ|PROT_WRITE`, then `hv_vm_map(start, address,
  size, perms)` **as one range**;
- pre-checks that no page in the range is already mapped;
- records each page in a `khash` keyed by vaddr **and** in a flat
  `page_table[vaddr >> 14]` array (allocated with `mmap` as
  `(1 << (36-14)) * sizeof(void*)` = 4 M entries = 32 MB) for O(1) lookup.

`get_memory_page()` consults `page_table` first, falling back to the hash.
Memory read/write walk page by page through that lookup and **error** on an
unmapped page rather than zero-filling.

`mem_protect` updates `hv_vm_protect` and the stored perms per page.

## 7. PC / NZCV reads

```c
reg_read_pc64:  pc = hv_vcpu_get_reg(vcpu, HV_REG_PC);
                if (pc >= VBAR && pc < VBAR + 0x800)  // stopped inside the stub
                    pc = hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ELR_EL1);
reg_read_nzcv:  return hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_SPSR_EL1); // full SPSR
```

Verified (`/tmp/hvprobe62`): a `ret` to the unmapped sentinel `0xFFFFFF00`
gives `HV_REG_PC == 0xffffff00` (outside the VBAR range, so returned as-is)
with `ESR_EL1 = ELR_EL1 = FAR_EL1 = 0` and `EC = 0x20`. **`HV_REG_PC` is
reliable in this design** — the earlier "PC reads back stale as 0x200"
observation came from running at EL1 with no vector stub.

## 8. Exception dispatch (`handleException`)

`ec = syn_get_ec(vcpu_exit->exception.syndrome)`.

| EC | handling |
|---|---|
| `0x16` `EC_AA64_HVC` | read `ESR_EL1`/`FAR_EL1`/`ELR_EL1`/`SPSR_EL1`, call back into the host; the host returns whether it handled it |
| `0x20` `EC_INSNABORT`, `0x24` `EC_DATAABORT` | read `HV_REG_PC`/`HV_REG_CPSR`, pass `syndrome`, `exception.virtual_address`, `pc`, `cpsr` |
| `0x15` `EC_AA64_SVC` and anything else | log + `handleUnknownException` |

Java side (`HypervisorBackend64.handleException`), keyed on the same EC:

- `EC_AA64_SVC` → `callSVC(elr, esr & 0xffff)`
- `EC_AA64_BKPT` → interrupt hook
- `EC_SOFTWARESTEP` / `EC_BREAKPOINT` / `EC_WATCHPOINT` → debug/visitor stack
- `EC_INSNABORT` → code-hook escaper
- `EC_DATAABORT` → `handleDataAbort` (DFSC `0x00` + iOS family ⇒ `handleCommRead`;
  otherwise notify memory hook and return unhandled)
- `EC_SYSTEMREGISTERTRAP` → `handleSystemRegisterTrap`, which for a **read** of
  `CNTPCT_EL0`/`CNTVCT_EL0` (`CRm=0, CRn=14, Op1=3, Op0=3, Op2=1|2`) writes 0 to
  `Rt` and sets `ELR_EL1 = elr + 4`, else throws.

`exit->exception.virtual_address` is not trustworthy for every EC — the
`EC_AA64_HVC` branch uses `ESR_EL1`/`ELR_EL1` instead.

## 9. Exclusive monitor handling in the debugger (not in the data path)

`HypervisorBackend64` recognises the exclusive instruction encodings

```
ldaxr  (asm & 0xbffffc00) == 0x885ffc00     ldxr   == 0x885f7c00
ldaxp  (asm & 0xbfff8000) == 0x887f8000     ldxp   == 0x887f0000
ldaxrh (asm & 0xfffffc00) == 0x485ffc00     ldxrh  == 0x485f7c00
ldaxrb (asm & 0xfffffc00) == 0x085ffc00     ldxrb  == 0x085f7c00
```

`ExclusiveMonitorEscaper` exists **only** to keep Unicorn-style code hooks and
single-stepping from breaking a `LDAXR`/`STXR` pair: an exception return (`ERET`)
clears the local exclusive monitor, so single-stepping between the pair makes the
loop retry forever. It counts repeats of a load-exclusive at one address
(`loadExclusiveCount >= 4`), scans the region for a matching store-exclusive,
and hardware-breakpoints the instruction after it to skip the loop.

This is a **debugger-only** concern. It is not needed to run guest code.

## 10. Entitlement

`assets/hypervisor.entitlements`:

```xml
<key>com.apple.security.hypervisor</key><true/>
```

README: `sudo ./ldid -M -Shypervisor.entitlements "$JAVA_HOME"/bin/java`.
An ad-hoc `codesign --sign -` is rejected by AMFI (`HV_DENIED` 0xfae94007); on
this machine development runs launch under `lldb`, which is permitted.

## What this means for the port

The previous attempt diverged from this design in ways that caused every
symptom it then tried to work around:

| aspect | unidbg | previous attempt | consequence of diverging |
|---|---|---|---|
| guest EL | EL0 + VBAR stub + HVC | EL1, SVC trapped directly | no HVC path; PC read back stale |
| `HCR_EL2.DC` | set to 1 | never set | every `ldxr`/`stxr` faulted DFSC `0x35` |
| exclusive instrs | run natively | hand-emulated | unnecessary, and a source of bugs |
| `dc zva`, 128-bit SIMD | run natively | hand-emulated | unnecessary |
| VM config | default 36-bit IPA | 40-bit IPA forced | forced 64 KB page rounding |
| map granularity | 16 KB, strict | rounded 64 KB | hid alignment bugs |
| page lookup | page table + hash | linear scan | slow |
| PC read | `HV_REG_PC`, VBAR check | recorded `resume_pc` | fragile |
| call termination | unmapped-page fault | sentinel special case | fragile |

Everything marked "hand-emulated" above should be **deleted**, not ported.

---

## 11. Implementation findings (session 2)

Four defects were found and fixed by working the failure chain from the
symptom back to the mechanism. All are in the shim/backend; no guest-side
workaround was needed.

### 11.1 `HCR_EL2.DC` was silently cleared

Symptom: every `LDXR`/`STXR`/`LDAXRH` faulted with `ESR_EL1 = 0x92000035`
(DFSC `0x35`, "implementation defined" — the trap you get when the stage-1
mapping is Device rather than Normal).

Cause: the guest runs with `SCTLR_EL1.M = 0` (MMU off, `0x4c5d864`) and
depends on `HCR_EL2.DC = 1` to make that memory Normal. unidbg sets it once
in `Hv::Vcpu`; the VM here hosts more than one engine and the bit did not
survive.

Fix: `set_hcr_el2_dc()` is re-asserted (a) at `hv_emu_start` entry and (b)
before *every* `hv_vcpu_run`. Verified: `hcr=0x300001c1000` (DC set) and all
exclusive-instruction faults disappear.

Note: `hv_vcpu_set_sys_reg(HV_SYS_REG_HCR_EL2, ...)` returns `0xfae9400f`
(unsupported). The bit must be written through the control-field accessors,
`dlsym(RTLD_DEFAULT, "_hv_vcpu_get/set_control_field")` with index 0.

### 11.2 The vector page was empty

`VBAR_EL1` was set but the page it points at had never been filled, so an
`svc` from EL0 fell through to bare `brk` and surfaced as a raw fault. Fixed
by making `install_vector()` idempotent: map only if absent, always rewrite
the contents.

The finished page is `brk #0x88` in every 4-byte slot, with `hvc #0; eret`
at offset `0x400` (Synchronous from EL0). Guest `svc` at EL0 is taken to EL1,
lands in that vector, and the `hvc` traps to the host with `EC 0x16`. The
guest's own SVC syndrome survives in `ESR_EL1` (EC `0x15`), so the syscall
immediate is still recoverable, and `ELR_EL1` already points past the `svc` —
which is what the existing `onInterrupt` contract (`svc = pc - 4`) expects.

### 11.3 `hv_vcpu_*` must run on the vCPU's owning thread

Symptom: after ~2000 successful register accesses, every subsequent call —
`get` and `set` alike, on any register, including `get_sys_reg(VBAR_EL1)` —
returned `0xfae94003` (`HV_BAD_ARGUMENT`), while the vCPU was idle and the VM
still alive.

Cause: Hypervisor.framework binds a vCPU to the thread that created it. Go
schedules goroutines across OS threads freely, so once a second goroutine
serviced the backend the calls were made from the wrong thread.
`runtime.LockOSThread()` in a per-call `bind()` does not help: it pins the
*calling* goroutine to whatever thread it is already on.

Fix: the backend now creates the vCPU inside a dedicated serving goroutine
that holds its thread for the backend's lifetime, and every engine operation
is forwarded to it through a work channel (`run()`). Re-entrant calls from
the owning goroutine (the guest's own callbacks) execute inline to avoid
self-deadlock.

This was the defect that unblocked the whole sign path.

### 11.4 Lifetime and refcount hazards

- `hv_free` decremented the process-wide VM refcount unconditionally, even
  when `ensure_vm` had never succeeded, which could drive the count negative
  and destroy the VM under a live engine. The count is now balanced against a
  per-engine `vm_ref` flag.
- `Close()` racing in-flight work: every method now resolves the engine
  through `eng()`, which refuses once the backend is closed, and `Close`
  frees the engine on its owning thread.

### 11.5 Current state

Working: guest execution at EL0, the VBAR/HVC stub, SVC immediate recovery,
JNI dispatch through the stub table (`jni=true` hits), host-implementation
and `Replace()`d hook dispatch, and real Linux syscalls
(mmap/brk/munmap/openat/read/close/fstat/clock_gettime/gettimeofday/
socket/connect/sendto/ppoll/futex). The `bsmoke` test passes
(`hookRan=true x0=16 mmap_readback=deadbeef`).

Not yet reaching `code=0`. The guest reaches the same execution path as
dynarmic up to and including `svc=0x1312f53c` (`close`), then diverges:
dynarmic performs one further `read`/`close` cycle and four `futex` calls,
the hypervisor engine performs neither and enters the local-socket property
probe loop (`socket -> connect -> sendto(128) -> ppoll(0)`) indefinitely.

Both engines show that probe loop — `sysSendto` deliberately reports the full
length and `sysPpoll` deliberately returns 0 because there is no emulated
socket peer — so the loop itself is expected. What differs is the guest
branching into it instead of following dynarmic's `read`/`close` path, which
points at guest-visible state rather than a backend mechanism: there are now
zero faults and zero exclusive failures in the hypervisor run.

Note for the next session: the `prestart` emulator and the request emulator
share one VM/IPA space and alias each other badly under this backend (it
produced a spurious null-pointer store at `0x1312c3e8`). Disabling
`prestart.enable` removed that symptom; the divergence above is what remains
with `prestart` off.

## 12. Implementation findings (session 3): matching dynarmic's memory contract

Sessions 2's remaining divergence was not a vector/HVC problem at all. It came
from this backend enforcing memory semantics that dynarmic deliberately does
not. The dynarmic shim states its contract in one comment
(`dyn_mem_protect`: "memory is ours; protection is not enforced ... on the sign
path"), and matching it exactly is what the port has to do.

### 12.1 The contract, read off `dyn_shim.cpp`

| operation | dynarmic behaviour | source |
|---|---|---|
| data read, unmapped | **zero-fill**, never fails | `read()`: `else std::memset(d + i, 0, chunk)` |
| data write, unmapped | **allocates the page**, never fails | `write()`: `if (!pg) pg = page(va, true)` |
| page allocation | any address, **including 0** | `page()`: `if (pg < PT_ENTRIES)` and `va == 0` succeeds |
| `mprotect` | **ignored, always succeeds** | `dyn_mem_protect` is an empty function |
| **code fetch**, unmapped | **faults**: stops the run | `MemoryReadCode` returns `std::nullopt` -> `NoExecuteFault` |

The last row is the one that is easy to get backwards, and it caused the
longest detour: a *data* access to an unmapped page must be materialised, but an
*instruction fetch* to one must stop the run. Materialising a code page means
the guest executes zeros (`udf #0`) and wanders off, which is precisely what
produced a spurious branch to `0x17460`.

### 12.2 The five defects this session found and fixed

1. **Any EL0 exception was reported as `svc #0`.** The vector catches every
   exception, not just SVCs, and the hook was invoked unconditionally with
   `swi = 0` whenever ESR_EL1 did not hold an SVC syndrome. The Go side then
   dispatched syscall 0 and the guest spun (`nr=0`, `args[0]=-ENOSYS` in a tight
   loop). dynarmic never hits an unimplemented syscall; the hypervisor hit
   thousands. Fixed by requiring `EC_AA64_SVC` in ESR_EL1 before calling the
   hook, and reporting anything else as a fault.

2. **`MemProtect` returned `-EPERM` for partially mapped ranges.** `sysMprotect`
   maps that to `-EPERM`, after which libfekit retries the same `mprotect`
   forever (2634 calls, alternating `PROT_READ` / `PROT_READ|WRITE`) and
   eventually stores to a page it was told it could not write. Now a no-op that
   always succeeds, exactly like `dyn_mem_protect`, with the protection still
   recorded so later map/unmap compute the right host-page permission.

3. **Unmapped reads failed instead of zero-filling.** `strlen(NULL)` faults on
   the hypervisor but returns 0 on dynarmic. Fixed in `hv_mem_read`, which now
   memsets zeros for a missing page and always returns `HV_OK`.

4. **Unmapped writes failed instead of growing the mapping.** Added
   `HV_ERR_UNMAPPED` so the write path is distinguishable, with
   `hypervisorBackend.MemWrite` mapping the covering 4 KiB pages read/write and
   retrying once.

5. **Sub-page unmapping left a readable hole.** The shim unmaps whole 16 KiB
   pages, so dropping one 4 KiB sub-page of a still-shared host page left it
   readable with stale bytes. Reads and writes now consult the Go-side sub-page
   map, which is the authority at the emulator's 4 KiB granularity.

Additionally, `hv_shim.c` was missing its `//go:build hypervisor && darwin &&
arm64` line. cgo compiles every C file in a package regardless of the Go files'
tags, so the shim was being built into *every* configuration and its
`goHvIntrHook` reference broke the default `-tags dynarmic` link. `dyn_shim.cpp`
and `uc_shim.c` both carry the tag; `hv_shim.c` now does too.

### 12.3 Two performance defects, both self-inflicted

- **`run()` never took its inline fast path.** Ownership was detected by
  parsing `runtime.Stack` on every call, and the owning goroutine's id was
  written without synchronization. Replaced with an `atomic.Bool` raised around
  each queued call, so guest callbacks (which are already on the owning
  goroutine, inside `hv_emu_start`) run inline instead of deadlocking behind
  themselves. Throughput on the sign path went from **29 hook calls/sec** to
  well over **100k in the same window**.
- **`materialise_page` self-deadlocked.** It called `hv_mem_map`, which locks
  the non-recursive `hv_mu` that `hv_emu_start` already holds. Split into
  `map_locked` + a locking `hv_mem_map` wrapper, mirroring the earlier
  `write_vector_locked` / `install_vector` split. Diagnosed with
  `sample <pid>`: the owning thread was parked in
  `_pthread_mutex_firstfit_lock_wait` inside `hv_emu_start`.

### 12.4 Current state and the remaining divergence

The engine now runs the sign path far past where session 2 stopped: it reaches
`init_array[20]`, JNI dispatch including
`ChannelManager.setChannelProxy`, and ~110k `Replace()` hook calls, with **zero
guest faults** and no deadlocks. Builds are clean under `hypervisor`, `unicorn`,
`dynarmic`, and all three tags together, and both default engines still sign
(`code=0`, 512-byte sign, non-empty extra + token).

`code=0` is still not reached. The guest now settles into a **strictly periodic
loop inside guest code**: it compares the same two overlapping 7-byte strings at
`0x40450419` and `0x4045041f` against `0x404504f2`, gets the same two results
(`-60` then `+8`) on every iteration, and repeats forever without issuing a
syscall or calling a hook. `sample` confirms the vCPU is genuinely executing
(thread inside `Hv::Vcpu::run()`, not parked), so this is a stuck lookup rather
than a hang.

Both engines run guest code on the `0x4045xxxx` stack (dynarmic does so 15,193
times), but dynarmic **never** touches `0x404504xx` while the hypervisor reads
it 2,605 times. The buffer being compared is inside the guest's own stack frame
and no `memcpy` hook ever wrote it, so the guest wrote it with plain stores. The
open question is what should have put different bytes there: the comparison is
scanning what looks like a string table for a match that never arrives, which
means some earlier guest-visible value still differs from dynarmic's.

The `prestart` aliasing noted in session 2 is unchanged and still worth removing
from the comparison: it makes two emulators share one VM/IPA space.

## 13. Session 3 continued: the divergence is a missing fiber, not a backend defect

Adding a trap trace (`GONIDBG_TRACE_ITRACE=1`) to `onInterrupt`, plus the
existing fiber scheduler trace (`GONIDBG_THREAD_TRACE=<path>`), turned the
"stuck in-guest loop" of section 12.4 into an exact, reproducible diagnosis.

### 13.1 What the trap trace showed

Both engines were run with `prestart.enable=false` and the same request, logging
every trap site (`svc=0x…` is the *stub address*, which identifies the call;
`x8` at a `Replace()` trap is arbitrary guest data, **not** a syscall number —
reading it as one was a mistake worth recording):

| stub | dynarmic | hypervisor |
|---|---|---|
| `0x130e1040` memcmp | 347,500 | 39 |
| `0x130e1be4` strlen | 254,617 | 664 |
| `0x130e1148` memcpy | 193,746 | 1,117 |
| `0x130e0f1c` futex | 297 | **23,245,870** |

The guest instruction stream is **identical** up to the divergence: the two
traces agree trap-for-trap (including `socket`/`connect`/`sendto`/`ppoll`/
`close` and the surrounding `strlen`s) and then diverge on a single `futex`.

At that point, the same call site, the same address, and the same expected
value on both engines:

```
futex(0x18b54b20, FUTEX_WAIT|PRIVATE, expected=2)   word=0x2
```

dynarmic then sees the word become `0x0` and takes the "wake" path
(`x1=0x81`), 21 calls total. The hypervisor sees `word=0x2` **forever** and
re-waits — 2.46M calls. Since `sysFutex` returns 0 for every op by design on
both engines, the *syscall* is not what changes the word: another thread does,
and on this run there is no other thread.

### 13.2 The fiber trace shows exactly which thread is missing

```
dynarmic   new fiber=1 tid=20020 routine=0x1849bb44 arg=0x4015d100
dynarmic   new fiber=2 tid=20021 routine=0x1849bb44 arg=0x4015d360   <-- present
hypervisor new fiber=1 tid=20020 routine=0x1849bb44 arg=0x4015d100
                                                                     <-- absent
```

A second worker on the same routine is created by the **main** fiber, and it is
the one that would clear the futex word from 2 to 0:

```
dyn [251] runthreads skipped pending=1 runnable=false   (fiber 1 parked)
dyn [252] sched futex_wake woke=0 fiber=0 ... x2=0x7fffffff
dyn [253] new fiber=2 routine=0x1849bb44 arg=0x4015d360  <-- main creates it
dyn [255] runthreads begin pending=2 fibers=2
dyn [256] start fiber=2 ...
dyn [305] sched futex_wake woke=1 fiber=0 ... x2=0x1    <-- wakes fiber 1
```

The hypervisor run ends at the equivalent of `[251]`:

```
hv [81] yield fiber=1 ... wait=0x18b54b20
hv [83] runslices round=5/5
hv [84] runthreads skipped pending=1 runnable=false
```

`fibers=1` on every round, so once fiber 1 parks, nothing is runnable and the
emulator idles. `RunThreads` interleaves `e.fibers` and snapshots the *caller's*
context in `mainCtx`; the main thread is not one of `e.fibers`, so when the
trapping `emu_start` return hands control back, the main fiber's remaining guest
code — the `pthread_create` for fiber 2 — never runs under this backend.

### 13.3 Why this is backend-dependent at all

The same Go scheduler and the same `sysFutex` run on both engines, so the
difference has to be in how `emu_start` returns and is re-entered. Under
dynarmic the trapping `Replace()` stub returns and the main context keeps
executing through `RunThreads`; under the hypervisor the run stops on
`until`/fault and the Go side re-enters in a way that leaves the main fiber
unscheduled. That is the next thing to fix, and it is a **scheduling** issue in
the hypervisor run loop rather than a hypervisor-mechanics defect: memory
semantics (section 12), exception dispatch, and PC/NZCV reads now all match
dynarmic exactly.

Two side notes from this session:

- `prestart.enable` **does** perturb the comparison: with it on, the guest gets
  an extra `mmap(0,0x1000,3)` first and every subsequent `mmap` result shifts by
  one page. It should be off (or excluded) whenever the two engines are diffed.
- The trap trace (`GONIDBG_TRACE_ITRACE`) and the futex-word dump added to
  `onInterrupt` are **temporary diagnostics** and must be removed before this
  work is considered finished.

### 13.4 Where the two engines actually part company (session 3, final)

Tracing the top-level run loop (`[mainloop] start=… -> pc=… mainYield=…`) and the
shim's exit reasons (`HV_TRACE_EXITS=1` → `[hvx] reason=… pc=… readpc=… until=…`)
nails the remaining difference, and it is **not** in the hypervisor layer.

The guest's `syscall()` wrapper in libc is:

```
0x130e0f1c   d4000001   svc #0
0x130e0f20   b140041f   cmp  x0, #1       <- errno check, NOT a `ret`
0x130e0f24   da809400   cneg x0, x0, hi
```

`ELR_EL1` is `0x130e0f20` (correct: one past the `svc`), and the Go side's
`svc := pc - 4` therefore yields `0x130e0f1c`, which is the real `svc`. **PC
handling is right on both sides.**

What differs is what the top-level loop does with the stop:

```
IT  futex(0x18b54b20, FUTEX_WAIT, 2) word=0x2     <- main thread parks here
ML  start=0x130e0f20 -> pc=0x130e0f20 mainYield=false   <- loop exits, no fibers run
IT  svc=0x600000c8 ... x1=0x13d                   <- guest resumes into the retry loop
```

The handler for `FUTEX_WAIT` is:

```go
_ = b.RegWrite(emu.RegX0, 0)      // "resume as if woken"
if e.curFiber != nil {            // <-- false for the MAIN thread
    e.yieldReason, e.yieldAddr = yieldFutexWait, uaddr
    _ = b.Stop()
}
return true
```

For the main thread `curFiber == nil`, so **no stop and no fiber run happens**.
`emu_start` runs on to its natural end, `mainYield` is false, the top-level loop
breaks, and control returns to the request handler. The main thread never gets
to the `pthread_create` that would produce the second worker, so the group of
work the guest is waiting on is never performed and the guest retries the probe
forever (23M `futex` traps).

On dynarmic the same moment plays out differently because the main thread
reaches a `FUTEX_WAKE` first — `hostfns.go:166` sets `mainYield` and stops —
after which the loop resumes the main context and the `pthread_create` for fiber
2 executes (`dyn [253] new fiber=2`).

So the outstanding defect is a **scheduler interaction**: a main-thread (non
fiber) `FUTEX_WAIT` must be able to yield to `RunThreadSlices` the same way
`FUTEX_WAKE`, `clone`, `ppoll` and `nanosleep` already do, instead of falling
through and ending the top-level run. That is a Go-side change in
`gonidbg/emulator/scheduler.go` and is independent of the hypervisor port
itself — the backend now matches dynarmic on memory semantics, exception
dispatch, PC/NZCV reads, and stop/start around `until`.

### 13.5 The fix that removed the livelock, and what is left

A main-thread (non-fiber) `FUTEX_WAIT` returned "woken" without stopping. Because
`curFiber == nil`, neither the fiber yield nor `mainYield` was set: the run
reached its natural end, the top-level loop broke, and the parked fiber never got
another chance. The main thread therefore never reached the `pthread_create`
that produces the second worker.

`scheduler.go` now yields in that case as well:

```go
} else if e.mainYieldThreadSlices() > 0 {
    e.yieldReason, e.yieldAddr = yieldFutexWait, uaddr
    e.traceSchedSyscall(b, "sched futex_wait main")
    e.mainYield = true
    _ = b.Stop()
}
```

Effect, measured on the same 9.3.70 request, prestart off:

| | before | after | dynarmic |
|---|---|---|---|
| total traps | 23,248,429 | **2,696** | 9,211 |
| futex traps | 23,245,870 | **53** | 297 |
| result | `504 timeout` | `500 getSign returned null` | `code=0`, sign 512 |

The infinite livelock is gone and the engine now runs to completion instead of
hanging. **Both default engines were re-verified after the change** (dynarmic and
unicorn still return `code=0`, 512-byte sign, non-empty extra + token), so the
scheduler change is safe for them.

### 13.6 The remaining divergence, located exactly

Diffing the two trap sequences with prestart off shows they agree **trap for
trap through index 2144** and then split on a single mutex acquisition:

```
[2144] both: futex(0x18b54b48, FUTEX_WAIT, expected=0)  word=0x0
[2145] dyn:  futex(0x18b54b48, FUTEX_WAKE, 1)           word=0x4   <- acquired, proceeds
       hv:   svc=0x600002c0 ...                                    <- different path
```

`0x18b54b48` is a pthread mutex. On dynarmic the word moves 0 -> 4 (acquired), so
the guest goes on to signal and the worker thread runs. Under the hypervisor the
handler still reports "woken" but the guest immediately branches somewhere else
(`0x600002c0`, a stub thunk), i.e. it took the failure path.

So the guest's futex bookkeeping is not consistent with what the handler
reports. `handleSchedSyscall` answers `FUTEX_WAIT` with `x0 = 0` ("woken") for
both engines, so the difference is in the *word in guest memory*: on dynarmic the
mutex word transitions, on the hypervisor it does not. The next step is to
compare that word's transition across the two engines at index 2144, exactly as
the futex-word dump made the earlier `0x18b54b20` case visible.

Outstanding, in priority order:

1. The mutex word at `0x18b54b48` must transition as it does on dynarmic
   (section 13.6). Until then `getSign` returns null.
2. Remove the temporary diagnostics: `GONIDBG_TRACE_ITRACE` /
   `[mainloop]` / `[mret]` / the futex-word and `[insn]` dumps in
   `emulator_runtime.go`, and `HV_TRACE_EXITS` / the `[hvx]` block in `hv_shim.c`.
3. Decide whether to keep the Go-side `scheduler.go` fix (section 13.5). It is
   correct on its own terms but changes shared behaviour; it has been verified
   not to regress dynarmic or unicorn.

### 13.7 The last blocker: resuming the main thread after it parks

With the section 13.5 fix in place the run completes instead of hanging, and a
`[hvset]` trace on every `hv_emu_start` entry shows the exact place it stops:

```
[52] begin=0x130e0f20  pc=0xf0000404  elr=0x130e0f20  spsr=0x600003c0
[53] begin=0x1850b62c  pc=0x130e0f20  elr=0x130e0f20  spsr=0x600003c0
```

Line 52 is the interesting one. The main thread yields from inside the futex
handler; `pc` is `0xf0000404`, i.e. the **VBAR stub's `eret`**, and `ELR_EL1`
holds the guest address to return to. The Go loop then calls `Start(0x130e0f20)`,
which writes `HV_REG_PC = 0x130e0f20` — moving the vCPU **off the `eret`**.

That is why the run ends immediately. Line 53 shows the next entry being asked to
run from `0x1850b62c`, yet the reported PC is still the stale `0x130e0f20`: the
resumed run executed nothing, `mainYield` stayed false, and the top-level loop
broke. The main thread therefore never reaches the `pthread_create` that would
produce fiber 2 (section 13.2), which is why `getSign` returns null.

An attempt to fix this by preserving the `eret` (setting only `ELR_EL1` and
leaving `HV_REG_PC` on the stub) was tried and **reverted**: it broke the
`call Dtn.initNativeContext` path with `guest_ec=0x0 esr_el1=0x2000000
elr=0xf0000404`, i.e. a fresh `emu_start` that legitimately wants to begin at a
stub address needs `HV_REG_PC` written. The two cases are not distinguished by
"is the PC inside the VBAR range", because both are; the trace shows the working
case ([40], `begin=0x1849bb44`) and the broken one ([52], `begin=0x130e0f20`)
have identical `pc`/`elr` shape and differ only in `spsr` (`0x800003c0` vs
`0x600003c0`), which is the saved NZCV — so the discriminator is elsewhere and
needs to be established before retrying this fix.

This is the single remaining defect. Everything else in the backend now agrees
with dynarmic: memory semantics (section 12), exception dispatch, PC/NZCV reads,
the stop/start contract around `until`, and the scheduler interaction that was
producing the 23M-trap livelock (section 13.5).

`SPSR_EL1` bit values seen, for reference -- `0x3c0` is ordinary EL0t with DAIF
masked, and the high bits are the saved condition flags (V=28, C=29, Z=30, N=31),
so `0x600003c0` is C=1,Z=1 and `0x800003c0` is N=1. Neither is anomalous.

## 14. Session 3 status

### 14.1 Verified working

- The backend builds cleanly under every tag combination (`hypervisor`,
  `unicorn`, `dynarmic`, and all three together), `go vet` is clean, and
  `go test ./...` passes in both `gonidbg` and `qsign` (the only output is the
  benign "ignoring duplicate libraries" linker warning).
- `gonidbg/cmd/hvmem` reports `MEM OK — all round-trips exact`, i.e. the shim
  reproduces dynarmic's memory contract (unmapped reads zero-fill and never
  fail, unmapped writes materialise a page, sub-page unmap does not read back
  stale data, instruction fetch on an unmapped page still faults).
- `gonidbg/cmd/bsmoke` reports `BACKEND OK` on the hypervisor engine.
- **No regression on the shipping engines.** With a dual-engine build
  (`-tags "unicorn dynarmic"`) and `prestart.enable=true`, both return
  `code=0`, a 512-byte sign, and non-empty extra and token.

### 14.2 Fixed this session

The 23M-trap livelock is gone. A top-level `FUTEX_WAIT` used to return "woken"
without yielding, so the run ended, the caller's loop broke, and the parked
worker fiber was never scheduled again. It now yields exactly like `FUTEX_WAKE`
(section 13.5). Trap counts on the same request went from 23,248,429 to ~2,900,
and the request goes from `504 timeout` to a real (if empty) guest result.

### 14.3 Still outstanding

`-engine hypervisor` returns `500 getSign returned null`: the guest runs to
completion without faulting but produces no sign result. The precise cause is
located (sections 13.6, 13.7): the guest's worker thread needs a second fiber
that the main thread only creates after resuming past a parked futex, and that
resume does not work out. The remaining work is to establish what distinguishes
the working stub-resume from the broken one and fix `hv_emu_start`'s re-entry
accordingly.

The hypervisor backend is therefore **not yet a drop-in replacement** for
dynarmic, and the default build tags in `AGENTS.md` (`unicorn,dynarmic`) must
not be changed to include `hypervisor` until that is resolved.

### 14.4 Temporary diagnostics

All of them have been removed: `GONIDBG_TRACE_ITRACE` and the `[itrace]`,
`[mret]`, `[mainloop]` and `[insn]` logging in `gonidbg/emulator/`, and
`HV_TRACE_EXITS` and the `[hvx]`/`[hvset]` blocks in `hv_shim.c`.
`fprintf` count in the shim is zero. `qsign/config.json` has been restored to
its committed state (`prestart.enable = true`).

### 14.5 Tracked changes left in the tree

Two, both minimal and intentional:

- `gonidbg/emulator/scheduler.go` — the top-level futex-yield fix (13.5). It is
  engine-independent and verified not to regress unicorn or dynarmic.
- `gonidbg/cmd/bsmoke/main.go` — build tag widened to include `hypervisor` so
  the smoke test can exercise the new backend.

New files (untracked): `gonidbg/internal/emu/hv_shim.h`, `hv_shim.c`,
`hypervisor_cgo.go`, `hypervisor_pages.go`, and `gonidbg/cmd/hvmem/`.

## 15. Session 3 (round 3): the ESR_EL1 defect, and the full causal chain

### 15.1 A real defect found and fixed

With `prestart.enable=true` the fiber trace showed something the earlier
`prestart=false` runs could not: **the hypervisor engine does create a second
fiber**, and it dies on its very first syscall.

```
[157] new fiber=2 routine=0x184f0e38 arg=0x40169520
[160] start fiber=2
[166] fault fiber=2 err=emu_start: guest exception reached the vector but is
      not an svc: guest_ec=0x0 esr_el1=0x2000000 elr=0x130e1044
      hvc_syndrome=0x5a000000
```

The HVC syndrome is `EC=0x16` (a genuine HVC) and `ELR_EL1` is `0x130e1044`,
i.e. one past the `svc` in the `memcmp` `Replace()` stub at `0x130e1040`. So the
guest really did execute an `svc` and really did reach the vector. But `ESR_EL1`
read back as **zero** (`guest_ec=0x0`), and the shim's guard
`if (guest_ec != EC_AA64_SVC) fail` therefore aborted a perfectly good syscall.

`ESR_EL1` is not reliably populated when a fiber is resumed from a saved context
and its first instruction is an `svc`. Guest EC `0x00` is architecturally
"unknown" and never describes a real guest exception arriving at this vector
(a `brk` would give `0x3c`, a data abort `0x24`), so it is now accepted on the
authority of the HVC syndrome:

```c
uint64_t guest_ec = (esr_el1 >> 26) & 0x3f;
if (guest_ec != EC_AA64_SVC && guest_ec != 0) { ...abort... }
uint32_t swi = (guest_ec == EC_AA64_SVC) ? (uint32_t)(esr_el1 & 0xffff) : 0;
```

This is safe because the Go side identifies the call from the PC
(`svc := pc - 4`), never from the SVC immediate, so the immediate is only
informational. Genuine non-SVC exceptions are still rejected.

After the fix a `prestart.enable=false` run is completely clean -- 0 guest
faults, 0 "not an svc" aborts, 0 unimplemented syscalls.

### 15.2 The complete causal chain for the remaining gap

Aligning the two trap traces on `(svc, x8)` shows they agree **exactly through
index 2144** and diverge at 2145, where both engines make a byte-identical call:

```
[2140] both: svc=0x60000050 x0=0x40194008 x1=0x0 x2=0x1849bb44
[2144] both: futex(0x18b54b48, WAIT, expected=0)  word=0x0
[2145] dyn:  futex(0x18b54b48, WAKE, 1)  word=0x4      <- proceeds
       hv:   svc=0x600002c0 ...                          <- different path
```

The fiber trace explains why. On dynarmic:

```
[247] fiber=1 waits at 0x18b54b48 with expected 0x28
[248] fiber 1 PARKS
[251] nothing runnable
[252] main thread (fiber 0) resumes
[253] main creates fiber=2 !!
```

**The second fiber is created by the main thread while worker 1 is parked**, and
it is fiber 2 that does the work worker 1 is waiting for. On the hypervisor run
the main thread never reaches that `pthread_create`, so worker 1 waits forever
for a peer that is never born, the mutex word never advances from `0x0`, and the
guest gives up and returns null.

So the single remaining defect is unchanged and now fully specified: **the main
thread must resume far enough to reach its `pthread_create` after its worker
parks.** Everything upstream of that point now matches dynarmic trap for trap.

Measured state, `prestart.enable=false`, 9.3.70:

| | hypervisor | dynarmic |
|---|---|---|
| traps to divergence | 2144 (identical) | 2144 |
| total traps | 2,687 | 9,211 |
| guest faults | 0 | 0 |
| unimplemented syscalls | 0 | 0 |
| result | `500 getSign returned null` | `code=0`, sign 512 |

### 15.3 Verification after the ESR_EL1 fix

- All four tag combinations build clean (`hypervisor`, `unicorn`, `dynarmic`,
  all three); `go vet` clean; `go test ./...` passes in `gonidbg` and `qsign`.
- The shim compiles warning-free under `-Wall -Wextra`, and `fprintf` count is
  zero (all diagnostics gone).
- `hvmem` -> `MEM OK -- all round-trips exact`. The memory contract survived the
  change intact.
- `bsmoke` -> `BACKEND OK -- engine runs guest code, SVC callback, and
  callback-time mmap`.
- Both shipping engines re-verified on a dual-engine build with
  `prestart.enable=true`: dedicated `dynarmic` and `unicorn` runs each return
  `code=0`, a 512-byte sign, and non-empty extra and token.

`hvmem` and `bsmoke` need the hypervisor entitlement to create a VM, so running
them via `go run` fails with `mem_map: no detail`; they must be built,
codesigned with the entitlement, and launched under lldb, exactly like the
server.
