# Linux ARM64 KVM backend bring-up

Status: initial backend implemented and Linux ARM64 cross-compilation passed; no Linux ARM64 KVM execution validation yet. Local macOS cannot execute /dev/kvm. Cross-compilation is not runtime validation. No throughput/latency claims can be made from a successful build.

## Intended architecture

- Build tag `kvm` on Linux ARM64, opt-in engine `-engine kvm`. Default Unicorn/Dynarmic selection unchanged.
- Independent VM/vCPU per backend, not a process-global VM. Multiple instances may share one process; the existing HY worker routing remains HY-specific.
- Standard Linux KVM UAPI; no HCR kernel hook. Guest runs EL0 with enabled stage-1 4KiB identity mappings and Normal memory attributes.
- EL1 vectors use MMIO doorbell exits for SVC/exception dispatch. Pending MMIO must complete before guest-visible register access, context switches and resume.
- Guest mappings use per-page stage-1 permissions inside retained 2MiB host arenas to avoid consuming one KVM memslot per guest page. Initial scope: 4KiB host pages.
- External Stop must interrupt KVM_RUN, including guest loops with no SVC. Timeout/count instruction limits are not promised; the existing scheduler uses SVC budgets.
- Instruction tracing/write hooks are explicitly unsupported rather than silently reported installed.

## Build (from repository root)

```sh
TARGET=linux-arm64 WITH_UNICORN=0 WITH_DYNARMIC=0 WITH_KVM=1 bash qsign/build-server.sh
TARGET=linux-arm64 WITH_UNICORN=0 WITH_DYNARMIC=0 WITH_KVM=1 bash qrapi-compat/build.sh
```

The KVM-only build avoids third-party CPU engine archives. Normal builds still include unicorn,dynarmic. To include all three Linux ARM64 engines, leave default engine switches enabled and set WITH_KVM=1.

## Initial limits and checks

Requires 40-bit IPA, KVM immediate-exit, guest-debug and vCPU-event capabilities. Addresses at/above `0xff00000000` are reserved. 2MiB arena slots/backing are retained until backend Close; unmapping zeros pages and invalidates their stage-1 translations. Memory usage can therefore retain high-water backing and memslot capacity during a long session. Page table pool is bounded at 16MiB. Write access implies read on ARM; execute-only permissions are rejected. PAC/SVE/MTE and ARM32 guests are outside initial scope.

Go reserves SIGRTMIN+6 through os/signal.Notify when the first KVM backend is created; the native shim never replaces Go's handler. The signal registration stays for process lifetime. Applications must not repurpose/reset this signal while using KVM.

Local validation: all existing gonidbg/qsign/qrapi-compat default-tag tests pass; both build scripts pass syntax/selection checks; native C passes ARM64 Linux `-Wall -Wextra -Werror`; Linux ARM64 server, compat server, smoke and hardware-test binaries cross-link successfully. Hardware tests run in bounded subprocesses and default to skipped unless explicitly enabled. Real memory faults and host MemRead/MemWrite unmapped errors remain strict; HY's special sparse-load zero-fill is not ported, so binary-specific compatibility needs server validation.

## Required server validation

Use native Linux ARM64 with accessible /dev/kvm (cloud VM needs ARM nested virtualization exposed). Record `uname -a`, `getconf PAGESIZE`, CPU model and available KVM capabilities. First run on a test host; backend is not yet production validated.

```sh
GONIDBG_KVM_TEST=1 go -C gonidbg test -tags kvm ./internal/emu -run TestKvm -v -timeout 60s
go -C gonidbg run -tags kvm ./cmd/bsmoke -engine kvm
```

Then run qsign with `-engine kvm`, verify session initialization and both 9.3.70/9.3.15 continuous signing. Include >100 requests per session, five independent sessions, close/recreate, idle teardown, cancelled execution, memory-protect transitions, self-modifying code and contexts spanning SVC callbacks. Compare sign format plus deterministic semantic vectors; nonempty signatures do not establish remote service acceptance.

Measure wall/sign times only after correctness passes. Record CPU model, frequency governor, vCPU allocation, host pressure and VM exits. Prior numerical KVM-vs-HY estimates in discussion were speculative, not measured performance guarantees.
