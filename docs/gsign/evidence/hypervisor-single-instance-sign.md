# Hypervisor single-instance signing verified

## Scope

macOS arm64, signed binary launched under LLDB. One emulator/session, prestart disabled in a separate /tmp/hv-single-current.json configuration; production qsign/config.json unchanged. Request: version 9.3.70, wtlogin.login, uin 10001, buffer 0a0b, android_id android-a, guid guid-a. No claim of production readiness or multi-instance support.

## Root cause observed and correction

Following correction of callback Stop (see hypervisor-round6-corrections.md), execution reached PC 0x187b4890, instruction 0xf86b7929: LDR X9,[X9,X11,LSL #3]. X9=0x7fc15207d8, X11=0. Attempting hv_vm_map of page 0x7fc1520000 returned 0xfae94003 (bad argument) with default VM configuration. This address could not be materialized in the VM, while the existing Dynarmic backend's sparse data reads return zero.

hv_shim.c now falls back to its memory-read contract after a failed data-translation materialization, strictly for decoded integer LDR register-offset instructions without writeback. It requires a valid data abort syndrome, read access, matching destination register and matching access width. It reads the requested bytes via hv_mem_read, updates the destination and advances physical PC by four. This is project memory-contract adaptation, not claimed to be upstream unidbg behavior. Other instructions and code-fetch faults are not accepted by this fallback; exclusive instructions still run natively.

## Results

First request: code=0, sign=512 hex characters (256 bytes), extra and token nonempty. total_ms=810, fetch_ms=216, sign_ms=594.

Five subsequent requests in the same session, seq 2 through 6, each code=0, sign length512, extra/token nonempty:

| seq | sign_ms | total_ms |
|---|---:|---:|
|2|65|65|
|3|64|64|
|4|65|65|
|5|62|62|
|6|62|62|

Median sign_ms=64; mean=63.6; range=62–65. These are local API timings, not network-side acceptance of the generated signature. The first complete response is /tmp/hv-single-sparse.json.

## Validation

Built all-three-engine server through /tmp/hvbuild.sh. Signed Hypervisor-only bsmoke run under LLDB exited 0 and printed BACKEND OK, STOP/RESUME OK, CONTEXT RESTORE OK, SPARSE LOAD / UNMAPPED CODE OK. The sparse regression executes the actual faulting instruction/address and verifies zero; executing unmapped code at that address must fail. Both module untagged test suites passed (`go -C gonidbg test ./...`, `go -C qsign test ./...`). Committed Dynarmic optimizations untouched.

## Limitations

Multi-instance page aliasing, owner-thread dispatch and debugger completeness remain outside this single-instance result. Do not enable prestart/multi-session Hypervisor deployment based on these tests. Default engines remain unicorn,dynarmic. Only the narrowly decoded load form has the out-of-aperture fallback; no generic instruction emulation is claimed.
