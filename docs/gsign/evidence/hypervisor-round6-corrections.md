# Round 6: verified corrections and remaining work

This note supersedes causal claims in sections 13–15 of hypervisor-unidbg-design.md. Those sections repeatedly treated hypotheses as proven. Do not use them as implementation requirements.

## Verified change

unidbg reference `/tmp/unidbg-ref/backend/hypervisor/src/main/native/hypervisor/hypervisor.mm` emu_stop (1255–1259) only sets stop_request. Our callback-time stop additionally called hv_vcpus_exit after the vCPU had already exited. A new bsmoke regression reproduced the next Start returning without executing its add instruction (x0 remained 41). Removing hv_vcpus_exit fixes this: x0 becomes 42 and the second SVC callback executes. Test prints STOP/RESUME OK, child exits 0 under lldb.

## Corrections made

- Removed special PC-write rules that skipped setting physical PC when ELR equalled the target. There was no evidence for the claimed 'pending exception' restriction; executing eret from EL0 instead causes an unknown-instruction exception.
- Restored strict guest SVC validation. EC=0 is not proof of a syscall. Removed the unsafe fallback accepting EC=0 and the unproven claim that ESR_EL1 is missing after context restore.
- Restored original scheduler.go entirely: removed speculative main-futex-yield workaround and FUTEXDBG logging.
- Context save/restore now retains raw PC, CPSR, ELR_EL1, SPSR_EL1, FPCR and FPSR alongside X/Q and shadow registers, following unidbg's register API snapshot. Context API errors are checked. The interleaved stopped-context bsmoke test prints CONTEXT RESTORE OK.
- Start retains guest NZCV while selecting EL0, instead of unconditionally clearing flags.
- No HV_TRACE_CTX logging remains. qsign/config.json restored to committed prestart=true.

## Current verification

- bsmoke under signed lldb: BACKEND OK; STOP/RESUME OK; CONTEXT RESTORE OK; child exit 0.
- Three-engine server built successfully using /tmp/hvbuild.sh.
- `go -C gonidbg test ./...` and `go -C qsign test ./...` passed with actual exit status checked (no output filtering/pipelines). These were untagged module suites.
- Signing 9.3.70 with prestart disabled now fails explicitly at PC 0x187b4890, instruction 0xf86b7929, data abort syndrome 0x93c98004, VA/PA 0x7fc15207d8, ELR_EL1 0x13130034. Same fault before/after retaining NZCV and after full context snapshot. Not yet signing successfully. No warmed timing obtained.
- Test server background jobs bash-2406, bash-2413, bash-2417 all stopped and collected.

## Next steps

Investigate the guest register operands of the faulting load and how the address is produced; do not assume it is a host pointer merely because of its magnitude. Check IPA limits/default VM configuration and source memory. Multiple engine instances currently alias the same IPA-backed host allocations (global_page reuse); this is independently an isolation defect and prestart=true must be supported before completion. Debugger hooks, pthread-key ownership, memory model and cache coherency still need an honest completeness audit. The goal remains active and incomplete.
