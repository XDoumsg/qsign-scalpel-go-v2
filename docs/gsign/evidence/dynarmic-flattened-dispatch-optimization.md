# Flattened control flow: measured Dynarmic follow-up

## Evidence, not just a hypothesis

Profiled local macOS arm64 9.3.70 with 8-second `sample` while a warmed signing session was active. Temporary emit instrumentation mapped host JIT spans to guest descriptors. The instrumentation was removed from final code.

- JIT map: `/tmp/dyn-flatten-jit.map`; sample: `/tmp/dyn-flatten-sample.txt`.
- Guest module base inferred by exact instruction match: `0x1840c000`.
- Hot guest PC `0x187b1914` (file offset `0x3a5914`) starts `cmp w1,w23; b.ge ...`. Following blocks load constants such as `0xb33313cf`, `0x959ac3d5`, `0x8f1ca599`, compare against w1 and branch. This is consistent with a flattened state-dispatch comparison tree, not just indirect-table dispatch.
- Hot `0x187b21bc` includes table loads and an indirect branch; the existing direct code-pointer lookup is useful there.
- 15,744 recorded unique descriptors occupied 41 colliding lookup slots (82 descriptors). The primary inspected hot PCs did not collide. These are static emitted-slot counts, NOT a dynamic cache hit rate. Enlarging the table is not currently supported by the hotspot evidence.
- Hot JIT comparison blocks emit `SUBS; MRS NZCV; STR state.nzcv; LDR state.nzcv; MSR NZCV; B.cond`. The immediate LDR after STR received many leaf samples. No percentage of total CPU is inferred from sample's truncated >=5 leaf aggregation.

## Retained optimization

If the final IR is A64SetNZCV and its value is still in allocator HostLoc::Flags, a top-level If with LinkBlock successors can use host NZCV directly. The guest-state STR stays, but terminal LDR/MSR are omitted. The guard excludes verbose instrumentation, nonfinal setters and complex/nested terminals. Reading the flags into a GPR emits MRS (optional GPR spill STR); neither changes NZCV. Final FPSR handling and non-S cycle SUB preserve NZCV. The marker is consumed before branching and cannot leak to another block.

Enabled by default. `GONIDBG_DYNARMIC_FLAGS_FORWARD=0` disables this optimization for diagnostics. Previous CheckBit-register optimization remains separate and unchanged.

## Same-binary ABBA

All rows use 100 warmed requests after one initialization request, same session, wtlogin.login, seq1..101, buffer0a0b. Both modes include the dispatcher safety fixes below. First exploratory ABBA overlapped correctness tests and is not the primary comparison. The repeated clean ABBA had no other agent build/test/profile workload:

| Row | Flags forwarding | 9.3.70 median ms | 9.3.15 median ms |
|---|---|---:|---:|
| A1 | off | 280 | 125 |
| B1 | on | 270 | 122 |
| B2 | on | 271 | 122 |
| A2 | off | 282 | 126 |

Comparing the average of per-run medians: 281→270.5ms (~3.7%), 125.5→122ms (~2.8%). All 808 requests succeeded with sign, extra and token nonempty. Raw `/tmp/dyn-flags-clean-abba.json`. These are local measurements, not a promise for other hardware/payloads. A final rebuilt default-on binary also passed 100 warm requests per version: medians276ms/125ms, ranges271–288ms/122–131ms. This separate run is a deployment correctness check, not a paired speedup estimate; raw `/tmp/dyn-flatten-final-results.json`.

## Existing fast-dispatch safety fixes

The prior direct cache keyed only PC and skipped normal dispatcher step/halt/tick checks. Added full descriptor keys (masked PC, FPCR, step) on publish/invalidate, runtime FPCR construction (MSR FPCR changes it mid-block), single-step bypass, halt/tick guards. Code pointer zero marks invalid entries; descriptor zero is valid. Publication is after linking/cache synchronization. The table still requires serialized JIT execution/mutation; release fences are not a concurrent atomic LDP pair guarantee.

Standalone fast_dispatch_smoke.cpp: old library failed 6/8 suites, including two bounded self-BR timeouts. Corrected library passes all 8 (BR/BLR including X30, tagged/zero PC, same-PC FPCR variants, MSR FPCR, Step, Run vs step-cache, cycle budget, halt, collision/invalidation/clear).

terminal_flags_smoke.cpp passes 9,216 cases in both on/off modes: all 16 conditions, W/X compares, overflow/boundary values, optional FPSR spill, cycles on/off, step/run and guest state preservation. Previous CheckBit smoke passes 480 cases. Both Go modules' tests pass. Local vendor library rebuilt; generated binaries not version-controlled. Other architecture vendor libraries not rebuilt.

## Further candidates (not implemented or claimed as improvements)

1. Final BR/BLR target-register forwarding: retain PC store first, eliminate immediate reload, measure independently.
2. Trace/superblock compilation through hot comparison-tree nodes to retain the state register/constants and avoid repeated state stores. Larger gain potential but much larger correctness surface (halt, cache invalidation, guest flags and register state).
3. Constant table-load folding only for truly immutable pages, with invalidation for writes; never assume protection-related tables are immutable.
4. MRU republishing on dispatcher cache hits if dynamic collision data proves it necessary. Current emitted-slot evidence alone does not justify a bigger table.
