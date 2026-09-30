# Continuous signature timeout correction

The repeated 60s/504 failure reproduced at request 8 for 9.3.70. Native sampling showed ongoing guest execution and scheduler syscalls, not an IPC deadlock. Thread trace /tmp/hv-timeout-threads.log lines 714–733 shows fiber1 lifetime slices advancing 78,79,80 and then RunThreads returning ran=0. RunThreads compared lifetime f.slices to fiberMaxSlices(80), called parkFiber and freed the still-live worker context. Main guest then continued waiting on futex work that could never finish.

Changed gonidbg/emulator/scheduler.go to track the cap per RunThreads invocation. Lifetime slice statistics remain, but exhausting a scheduling pass only defers further execution; the context remains intact for the next pass. Per-slice operation caps and maximum scheduling rounds remain. This is a shared scheduler bug, not an engine optimization change. The attempted speculative Stop change was reverted; interrupt callbacks execute after hv_vcpu_run returns.

Regression scheduler_budget_test.go runs one live fiber across 240 passes starting with lifetime slices already 80, checking it still runs and retains a context. Before the fix the first pass runs zero slices and destroys the context.

Real HY worker validation: same session per version, wtlogin.login, buffer0a0b, android-a/guid-a, sequence increments 1..101. Each version completed first initialization plus 100 warm signatures; every request code0, sign/extra/token nonempty. 9.3.70 warm median63ms, range61–144; 9.3.15 median39ms, range36–58. Raw timings /tmp/hv-timeout-fixed-results.json. This validates the reproduced timeout pattern, not every possible future timeout.

All gonidbg and qsign module tests pass, and qsign session race tests pass. Stress server stopped normally exit0. No default config changes or changes to committed Dynarmic optimizations.
