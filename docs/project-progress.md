# Project Progress

## Current Phase
- Go qsign 9.1.55 now runs successfully through the Unicorn smoke path and returns a non-empty sign result.

## Active Task
- Keep KQUnidbg and Go syscall/VFS behavior aligned while tightening remaining parity checks.

## Recently Completed
- Ran 9.1.55 Go qsign successfully with syscall tracing enabled. Output JSON reported `"ok": true`, a non-empty `sign`, `extra`, `token`, detection data, and one ECDH packet.
- Added comparable syscall tracing for Go via `GONIDBG_SYSCALL_TRACE` and documented the 9.1.55 KQ/Go syscall parity fix in `docs/qsign-9.1.55-syscall-parity.md`.
- Verified Homebrew Unicorn include/lib flags are the right local setup for macOS smoke runs.
- Aligned `android/content/ContentResolver->acquireContentProviderClient(...)` with KQUnidbg by returning `nil` instead of a placeholder object.
- Re-verified the Go-side `QSEC_MASK_BIT_DETECTION.md` formatting path and smoke dependency setup with Homebrew include/lib flags.
- Added a minimal `ContentProviderClient` placeholder plus release/close JNI coverage in Go.
- Aligned JNI tests with the new `ContentProviderClient` behavior.
- Fixed `QSEC_MASK_BIT_DETECTION.md` bit formatting in Go detection output.
- Restored `gonidbg` class lookup semantics so allow-list and deny-list no longer cancel each other out.
- Wired `/dev/urandom` to stay Go-handled during startup so smoke no longer falls through to a missing backend path.
- Added directory existence/read handling in `gonidbg` VFS so Android native-library directories behave like KQUnidbg traces.
- Wired the Go qsign runtime back up against the current gonidbg API surface.
- Restored JNI exception tracking, native-call bridges, memory-region queries, and trace helpers.
- Fixed QSec detection bit formatting and memcpy bit reporting to use real bit strings.
- Audited ARM64SyscallHandler coverage against gonidbg/internal/kernel/syscall.go.
- Registered and stubbed the missing ARM64 syscall handlers in `gonidbg/internal/kernel/syscall.go`.
- Aligned the syscall dispatch table with the Java-side ARM64 entry points.
- Added kernel package tests coverage for the newly wired syscall surface.

## Next Step
- Compare the successful 9.1.55 Go smoke output against the KQ baseline fields (`sign`, `extra`, `token`, packets, detection) and split any remaining value mismatch into a smaller task.

## Pending Follow-Ups
- `compare-baseline` still primarily targets the older 9.1.16 baseline; add or refresh a 9.1.55 baseline before treating value parity as complete.
- Some compatibility wrappers in `gonidbg` are still thin shims; tighten them only if a real target depends on narrower semantics.

## Impact Notes
- Affects guest syscall dispatch, JNI dispatch, exception state, class lookup, directory/file resolution, native-call bridges, memory inspection, trace helpers, and smoke output.

## Isolation Checks
- Not applicable: this repository does not implement multi-tenant data isolation.

## API Permission Checks
- Not applicable: no external API surface changed.

## Dependency And Vulnerability Checks
- No dependency manifest changes. Build/test verified locally. Smoke on macOS needs Homebrew Unicorn headers and `GONIDBG_UNICORN` pointing at the dylib, as shown in the 9.1.55 command above.

## Decisions
- Prefer small Go-side shims that match unidbg-visible behavior over full kernel fidelity.

## Last Updated
- 2026-06-30 (updated in this turn)
