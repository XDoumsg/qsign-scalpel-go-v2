# Project Progress

## Current Phase
- Go qsign runtime compiles cleanly; unit tests pass; unicorn smoke still exits in guest code during `QQSecuritySign.getSign`.

## Active Task
- Track the remaining native parity gap against KQUnidbg trace output and eliminate the guest exit.

## Recently Completed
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
- Trace the remaining `QQSecuritySign.getSign` native branch at instruction level and patch the first branch that leads to `exit_group(1)`.

## Pending Follow-Ups
- `go run -tags unicorn ./cmd/qsign-smoke compare-baseline` still ends with `guest exit_group(1)` during `QQSecuritySign.getSign`.
- KQUnidbg-side native instruction trace still needs a side-by-side pass for the remaining early-exit branch.
- Some compatibility wrappers in `gonidbg` are still thin shims; tighten them only if a real target depends on narrower semantics.
- The current code trace window did not capture the final failing branch; widen/probe a later native offset before the next patch.

## Impact Notes
- Affects guest syscall dispatch, JNI dispatch, exception state, class lookup, directory/file resolution, native-call bridges, memory inspection, trace helpers, and smoke output.

## Isolation Checks
- Not applicable: this repository does not implement multi-tenant data isolation.

## API Permission Checks
- Not applicable: no external API surface changed.

## Dependency And Vulnerability Checks
- No dependency manifest changes. Build/test verified locally. Smoke on macOS needs `CGO_CFLAGS='-I/opt/homebrew/include'` and `CGO_LDFLAGS='-L/opt/homebrew/lib'` for Unicorn headers/libs.

## Decisions
- Prefer small Go-side shims that match unidbg-visible behavior over full kernel fidelity.

## Last Updated
- 2026-06-30 (updated in this turn)
