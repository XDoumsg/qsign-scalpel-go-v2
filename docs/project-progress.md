# Project Progress

## Current Phase
- Dynarmic web serving is running on the Go implementation with ECDH callback handling, session pooling, idle-session cleanup, request timing instrumentation, and bounded sign concurrency.

## Active Task
- Add session caps and soft rotation controls to the dynarmic web server.

## Recently Completed
- Added a global `max_session_count` limit, a `session_max_age_seconds` soft-rotation knob, and a `sign_concurrency_limit` gate.
- Added `session_rotation_concurrency_limit` to cap how many expired sessions can prewarm in parallel.
- Switched `session_max_age_seconds` from sync-on-use replacement to background-prewarmed rotation so expired sessions stay serving until the new one is ready.
- Kept `session_idle_timeout_seconds` limited to idle cleanup semantics.
- Restored `/sign` timing output in the Go web handler with `total_ms`, `fetch_ms`, `sign_ms`, `callback_ms`, `resign_ms`, `pack_ms`, and `callback_count`.
- Updated the `/sign` API test to require the `timing` object instead of rejecting it.
- Added `session_idle_timeout_seconds` to `qsign/internal/config.Config` and `qsign/config.json`.
- Added manager-side last-used tracking for pooled sessions.
- Added a background idle reaper that closes and removes sessions after the configured idle timeout.
- Kept the default config value at `0`, meaning idle recycling is disabled unless explicitly enabled.
- Added tests for idle session reaping and reran focused server/session/config tests.
- Reduced `/sign` hot-path overhead by making request/callback logs opt-in with `QSIGN_LOG_SIGN=1`.
- Avoided unnecessary ECDH callback slice allocation when there are no callback packets.
- Added direct session global lookup so `/sign` can read Detection data without snapshotting the full globals map.
- Changed `/add_worker` to warm new sessions before adding them to the shared pool, preventing cold ECDH callbacks from hitting user traffic.
- Added `timeout` query/body support for API request contexts so long worker warmups can use `timeout=60`.
- Made session max-age rotation prewarm replacements in the background before swapping them into the pool.
- Wired background rotation through a dedicated concurrency gate instead of reusing request sign limits.
- Rebuilt and restarted `qsign/bin/kq-web-dyn` on `127.0.0.1:8088`.
- Verified hot `/sign` requests stay around 134-145 ms with `fetch_ms=0`, `callback_count=0`.
- Verified adding two warmed workers returns `{"code":0,"msg":"success","data":3}` and concurrent requests no longer trigger ECDH callbacks.
- Added `qsign/internal/exchange/packet_handler.go` as a thin PacketHandler wrapper over the existing exchange client.
- Added `qsign/internal/exchange/packet_handler_test.go` to cover connect/send/disconnect behavior and nil handling.
- Vendored dynarmic into `/Users/doumsg/dynvendor` using `third_party/engines/dynarmic.sh`.
- Fixed the macOS-safe `sed -i` usage in `third_party/engines/dynarmic.sh`.
- Added `qsign/cmd/kq-web` as a standalone HTTP entrypoint that accepts both bare routes and `/api/*` prefixed routes.
- Kept the existing `qsign/cmd/qsign-server` entrypoint intact.
- Removed one stale unused import in `gonidbg/emulator/hostfns.go` so the workspace compiles cleanly again.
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
- Detection compatibility backlog now tracks 16 remaining workstreams; corrected ARM64 times(153)/setsockopt(208), added times writeback tests, implemented mapped-page mincore with fixed/brk mapping bookkeeping, and made Space.Protect split partial ranges atomically. gonidbg and qsign test suites pass; 9.3.70 Unicorn-tagged sign smoke remains successful with non-empty sign/extra/token, while raw Detection is not present in that smoke output.

## Next Step
- Re-run the focused `qsign/internal/api` and `qsign/internal/session` tests from the module root and confirm the new caps and rotation behavior stay stable.

## Pending Follow-Ups
- The dynarmic server build still needs the cgo env shown by `dynarmic.sh`.
- Full `go test ./...` still fails in the older `cmd/qsign-smoke` package because `cmd/qsign-smoke/main.go:1445-1447` references undefined `mode`.
- Add explicit request examples for `/sign`, `/energy`, `/est`, `/xwdebug`, and `/bytedata` on the KQ-compatible web path.
- `compare-baseline` still primarily targets the older 9.1.16 baseline; add or refresh a 9.1.55 baseline before treating value parity as complete.
- Some compatibility wrappers in `gonidbg` are still thin shims; tighten them only if a real target depends on narrower semantics.

## Impact Notes
- Affects session creation limits, `/sign` request admission, and idle replacement behavior in the session manager.
- Affects session creation limits, `/sign` request admission, and background replacement behavior in the session manager.
- Affects session creation limits, `/sign` request admission, and background replacement behavior in the session manager.
- Affects `/sign` response JSON by restoring the `timing` object and its per-stage latency fields.
- Affects session manager internals by replacing raw `[]*Session` pools with entries that record `lastUsed`.
- Affects config loading through the new `session_idle_timeout_seconds` field.
- Affects memory lifecycle when the timeout is greater than 0: idle sessions are closed and removed from pools.
- Affects `/sign` hot-path logging, callback filtering, Detection lookup, and timing output.
- Affects `/add_worker` behavior: new sessions are warmed before entering the shared version pool.
- Affects API timeout behavior by honoring a positive `timeout` parameter.

## Isolation Checks
- Not applicable: this repository does not implement multi-tenant data isolation.

## API Permission Checks
- No new externally exposed API endpoint was added in this turn.
- Existing API key behavior is preserved for `/sign`, `/init`, and `/add_worker`.

## Dependency And Vulnerability Checks
- No dependency manifest changed in this optimization turn.
- Dynarmic link warnings about local macOS build version remain non-blocking; the binary builds and runs.

## Decisions
- Prefer small Go-side shims that match unidbg-visible behavior over full kernel fidelity.
- Prefer warming new worker sessions inside `/add_worker` and max-age replacements in the background so latency is paid outside request paths.
- Prefer a dedicated rotation concurrency knob for background prewarm work instead of overloading the sign limiter.
- Use `0` as the default idle timeout to preserve existing behavior unless the operator opts in.

## Last Updated
- 2026-07-01 (session caps and rotation)
