# Hypervisor worker process pool verification

## Design

Hypervisor.framework is process-scoped and the upstream unidbg implementation permits one VM per process. The qsign Hypervisor path now creates a dedicated child process for each Session. The child owns exactly one Hypervisor Session and serializes requests over JSON lines on inherited fd3/fd4. stdout/stderr are kept outside the protocol. Frames are limited to 16 MiB; initialization is bounded to 60 seconds; request cancellation kills and waits for the child without replaying the request. A parent-PID watcher kills a child that would otherwise survive a parent crash or a native call stuck in the guest.

The parent routes Hypervisor sessions by the complete device key: UIN, Android ID, GUID, client IP and protocol version. It overrides the normal ShareToken version pool behavior. A session is one worker and repeated requests for the same key keep the same worker PID. Prestarted workers are assigned only after SetEnv completes. Manager creation, prestart, replacement and shutdown are tracked and shutdown waits for late-created workers. Active Hypervisor sessions are not silently max-age rotated; idle/dead sessions can be removed and recreated.

Session operations, callbacks, packets and typed detection state cross the worker boundary. JSON detection snapshots are reconstructed as `*jni.DetectionResult` so API bit detection remains compatible.

## Evidence

Build: `/tmp/hvbuild.sh`, signed three-engine qsign server. Test configuration used a separate `/tmp/hv-pool-config.json`, port 18088, Hypervisor engine and one prestart target for 9.3.70. The committed default configuration remains unchanged and still selects unicorn/dynarmic by default.

Two concurrent device sessions both returned code=0 and sign length 512 with non-empty extra and token. Their worker PIDs were 84556 and 84608. Repeating both requests kept those PIDs and returned sign_ms 66 and 64 ms. The initial requests returned sign_ms 73 ms for the already-warm worker and 576 ms for the concurrently initialized worker.

Worker isolation was exercised by killing PID 84556. The second session continued to return code=0 and sign length 512 on PID 84608. The first session's next request returned code=0/sign length 512 on newly created PID 84609. No request was replayed inside the dead worker.

The parent was then stopped; parent PID 84555 and workers 84556, 84608 and 84609 were all reaped. The previous server shutdown timeout caused by competing consumers of the serve completion channel was fixed by making Instance.done a broadcast close notification and storing serveErr.

Tests with real exit status:

- `go -C qsign test ./...`
- `go -C qsign test -race ./internal/session`
- `go -C gonidbg test ./...`
- worker transport, remote Session, manager sticky routing and manager lifecycle race tests all pass.

The Hypervisor backend's owner check now uses the actual pthread thread ID rather than a process-wide boolean, so callbacks only run inline on the vCPU's owning OS thread.

## Limits

This pool is intentionally process-per-Session. It adds process startup and memory cost, and worker state is lost after worker failure; the failed request returns an error and the next request creates a new Session. It does not claim multi-VM support inside one process. Default unicorn/dynarmic behavior is retained.
