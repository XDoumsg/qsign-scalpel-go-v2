# Worker-owned Hypervisor session lifecycle

Hypervisor child workers now own idle session expiration as well as initialization, request serialization and destruction. `serveManagedWorker` receives IPC frames on a separate reader and handles all Session operations on one dispatch loop. The idle timer runs only while waiting for the next request, after the preceding response completes. Native execution is never interrupted by idle expiry. On expiry the loop returns, closes its Session, closes the request stream and exits the child. EOF and transport errors also close the Session.

`session_idle_timeout_seconds` configures the child lease; zero/negative disables it. Parent Manager no longer applies lastUsed-based idle expiration to HY sessions: it removes routes whose worker is dead. Parent still owns worker capacity, sticky routing, prestart inventory and explicit administrative shutdown. A newly requested session after expiration has new native state; no claim of preserving token/callback state across process death. One live Session/Hypervisor instance per worker remains mandatory.

Validation:
- `go -C qsign test -race ./internal/session` passes, including a new test holding a request longer than the lease, checking it stays alive, then checking idle expiration destroys the Session.
- `go -C qsign test ./...` and `go -C gonidbg test ./...` pass.
- Actual signed three-engine qsign server, `-engine hypervisor`, separate test config on port 18088, prestart disabled and 2-second idle timeout. First 9.3.70 request returned code=0/sign length512 at worker PID86463. After 3 seconds with no requests the worker was reaped without parent intervention. Next same-key request returned code=0/sign length512 at new worker PID86465.
- Parent PID86396 stopped normally; managed job bash-2488 completed with exit0.

This change moves the live Session lease into the child. It does not install a multi-instance Session Manager inside a worker: that would violate Hypervisor isolation. Warm spare inventory remains a parent process-pool responsibility.
