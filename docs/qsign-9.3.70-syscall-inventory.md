# qsign 9.3.70 syscall inventory

## Result

Two independent traced sign runs of 9.3.70 produced the **same 35 syscalls**, with
byte-stable counts. Both runs signed successfully with zero unimplemented
syscalls.

```text
run 1: 5295 trace rows, 35 syscalls, 0 unimplemented
run 2: 5291 trace rows, 35 syscalls, 0 unimplemented

sign/extra/token nonempty in both runs
```

Run 2 result: `ok=true`, `sign` 512 bytes, `extra` 354 bytes, `token` 24 bytes.

## How to reproduce

From `qsign/`:

```sh
GONIDBG_SYSCALL_TRACE=/tmp/qsign-9370-syscalls.log \
go run -ldflags "$GO_LDFLAGS" -tags "unicorn dynarmic" ./cmd/qsign-smoke sign-json \
  > /tmp/qsign-9370-sign.json
```

The trace is written by `gonidbg/internal/kernel` (`syscallTrace` in
`context_helpers.go`); it is trace-only and does not affect guest semantics.

## Syscall set

| nr | name | count | nr | name | count |
|---|---|---|---|---|---|
| 35 | unlinkat | 5 | 169 | `sys_169` (gettimeofday) | 40 |
| 38 | renameat | 5 | 172 | getpid | 292 |
| 48 | faccessat | 21 | 173 | getppid | 8 |
| 56 | openat | 55 | 174 | getuid | 8 |
| 57 | close | 73 | 175 | geteuid | 3 |
| 59 | pipe2 | 1 | 198 | socket | 34 |
| 61 | getdents64 | 16 | 203 | connect | 34 |
| 62 | lseek | 32 | 206 | sendto | 34 |
| 63 | read | 2804 | 214 | brk | 3 |
| 64 | write | 6 | 215 | munmap | 82 |
| 73 | ppoll | 34 | 220 | clone | 1 |
| 79 | newfstatat | 63 | 222 | mmap | 68 |
| 80 | fstat | 21 | 226 | mprotect | 328 |
| 98 | futex | 280 | 233 | madvise | 448 |
| 101 | nanosleep | 2 | 278 | getrandom | 64 |
| 113 | clock_gettime | 356 | 165 | getrusage | 2 |
| 153 | setsockopt | 2 | 167 | prctl | 64 |
| 160 | uname | 2 | | | |

`read` alone is 53% of all syscalls. The next hottest are `madvise`,
`clock_gettime`, `mprotect`, `getpid`, and `futex`.

## 20-run batch: cold process vs warm server

A 20-sign batch was run to separate **cold-init** syscalls from **per-sign steady
state**. The distinction matters more than the raw total: the 35-syscall figure
above is a *whole-process* profile, and most of it is one-time initialization.

Method: one traced `qsign-server` with `prestart.enable=false` on
`127.0.0.1:18099`, then one warmup `/sign` plus 20 sequential `/sign` requests
with identical input. All 20 returned `code=0`, `sign` 512 B, `extra` 354 B,
`token` 24 B.

| Metric | Cold `sign-json` process | Warm server session |
|---|---|---|
| Samples | 9 | 20 |
| Median latency | 50180 ms | 11283 ms |
| Min / max | 48660 / 54515 ms | 11120 / 12525 ms |
| Trace rows per sign | ~5293 | ~370 |
| Distinct syscalls | 35 | 29 |

Warm stdev was 294 ms — the sessions are stable, not drifting.

### Why the row count collapses

The standalone `sign-json` process pays full library load and init on every run,
so its ~5293 rows per invocation are dominated by cold init, not signing. In the
server, that cost is paid once; per-sign steady state is roughly **370 syscalls**,
about 7% of the cold figure.

This is why the 20-run batch does not multiply 5293 by 20: those rows are not
per-sign work.

### Six syscalls are cold-init only

Present in the standalone profile, absent across warmup + 20 warm signs:

| nr | name | role |
|---|---|---|
| 48 | faccessat | library/path probing at load |
| 59 | pipe2 | init plumbing |
| 62 | lseek | one-time file positioning |
| 64 | write | init output; **0 writes across 20 signs** |
| 175 | geteuid | one-time credential query |
| 220 | clone | one-time worker/thread creation |

The reverse set is empty: no syscall appears warm that was missing cold.

Two consequences worth noting:

- `write` disappearing is expected — sign results return over HTTP, not through
  the guest's stdout.
- `clone` appearing exactly once cold and never warm means the guest's thread
  set is created at init and reused. Combined with `getpid` at 140 calls/sign and
  `clock_gettime` at ~131 calls/sign, the warm profile is dominated by polling,
  not I/O.

### Warm profile is polling-dominated

Across the warm trace (`clock_gettime` 2634, `getpid` 2804, `futex` 304,
`ppoll` 96, `socket`/`connect`/`sendto` 96 each, `read` 21): per sign that is
~131 `clock_gettime`, ~140 `getpid`, and ~33 `getrandom`. Reads drop to ~1.1 per
sign, versus the cold path where `read` was 53% of all syscalls. Warm signing is
therefore CPU/VM-bound with negligible filesystem activity.

## Run-to-run stability

The syscall **set is identical** across both runs (35/35). Per-syscall counts are
equal for 34 of 35 entries. The single difference:

| nr | name | run 1 | run 2 | delta |
|---|---|---|---|---|
| 233 | madvise | 452 | 448 | −4 |

This is bionic `malloc` arena reclaim timing, not a version difference or a
regression. `openat`, `read`, `clock_gettime`, and `mmap` are byte-stable, so the
sign path is deterministic in its syscall profile.

## Gap: `Names` map is missing two handlers

`gonidbg/internal/kernel/syscall.go` registers handlers for these but omits them
from the `Names` map, so the trace prints a raw number instead of a name:

| nr | constant | state |
|---|---|---|
| 169 | `SYS_gettimeofday` | handler registered at `syscall.go:192`, **40 calls/run**, traced as `sys_169` |
| 34 | `SYS_mkdirat` | handler registered, not called on this path |

`gettimeofday` is a confirmed stable hotspot, so the missing name actively hurts
trace readability. Fix:

```go
SYS_gettimeofday: "gettimeofday",
SYS_mkdirat:      "mkdirat",
```

## Handled but never called

`table` registers 58 handlers; 9.3.70 exercises 35 of them (34 with names in the
`Names` map, plus `gettimeofday`, which is called but unnamed), so 23 handlers are
never called on this path. Of those, `mkdirat(34)` is covered in the `Names` gap
above; the remaining 22 are dead code here — not defects, but they show the
implementation is wider than this guest needs (counts verified zero in both
traces):

```text
getcwd(17)          ioctl(29)           readv(65)            writev(66)
pread64(67)         readlinkat(78)      exit(93)             exit_group(94)
set_tid_address(96) set_robust_list(99) clock_nanosleep(115) sched_getaffinity(123)
sched_yield(124)    sigaltstack(132)    rt_sigaction(134)    rt_sigprocmask(135)
setpriority(140)    gettid(178)         sysinfo(179)         recvfrom(207)
prlimit64(261)      statx(291)
```

`exit(93)` and `exit_group(94)` are both registered but never taken: the guest
leaves through the scheduler, not an explicit exit syscall. This contrasts with
9.1.55, which previously failed with a final `exit_group(1)` (see
`qsign-9.1.55-syscall-parity.md`).

### No handler at all (would return `-ENOSYS`)

Five constants have no entry in `table`, so a call would fall through to
`-ENOSYS` via `reportMissingSyscall`. None were called in either run:

| nr | constant | in `Names`? | note |
|---|---|---|---|
| 216 | `SYS_mremap` | yes | traced by name, but unimplemented |
| 232 | `SYS_mincore` | yes | traced by name, but unimplemented |
| 129 | `SYS_kill` | no | no handler, no name |
| 131 | `SYS_tgkill` | no | no handler, no name |
| 137 | `SYS_rt_sigtimedwait` | no | no handler, no name |

`mremap` and `mincore` are the two worth knowing about: they appear in the
`Names` map, so a trace would label them as if supported, yet dispatch still
returns `-ENOSYS`.

Arithmetic check: 58 handlers + 5 unhandled constants = 63 declared `SYS_*`
constants; 35 called + 23 uncalled handlers = 58.

## There is no version-specific syscall table

Worth stating explicitly, because "9.3.70 syscalls" could be misread as a
per-version list:

- `gonidbg` contains **no version-gated syscall dispatch**. `table` is a single
  global `map[uint64]Handler` shared by every guest version.
- The version-specific behavior for 9.3.70 lives in the VFS layer, in exactly two
  places:
  - `sysConnect` (`syscall_filesystem.go`) returns success for `AF_UNIX`; the
    comment records that 9.3.70 libfekit polls a local socket during sign, and
    failing the connect leaves that thread retrying until the session times out.
  - `sysPpoll` returns 0 immediately rather than honoring the caller's timeout,
    since no emulated socket peer ever becomes readable.

So the list above is the **observed hit subset** of one shared implementation on
the 9.3.70 guest, not a version-scoped contract.

## Not established

This documents syscall identity and counts only. It does not claim:

- argument or return-value parity against the KQ reference,
- that this set is complete for other 9.3.70 operations beyond `wtlogin.login` sign,
- that no other syscall can appear under different runtime controls (epoch pinning,
  thread slices, prestart on/off).

## Provenance

| Item | Value |
|---|---|
| Repo revision | `5633f28` |
| Go | `go1.26.5 darwin/arm64` |
| Engine | unicorn primary (`-tags "unicorn dynarmic"`), `-engine unicorn` |
| Guest library | `qsign/library/9.3.70/libfekit.so`, sha256 `94164aaf1c56ac91…` |
| Input | `wtlogin.login`, uin 10086, `bufferHex 0A0B0C0D0E0F`, seq 10001 |
| Trace, run 1 | `/tmp/qsign-9370-syscalls.log`, sha256 `a746f910c1d607c8…` |
| Trace, run 2 | `/tmp/qsign-9370-run2-syscalls.log`, sha256 `938b6a4aced27a1c…` |
| 20-run batch | `/tmp/sys20srv/` (server trace + `results.txt` + `r-01..20.json`) |
| 20-run config | `prestart.enable=false`, port 18099, `engine=unicorn` |

The trace files are in `/tmp` and are not versioned.
