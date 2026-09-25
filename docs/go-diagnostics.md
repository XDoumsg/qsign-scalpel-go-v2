# Go diagnostics

Go runtime diagnostics are off by default. Enable them explicitly when comparing
with KQ or debugging a failing sign path.

## Minimal smoke

From `qsign/`, the default smoke target is 9.1.55 with the matched QUA, UID,
PID, PPID, init slices, and compact JSON output:

```sh
go run -tags unicorn ./cmd/qsign-smoke sign-json > /tmp/go-9155.json
jq '.ok, .debug.detectionSummary.extractedHex, .packetCount, [.packets[].cmd]' /tmp/go-9155.json
```

On macOS, Homebrew Unicorn is auto-discovered from `/opt/homebrew` or
`/usr/local`. Use `GONIDBG_UNICORN=/path/to/libunicorn.2.dylib` only when an
explicit library override is needed.

Set `QSIGN_SMOKE_FULL_JSON=1` only when the full detection object, random read
list, and full packet hex are needed.

## File traces

| Env | Output | Notes |
| --- | --- | --- |
| `GONIDBG_SYSCALL_TRACE=/tmp/go-syscalls.log` | syscall rows | Unified syscall format with seq, nr, name, args, ret, errno, pc/lr, thread, and path detail. |
| `GONIDBG_SYSCALL_READ_TRACE=/tmp/go-read.log` | read payload rows | Captures fd/path/pos/request/ret and up to 256 bytes of read data as hex. |
| `GONIDBG_THREAD_TRACE=/tmp/go-threads.log` | scheduler rows | Cooperative fiber lifecycle, yield, wake, park, and fault events. |
| `GONIDBG_AUXV_TRACE=/tmp/go-auxv.log` | auxv dump | KQ-style one-shot dump: `auxv=...`, `at_random_ptr=...`, `at_random_16=...`. |
| `QSIGN_TRACE_JSON=/tmp/qsign-trace.jsonl` | qsign JSONL trace | High-level qsign runtime events. Required by the `QSIGN_TRACE_*` sub-traces below. |

## QSign trace selectors

These only emit when `QSIGN_TRACE_JSON` is set:

| Env | Purpose |
| --- | --- |
| `QSIGN_TRACE_TRAMPOLINE=1` | Native trampoline entry/return detail. |
| `QSIGN_TRACE_DETECTION_NATIVE=1` | Native detection callsite detail. |
| `QSIGN_TRACE_DETECTION_BUFFER=1` | Detection buffer snapshots. |
| `QSIGN_TRACE_DETECTION_BUFFER_LIMIT=N` | Limit detection buffer trace count. |
| `QSIGN_TRACE_MEMWATCH=addr:size,...` | Watch selected guest memory ranges. |
| `QSIGN_TRACE_MEMWATCH_LIMIT=N` | Limit memory watch trace count. |
| `QSIGN_TRACE_PATTERN=hex` | Watch Unicorn writes and scan writable guest memory after native operations for a byte pattern, for example `013500`. Requires `QSIGN_TRACE_JSON`. |
| `QSIGN_TRACE_PATTERN_LIVE=0` | Disable live write hooks and only scan all writable regions after native operations. |
| `QSIGN_TRACE_PATTERN_RANGE=start:end` | Restrict the live Unicorn write hook to an address range; checkpoint scans still cover all writable regions. |
| `QSIGN_TRACE_PATTERN_LIMIT=N` | Limit pattern write/scan events (default `256`). |
| `QSIGN_TRACE_PATTERN_CONTEXT=N` | Bytes emitted from each pattern hit (default `32`). |

## Verbose console logs

`emulator.Config.Verbose` / qsign `Verbose` is for local bring-up only. It
prints JNI calls, loader decisions, syscall stubs, open/stat details, guest
write/writev output, scheduler faults, and detection memcpy summaries to stdout.

Use file traces for reproducible KQ/Go diffs; use verbose logs for short
interactive debugging.
