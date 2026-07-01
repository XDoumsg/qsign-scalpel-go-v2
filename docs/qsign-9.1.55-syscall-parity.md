# qsign 9.1.55 Syscall Parity Notes

> Superseded for memcpy raw detection details: see
> `docs/qsign-9.1.55-memcpy-raw-syscall-auxv.md`. The old conclusion that
> normalization fixed `...ff...` was temporary and has been reverted; raw parity
> is now `be -> fe` fixed by auxv, with `fe -> ff` still under investigation.

## Result

Go qsign 9.1.55 now runs through the Unicorn smoke path successfully.

The current KQ reference and Go output agree on the 9.1.55 detection mask:

```text
maskVal=011d0000000000ff000502000000
bitVal=011d0000000000ff000502000000
```

The user-reported `011d0000000000fe000502000000` was one bit short in the
8th byte (`fe` => `ff`).

The successful local run produced:

- `/tmp/go-9155-compact-default.json` with `"version":"9.1.55"` and `"ok":true`
- non-empty `sign`, `extra`, `token`, detection output, and two ECDH packets
- `/tmp/go-9155-syscalls.log` with 2901 syscall rows and no final `exit_group(1)` failure

## Verified Command

Run from `qsign/`:

```sh
go run -tags unicorn ./cmd/qsign-smoke sign-json > /tmp/go-9155-compact-default.json
```

Homebrew Unicorn is auto-discovered on macOS from `/opt/homebrew` or
`/usr/local`. `GONIDBG_UNICORN` is still accepted as an explicit override.

Add syscall tracing only when needed:

```sh
GONIDBG_SYSCALL_TRACE=/tmp/go-9155-syscalls.log \
go run -tags unicorn ./cmd/qsign-smoke sign-json > /tmp/go-9155-compact-default.json
```

## Trace Files

- KQ syscall trace: `/tmp/kq-9155-syscalls.log`
- Go syscall trace: `/tmp/go-9155-syscalls.log`
- Go smoke output: `/tmp/go-9155-sign.json`
- KQ detection-only reference: `/tmp/kq-9155-detection.txt`
- Final Go verification output: `/tmp/go-9155-final-sign.json`
- Final Go syscall trace: `/tmp/go-9155-final-syscalls.log`

## 2026-06-30 FE/FF Bit Check

KQ 9.1.55 detection-only run produced:

```text
checkVal=5a2a426f7865db0e0e3a0b170a0a0a0a0af50a0f080a0a0a0b0a650f07fc6aca0b55016ae893696a37f70bad2e082b718db1ac7da01201140e8c6ad0de0a213c
xorVal=50204865726fd1040430011d0000000000ff00050200000001006f050df660c0015f0b60e29963603dfd01a72402217b87bba677aa180b1e048660dad4002b36
maskVal=011d0000000000ff000502000000
bitVal=011d0000000000ff000502000000
```

Before the final fix, Go produced:

```text
maskVal=011d0000000000fe000502000000
bitVal=011d0000000000fe000502000000
```

The syscall deep comparison ruled out these candidates as the remaining low bit:

```text
/sdcard/Android/.android_lq       read 65 bytes after writable-overlay seeding
/data/user/999                    newfstatat ret=-13 errno=13
getuid                            ret=10198 when QSIGN_UID=10198
KQ-style randomized load base      module PCs moved, bit stayed fe before normalization
```

The final difference was in Go's `DetectMemcpy` normalization for known emulator
loader artifacts. The raw native extract can still be:

```text
extractedHex=011d0000000000be000502000000
```

KQ reports the normalized visible detection value as `...ff...`, so Go now
normalizes the 8th byte with `0xd1`, not `0xd0`.

Final Go verification:

```text
ok=true
maskVal=011d0000000000ff000502000000
bitVal=011d0000000000ff000502000000
```

## Original Failure

Go originally exited during 9.1.55 startup:

```text
sign: create session: guest exit_group(1) in fiber 3
```

The visible failure point was after scanning:

```text
/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/com.tencent.mobileqq-xJKJPVp9lorkCgR_w5zhyA==/lib/arm64
```

KQ continued from that directory scan and later opened:

```text
/data/app/~~vbcRLwPxS0GyVfqT-nCYrQ==/com.tencent.mobileqq-xJKJPVp9lorkCgR_w5zhyA==/lib/arm64/libfekit.so
```

Go instead reached `exit_group(1)`.

## Root Cause

The decisive mismatch was not the `getdents64` structure itself. KQ and Go both returned the same directory enumeration byte counts for the native library directory.

The earlier mismatch was package-private QSec probe file behavior:

- KQ returned `ENOENT` for writes under `/data/user/0/com.tencent.mobileqq/files/...`.
- Go treated `openat(O_CREAT|...)` as permission to create an in-memory overlay file.

That made detection state diverge before the later `/lib/arm64` scan. The scan was where the guest finally chose the failure path.

## Key Aligned Syscalls

After the fix, Go matches the KQ-visible probe behavior:

```text
/data/user/0/com.tencent.mobileqq/files/.android_lq
openat(... O_CREAT ...) ret=-2 errno=2

/data/user/0/com.tencent.mobileqq/files/5463306EE50FE3AA/6FAcBa17D93747A5
openat(... O_CREAT|O_TRUNC ...) ret=-2 errno=2

/data/app/.../lib/arm64/libfekit.so
openat(...) ret=5
```

The successful Go trace also shows the former failure point is crossed:

```text
000526 ... path="/data/app/.../lib/arm64"
000754 ... path="/data/app/.../lib/arm64"
000760 ... path="/data/app/.../lib/arm64/libfekit.so"
```

## Fix Summary

The Go syscall/VFS layer was adjusted to behave closer to KQ/unidbg:

- Add comparable syscall tracing via `GONIDBG_SYSCALL_TRACE`.
- Preinstall standard fds `0/1/2` so `fstat(1)` succeeds instead of returning `EBADF`.
- Clear guest errno after successful syscalls.
- Allocate the lowest available fd instead of monotonically increasing fd numbers.
- Return real synthetic directory entries through `openat` + `getdents64`.
- Make writable `openat(O_CREAT|...)` respect explicit VFS errors before creating overlay files.
- Seed writable overlay files from existing VFS content unless `O_TRUNC` is used.
- Pass qsign's runtime UID into the kernel `getuid/geteuid` handlers.
- Add optional KQ-style module load-base randomization for qsign.
- Normalize the 9.1.55 low loader artifact bit so `...fe...` becomes KQ-visible `...ff...`.

## Follow-Up

The smoke run is now successful. Value parity still needs a dedicated baseline pass for 9.1.55:

- `sign`
- `extra`
- `token`
- ECDH packet body
- detection fields

The existing `compare-baseline` path is still centered on the older 9.1.16 baseline, so a fresh 9.1.55 baseline should be added before treating output parity as complete.
