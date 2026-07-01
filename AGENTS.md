# Agent Build Notes

This repo uses project-local engine sources and Zig-based cross builds.

## Build qsign-web

Work from the qsign module:

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go/qsign
```

Default development run command on macOS arm64:

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go/qsign
go run -tags unicorn ./cmd/qsign-web \
  -config ./config.json \
  -repo-root .. \
  -engine unicorn
```

The default local listen address comes from `qsign/config.json`:

```text
127.0.0.1:8088
```

Use `--noproxy '*'` when testing with curl so a local HTTP proxy does not intercept loopback requests:

```bash
curl -i --noproxy '*' http://127.0.0.1:8088/health

curl -i --noproxy '*' -X POST 'http://127.0.0.1:8088/sign' \
  -H 'Content-Type: application/json' \
  -d '{"key":"114514","uin":10086,"android_id":"fa88ca2833f243c5","guid":"123456789123456789123456789123456789","version":"9.1.55","cmd":"wtlogin.login","seq":10001,"buffer":"0a0b0c0d0e0f"}'
```

Do not run that command from the repo root. The Go module for qsign-web is `qsign/go.mod`, so running from `/Users/doumsg/dev/project/qsign-scalpel-go` fails with `go: cannot find main module`.

If you must stay at repo root, use Go's `-C` flag:

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go
go run -C ./qsign -tags unicorn ./cmd/qsign-web \
  -config ./config.json \
  -repo-root .. \
  -engine unicorn
```

Dynarmic development run from the repo root on macOS arm64:

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go
CC="zig cc" \
CXX="zig c++" \
CGO_CXXFLAGS="-I$PWD/third_party/vendor/dynarmic/include -std=c++20 -Wno-nullability-completeness" \
CGO_LDFLAGS="-Wno-nullability-completeness -L$PWD/third_party/vendor/dynarmic/lib -ldynarmic -lmcl -lfmt -lc++" \
go run -C ./qsign -tags dynarmic ./cmd/qsign-web \
  -config ./config.json \
  -repo-root .. \
  -engine dynarmic
```

Use `third_party/vendor/dynarmic` for this local Dynarmic run. Do not use
`third_party/vendor/dynarmic/darwin-arm64` here; that vendor tree can fail to
link on macOS with missing libc++ private symbols such as `__hash_memory`.

Linux amd64:

```bash
TARGET=linux-amd64 ./build-web.sh
```

Linux arm64:

```bash
TARGET=linux-arm64 ./build-web.sh
```

macOS arm64:

```bash
TARGET=darwin-arm64 ./build-web.sh
```

Windows amd64:

```bash
TARGET=windows-amd64 ./build-web.sh
```

Build all qsign-web release binaries:

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go
for target in darwin-arm64 linux-amd64 linux-arm64 windows-amd64; do
  TARGET="$target" ./qsign/build-web.sh
done
```

Verify engine tags in outputs:

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go
for f in qsign/bin/*/qsign-web qsign/bin/*/qsign-web.exe; do
  [ -f "$f" ] || continue
  echo "== $f =="
  go version -m "$f" | rg 'build\s+-tags|build\s+GOOS|build\s+GOARCH'
done
```

Outputs:

```text
qsign/bin/linux-amd64/qsign-web
qsign/bin/linux-arm64/qsign-web
qsign/bin/darwin-arm64/qsign-web
qsign/bin/windows-amd64/qsign-web.exe
```

Keep `qsign/bin` clean: for qsign-web releases, each platform directory should contain only `qsign-web` or `qsign-web.exe`.

## Engine prerequisites

If a platform vendor directory is missing, build engines from the repo root:

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go
TARGET=linux-amd64 ENGINE=all ./third_party/build-engines.sh
TARGET=linux-arm64 ENGINE=all ./third_party/build-engines.sh
TARGET=darwin-arm64 ENGINE=unicorn ./third_party/build-engines.sh
TARGET=windows-amd64 ENGINE=dynarmic ./third_party/build-engines.sh
```

`third_party/build-engines.sh` is the public entry point. It calls `third_party/build-dynarmic.sh` internally for Dynarmic.

`qsign/build-web.sh` defaults to `WITH_UNICORN=1` and `WITH_DYNARMIC=1`, so release binaries should show `build -tags=unicorn,dynarmic`.

## Tests

After build script changes, run:

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go/qsign
go test ./...

cd /Users/doumsg/dev/project/qsign-scalpel-go/gonidbg
go test ./...
```

## Notes

- Linux and macOS qsign-web builds use Unicorn + Dynarmic and static-link Unicorn.
- Windows amd64 qsign-web is built with Unicorn + Dynarmic tags, but Unicorn uses the runtime-loading shim there. Running `-engine unicorn` on Windows requires a usable `unicorn.dll` next to `qsign-web.exe` or in the DLL search path.
- Do not put generated build outputs under version control unless explicitly requested.
