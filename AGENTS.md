
# Agent Build Notes

This repo uses project-local engine sources. Build and run commands must be
executed from the Go module that owns the command, or with Go's `-C` flag.

## Default Engine Policy

Default builds should include both engines:

```text
unicorn,dynarmic
```

At runtime choose the engine with `-engine unicorn` or `-engine dynarmic`.

On local macOS arm64, prefix dual-engine `go run` / `go build` commands with:

```bash
SDK=$(xcrun --sdk macosx --show-sdk-path)
export CC="$(xcrun --find clang) -target aarch64-macos -isysroot $SDK"
export CXX="$(xcrun --find clang++) -target aarch64-macos -isysroot $SDK"
export CGO_CFLAGS="-I$PWD/third_party/vendor/unicorn/include -fno-sanitize=undefined"
export CGO_CFLAGS_ALLOW='.*'
export CGO_CXXFLAGS="-I$PWD/third_party/vendor/dynarmic/include -std=c++20 -Wno-nullability-completeness"
export CGO_LDFLAGS="-Wno-nullability-completeness -L$PWD/third_party/vendor/dynarmic/lib -ldynarmic -lmcl -lfmt -lc++"
export GO_LDFLAGS="-extldflags=-Wno-nullability-completeness"
```

## qsign-server

Run from the repo root with `go -C` so engine vendor paths stay rooted at the
repository:

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go
go run -C ./qsign -ldflags "$GO_LDFLAGS" -tags "unicorn dynarmic" ./cmd/qsign-server \
  -config ./config.json \
  -repo-root .. \
  -engine unicorn
```

Default listen address comes from `qsign/config.json`: `127.0.0.1:8088`.
Use `--noproxy '*'` for local curl tests:

```bash
curl -i --noproxy '*' http://127.0.0.1:8088/health
```

Release builds:

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go
for target in darwin-arm64 linux-amd64 linux-arm64 android-arm64 windows-amd64; do
  TARGET="$target" ./qsign/build-server.sh
done
```

`qsign/build-server.sh` defaults to `WITH_UNICORN=1` and `WITH_DYNARMIC=1`, so
release binaries should show `build -tags=unicorn,dynarmic`.

## qrapi-compat

Run or build from the repo root with `go -C`:

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go
go run -C ./qrapi-compat -ldflags "$GO_LDFLAGS" -tags "unicorn dynarmic" ./cmd/qrapi-compat \
  --config ../qsign/config.json \
  --repo-root .. \
  --engine unicorn
```

Local macOS arm64 package:

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go
TARGET=darwin-arm64 bash ./qrapi-compat/build.sh
```

All qrapi-compat release targets:

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go
for target in darwin-arm64 linux-amd64 linux-arm64 android-arm64 windows-amd64; do
  TARGET="$target" bash ./qrapi-compat/build.sh
done
```

For Dynarmic-only macOS arm64 builds, use local `third_party/vendor/dynarmic`
and the macOS SDK flags from `qsign/build-server.sh`; do not use
`third_party/vendor/dynarmic/darwin-arm64` for local linking.

## Engine Prerequisites

If a platform vendor directory is missing, build engines from the repo root:

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go
TARGET=linux-amd64 ENGINE=all ./third_party/engines/build.sh
TARGET=linux-arm64 ENGINE=all ./third_party/engines/build.sh
TARGET=android-arm64 ENGINE=all ./third_party/engines/build.sh
TARGET=darwin-arm64 ENGINE=unicorn ./third_party/engines/build.sh
TARGET=windows-amd64 ENGINE=dynarmic ./third_party/engines/build.sh
```

Android arm64 builds use the Android NDK toolchain. Set `ANDROID_NDK_HOME` or
install the NDK under `$ANDROID_HOME/ndk`; Zig alone is not enough for Android
final linking because it does not provide the Android bionic sysroot here.

## Tests

After build script or shared engine changes, run:

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go/qsign
go test ./...

cd /Users/doumsg/dev/project/qsign-scalpel-go/gonidbg
go test ./...
```

For qrapi-compat changes:

```bash
cd /Users/doumsg/dev/project/qsign-scalpel-go/qrapi-compat
go test ./...
```

## Notes

- `qsign/config.json` is the default config used by qsign-server and qrapi-compat.
- Windows amd64 builds include both tags, but Unicorn uses a runtime-loading
  shim. Running `-engine unicorn` on Windows requires `unicorn.dll` next to the
  executable or in the DLL search path.
- Do not put generated build outputs under version control unless explicitly requested.
