#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

ROOT=$(cd .. && pwd)
TARGET="${TARGET:-native}"
OUT="${OUT:-bin}"
WITH_DYNARMIC="${WITH_DYNARMIC:-1}"
ENGINE_TAGS="${ENGINE_TAGS:-unicorn}"
STATIC_UNICORN="${STATIC_UNICORN:-1}"
GO_LDFLAGS="${GO_LDFLAGS:--s -w}"

command -v go >/dev/null || { echo "need 'go' in PATH"; exit 1; }
command -v zig >/dev/null || { echo "need 'zig' in PATH"; exit 1; }

GOOS_VALUE="$(go env GOOS)"
GOARCH_VALUE="$(go env GOARCH)"
ZIG_TARGET_VALUE=""
VENDOR_SUFFIX=""

case "$TARGET" in
  native|"")
    ;;
  linux-amd64)
    GOOS_VALUE=linux
    GOARCH_VALUE=amd64
    ZIG_TARGET_VALUE=x86_64-linux-gnu
    VENDOR_SUFFIX="/linux-amd64"
    ;;
  linux-arm64)
    GOOS_VALUE=linux
    GOARCH_VALUE=arm64
    ZIG_TARGET_VALUE=aarch64-linux-gnu
    VENDOR_SUFFIX="/linux-arm64"
    ;;
  darwin-arm64)
    GOOS_VALUE=darwin
    GOARCH_VALUE=arm64
    ZIG_TARGET_VALUE=aarch64-macos
    VENDOR_SUFFIX="/darwin-arm64"
    ;;
  darwin-amd64)
    GOOS_VALUE=darwin
    GOARCH_VALUE=amd64
    ZIG_TARGET_VALUE=x86_64-macos
    VENDOR_SUFFIX="/darwin-amd64"
    ;;
  *)
    echo "TARGET must be one of: native, linux-amd64, linux-arm64, darwin-arm64, darwin-amd64"
    exit 1
    ;;
esac

ZFLAG=""
if [ -n "$ZIG_TARGET_VALUE" ]; then
  ZFLAG="-target $ZIG_TARGET_VALUE"
fi
export GOOS="$GOOS_VALUE" GOARCH="$GOARCH_VALUE"
if [ "$TARGET" != "native" ] && [ "$OUT" = "bin" ]; then
  OUT="bin/$TARGET"
fi
mkdir -p "$OUT"

UC_VENDOR="${UC_VENDOR:-$ROOT/third_party/vendor/unicorn$VENDOR_SUFFIX}"
DYN_VENDOR="${DYN_VENDOR:-$ROOT/third_party/vendor/dynarmic$VENDOR_SUFFIX}"

export CC="${CC:-zig cc $ZFLAG}"
export CXX="${CXX:-zig c++ $ZFLAG}"

if [ -d "$UC_VENDOR/include/unicorn" ]; then
  export CGO_CFLAGS="-I$UC_VENDOR/include -fno-sanitize=undefined ${CGO_CFLAGS:-}"
  UCLIB=$(find "$UC_VENDOR" -type f \( -name 'libunicorn*.dylib' -o -name 'libunicorn*.so*' \) | head -1 || true)
else
  echo "[error] $UC_VENDOR/include/unicorn not found — run TARGET=$TARGET ENGINE=unicorn ../third_party/engines/build.sh first"
  exit 1
fi
export CGO_CFLAGS_ALLOW='.*'

if [ "$STATIC_UNICORN" = "1" ]; then
  if [ ! -f "$UC_VENDOR/lib/libunicorn.a" ]; then
    echo "[error] $UC_VENDOR/lib/libunicorn.a not found — run TARGET=$TARGET ENGINE=unicorn ../third_party/engines/build.sh first"
    exit 1
  fi
  export CGO_CFLAGS="$CGO_CFLAGS -DGONIDBG_UNICORN_STATIC"
  export CGO_LDFLAGS="$UC_VENDOR/lib/libunicorn.a -lm -lpthread ${CGO_LDFLAGS:-}"
fi

TAGS="$ENGINE_TAGS"
if [ "$WITH_DYNARMIC" = "1" ]; then
  TAGS="$TAGS dynarmic"
  if [ ! -f "$DYN_VENDOR/lib/libdynarmic.a" ]; then
    echo "[error] $DYN_VENDOR/lib/libdynarmic.a not found — run TARGET=$TARGET ENGINE=dynarmic ../third_party/engines/build.sh first"
    exit 1
  fi
  DYN_LIBS="-ldynarmic"
  for lib in mcl fmt Zydis Zycore oaknut; do
    if [ -f "$DYN_VENDOR/lib/lib$lib.a" ] || [ -f "$DYN_VENDOR/lib/lib$lib.dylib" ] || [ -f "$DYN_VENDOR/lib/lib$lib.so" ]; then
      DYN_LIBS="$DYN_LIBS -l$lib"
    fi
  done
  export CGO_CXXFLAGS="-I$DYN_VENDOR/include -std=c++20 -Wno-nullability-completeness ${CGO_CXXFLAGS:-}"
  export CGO_LDFLAGS="-Wno-nullability-completeness -L$DYN_VENDOR/lib $DYN_LIBS -lc++ ${CGO_LDFLAGS:-}"
  if [[ "$GO_LDFLAGS" != *"-Wno-nullability-completeness"* ]]; then
    GO_LDFLAGS="$GO_LDFLAGS -extldflags=-Wno-nullability-completeness"
  fi
fi

echo "[build] libqsign.so      target=$GOOS/$GOARCH tags=\"$TAGS\" static_unicorn=$STATIC_UNICORN"
CGO_ENABLED=1 go build -buildmode=c-shared -ldflags "$GO_LDFLAGS" -tags "$TAGS" -o "$OUT/libqsign.so" ./cmd/libqsign

echo "[build] libqsign-server.so target=$GOOS/$GOARCH tags=\"$TAGS\" static_unicorn=$STATIC_UNICORN"
CGO_ENABLED=1 go build -buildmode=c-shared -ldflags "$GO_LDFLAGS" -tags "$TAGS" -o "$OUT/libqsign-server.so" ./cmd/libqsign-server

if [ "$STATIC_UNICORN" != "1" ]; then
  [ -n "${UCLIB:-}" ] && [ -f "$UCLIB" ] && cp "$UCLIB" "$OUT/" && echo "[copy] $(basename "$UCLIB") -> $OUT/"
fi

echo "[ok] built into $OUT:"
ls -la "$OUT"/libqsign.so "$OUT"/libqsign.h "$OUT"/libqsign-server.so "$OUT"/libqsign-server.h
