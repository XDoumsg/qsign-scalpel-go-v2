#!/usr/bin/env bash
# build.sh — build gonidbg (cgo + libunicorn via zig cc).
#
#   Windows (git-bash) : libunicorn vendored at C:/ucvendor (auto via pip if missing).
#   Linux              : libunicorn headers from the pip wheel; libunicorn.so at runtime.
#
# Usage:
#   ./build.sh                                  # unicorn engine -> ./bin
#   WITH_DYNARMIC=1 ./build.sh                  # also link static dynarmic (run ../third_party/engines/build.sh first)
#   WITH_DYNARMIC=1 WITH_SERVER=1 ./build.sh    # also build the dy-server -> ./bin/douyin
#   OUT=dist ./build.sh                         # custom output dir
#
# For the Douyin sign server with the dynarmic engine, on the machine you'll run on:
#   TARGET=native ENGINE=dynarmic ../third_party/engines/build.sh
#   WITH_DYNARMIC=1 WITH_SERVER=1 ./build.sh    # -> ./bin/douyin (+ gonidbg CLI)
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$(cd .. && pwd)
OUT="${OUT:-bin}"
GO_LDFLAGS="${GO_LDFLAGS:--s -w}"
TARGET="${TARGET:-native}"
WITH_UNICORN="${WITH_UNICORN:-1}"
mkdir -p "$OUT"

command -v go  >/dev/null || { echo "need 'go' in PATH"; exit 1; }
command -v zig >/dev/null || { echo "need 'zig' in PATH (zig cc as C compiler)"; exit 1; }

# Portable CPU baseline. zig defaults to -mcpu=native, baking the BUILD machine's
# AVX2/BMI2/... into the cgo (and statically-linked dynarmic) code — the binary
# then SIGILLs ("Illegal instruction (core dumped)") on a machine with an older or
# more limited CPU. Pin a generic x86-64 baseline so the binary is portable.
# Override with MCPU=x86_64_v2 (faster, still runs on ~any x86-64 since ~2009).
MCPU="${MCPU:-baseline}"
MFLAG="-mcpu=$MCPU"
GOOS_VALUE="$(go env GOOS)"
GOARCH_VALUE="$(go env GOARCH)"
ZIG_TARGET_VALUE=""
EXE=""
VENDOR_SUFFIX=""
SDK_FLAG=""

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
    SDK_FLAG="$(xcrun --sdk macosx --show-sdk-path 2>/dev/null | sed 's/^/-isysroot /')"
    ;;
  darwin-amd64)
    GOOS_VALUE=darwin
    GOARCH_VALUE=amd64
    ZIG_TARGET_VALUE=x86_64-macos
    VENDOR_SUFFIX="/darwin-amd64"
    SDK_FLAG="$(xcrun --sdk macosx --show-sdk-path 2>/dev/null | sed 's/^/-isysroot /')"
    ;;
  windows-amd64)
    GOOS_VALUE=windows
    GOARCH_VALUE=amd64
    ZIG_TARGET_VALUE=x86_64-windows-gnu
    VENDOR_SUFFIX="/windows-amd64"
    EXE=".exe"
    ;;
  *)
    echo "TARGET must be one of: native, linux-amd64, linux-arm64, darwin-arm64, darwin-amd64, windows-amd64"
    exit 1
    ;;
esac
ZFLAG=""
if [ -n "$ZIG_TARGET_VALUE" ]; then
  ZFLAG="-target $ZIG_TARGET_VALUE $SDK_FLAG"
  MFLAG=""
fi
export GOOS="$GOOS_VALUE" GOARCH="$GOARCH_VALUE"
if [ "$GOOS_VALUE" = "windows" ]; then
  EXE=".exe"
fi
if [ "$TARGET" != "native" ] && [ "$OUT" = "bin" ]; then
  OUT="bin/$TARGET"
  mkdir -p "$OUT"
fi

# dynarmic vendor dirs. Prefer the project-local third_party checkout/vendor, but
# keep the old C:/ and $HOME defaults as fallbacks for existing setups.
if command -v cygpath >/dev/null 2>&1; then
  DYN_SRC="${DYN_SRC:-$ROOT/third_party/src/dynarmic}"; DYN_VENDOR="${DYN_VENDOR:-$ROOT/third_party/vendor/dynarmic$VENDOR_SUFFIX}"
else
  DYN_SRC="${DYN_SRC:-$ROOT/third_party/src/dynarmic}"; DYN_VENDOR="${DYN_VENDOR:-$ROOT/third_party/vendor/dynarmic$VENDOR_SUFFIX}"
fi
UC_VENDOR="${UC_VENDOR:-$ROOT/third_party/vendor/unicorn$VENDOR_SUFFIX}"

case "$(uname -s)" in
  *NT*|*MINGW*|*MSYS*)  # Windows / git-bash
    if [ "$WITH_UNICORN" = "1" ]; then
      UC="$UC_VENDOR"
      if [ ! -f "$UC/unicorn.dll" ]; then
        echo "[error] $UC/unicorn.dll not found — run TARGET=$TARGET ../third_party/engines/build.sh first"
        exit 1
      fi
      export CGO_CFLAGS="-I$UC/include -fno-sanitize=undefined -fno-stack-protector $MFLAG"
      UCLIB="$UC/unicorn.dll"
    fi
    export CC="zig cc $ZFLAG" CXX="zig c++ $ZFLAG"
    ;;
  *)  # Linux / macOS
    export CC="${CC:-zig cc $ZFLAG}" CXX="${CXX:-zig c++ $ZFLAG}"
    if [ "$WITH_UNICORN" = "1" ]; then
      if [ -d "$UC_VENDOR/include/unicorn" ]; then
        export CGO_CFLAGS="-I$UC_VENDOR/include -fno-sanitize=undefined $MFLAG"
        UCLIB=$(find "$UC_VENDOR" -type f \( -name 'libunicorn*.dylib' -o -name 'libunicorn*.so*' -o -name 'unicorn.dll' \) | head -1 || true)
      else
        pkg=$(python3 -c "import unicorn,os;print(os.path.dirname(unicorn.__file__))" 2>/dev/null || true)
        if [ -n "$pkg" ]; then
          export CGO_CFLAGS="-I$pkg/include -fno-sanitize=undefined $MFLAG"
          UCLIB=$(ls "$pkg"/lib/libunicorn.so* 2>/dev/null | head -1 || true)
        else
          echo "[warn] project-local unicorn vendor not found; relying on system libunicorn headers"
          echo "       run TARGET=$TARGET ../third_party/engines/build.sh to build project-local engines"
          export CGO_CFLAGS="$MFLAG"
        fi
      fi
    fi
    ;;
esac
export CGO_CFLAGS_ALLOW='.*'

# Optional second engine: WITH_DYNARMIC=1 also links the statically-built
# dynarmic JIT (run ../third_party/engines/build.sh first to vendor its .a libs).
TAGS=""
if [ "$WITH_UNICORN" = "1" ]; then
  TAGS="unicorn"
fi
if [ "${WITH_DYNARMIC:-0}" = "1" ]; then
  TAGS="${TAGS:+$TAGS }dynarmic"
  if [ ! -f "$DYN_VENDOR/lib/libdynarmic.a" ]; then
    echo "[error] $DYN_VENDOR/lib/libdynarmic.a not found — run TARGET=$TARGET ../third_party/engines/build.sh first"
    echo "        (set DYN_VENDOR to where it was vendored)."
    exit 1
  fi
  DYN_LIBS="-ldynarmic"
  for lib in mcl fmt Zydis Zycore oaknut; do
    if [ -f "$DYN_VENDOR/lib/lib$lib.a" ] || [ -f "$DYN_VENDOR/lib/lib$lib.dylib" ] || [ -f "$DYN_VENDOR/lib/lib$lib.so" ]; then
      DYN_LIBS="$DYN_LIBS -l$lib"
    fi
  done
  export CGO_CXXFLAGS="-I$DYN_VENDOR/include -std=c++20 -Wno-nullability-completeness $MFLAG ${CGO_CXXFLAGS:-}"
  export CGO_LDFLAGS="-Wno-nullability-completeness -L$DYN_VENDOR/lib $DYN_LIBS -lc++ ${CGO_LDFLAGS:-}"
  if [[ "$GO_LDFLAGS" != *"-Wno-nullability-completeness"* ]]; then
    GO_LDFLAGS="$GO_LDFLAGS -extldflags=-Wno-nullability-completeness"
  fi
  echo "[build] dynarmic engine enabled (vendor: $DYN_VENDOR/lib)"
  echo "[build] NOTE: the linked libdynarmic.a must have been built at a compatible CPU"
  echo "        level — ../third_party/engines/build.sh pins MCPU=$MCPU (rebuild it if you change MCPU)."
fi
if [ -z "$TAGS" ]; then
  echo "[error] no engine selected; set WITH_UNICORN=1 and/or WITH_DYNARMIC=1"
  exit 1
fi

echo "[build] gonidbg$EXE  (CLI, target $GOOS/$GOARCH, engine, -tags \"$TAGS\")"
CGO_ENABLED=1 go build -ldflags "$GO_LDFLAGS" -tags "$TAGS" -o "$OUT/gonidbg$EXE" ./cmd/gonidbg

# Optional: the Douyin X-* HTTP sign server (examples/dy-server -> "douyin").
if [ "${WITH_SERVER:-0}" = "1" ]; then
  echo "[build] douyin$EXE  (dy-server HTTP sign service, target $GOOS/$GOARCH, -tags \"$TAGS\")"
  CGO_ENABLED=1 go build -ldflags "$GO_LDFLAGS" -tags "$TAGS" -o "$OUT/douyin$EXE" ./examples/dy-server
fi

echo "[build] elfscan$EXE / loadplan$EXE  (pure-Go analysis tools)"
CGO_ENABLED=0 go build -o "$OUT/elfscan$EXE"  ./cmd/elfscan
CGO_ENABLED=0 go build -o "$OUT/loadplan$EXE" ./cmd/loadplan

# ship the unicorn lib next to the exes so they run without extra env
[ -n "${UCLIB:-}" ] && [ -f "$UCLIB" ] && cp "$UCLIB" "$OUT/" && echo "[copy] $(basename "$UCLIB") -> $OUT/"

echo "[ok] built into $OUT:"; ls -la "$OUT"
echo "run:  ./$OUT/gonidbg$EXE examples/native/native.so add 2 3"
echo "note: on Linux, set LD_LIBRARY_PATH=$OUT (or install libunicorn) so the .so is found"
