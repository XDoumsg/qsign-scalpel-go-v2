#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

ROOT=$(cd .. && pwd)
TARGET="${TARGET:-native}"
OUT="${OUT:-bin}"
WITH_DYNARMIC="${WITH_DYNARMIC:-1}"
WITH_UNICORN="${WITH_UNICORN:-1}"
# KVM is opt-in and requires a Linux ARM64 host with usable /dev/kvm at runtime.
# KVM-only: TARGET=linux-arm64 WITH_UNICORN=0 WITH_DYNARMIC=0 WITH_KVM=1
WITH_KVM="${WITH_KVM:-0}"
ENGINE_TAGS="${ENGINE_TAGS:-unicorn}"
STATIC_UNICORN="${STATIC_UNICORN:-1}"
GO_LDFLAGS="${GO_LDFLAGS:--s -w}"
export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-$ROOT/.zig-cache/global}"
export ZIG_LOCAL_CACHE_DIR="${ZIG_LOCAL_CACHE_DIR:-$ROOT/.zig-cache/local}"
mkdir -p "$ZIG_GLOBAL_CACHE_DIR" "$ZIG_LOCAL_CACHE_DIR"

command -v go >/dev/null || { echo "need 'go' in PATH"; exit 1; }
command -v zig >/dev/null || { echo "need 'zig' in PATH"; exit 1; }

find_android_ndk() {
  if [ -n "${ANDROID_NDK_HOME:-}" ] && [ -f "$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" ]; then
    printf '%s' "$ANDROID_NDK_HOME"
    return
  fi
  if [ -n "${ANDROID_NDK_ROOT:-}" ] && [ -f "$ANDROID_NDK_ROOT/build/cmake/android.toolchain.cmake" ]; then
    printf '%s' "$ANDROID_NDK_ROOT"
    return
  fi
  local sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
  if [ -d "$sdk/ndk" ]; then
    local ndk
    ndk="$(find "$sdk/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -1)"
    if [ -n "$ndk" ] && [ -f "$ndk/build/cmake/android.toolchain.cmake" ]; then
      printf '%s' "$ndk"
      return
    fi
  fi
  echo "need Android NDK: set ANDROID_NDK_HOME or install under \$ANDROID_HOME/ndk" >&2
  exit 1
}

GOOS_VALUE="$(go env GOOS)"
GOARCH_VALUE="$(go env GOARCH)"
ZIG_TARGET_VALUE=""
VENDOR_SUFFIX=""
EXE=""
SDK_FLAG=""
DARWIN_SYSTEM_LDFLAGS=""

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
  android-arm64)
    GOOS_VALUE=android
    GOARCH_VALUE=arm64
    ZIG_TARGET_VALUE=aarch64-linux-android
    VENDOR_SUFFIX="/android-arm64"
    ;;
  darwin-arm64)
    GOOS_VALUE=darwin
    GOARCH_VALUE=arm64
    ZIG_TARGET_VALUE=aarch64-macos
    VENDOR_SUFFIX="/darwin-arm64"
    SDK_PATH="$(xcrun --sdk macosx --show-sdk-path 2>/dev/null || true)"
    [ -n "$SDK_PATH" ] && SDK_FLAG="-isysroot $SDK_PATH"
    [ -n "${SDK_PATH:-}" ] && DARWIN_SYSTEM_LDFLAGS="-L$SDK_PATH/usr/lib -F$SDK_PATH/System/Library/Frameworks"
    ;;
  darwin-amd64)
    GOOS_VALUE=darwin
    GOARCH_VALUE=amd64
    ZIG_TARGET_VALUE=x86_64-macos
    VENDOR_SUFFIX="/darwin-amd64"
    SDK_PATH="$(xcrun --sdk macosx --show-sdk-path 2>/dev/null || true)"
    [ -n "$SDK_PATH" ] && SDK_FLAG="-isysroot $SDK_PATH"
    [ -n "${SDK_PATH:-}" ] && DARWIN_SYSTEM_LDFLAGS="-L$SDK_PATH/usr/lib -F$SDK_PATH/System/Library/Frameworks"
    ;;
  windows-amd64)
    GOOS_VALUE=windows
    GOARCH_VALUE=amd64
    ZIG_TARGET_VALUE=x86_64-windows-gnu
    VENDOR_SUFFIX="/windows-amd64"
    EXE=".exe"
    STATIC_UNICORN=0
    ;;
  *)
    echo "TARGET must be one of: native, linux-amd64, linux-arm64, android-arm64, darwin-arm64, darwin-amd64, windows-amd64"
    exit 1
    ;;
esac

if [ "$WITH_KVM" = "1" ] && { [ "$GOOS_VALUE" != "linux" ] || [ "$GOARCH_VALUE" != "arm64" ]; }; then
  echo "[error] WITH_KVM=1 requires linux-arm64 (resolved target: $GOOS_VALUE/$GOARCH_VALUE)" >&2
  exit 1
fi

ZFLAG=""
if [ -n "$ZIG_TARGET_VALUE" ]; then
  ZFLAG="-target $ZIG_TARGET_VALUE $SDK_FLAG"
fi
export GOOS="$GOOS_VALUE" GOARCH="$GOARCH_VALUE"
if [ "$GOOS_VALUE" = "windows" ]; then
  EXE=".exe"
fi
if [ "$TARGET" != "native" ] && [ "$OUT" = "bin" ]; then
  OUT="bin/$TARGET"
fi
mkdir -p "$OUT"

DYN_VENDOR_WAS_SET="${DYN_VENDOR+x}"
UC_VENDOR_WAS_SET="${UC_VENDOR+x}"
UC_VENDOR="${UC_VENDOR:-$ROOT/third_party/vendor/unicorn$VENDOR_SUFFIX}"
DYN_VENDOR="${DYN_VENDOR:-$ROOT/third_party/vendor/dynarmic$VENDOR_SUFFIX}"
UC_VENDOR_CUSTOM="${UC_VENDOR_CUSTOM:-$([ -n "$UC_VENDOR_WAS_SET" ] && echo 1 || echo 0)}"
DYN_VENDOR_CUSTOM="${DYN_VENDOR_CUSTOM:-$([ -n "$DYN_VENDOR_WAS_SET" ] && echo 1 || echo 0)}"
UC_BUILD_TARGET="$TARGET"
DYN_BUILD_TARGET="$TARGET"
if [ "$TARGET" = "windows-amd64" ] && [ ! -d "$UC_VENDOR/include/unicorn" ] && [ -d "$ROOT/third_party/vendor/unicorn/include/unicorn" ]; then
  # Windows uses the runtime-loading Unicorn shim. We only need headers at build
  # time; ship unicorn.dll next to qsign-server.exe when running with -engine unicorn.
  UC_VENDOR="$ROOT/third_party/vendor/unicorn"
  UC_VENDOR_CUSTOM=1
fi
if [ -z "$UC_VENDOR_WAS_SET" ] && [ "$TARGET" = "darwin-arm64" ] && [ "$(go env GOOS)" = "darwin" ] && [ "$(go env GOARCH)" = "arm64" ]; then
  UC_VENDOR="$ROOT/third_party/vendor/unicorn"
  UC_BUILD_TARGET="native"
fi
if [ -z "$DYN_VENDOR_WAS_SET" ] && [ "$TARGET" = "darwin-arm64" ] && [ "$(go env GOOS)" = "darwin" ] && [ "$(go env GOARCH)" = "arm64" ]; then
  # The cross darwin-arm64 Dynarmic archive can reference libc++ private symbols
  # missing from the active macOS SDK. For native macOS arm64 builds, use the
  # root vendor built with the local toolchain; it links and runs locally.
  DYN_VENDOR="$ROOT/third_party/vendor/dynarmic"
  DYN_BUILD_TARGET="native"
fi

if [ "$GOOS_VALUE" = "android" ] && [ "$GOARCH_VALUE" = "arm64" ]; then
  NDK_ROOT="$(find_android_ndk)"
  NDK_HOST_TAG="darwin-x86_64"
  if [ "$(uname -s)" = "Linux" ]; then
    NDK_HOST_TAG="linux-x86_64"
  fi
  NDK_TOOLCHAIN="$NDK_ROOT/toolchains/llvm/prebuilt/$NDK_HOST_TAG/bin"
  NDK_SYSROOT="$NDK_ROOT/toolchains/llvm/prebuilt/$NDK_HOST_TAG/sysroot"
  NDK_LIB_DIR="$NDK_SYSROOT/usr/lib/aarch64-linux-android"
  ANDROID_LIBCXX_SHARED="$NDK_LIB_DIR/libc++_shared.so"
  export CC="${CC:-$NDK_TOOLCHAIN/aarch64-linux-android23-clang}"
  export CXX="${CXX:-$NDK_TOOLCHAIN/aarch64-linux-android23-clang++}"
  if [[ "$GO_LDFLAGS" != *"-linkmode external"* ]]; then
    GO_LDFLAGS="$GO_LDFLAGS -linkmode external"
  fi
  if [[ "$GO_LDFLAGS" != *"-extld="* ]]; then
    GO_LDFLAGS="$GO_LDFLAGS -extld=$CC"
  fi
  if [[ "$GO_LDFLAGS" != *"-static-libstdc++"* ]]; then
    GO_LDFLAGS="$GO_LDFLAGS -extldflags=-static-libstdc++"
  fi
  if [[ "$GO_LDFLAGS" != *"rpath,\\\$ORIGIN"* ]]; then
    GO_LDFLAGS="$GO_LDFLAGS -extldflags=-Wl,-rpath,\\\$ORIGIN"
  fi
else
  export CC="${CC:-zig cc $ZFLAG}"
  export CXX="${CXX:-zig c++ $ZFLAG}"
fi

if [ "$WITH_UNICORN" = "1" ]; then
  if [ "$UC_VENDOR_CUSTOM" != "1" ]; then
    UC_REQUIRED="include/unicorn"
    if [ "$STATIC_UNICORN" = "1" ]; then
      UC_REQUIRED="include/unicorn:lib/libunicorn.a"
    fi
    MODE=ensure TARGET="$UC_BUILD_TARGET" ENGINE=unicorn VENDOR_DIR="$UC_VENDOR" REQUIRED="$UC_REQUIRED" "$ROOT/third_party/engines/build.sh"
  fi
  if [ ! -d "$UC_VENDOR/include/unicorn" ]; then
    echo "[error] $UC_VENDOR/include/unicorn not found — run TARGET=$TARGET ENGINE=unicorn ../third_party/engines/build.sh first"
    exit 1
  fi
  export CGO_CFLAGS="-I$UC_VENDOR/include -fno-sanitize=undefined ${CGO_CFLAGS:-}"
fi
export CGO_CFLAGS_ALLOW='.*'

if [ "$WITH_UNICORN" = "1" ] && [ "$STATIC_UNICORN" = "1" ]; then
  if [ ! -f "$UC_VENDOR/lib/libunicorn.a" ]; then
    echo "[error] $UC_VENDOR/lib/libunicorn.a not found — run TARGET=$TARGET ENGINE=unicorn ../third_party/engines/build.sh first"
    exit 1
  fi
  UC_SYSTEM_LIBS="-lm -lpthread"
  if [ "$GOOS_VALUE" = "android" ]; then
    UC_SYSTEM_LIBS="-lm"
  fi
  export CGO_CFLAGS="$CGO_CFLAGS -DGONIDBG_UNICORN_STATIC"
  export CGO_LDFLAGS="$UC_VENDOR/lib/libunicorn.a $UC_SYSTEM_LIBS ${CGO_LDFLAGS:-}"
elif [ "$WITH_UNICORN" = "1" ]; then
  if [ "$GOOS_VALUE" = "windows" ]; then
    UCLIB=$(find "$UC_VENDOR" -type f -name 'unicorn.dll' | head -1 || true)
  else
    UCLIB=$(find "$UC_VENDOR" -type f \( -name 'libunicorn*.dylib' -o -name 'libunicorn*.so*' \) | head -1 || true)
  fi
fi

TAGS=""
if [ "$WITH_UNICORN" = "1" ]; then
  TAGS="$ENGINE_TAGS"
fi
if [ "$WITH_DYNARMIC" = "1" ]; then
  TAGS="${TAGS:+$TAGS }dynarmic"
  if [ "$DYN_VENDOR_CUSTOM" != "1" ]; then
    MODE=ensure TARGET="$DYN_BUILD_TARGET" ENGINE=dynarmic VENDOR_DIR="$DYN_VENDOR" REQUIRED="lib/libdynarmic.a" "$ROOT/third_party/engines/build.sh"
  fi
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
  if [ "$GOOS_VALUE" = "android" ]; then
    if [ -z "${NDK_LIB_DIR:-}" ] || [ ! -f "$NDK_LIB_DIR/libc++_static.a" ] || [ ! -f "$NDK_LIB_DIR/libc++abi.a" ]; then
      echo "[error] Android NDK libc++ static libraries not found"
      exit 1
    fi
    export CGO_LDFLAGS="-Wno-nullability-completeness -L$DYN_VENDOR/lib $DYN_LIBS $NDK_LIB_DIR/libc++_static.a $NDK_LIB_DIR/libc++abi.a ${CGO_LDFLAGS:-}"
  else
    export CGO_LDFLAGS="-Wno-nullability-completeness -L$DYN_VENDOR/lib $DYN_LIBS -lc++ $DARWIN_SYSTEM_LDFLAGS ${CGO_LDFLAGS:-}"
  fi
  if [[ "$GO_LDFLAGS" != *"-Wno-nullability-completeness"* ]]; then
    GO_LDFLAGS="$GO_LDFLAGS -extldflags=-Wno-nullability-completeness"
  fi
fi
if [ "$WITH_KVM" = "1" ]; then
  TAGS="${TAGS:+$TAGS }kvm"
fi
if [ -z "$TAGS" ]; then
  echo "[error] no engine selected; set WITH_UNICORN=1, WITH_DYNARMIC=1, or WITH_KVM=1 (linux-arm64 only)"
  exit 1
fi

echo "[build] qsign-server target=$GOOS/$GOARCH tags=\"$TAGS\" static_unicorn=$STATIC_UNICORN"
CGO_ENABLED=1 go build -ldflags "$GO_LDFLAGS" -tags "$TAGS" -o "$OUT/qsign-server$EXE" ./cmd/qsign-server
BUILD_TAGS="$(go version -m "$OUT/qsign-server$EXE" | sed -n 's/^[[:space:]]*build[[:space:]]*-tags=//p')"
if [ "$WITH_UNICORN" = "1" ] && [[ ",$BUILD_TAGS," != *",unicorn,"* ]]; then
  echo "[error] built binary is missing unicorn tag: $BUILD_TAGS"
  exit 1
fi
if [ "$WITH_DYNARMIC" = "1" ] && [[ ",$BUILD_TAGS," != *",dynarmic,"* ]]; then
  echo "[error] built binary is missing dynarmic tag: $BUILD_TAGS"
  exit 1
fi
if [ "$WITH_KVM" = "1" ] && [[ ",$BUILD_TAGS," != *",kvm,"* ]]; then
  echo "[error] built binary is missing kvm tag: $BUILD_TAGS"
  exit 1
fi

if [ "$WITH_UNICORN" = "1" ] && [ "$STATIC_UNICORN" != "1" ]; then
  [ -n "${UCLIB:-}" ] && [ -f "$UCLIB" ] && cp "$UCLIB" "$OUT/" && echo "[copy] $(basename "$UCLIB") -> $OUT/"
fi

echo "[ok] built into $OUT:"
ls -la "$OUT/qsign-server$EXE"
