#!/usr/bin/env bash
# Build and vendor Unicorn from the project-local source checkout.
set -euo pipefail

UNICORN_SRC="${UNICORN_SRC:?UNICORN_SRC is required}"
UNICORN_VENDOR="${UNICORN_VENDOR:?UNICORN_VENDOR is required}"
BUILD_DIR="${BUILD_DIR:?BUILD_DIR is required}"
WRAP_DIR="${WRAP_DIR:?WRAP_DIR is required}"
TARGET="${TARGET:-native}"
GOOS_VALUE="${GOOS_VALUE:-$(go env GOOS 2>/dev/null || uname -s | tr '[:upper:]' '[:lower:]')}"
ZIG_TARGET="${ZIG_TARGET:-}"
CROSS_SYSTEM_NAME="${CROSS_SYSTEM_NAME:-}"
CROSS_SYSTEM_PROCESSOR="${CROSS_SYSTEM_PROCESSOR:-}"
UNICORN_OSX_ARCH="${UNICORN_OSX_ARCH:-}"
CMAKE="${CMAKE:?CMAKE is required}"
NINJA="${NINJA:?NINJA is required}"
JOBS="${JOBS:-4}"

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

echo "[unicorn] build from $UNICORN_SRC"

if [ "$TARGET" = "android-arm64" ]; then
  ndk="$(find_android_ndk)"
  rm -rf "$UNICORN_VENDOR"
  mkdir -p "$UNICORN_VENDOR"
  "$CMAKE" -G Ninja -S "$UNICORN_SRC" -B "$BUILD_DIR-ndk" \
    -DCMAKE_TOOLCHAIN_FILE="$ndk/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI=arm64-v8a \
    -DANDROID_PLATFORM=android-23 \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$UNICORN_VENDOR" \
    -DBUILD_SHARED_LIBS=OFF \
    -DUNICORN_BUILD_TESTS=OFF \
    -DUNICORN_INSTALL=ON \
    -DUNICORN_ARCH=aarch64
  "$CMAKE" --build "$BUILD_DIR-ndk" --target install -j "$JOBS"
  echo "[unicorn] installed:"
  find "$UNICORN_VENDOR" -maxdepth 3 -type f \( -name 'libunicorn*' -o -name 'unicorn.h' \) -print
  exit 0
fi

target_flag=()
system_flags=()
osx_arch=()
c_flags="-DCONFIG_INT128=1"
use_apple_clang=0

if [ -n "$ZIG_TARGET" ]; then
  target_flag=(-target "$ZIG_TARGET")
  system_flags=(-DCMAKE_SYSTEM_NAME="$CROSS_SYSTEM_NAME" -DCMAKE_SYSTEM_PROCESSOR="$CROSS_SYSTEM_PROCESSOR")
fi

# Native macOS builds must use Apple clang, not `zig cc`:
# qemu/configure's link probe pulls in -framework CoreFoundation/-framework
# IOKit, and zig cc cannot resolve the frameworks in current macOS SDKs (it
# fails to resolve libobjc.A.dylib / reports "searched paths: none"). configure
# then bails out with "cannot build an executable (is your linker broken?)"
# before generating config-target.h, which surfaces later as a confusing
# missing-header error. Apple clang links the same probe fine. Cross builds to
# linux/windows keep using zig as before.
if [ "$(uname -s)" = "Darwin" ] && [ "$TARGET" = "native" ]; then
  use_apple_clang=1
fi

if [ -n "$UNICORN_OSX_ARCH" ]; then
  osx_arch=(-DCMAKE_OSX_ARCHITECTURES="$UNICORN_OSX_ARCH")
  c_flags="$c_flags -DCONFIG_POSIX=1 -DCONFIG_DARWIN=1 -DCONFIG_BSD=1"
elif [ "$(uname -s)" = "Darwin" ] && [ "$TARGET" = "native" ]; then
  osx_arch=(-DCMAKE_OSX_ARCHITECTURES="$(uname -m)")
  c_flags="$c_flags -DCONFIG_POSIX=1 -DCONFIG_DARWIN=1 -DCONFIG_BSD=1"
elif [ "$GOOS_VALUE" = "linux" ]; then
  c_flags="$c_flags -DCONFIG_POSIX=1"
fi

mkdir -p "$WRAP_DIR"
if [ "$use_apple_clang" = "1" ]; then
  macos_sdk="$(xcrun --sdk macosx --show-sdk-path 2>/dev/null || true)"
  if [ -z "$macos_sdk" ]; then
    echo "[error] macOS SDK not found; install Xcode command line tools (xcrun --sdk macosx --show-sdk-path)" >&2
    exit 1
  fi
  macos_arch="$(uname -m)"
  printf '#!/usr/bin/env bash\nexec %s -target %s-macos -isysroot %s "$@"\n' \
    "$(xcrun --find clang)"  "$macos_arch" "$macos_sdk" > "$WRAP_DIR/zig-cc"
  printf '#!/usr/bin/env bash\nexec %s -target %s-macos -isysroot %s "$@"\n' \
    "$(xcrun --find clang++)" "$macos_arch" "$macos_sdk" > "$WRAP_DIR/zig-cxx"
else
  extra_flags="${target_flag[*]:-}"
  extra_flags="$(printf '%s' "$extra_flags" | sed -e 's/^ *//' -e 's/ *$//')"
  printf '#!/usr/bin/env bash\nexec zig cc %s "$@"\n' "$extra_flags" > "$WRAP_DIR/zig-cc"
  printf '#!/usr/bin/env bash\nexec zig c++ %s "$@"\n' "$extra_flags" > "$WRAP_DIR/zig-cxx"
fi
chmod +x "$WRAP_DIR/zig-cc" "$WRAP_DIR/zig-cxx"

rm -rf "$UNICORN_VENDOR"
mkdir -p "$UNICORN_VENDOR"

# Build Unicorn as a static library only.
#
# Consumers link libunicorn.a (qsign/build-server.sh uses STATIC_UNICORN=1 on
# every target except Windows), so the shared object is dead weight. It is also
# what breaks the native macOS build: Unicorn's CMakeLists sets
# VERSION/SOVERSION on the shared target, so CMake passes -Wl,-soname, which
# Apple's ld rejects outright ("unknown options: -soname"). Requesting static
# only avoids generating the shared target at all.
"$CMAKE" -G Ninja -S "$UNICORN_SRC" -B "$BUILD_DIR" \
  -DCMAKE_C_COMPILER="$WRAP_DIR/zig-cc" \
  -DCMAKE_CXX_COMPILER="$WRAP_DIR/zig-cxx" \
  -DCMAKE_C_FLAGS="$c_flags" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$UNICORN_VENDOR" \
  -DBUILD_SHARED_LIBS=OFF \
  -DUNICORN_BUILD_TESTS=OFF \
  -DUNICORN_INSTALL=ON \
  -DUNICORN_ARCH=aarch64 \
  -DCMAKE_BUILD_WITH_INSTALL_RPATH=ON \
  "${system_flags[@]}" \
  "${osx_arch[@]}"
"$NINJA" -C "$BUILD_DIR" -j "$JOBS"
"$CMAKE" --install "$BUILD_DIR"

echo "[unicorn] installed:"
find "$UNICORN_VENDOR" -maxdepth 3 -type f \( -name 'libunicorn*' -o -name 'unicorn.dll' -o -name 'unicorn.h' \) -print
