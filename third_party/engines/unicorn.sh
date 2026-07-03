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

if [ -n "$ZIG_TARGET" ]; then
  target_flag=(-target "$ZIG_TARGET")
  system_flags=(-DCMAKE_SYSTEM_NAME="$CROSS_SYSTEM_NAME" -DCMAKE_SYSTEM_PROCESSOR="$CROSS_SYSTEM_PROCESSOR")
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
if [ "${#target_flag[@]}" -gt 0 ]; then
  printf '#!/usr/bin/env bash\nexec zig cc %s "$@"\n' "${target_flag[*]}" > "$WRAP_DIR/zig-cc"
  printf '#!/usr/bin/env bash\nexec zig c++ %s "$@"\n' "${target_flag[*]}" > "$WRAP_DIR/zig-cxx"
else
  printf '#!/usr/bin/env bash\nexec zig cc "$@"\n' > "$WRAP_DIR/zig-cc"
  printf '#!/usr/bin/env bash\nexec zig c++ "$@"\n' > "$WRAP_DIR/zig-cxx"
fi
chmod +x "$WRAP_DIR/zig-cc" "$WRAP_DIR/zig-cxx"

rm -rf "$UNICORN_VENDOR"
mkdir -p "$UNICORN_VENDOR"

"$CMAKE" -G Ninja -S "$UNICORN_SRC" -B "$BUILD_DIR" \
  -DCMAKE_C_COMPILER="$WRAP_DIR/zig-cc" \
  -DCMAKE_CXX_COMPILER="$WRAP_DIR/zig-cxx" \
  -DCMAKE_C_FLAGS="$c_flags" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$UNICORN_VENDOR" \
  -DBUILD_SHARED_LIBS=ON \
  -DUNICORN_BUILD_TESTS=OFF \
  -DUNICORN_INSTALL=ON \
  -DUNICORN_ARCH=aarch64 \
  "${system_flags[@]}" \
  "${osx_arch[@]}"
"$NINJA" -C "$BUILD_DIR" -j "$JOBS"
"$CMAKE" --install "$BUILD_DIR"

echo "[unicorn] installed:"
find "$UNICORN_VENDOR" -maxdepth 3 -type f \( -name 'libunicorn*' -o -name 'unicorn.dll' -o -name 'unicorn.h' \) -print
