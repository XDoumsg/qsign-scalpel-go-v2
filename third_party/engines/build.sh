#!/usr/bin/env bash
# Build the vendored CPU engines from project-local source checkouts.
#
# Source checkouts:
#   third_party/src/dynarmic
#   third_party/src/unicorn
#
# Install outputs:
#   third_party/vendor/dynarmic
#   third_party/vendor/unicorn
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
THIRD="$ROOT/third_party"
SRC="$THIRD/src"
BUILD="$THIRD/build"
VENDOR="$THIRD/vendor"

ENGINE="${ENGINE:-all}" # all | dynarmic | unicorn
MODE="${MODE:-build}" # build | ensure
JOBS="${JOBS:-4}"
MCPU="${MCPU:-baseline}"
TARGET="${TARGET:-native}"

need() {
  command -v "$1" >/dev/null 2>&1 || { echo "need '$1' in PATH"; exit 1; }
}

need git
need zig
need go

if [ "$MODE" = "build" ]; then
  command -v python >/dev/null 2>&1 || command -v python3 >/dev/null 2>&1 || { echo "need python"; exit 1; }
  PY=$(command -v python || command -v python3)
  "$PY" -m pip install --quiet cmake ninja
  CMAKE=$("$PY" -c 'import cmake,os;print(os.path.join(os.path.dirname(cmake.__file__),"data","bin","cmake"))')
  NINJA=$("$PY" -c 'import ninja,os;print(os.path.join(ninja.BIN_DIR,"ninja"))')
fi

mkdir -p "$BUILD" "$VENDOR"

HOST_GOOS=$(go env GOOS 2>/dev/null || uname -s | tr '[:upper:]' '[:lower:]')
HOST_GOARCH=$(go env GOARCH 2>/dev/null || uname -m)
GOOS_VALUE="$HOST_GOOS"
GOARCH_VALUE="$HOST_GOARCH"
ZIG_TARGET_VALUE=""
CROSS_SYSTEM_NAME_VALUE=""
CROSS_SYSTEM_PROCESSOR_VALUE=""
VENDOR_SUFFIX=""
UNICORN_OSX_ARCH=()

case "$TARGET" in
  native|"")
    VENDOR_SUFFIX=""
    if [ "$HOST_GOOS" = "darwin" ] && [ "$HOST_GOARCH" = "arm64" ]; then
      # Root dynarmic vendor is reused by local darwin-arm64 release builds.
      # Keep it built through zig with the same Mach-O target as the final link;
      # otherwise auto-rebuilds can produce archives that zig cannot parse.
      ZIG_TARGET_VALUE=aarch64-macos
      CROSS_SYSTEM_NAME_VALUE=Linux
      CROSS_SYSTEM_PROCESSOR_VALUE=x86_64
    fi
    ;;
  linux-amd64)
    GOOS_VALUE=linux
    GOARCH_VALUE=amd64
    ZIG_TARGET_VALUE=x86_64-linux-gnu
    CROSS_SYSTEM_NAME_VALUE=Linux
    CROSS_SYSTEM_PROCESSOR_VALUE=x86_64
    VENDOR_SUFFIX="/linux-amd64"
    ;;
  linux-arm64)
    GOOS_VALUE=linux
    GOARCH_VALUE=arm64
    ZIG_TARGET_VALUE=aarch64-linux-gnu
    CROSS_SYSTEM_NAME_VALUE=Linux
    CROSS_SYSTEM_PROCESSOR_VALUE=aarch64
    VENDOR_SUFFIX="/linux-arm64"
    ;;
  android-arm64)
    GOOS_VALUE=android
    GOARCH_VALUE=arm64
    ZIG_TARGET_VALUE=aarch64-linux-android
    CROSS_SYSTEM_NAME_VALUE=Linux
    CROSS_SYSTEM_PROCESSOR_VALUE=aarch64
    VENDOR_SUFFIX="/android-arm64"
    ;;
  darwin-arm64)
    GOOS_VALUE=darwin
    GOARCH_VALUE=arm64
    ZIG_TARGET_VALUE=aarch64-macos
    CROSS_SYSTEM_NAME_VALUE=Darwin
    CROSS_SYSTEM_PROCESSOR_VALUE=arm64
    VENDOR_SUFFIX="/darwin-arm64"
    UNICORN_OSX_ARCH=(-DCMAKE_OSX_ARCHITECTURES=arm64)
    ;;
  darwin-amd64)
    GOOS_VALUE=darwin
    GOARCH_VALUE=amd64
    ZIG_TARGET_VALUE=x86_64-macos
    CROSS_SYSTEM_NAME_VALUE=Darwin
    CROSS_SYSTEM_PROCESSOR_VALUE=x86_64
    VENDOR_SUFFIX="/darwin-amd64"
    UNICORN_OSX_ARCH=(-DCMAKE_OSX_ARCHITECTURES=x86_64)
    ;;
  windows-amd64)
    GOOS_VALUE=windows
    GOARCH_VALUE=amd64
    ZIG_TARGET_VALUE=x86_64-windows-gnu
    CROSS_SYSTEM_NAME_VALUE=Windows
    CROSS_SYSTEM_PROCESSOR_VALUE=x86_64
    VENDOR_SUFFIX="/windows-amd64"
    ;;
  *)
    echo "TARGET must be one of: native, linux-amd64, linux-arm64, android-arm64, darwin-arm64, darwin-amd64, windows-amd64"
    exit 1
    ;;
esac

target_vendor() {
  local engine="$1"
  if [ -n "$VENDOR_SUFFIX" ]; then
    printf '%s/%s%s' "$VENDOR" "$engine" "$VENDOR_SUFFIX"
  else
    printf '%s/%s' "$VENDOR" "$engine"
  fi
}

target_build() {
  local engine="$1"
  # Key the CMake build tree by target. The native target must NOT reuse the
  # bare <build>/<engine> path when a cross target would nest under it
  # (<build>/<engine>/<target>): the cross configure caches
  # CMAKE_SYSTEM_NAME=Linux (and other host settings) there, and a later native
  # build would inherit that stale cache and link with Linux-only flags such as
  # -Wl,-soname, which Apple's linker rejects.
  if [ -n "$VENDOR_SUFFIX" ]; then
    printf '%s/%s%s' "$BUILD" "$engine" "$VENDOR_SUFFIX"
  else
    printf '%s/%s-native' "$BUILD" "$engine"
  fi
}

hash_file() {
  local path="$1"
  if [ ! -f "$path" ]; then
    printf 'missing:%s\n' "$path"
    return
  fi
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$path" | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$path" | awk '{print $1}'
  else
    cksum "$path" | awk '{print $1 ":" $2}'
  fi
}

git_fingerprint() {
  local dir="$1"
  if [ ! -d "$dir/.git" ] && ! git -C "$dir" rev-parse --git-dir >/dev/null 2>&1; then
    printf 'nogit:%s\n' "$dir"
    return
  fi
  git -C "$dir" rev-parse HEAD 2>/dev/null || true
  git -C "$dir" status --porcelain=v1 --untracked-files=no 2>/dev/null || true
  git -C "$dir" diff --binary 2>/dev/null || true
  git -C "$dir" diff --cached --binary 2>/dev/null || true
}

newest_source_is_newer_than_stamp() {
  local source_dir="$1"
  local stamp="$2"
  [ -f "$stamp" ] || return 0
  [ -d "$source_dir" ] || return 0
  find "$source_dir" -type f -newer "$stamp" \
    ! -path '*/.git/*' \
    ! -path '*/.zigcache/*' \
    ! -path '*/boostinc/*' \
    ! -path '*/zigwrap/*' \
    ! -name 'boost.tar.gz' \
    ! -name 'zig-toolchain.cmake' \
    -print -quit | grep -q .
}

required_exists() {
  local vendor_dir="$1"
  local required="$2"
  local item
  IFS=':' read -r -a items <<< "$required"
  for item in "${items[@]}"; do
    [ -e "$vendor_dir/$item" ] || return 1
  done
  return 0
}

ensure_engine() {
  if [ "$ENGINE" = "all" ]; then
    echo "MODE=ensure requires ENGINE=dynarmic or ENGINE=unicorn" >&2
    exit 1
  fi
  local vendor_dir="${VENDOR_DIR:-$(target_vendor "$ENGINE")}"
  local required="${REQUIRED:-}"
  if [ -z "$required" ]; then
    case "$ENGINE" in
      dynarmic) required="lib/libdynarmic.a" ;;
      unicorn)
        required="include/unicorn"
        if [ "$TARGET" != "windows-amd64" ]; then
          required="$required:lib/libunicorn.a"
        fi
        ;;
      *)
        echo "ENGINE must be one of: dynarmic, unicorn" >&2
        exit 1
        ;;
    esac
  fi

  local target_key="${TARGET:-native}"
  [ "$target_key" = "" ] && target_key=native
  local stamp_dir="$THIRD/vendor/.stamps"
  local stamp_target="${target_key//\//_}"
  local stamp="$stamp_dir/$ENGINE-$stamp_target.stamp"
  local meta="$stamp_dir/$ENGINE-$stamp_target.meta"
  local tmp_meta="$meta.tmp"
  local src_dir="$SRC/$ENGINE"
  mkdir -p "$stamp_dir"

  {
    printf 'engine=%s\n' "$ENGINE"
    printf 'target=%s\n' "$target_key"
    printf 'mcpu=%s\n' "$MCPU"
    printf 'engine_build=%s\n' "$(hash_file "$THIRD/engines/build.sh")"
    if [ "$ENGINE" = "dynarmic" ]; then
      printf 'dynarmic_build=%s\n' "$(hash_file "$THIRD/engines/dynarmic.sh")"
    elif [ "$ENGINE" = "unicorn" ]; then
      printf 'unicorn_build=%s\n' "$(hash_file "$THIRD/engines/unicorn.sh")"
    fi
    printf 'source<<EOF\n'
    git_fingerprint "$src_dir"
    printf 'EOF\n'
  } > "$tmp_meta"

  local reason=""
  if ! required_exists "$vendor_dir" "$required"; then
    reason="missing vendor output"
  elif [ ! -f "$meta" ] || [ ! -f "$stamp" ]; then
    mv "$tmp_meta" "$meta"
    date -u '+%Y-%m-%dT%H:%M:%SZ' > "$stamp"
    echo "[vendor] $ENGINE target=$target_key adopted existing vendor"
    return
  elif ! cmp -s "$tmp_meta" "$meta"; then
    reason="engine source or build settings changed"
  elif newest_source_is_newer_than_stamp "$src_dir" "$stamp"; then
    reason="engine source files newer than vendor"
  fi

  if [ -n "$reason" ]; then
    echo "[vendor] rebuilding $ENGINE target=$target_key: $reason"
    MODE=build ENGINE="$ENGINE" TARGET="$target_key" JOBS="$JOBS" MCPU="$MCPU" "$THIRD/engines/build.sh"
    if ! required_exists "$vendor_dir" "$required"; then
      echo "[error] $ENGINE vendor build finished but required output is missing under $vendor_dir: $required" >&2
      exit 1
    fi
    mv "$tmp_meta" "$meta"
    date -u '+%Y-%m-%dT%H:%M:%SZ' > "$stamp"
  else
    rm -f "$tmp_meta"
    echo "[vendor] $ENGINE target=$target_key up to date"
  fi
}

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

if [ ! -f "$SRC/dynarmic/CMakeLists.txt" ] || [ ! -f "$SRC/unicorn/CMakeLists.txt" ]; then
  echo "[submodule] initializing third_party/src"
  git -C "$ROOT" submodule update --init --recursive --depth 1 third_party/src/dynarmic third_party/src/unicorn
fi

build_dynarmic() {
  echo "[dynarmic] build from $SRC/dynarmic"
  local dyn_build_dir
  dyn_build_dir="$(target_build dynarmic)"
  if [ -z "$VENDOR_SUFFIX" ] && [ -n "$ZIG_TARGET_VALUE" ]; then
    dyn_build_dir="$BUILD/dynarmic-zig-$ZIG_TARGET_VALUE"
  fi
  if [ "$TARGET" = "android-arm64" ]; then
    local ndk
    local build_dir
    local install_dir
    local boost_inc
    ndk="$(find_android_ndk)"
    build_dir="$(target_build dynarmic)-ndk"
    install_dir="$(target_vendor dynarmic)"
    boost_inc="$SRC/dynarmic/boostinc/boost_1_84_0"
    if [ ! -d "$boost_inc/boost" ]; then
      BOOST_VER=1.84.0 DYN_SRC="$SRC/dynarmic" DYN_VENDOR="$install_dir" BUILD_DIR="$build_dir-bootstrap" "$THIRD/engines/dynarmic.sh"
    fi
    "$CMAKE" -G Ninja -S "$SRC/dynarmic" -B "$build_dir" \
      -DCMAKE_TOOLCHAIN_FILE="$ndk/build/cmake/android.toolchain.cmake" \
      -DANDROID_ABI=arm64-v8a \
      -DANDROID_PLATFORM=android-23 \
      -DCMAKE_BUILD_TYPE=Release \
      -DDYNARMIC_TESTS=OFF \
      -DBUILD_SHARED_LIBS=OFF \
      -DDYNARMIC_USE_BUNDLED_EXTERNALS=ON \
      -DCMAKE_POLICY_DEFAULT_CMP0167=OLD \
      -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
      -DBoost_INCLUDE_DIR="$boost_inc"
    "$CMAKE" --build "$build_dir" --target dynarmic -j "$JOBS"
    rm -rf "$install_dir"
    mkdir -p "$install_dir/lib" "$install_dir/include"
    find "$build_dir" -name 'lib*.a' -exec cp {} "$install_dir/lib/" \;
    cp -R "$SRC/dynarmic/src/dynarmic" "$install_dir/include/"
    cp -R "$SRC/dynarmic/externals/fmt/include/fmt" "$install_dir/include/"
    cp -R "$SRC/dynarmic/externals/mcl/include/mcl" "$install_dir/include/"
    echo "[dynarmic] installed:"
    find "$install_dir" -maxdepth 3 -type f \( -name 'lib*.a' -o -name '*.h' \) -print
    return
  fi
  DYN_SRC="$SRC/dynarmic" \
  DYN_VENDOR="$(target_vendor dynarmic)" \
  BUILD_DIR="$dyn_build_dir" \
  ZIG_TARGET="$ZIG_TARGET_VALUE" \
  CROSS_SYSTEM_NAME="${CROSS_SYSTEM_NAME_VALUE:-Linux}" \
  CROSS_SYSTEM_PROCESSOR="${CROSS_SYSTEM_PROCESSOR_VALUE:-x86_64}" \
  JOBS="$JOBS" \
  MCPU="$MCPU" \
    "$THIRD/engines/dynarmic.sh"
}

build_unicorn() {
  local osx_arch_value=""
  if [ "${#UNICORN_OSX_ARCH[@]}" -gt 0 ]; then
    case "${UNICORN_OSX_ARCH[*]}" in
      *arm64*) osx_arch_value=arm64 ;;
      *x86_64*) osx_arch_value=x86_64 ;;
    esac
  fi
  UNICORN_SRC="$SRC/unicorn" \
  UNICORN_VENDOR="$(target_vendor unicorn)" \
  BUILD_DIR="$(target_build unicorn)" \
  WRAP_DIR="$BUILD/zigwrap-unicorn${VENDOR_SUFFIX//\//-}" \
  TARGET="$TARGET" \
  GOOS_VALUE="$GOOS_VALUE" \
  ZIG_TARGET="$ZIG_TARGET_VALUE" \
  CROSS_SYSTEM_NAME="$CROSS_SYSTEM_NAME_VALUE" \
  CROSS_SYSTEM_PROCESSOR="$CROSS_SYSTEM_PROCESSOR_VALUE" \
  UNICORN_OSX_ARCH="$osx_arch_value" \
  CMAKE="$CMAKE" \
  NINJA="$NINJA" \
  JOBS="$JOBS" \
    "$THIRD/engines/unicorn.sh"
}

case "$MODE" in
  ensure)
    ensure_engine
    exit 0
    ;;
  build) ;;
  *)
    echo "MODE must be one of: build, ensure"
    exit 1
    ;;
esac

case "$ENGINE" in
  all)
    build_dynarmic
    build_unicorn
    ;;
  dynarmic)
    build_dynarmic
    ;;
  unicorn)
    build_unicorn
    ;;
  *)
    echo "ENGINE must be one of: all, dynarmic, unicorn"
    exit 1
    ;;
esac

echo ""
echo "[ok] engine vendor output: $VENDOR"
echo "Build gonidbg with both engines:"
echo "  cd $ROOT/gonidbg && WITH_DYNARMIC=1 ./build.sh"
