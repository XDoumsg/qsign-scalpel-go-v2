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

ROOT=$(cd "$(dirname "$0")/.." && pwd)
THIRD="$ROOT/third_party"
SRC="$THIRD/src"
BUILD="$THIRD/build"
VENDOR="$THIRD/vendor"

ENGINE="${ENGINE:-all}" # all | dynarmic | unicorn
JOBS="${JOBS:-4}"
MCPU="${MCPU:-baseline}"
TARGET="${TARGET:-native}"

need() {
  command -v "$1" >/dev/null 2>&1 || { echo "need '$1' in PATH"; exit 1; }
}

need git
need zig
need go
command -v python >/dev/null 2>&1 || command -v python3 >/dev/null 2>&1 || { echo "need python"; exit 1; }
PY=$(command -v python || command -v python3)

"$PY" -m pip install --quiet cmake ninja
CMAKE=$("$PY" -c 'import cmake,os;print(os.path.join(os.path.dirname(cmake.__file__),"data","bin","cmake"))')
NINJA=$("$PY" -c 'import ninja,os;print(os.path.join(ninja.BIN_DIR,"ninja"))')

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
  if [ -n "$VENDOR_SUFFIX" ]; then
    printf '%s/%s%s' "$BUILD" "$engine" "$VENDOR_SUFFIX"
  else
    printf '%s/%s' "$BUILD" "$engine"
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
      BOOST_VER=1.84.0 DYN_SRC="$SRC/dynarmic" DYN_VENDOR="$install_dir" BUILD_DIR="$build_dir-bootstrap" "$THIRD/build-dynarmic.sh"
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
  BUILD_DIR="$(target_build dynarmic)" \
  ZIG_TARGET="$ZIG_TARGET_VALUE" \
  CROSS_SYSTEM_NAME="${CROSS_SYSTEM_NAME_VALUE:-Linux}" \
  CROSS_SYSTEM_PROCESSOR="${CROSS_SYSTEM_PROCESSOR_VALUE:-x86_64}" \
  JOBS="$JOBS" \
  MCPU="$MCPU" \
    "$THIRD/build-dynarmic.sh"
}

build_unicorn() {
	echo "[unicorn] build from $SRC/unicorn"
	local build_dir
	local install_dir
	local wrap_dir
	local target_flag=()
	local system_flags=()
	local osx_arch=()
	local c_flags="-DCONFIG_INT128=1"
	build_dir="$(target_build unicorn)"
	install_dir="$(target_vendor unicorn)"
	if [ "$TARGET" = "android-arm64" ]; then
		local ndk
		ndk="$(find_android_ndk)"
		rm -rf "$install_dir"
		mkdir -p "$install_dir"
		"$CMAKE" -G Ninja -S "$SRC/unicorn" -B "$build_dir-ndk" \
			-DCMAKE_TOOLCHAIN_FILE="$ndk/build/cmake/android.toolchain.cmake" \
			-DANDROID_ABI=arm64-v8a \
			-DANDROID_PLATFORM=android-23 \
			-DCMAKE_BUILD_TYPE=Release \
			-DCMAKE_INSTALL_PREFIX="$install_dir" \
			-DBUILD_SHARED_LIBS=OFF \
			-DUNICORN_BUILD_TESTS=OFF \
			-DUNICORN_INSTALL=ON \
			-DUNICORN_ARCH=aarch64
		"$CMAKE" --build "$build_dir-ndk" --target install -j "$JOBS"
		echo "[unicorn] installed:"
		find "$install_dir" -maxdepth 3 -type f \( -name 'libunicorn*' -o -name 'unicorn.h' \) -print
		return
	fi
	wrap_dir="$BUILD/zigwrap-unicorn${VENDOR_SUFFIX//\//-}"
	if [ -n "$ZIG_TARGET_VALUE" ]; then
		target_flag=(-target "$ZIG_TARGET_VALUE")
		system_flags=(-DCMAKE_SYSTEM_NAME="$CROSS_SYSTEM_NAME_VALUE" -DCMAKE_SYSTEM_PROCESSOR="$CROSS_SYSTEM_PROCESSOR_VALUE")
	fi
	if [ "${#UNICORN_OSX_ARCH[@]}" -gt 0 ]; then
		osx_arch=("${UNICORN_OSX_ARCH[@]}")
		c_flags="$c_flags -DCONFIG_POSIX=1 -DCONFIG_DARWIN=1 -DCONFIG_BSD=1"
	elif [ "$(uname -s)" = "Darwin" ] && [ "$TARGET" = "native" ]; then
		osx_arch=(-DCMAKE_OSX_ARCHITECTURES="$(uname -m)")
		c_flags="$c_flags -DCONFIG_POSIX=1 -DCONFIG_DARWIN=1 -DCONFIG_BSD=1"
	elif [ "$GOOS_VALUE" = "linux" ]; then
		c_flags="$c_flags -DCONFIG_POSIX=1"
	fi
	mkdir -p "$wrap_dir"
	if [ "${#target_flag[@]}" -gt 0 ]; then
		printf '#!/usr/bin/env bash\nexec zig cc %s "$@"\n' "${target_flag[*]}" > "$wrap_dir/zig-cc"
		printf '#!/usr/bin/env bash\nexec zig c++ %s "$@"\n' "${target_flag[*]}" > "$wrap_dir/zig-cxx"
	else
		printf '#!/usr/bin/env bash\nexec zig cc "$@"\n' > "$wrap_dir/zig-cc"
		printf '#!/usr/bin/env bash\nexec zig c++ "$@"\n' > "$wrap_dir/zig-cxx"
	fi
	chmod +x "$wrap_dir/zig-cc" "$wrap_dir/zig-cxx"
	rm -rf "$install_dir"
	mkdir -p "$install_dir"

	"$CMAKE" -G Ninja -S "$SRC/unicorn" -B "$build_dir" \
		-DCMAKE_C_COMPILER="$wrap_dir/zig-cc" \
		-DCMAKE_CXX_COMPILER="$wrap_dir/zig-cxx" \
		-DCMAKE_C_FLAGS="$c_flags" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$install_dir" \
		-DBUILD_SHARED_LIBS=ON \
		-DUNICORN_BUILD_TESTS=OFF \
		-DUNICORN_INSTALL=ON \
		-DUNICORN_ARCH="aarch64" \
		"${system_flags[@]}" \
		"${osx_arch[@]}"
  "$NINJA" -C "$build_dir" -j "$JOBS"
  "$CMAKE" --install "$build_dir"

  echo "[unicorn] installed:"
  find "$install_dir" -maxdepth 3 -type f \( -name 'libunicorn*' -o -name 'unicorn.dll' -o -name 'unicorn.h' \) -print
}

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
