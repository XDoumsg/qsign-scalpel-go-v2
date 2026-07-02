#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"

TARGETS="${TARGETS:-darwin-arm64 linux-amd64 linux-arm64 android-arm64 windows-amd64}"
COMPONENTS="${COMPONENTS:-qsign-server qrapi-compat}"
export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-$ROOT/.zig-cache/global}"
export ZIG_LOCAL_CACHE_DIR="${ZIG_LOCAL_CACHE_DIR:-$ROOT/.zig-cache/local}"

mkdir -p "$ZIG_GLOBAL_CACHE_DIR" "$ZIG_LOCAL_CACHE_DIR"

echo "[build-all] targets: $TARGETS"
echo "[build-all] components: $COMPONENTS"
echo "[build-all] zig cache: $ZIG_GLOBAL_CACHE_DIR"

for target in $TARGETS; do
  echo
  echo "==> target: $target"

  for component in $COMPONENTS; do
    case "$component" in
      qsign-server|server|qsign)
        echo "--> build qsign-server ($target)"
        TARGET="$target" bash "$ROOT/qsign/build-server.sh"
        ;;
      qrapi-compat|qrapi)
        echo "--> build qrapi-compat ($target)"
        TARGET="$target" bash "$ROOT/qrapi-compat/build.sh"
        ;;
      *)
        echo "[error] unknown component: $component"
        echo "        valid components: qsign-server qrapi-compat"
        exit 1
        ;;
    esac
  done
done

echo
echo "[build-all] done"
