#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
THIRD="$ROOT/third_party"
SRC="$THIRD/src"
VENDOR="$THIRD/vendor"

ENGINE="${ENGINE:?ENGINE is required}"
TARGET="${TARGET:-native}"
VENDOR_DIR="${VENDOR_DIR:?VENDOR_DIR is required}"
REQUIRED="${REQUIRED:?REQUIRED is required}"
MCPU="${MCPU:-baseline}"
JOBS="${JOBS:-4}"

case "$ENGINE" in
  dynarmic|unicorn) ;;
  *)
    echo "ENGINE must be one of: dynarmic, unicorn" >&2
    exit 1
    ;;
esac

case "$TARGET" in
  native|"")
    TARGET_KEY="native"
    ;;
  linux-amd64|linux-arm64|android-arm64|darwin-arm64|darwin-amd64|windows-amd64)
    TARGET_KEY="$TARGET"
    ;;
  *)
    echo "TARGET must be one of: native, linux-amd64, linux-arm64, android-arm64, darwin-arm64, darwin-amd64, windows-amd64" >&2
    exit 1
    ;;
esac

need() {
  command -v "$1" >/dev/null 2>&1 || { echo "need '$1' in PATH"; exit 1; }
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
  git -C "$dir" status --porcelain=v1 2>/dev/null || true
  git -C "$dir" diff --binary 2>/dev/null || true
  git -C "$dir" diff --cached --binary 2>/dev/null || true
}

newest_source_is_newer_than_stamp() {
  local source_dir="$1"
  local stamp="$2"
  [ -f "$stamp" ] || return 0
  [ -d "$source_dir" ] || return 0
  find "$source_dir" -type f -newer "$stamp" ! -path '*/.git/*' -print -quit | grep -q .
}

required_exists() {
  local item
  IFS=':' read -r -a items <<< "$REQUIRED"
  for item in "${items[@]}"; do
    [ -e "$VENDOR_DIR/$item" ] || return 1
  done
  return 0
}

need git

STAMP_DIR="$THIRD/vendor/.stamps"
mkdir -p "$STAMP_DIR"
STAMP_TARGET="${TARGET_KEY//\//_}"
STAMP="$STAMP_DIR/$ENGINE-$STAMP_TARGET.stamp"
META="$STAMP_DIR/$ENGINE-$STAMP_TARGET.meta"
TMP_META="$META.tmp"

SRC_DIR="$SRC/$ENGINE"
{
  printf 'engine=%s\n' "$ENGINE"
  printf 'target=%s\n' "$TARGET_KEY"
  printf 'mcpu=%s\n' "$MCPU"
  printf 'build_engines=%s\n' "$(hash_file "$THIRD/build-engines.sh")"
  if [ "$ENGINE" = "dynarmic" ]; then
    printf 'build_dynarmic=%s\n' "$(hash_file "$THIRD/build-dynarmic.sh")"
  fi
  printf 'source<<EOF\n'
  git_fingerprint "$SRC_DIR"
  printf 'EOF\n'
} > "$TMP_META"

REASON=""
if ! required_exists; then
  REASON="missing vendor output"
elif [ ! -f "$META" ] || [ ! -f "$STAMP" ]; then
  mv "$TMP_META" "$META"
  date -u '+%Y-%m-%dT%H:%M:%SZ' > "$STAMP"
  echo "[vendor] $ENGINE target=$TARGET_KEY adopted existing vendor"
  exit 0
elif ! cmp -s "$TMP_META" "$META"; then
  REASON="engine source or build settings changed"
elif newest_source_is_newer_than_stamp "$SRC_DIR" "$STAMP"; then
  REASON="engine source files newer than vendor"
fi

if [ -n "$REASON" ]; then
  echo "[vendor] rebuilding $ENGINE target=$TARGET_KEY: $REASON"
  ENGINE="$ENGINE" TARGET="$TARGET_KEY" JOBS="$JOBS" MCPU="$MCPU" "$THIRD/build-engines.sh"
  if ! required_exists; then
    echo "[error] $ENGINE vendor build finished but required output is missing under $VENDOR_DIR: $REQUIRED" >&2
    exit 1
  fi
  mv "$TMP_META" "$META"
  date -u '+%Y-%m-%dT%H:%M:%SZ' > "$STAMP"
else
  rm -f "$TMP_META"
  echo "[vendor] $ENGINE target=$TARGET_KEY up to date"
fi
