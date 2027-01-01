#!/usr/bin/env bash
# =============================================================================
# frida_install.sh — set up frida-server on a connected Android device or
# emulator (push, start, verify), plus optional companion files.
#
# frida-server MUST match the local `frida` client version: a mismatch is the
# most common cause of `frida-ps` hanging or failing. By default this script
# reads the client version and downloads the matching server release.
#
# Relative paths (--server, --push) resolve against your current directory.
# The device needs root (a root adb shell, or a working `su`).
#
# Usage:
#   ./frida_install.sh                              # download matching server, push, start, verify
#   ./frida_install.sh --server ./frida-server      # use a binary you already have
#   ./frida_install.sh --push ./a.js --push ./b.js  # also copy files to the device (repeatable)
#   ./frida_install.sh --serial emulator-5554       # choose a device when several are attached
#   ./frida_install.sh --adb /path/to/adb           # adb binary to use (or set ADB)
#   ./frida_install.sh --remote-dir /data/local/tmp # device directory (this is the default)
#   ./frida_install.sh --stop                       # stop frida-server and exit
#   ./frida_install.sh -h | --help                  # show this help
# =============================================================================

set -uo pipefail

GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
log()  { echo -e "${CYAN}[*]${NC} $1" >&2; }
ok()   { echo -e "${GREEN}[+]${NC} $1" >&2; }
warn() { echo -e "${YELLOW}[!]${NC} $1" >&2; }
err()  { echo -e "${RED}[-]${NC} $1" >&2; }
die()  { err "$1"; exit "${2:-1}"; }

usage() {
  # Print the header comment, however long it is.
  awk 'NR == 1 { next } !/^#/ { exit } { sub(/^# ?/, ""); print }' "${BASH_SOURCE[0]}"
}

# The venv lives next to the script, so it is created once and reused.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FRIDA_VENV="$SCRIPT_DIR/.frida-venv"

ADB_BIN="${ADB:-adb}"
REMOTE_DIR="/data/local/tmp"   # writable and executable on stock devices
SERVER_BIN=""                  # empty: download the matching version
PUSH_FILES=()
SERIAL=""
STOP_ONLY=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --server|--push|--remote-dir|--serial|--adb)
      [ "$#" -ge 2 ] || die "$1 needs a value" 2
      case "$1" in
        --server)     SERVER_BIN="$2" ;;
        --push)       PUSH_FILES+=("$2") ;;
        --remote-dir) REMOTE_DIR="${2%/}" ;;
        --serial)     SERIAL="$2" ;;
        --adb)        ADB_BIN="$2" ;;
      esac
      shift 2 ;;
    --stop)    STOP_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *)         die "unknown argument: $1 (see --help)" 2 ;;
  esac
done

ADB() { "$ADB_BIN" -s "$SERIAL" "$@"; }

# Run a device shell command and return its output without carriage returns.
device() { ADB shell "$1" </dev/null 2>/dev/null | tr -d '\r'; }

# Windows adb.exe called from WSL needs Windows-style local paths.
host_path() {
  case "$ADB_BIN" in
    *.exe) if command -v wslpath >/dev/null; then wslpath -w "$1"; return; fi ;;
  esac
  printf '%s\n' "$1"
}

# --- device selection --------------------------------------------------------
command -v "$ADB_BIN" >/dev/null || die "adb not found: $ADB_BIN"

DEVICES="$("$ADB_BIN" devices | tr -d '\r' | awk -F'\t' '$2 == "device" { print $1 }')"
[ -n "$DEVICES" ] || die "no device/emulator connected (check 'adb devices'; in WSL try --adb with adb.exe)"
if [ -z "$SERIAL" ]; then
  [ "$(printf '%s\n' "$DEVICES" | wc -l)" -eq 1 ] \
    || die "several devices connected, pass --serial with one of: $(echo $DEVICES)"
  SERIAL="$DEVICES"
elif ! printf '%s\n' "$DEVICES" | grep -qxF -- "$SERIAL"; then
  die "device '$SERIAL' is not attached; available: $(echo $DEVICES)"
fi
ok "device: $SERIAL"

# --- root access -------------------------------------------------------------
# How to run a command as root differs: a root shell, `su -c`, or `su 0` (AOSP emulators).
ROOT_MODE=""
if [ "$(device whoami)" = "root" ]; then
  ROOT_MODE="shell"
elif device "su -c id" | grep -q "uid=0"; then
  ROOT_MODE="su-c"
elif device "su 0 id" | grep -q "uid=0"; then
  ROOT_MODE="su-0"
fi

as_root() {
  case "$ROOT_MODE" in
    su-c) device "su -c '$1'" ;;
    su-0) device "su 0 $1" ;;
    *)    device "$1" ;;
  esac
}

server_running() { [ -n "$(device 'pidof frida-server')" ]; }

stop_server() {
  server_running || return 0
  log "stopping the running frida-server"
  as_root "pkill frida-server" >/dev/null
  sleep 1
  ! server_running
}

if [ "$STOP_ONLY" -eq 1 ]; then
  server_running || { ok "frida-server is not running"; exit 0; }
  stop_server || die "could not stop frida-server (root is needed)"
  ok "frida-server stopped"
  exit 0
fi

# --- device architecture -----------------------------------------------------
DEVICE_ABI="$(device 'getprop ro.product.cpu.abi')"
case "$DEVICE_ABI" in
  arm64-v8a)           FRIDA_ARCH="arm64" ;;
  armeabi-v7a|armeabi) FRIDA_ARCH="arm" ;;
  x86_64)              FRIDA_ARCH="x86_64" ;;
  x86)                 FRIDA_ARCH="x86" ;;
  *) die "unrecognized device ABI: '$DEVICE_ABI'" ;;
esac
ok "device ABI: $DEVICE_ABI -> frida arch: $FRIDA_ARCH"

# Check local files before spending time on installs and downloads.
if [ -n "$SERVER_BIN" ]; then
  [ -f "$SERVER_BIN" ] || die "--server path not found: $SERVER_BIN"
  case "$SERVER_BIN" in *.xz) die "--server is still compressed, run: xz -d $SERVER_BIN" ;; esac
fi

# --- local frida client ------------------------------------------------------
# Order: on PATH, ~/.local/bin, the venv from an earlier run, then install.
find_client() {
  local dir
  if command -v frida >/dev/null && command -v frida-ps >/dev/null; then
    FRIDA_BIN="frida"; FRIDA_PS_BIN="frida-ps"; return 0
  fi
  for dir in "$HOME/.local/bin" "$FRIDA_VENV/bin"; do
    if [ -x "$dir/frida" ] && [ -x "$dir/frida-ps" ]; then
      FRIDA_BIN="$dir/frida"; FRIDA_PS_BIN="$dir/frida-ps"; return 0
    fi
  done
  return 1
}

if ! find_client; then
  log "local 'frida' client not found, installing frida-tools"
  if ! python3 -m pip install --user --quiet frida-tools >/dev/null 2>&1; then
    warn "pip cannot install into this Python, creating a venv: $FRIDA_VENV"
    python3 -m venv "$FRIDA_VENV" || die "could not create a venv (on Debian/Ubuntu: apt install python3-venv)"
    "$FRIDA_VENV/bin/pip" install --quiet frida-tools || die "pip install frida-tools failed"
  fi
  find_client || die "frida-tools was installed but 'frida' cannot be found"
fi
FRIDA_VERSION="$("$FRIDA_BIN" --version | tr -d '\r')"
[ -n "$FRIDA_VERSION" ] || die "could not read the version from $FRIDA_BIN"
ok "local frida client version: $FRIDA_VERSION ($FRIDA_BIN)"

# --- frida-server binary -----------------------------------------------------
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

if [ -n "$SERVER_BIN" ]; then
  ok "using supplied frida-server binary: $SERVER_BIN"
  warn "its version is not checked against client $FRIDA_VERSION"
else
  command -v curl >/dev/null || die "curl is needed to download frida-server"
  command -v xz >/dev/null || die "xz is needed to unpack frida-server"
  NAME="frida-server-${FRIDA_VERSION}-android-${FRIDA_ARCH}"
  URL="https://github.com/frida/frida/releases/download/${FRIDA_VERSION}/${NAME}.xz"
  log "downloading $URL"
  curl -fL --progress-bar -o "$WORKDIR/$NAME.xz" "$URL" \
    || die "download failed, check https://github.com/frida/frida/releases/tag/${FRIDA_VERSION}"
  xz -d "$WORKDIR/$NAME.xz" || die "could not unpack $NAME.xz"
  SERVER_BIN="$WORKDIR/$NAME"
fi

# --- push --------------------------------------------------------------------
# A running binary cannot be overwritten ("Text file busy"), so stop it first.
stop_server || warn "frida-server is still running, the push may fail"

log "pushing frida-server to $REMOTE_DIR/frida-server"
ADB push "$(host_path "$SERVER_BIN")" "$REMOTE_DIR/frida-server" || die "adb push failed"
ADB shell "chmod 755 $REMOTE_DIR/frida-server" </dev/null || die "chmod failed on the device"

FAILED_PUSHES=0
for file in ${PUSH_FILES[@]+"${PUSH_FILES[@]}"}; do
  if [ -f "$file" ]; then
    log "pushing $file to $REMOTE_DIR/"
    ADB push "$(host_path "$file")" "$REMOTE_DIR/" || FAILED_PUSHES=1
  else
    err "--push path not found: $file (skipping)"
    FAILED_PUSHES=1
  fi
done

# --- start and verify --------------------------------------------------------
[ -n "$ROOT_MODE" ] || die "no root access: frida-server was pushed to $REMOTE_DIR but not started"

log "starting frida-server"
as_root "$REMOTE_DIR/frida-server -D" >/dev/null   # -D: detach, so adb returns

log "verifying connection"
for _ in 1 2 3 4 5; do
  sleep 1
  if server_running && "$FRIDA_PS_BIN" -D "$SERIAL" >/dev/null 2>&1; then
    ok "frida-server is running and reachable"
    ok "try: $FRIDA_BIN -D $SERIAL -f <package> -l <script.js>   (list apps: $FRIDA_PS_BIN -D $SERIAL -ai)"
    [ "$FAILED_PUSHES" -eq 0 ] || die "some --push files were not copied"
    exit 0
  fi
done

server_running && die "frida-server is running, but '$FRIDA_PS_BIN -D $SERIAL' cannot reach it (version mismatch?)"
die "frida-server did not stay running (wrong architecture, or root was refused)"
