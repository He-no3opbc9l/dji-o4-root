#!/bin/sh
# selinux_permissive.sh - flip SELinux to permissive on DJI O4 Lite (za530)
# via /dev/mem single-byte write.
#
# Builds selinux_permissive.c for aarch64, pushes it to /data/local/tmp, runs.
# Needs aarch64-linux-gnu-gcc and adb on host.
#
# Usage:
#   ./selinux_permissive.sh              -> flip to permissive
#   ./selinux_permissive.sh revert       -> restore enforcing
#   ./selinux_permissive.sh status       -> print current state
#   ./selinux_permissive.sh build        -> rebuild binary only
#
# The flip is not persistent: reboot restores enforcing. Re-run after each
# power cycle. Details and the pinned phys address are in the C source.
#
# Authorized use only. Target is the user's own hardware.

set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
SRC="$HERE/selinux_permissive.c"
BIN="$HERE/selinux_permissive"
REMOTE=/data/local/tmp/selinux_permissive

build() {
    if ! command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
        echo "aarch64-linux-gnu-gcc not found in PATH" >&2
        exit 1
    fi
    aarch64-linux-gnu-gcc -O2 -Wall -o "$BIN" "$SRC" -static-pie 2>/dev/null \
        || aarch64-linux-gnu-gcc -O2 -Wall -o "$BIN" "$SRC"
    echo "built: $BIN"
}

push() {
    [ -x "$BIN" ] || build
    adb push "$BIN" "$REMOTE" >/dev/null
    adb shell chmod 755 "$REMOTE"
}

op="${1:-flip}"
case "$op" in
    build)
        build
        ;;
    status|flip|permissive|off|revert|enforcing|on)
        push
        adb shell "$REMOTE" "$op"
        ;;
    *)
        echo "usage: $0 [status|flip|revert|build]" >&2
        exit 2
        ;;
esac
