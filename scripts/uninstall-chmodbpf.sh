#!/bin/sh
set -eu
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
launchctl bootout system /Library/LaunchDaemons/ai.netmon.chmodbpf.plist 2>/dev/null || true
rm -f /Library/LaunchDaemons/ai.netmon.chmodbpf.plist
rm -rf "/Library/Application Support/netmon"
dseditgroup -q -o delete access_bpf 2>/dev/null || true
chmod 600 /dev/bpf* 2>/dev/null || true; chown root:wheel /dev/bpf* 2>/dev/null || true
echo "ChmodBPF removed."
