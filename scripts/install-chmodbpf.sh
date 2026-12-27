#!/bin/sh
# OPTIONAL. Lets members of the "access_bpf" group read /dev/bpf* so that netmon can capture packets
# WITHOUT running anything as root afterwards (same approach Wireshark's ChmodBPF uses).
# This script changes system files and needs sudo. Read it before you run it:  sudo sh scripts/install-chmodbpf.sh
# Undo with:                                                                   sudo sh scripts/uninstall-chmodbpf.sh
set -eu
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
USER_NAME="${SUDO_USER:?run through sudo}"
PLIST=/Library/LaunchDaemons/ai.netmon.chmodbpf.plist
HELPER=/Library/Application\ Support/netmon/ChmodBPF

dscl . -read /Groups/access_bpf >/dev/null 2>&1 || dseditgroup -q -o create access_bpf
dseditgroup -q -o edit -a "$USER_NAME" -t user access_bpf

mkdir -p "/Library/Application Support/netmon"
cat > "/Library/Application Support/netmon/ChmodBPF" <<'SH'
#!/bin/sh
chgrp access_bpf /dev/bpf*
chmod g+rw /dev/bpf*
SH
chmod 755 "/Library/Application Support/netmon/ChmodBPF"

cat > "$PLIST" <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>ai.netmon.chmodbpf</string>
<key>ProgramArguments</key><array><string>/Library/Application Support/netmon/ChmodBPF</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>
XML
chown root:wheel "$PLIST"; chmod 644 "$PLIST"
launchctl bootstrap system "$PLIST" 2>/dev/null || true
"/Library/Application Support/netmon/ChmodBPF"
echo "Done. $USER_NAME is now in access_bpf. Log out and back in (or run: newgrp access_bpf) for the group to apply."
