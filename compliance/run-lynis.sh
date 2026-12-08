#!/usr/bin/env bash
# run-lynis.sh - install the current Lynis and save a labelled audit for before/after comparison.
#
# Usage (on srv01 / bastion):
#   sudo ./run-lynis.sh before        # baseline, BEFORE harden-ubuntu.sh
#   sudo ./run-lynis.sh after         # after hardening + reboot
#   python3 lynis_compare.py results/lynis-before-$(hostname).dat results/lynis-after-$(hostname).dat
#
# Ubuntu's own lynis package lags behind (Lynis then warns about being outdated), so this uses
# CISOfy's signed apt repository.
set -euo pipefail
LABEL=${1:-}
[[ $LABEL =~ ^[a-z0-9-]+$ ]] || { sed -n '2,10p' "$0"; exit 1; }
[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }
DIR=$(cd "$(dirname "$0")" && pwd)/results
mkdir -p "$DIR"
HOST=$(hostname -s)

if ! command -v lynis >/dev/null || [[ $(lynis show version 2>/dev/null) != 3.1.* ]]; then
    echo "[+] Installing Lynis from packages.cisofy.com"
    apt-get -y -qq install ca-certificates curl gnupg >/dev/null
    install -d -m 0755 /etc/apt/keyrings
    curl -fsSL https://packages.cisofy.com/keys/cisofy-software-public.key -o /etc/apt/keyrings/cisofy.asc
    echo "deb [signed-by=/etc/apt/keyrings/cisofy.asc] https://packages.cisofy.com/community/lynis/deb/ stable main" \
        > /etc/apt/sources.list.d/cisofy-lynis.list
    apt-get update -qq
    apt-get -y -qq install lynis
fi
echo "[+] Lynis $(lynis show version)"

REPORT=$DIR/lynis-$LABEL-$HOST.dat
LOG=$DIR/lynis-$LABEL-$HOST.log
SCREEN=$DIR/lynis-$LABEL-$HOST.txt
lynis audit system --no-colors --quick --report-file "$REPORT" --logfile "$LOG" | tee "$SCREEN"

# The log can contain local details you may not want public. Keep it locally; the .dat and
# .txt are what go into the repo.
chmod 644 "$REPORT" "$SCREEN"; chmod 600 "$LOG"
chown "${SUDO_USER:-root}": "$REPORT" "$SCREEN" "$LOG" 2>/dev/null || true
echo
echo "Hardening index: $(grep '^hardening_index=' "$REPORT" | cut -d= -f2)"
echo "Warnings:        $(grep -c '^warning\[\]=' "$REPORT" || true)"
echo "Suggestions:     $(grep -c '^suggestion\[\]=' "$REPORT" || true)"
echo "Saved:           $REPORT"
