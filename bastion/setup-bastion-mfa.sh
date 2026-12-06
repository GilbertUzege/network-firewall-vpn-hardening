#!/usr/bin/env bash
# setup-bastion-mfa.sh - require SSH public key AND a TOTP code on the bastion (jump host).
#
# Why: WireGuard authenticates the device by its key but has no MFA of its own. Every VPN
# session that wants to reach a server must pass through this bastion, which demands
# key + 6-digit TOTP from an authenticator app. That's the remote-access MFA control.
#
# Usage (on bastion):
#   sudo ./setup-bastion-mfa.sh --system     # PAM + sshd configuration (run once)
#   ./setup-bastion-mfa.sh --enroll          # as YOUR user: create TOTP secret, show QR code
#   sudo ./setup-bastion-mfa.sh --verify     # print the effective auth config (screenshot)
#
# Order matters: run --system, then --enroll in a SECOND SSH session, and keep the first one
# open until you've confirmed a new login works with the code. Otherwise you can lock yourself out.
set -euo pipefail

# Where the bastion may forward ProxyJump connections (least privilege on the jump host too)
PERMIT_OPEN=${PERMIT_OPEN:-"10.10.30.10:22"}

system_setup() {
    [[ $EUID -eq 0 ]] || { echo "Run --system with sudo." >&2; exit 1; }
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get -y -qq install libpam-google-authenticator qrencode

    # --- PAM: for sshd, replace password auth with the TOTP module --------------------------
    local pam=/etc/pam.d/sshd
    cp -a "$pam" "$pam.bak.$(date +%s)"
    # Don't ask for the Unix password over SSH; the key is factor 1 and TOTP is factor 2.
    sed -ri 's|^@include common-auth|# @include common-auth   # disabled: key + TOTP only (setup-bastion-mfa.sh)|' "$pam"
    if ! grep -q pam_google_authenticator.so "$pam"; then
        # No "nullok" option: a user WITHOUT an enrolled secret is refused (fail-closed).
        # Brute force is limited by the module's own rate limit (-r 3 -R 30) and sshd MaxAuthTries.
        sed -i '1i auth required pam_google_authenticator.so' "$pam"
    fi

    # --- sshd: demand BOTH methods -------------------------------------------------------------
    # 00- sorts before the CIS file (01-), and sshd keeps the first value it reads.
    cat > /etc/ssh/sshd_config.d/00-bastion-mfa.conf <<EOF
# managed by setup-bastion-mfa.sh
UsePAM yes
KbdInteractiveAuthentication yes
AuthenticationMethods publickey,keyboard-interactive
# Jump host: allow ProxyJump forwarding, but only to these destinations
AllowTcpForwarding yes
PermitOpen $PERMIT_OPEN
EOF
    chmod 600 /etc/ssh/sshd_config.d/00-bastion-mfa.conf
    sshd -t
    systemctl try-reload-or-restart ssh.service || true
    echo "[+] sshd now requires: publickey + keyboard-interactive (TOTP)."
    echo "    Next, WITHOUT closing this session: run  ./setup-bastion-mfa.sh --enroll  as your user."
}

enroll() {
    [[ $EUID -ne 0 ]] || { echo "Run --enroll as your normal user, not root." >&2; exit 1; }
    # -t time-based  -d disallow token reuse  -f write file  -r 3 -R 30 rate limit 3 tries/30s
    # -w 3 accept 1 code before/after (clock skew)  -Q UTF8 print QR in the terminal
    google-authenticator -t -d -f -r 3 -R 30 -w 3 -Q UTF8 -l "$(whoami)@bastion" -i "fw-vpn-lab"
    chmod 400 "$HOME/.google_authenticator"
    echo
    echo "[+] Scan the QR code with an authenticator app (Aegis, Google or Microsoft Authenticator)."
    echo "    Store the emergency scratch codes OFFLINE; do NOT commit them or screenshot them."
    echo "    Test now from another terminal:  ssh $(whoami)@10.10.10.10   (expect: 'Verification code:')"
}

verify() {
    echo "=== effective sshd authentication settings ==="
    sshd -T 2>/dev/null | grep -Ei '^(authenticationmethods|kbdinteractiveauthentication|passwordauthentication|pubkeyauthentication|usepam|allowtcpforwarding|permitopen|permitrootlogin|maxauthtries) '
    echo
    echo "=== /etc/pam.d/sshd (auth lines) ==="
    grep -nE '^(auth|# @include common-auth)' /etc/pam.d/sshd
    echo
    echo "=== enrolled users ==="
    for h in /home/*; do [[ -f $h/.google_authenticator ]] && echo "  $(basename "$h"): TOTP enrolled"; done
    echo
    echo "=== recent bastion logins (journal) ==="
    journalctl -u ssh --since -1h --no-pager 2>/dev/null | grep -E 'Accepted|Failed|Invalid|verification' | tail -n 15 || true
}

case "${1:-}" in
    --system) system_setup ;;
    --enroll) enroll ;;
    --verify) verify ;;
    *) sed -n '2,16p' "$0"; exit 1 ;;
esac
