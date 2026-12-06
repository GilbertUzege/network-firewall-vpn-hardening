#!/usr/bin/env bash
# harden-ubuntu.sh - apply a CIS Ubuntu Linux 24.04 LTS Benchmark (Level 1 - Server) baseline.
#
# Each section is tagged with the CIS benchmark chapter it implements. The script is idempotent
# (safe to re-run) and backs up every file it changes to /root/cis-backup-<timestamp>/.
#
# Usage:
#   sudo ./harden-ubuntu.sh --role server            # srv01
#   sudo ./harden-ubuntu.sh --role bastion           # bastion (keeps SSH forwarding for ProxyJump)
#   sudo ./harden-ubuntu.sh --role server --only ssh,sysctl
#   sudo ./harden-ubuntu.sh --list                   # list sections
#
# BEFORE RUNNING: take a VirtualBox snapshot, and make sure your SSH public key is in
# ~/.ssh/authorized_keys for your admin user. The ssh section disables password logins.
set -euo pipefail

ROLE=""
ONLY=""
ADMIN_USER="${SUDO_USER:-}"
TS=$(date +%Y%m%d-%H%M%S)
BACKUP=/root/cis-backup-$TS
SECTIONS=(updates filesystem kernel banners services network firewall ssh sudo pam accounts logging audit aide permissions)

# Network addresses from docs/architecture.md (override via environment if yours differ)
MGMT_NET=${MGMT_NET:-10.10.10.0/24}
USERS_NET=${USERS_NET:-10.10.20.0/24}
VPN_NET=${VPN_NET:-10.10.99.0/24}
BASTION_IP=${BASTION_IP:-10.10.10.10}

log()  { printf '\n\033[1;34m[CIS %s]\033[0m %s\n' "$1" "$2"; }
info() { printf '    %s\n' "$*"; }
backup() { for f in "$@"; do [[ -e $f ]] && { mkdir -p "$BACKUP$(dirname "$f")"; cp -a "$f" "$BACKUP$f"; }; done; return 0; }

# Set "key<sep>value" in a config file: replace active (uncommented) lines for key, else append.
# Commented-out defaults are left alone so the file stays readable.
set_kv() {
    local file=$1 key=$2 value=$3 sep=${4- }
    backup "$file"
    if grep -Eq "^[[:space:]]*${key}([[:space:]]|=|$)" "$file" 2>/dev/null; then
        sed -ri "s@^[[:space:]]*${key}([[:space:]]|=|$).*@${key}${sep}${value}@" "$file"
    else
        echo "${key}${sep}${value}" >> "$file"
    fi
}

usage() { sed -n '2,15p' "$0"; exit 1; }

while [[ $# -gt 0 ]]; do
    case $1 in
        --role) ROLE=$2; shift 2 ;;
        --only) ONLY=$2; shift 2 ;;
        --list) printf '%s\n' "${SECTIONS[@]}"; exit 0 ;;
        *) usage ;;
    esac
done
[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }
[[ $ROLE == server || $ROLE == bastion ]] || usage
[[ -n $ADMIN_USER && $ADMIN_USER != root ]] || { echo "Run via sudo from your admin user (not as root directly)." >&2; exit 1; }
grep -q 'VERSION_ID="24.04"' /etc/os-release || echo "WARNING: written for Ubuntu 24.04; continuing anyway."

want() { [[ -z $ONLY ]] || [[ ",$ONLY," == *",$1,"* ]]; }
export DEBIAN_FRONTEND=noninteractive

# ----------------------------------------------------------------------------------------------
sec_updates() {
    log "1.2" "Package updates and automatic security updates"
    apt-get update -qq
    apt-get -y -qq upgrade
    apt-get -y -qq install unattended-upgrades apt-listchanges needrestart debsums
    cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
    info "unattended-upgrades enabled (security pocket)"
}

sec_filesystem() {
    log "1.1" "Filesystem: disable unused kernel modules, harden /tmp and /dev/shm"
    # squashfs is deliberately NOT disabled: Ubuntu's snapd needs it (documented exception).
    local mods=(cramfs freevxfs hfs hfsplus jffs2 udf usb-storage)
    backup /etc/modprobe.d/cis-filesystems.conf
    : > /etc/modprobe.d/cis-filesystems.conf
    for m in "${mods[@]}"; do
        printf 'install %s /bin/false\nblacklist %s\n' "$m" "$m" >> /etc/modprobe.d/cis-filesystems.conf
        modprobe -r "$m" 2>/dev/null || true
    done
    info "blocked modules: ${mods[*]}"

    # /tmp as a separate tmpfs with nodev,nosuid,noexec
    if [[ ! -f /etc/systemd/system/tmp.mount ]]; then
        cp /usr/share/systemd/tmp.mount /etc/systemd/system/tmp.mount
    fi
    backup /etc/systemd/system/tmp.mount
    sed -ri 's|^Options=.*|Options=mode=1777,strictatime,nosuid,nodev,noexec,size=50%%,nr_inodes=1m|' /etc/systemd/system/tmp.mount
    systemctl daemon-reload
    systemctl enable tmp.mount >/dev/null 2>&1 || true
    info "/tmp -> tmpfs (nodev,nosuid,noexec); active after reboot"

    backup /etc/fstab
    if ! grep -qE '^\S+\s+/dev/shm\s' /etc/fstab; then
        echo 'tmpfs /dev/shm tmpfs defaults,rw,nosuid,nodev,noexec,relatime 0 0' >> /etc/fstab
    fi
    mount -o remount,nosuid,nodev,noexec /dev/shm 2>/dev/null || true
    info "/dev/shm -> nodev,nosuid,noexec"
}

sec_kernel() {
    log "1.5" "Process hardening: ASLR, ptrace scope, core dumps"
    backup /etc/sysctl.d/60-cis-kernel.conf /etc/security/limits.d/60-cis-core.conf
    cat > /etc/sysctl.d/60-cis-kernel.conf <<'EOF'
kernel.randomize_va_space = 2
kernel.yama.ptrace_scope = 1
fs.suid_dumpable = 0
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
EOF
    echo '* hard core 0' > /etc/security/limits.d/60-cis-core.conf
    mkdir -p /etc/systemd/coredump.conf.d
    printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' > /etc/systemd/coredump.conf.d/60-cis.conf
    sysctl -q --system
    info "AppArmor status: $(aa-status --enabled 2>/dev/null && echo enabled || echo 'NOT enabled')"
}

sec_banners() {
    log "1.7" "Warning banners"
    local text='Authorized use only. All activity on this system is logged and monitored.'
    backup /etc/issue /etc/issue.net /etc/motd
    echo "$text" > /etc/issue
    echo "$text" > /etc/issue.net
    : > /etc/motd
    chmod 644 /etc/issue /etc/issue.net /etc/motd
    # Remove dynamic MOTD scripts that leak OS/version details
    chmod -x /etc/update-motd.d/* 2>/dev/null || true
}

sec_services() {
    log "2.x" "Remove unneeded services and clients, enable time sync"
    local remove=(avahi-daemon cups rpcbind telnet ftp tnftp rsh-client talk ldap-utils nis xinetd snmpd)
    for p in "${remove[@]}"; do
        if dpkg -s "$p" >/dev/null 2>&1; then apt-get -y -qq purge "$p"; info "purged $p"; fi
    done
    apt-get -y -qq install chrony
    backup /etc/chrony/chrony.conf
    # Use pfSense as the time source for this zone
    local gw
    gw=$(ip route | awk '/^default/ {print $3; exit}')
    if [[ -n $gw ]] && ! grep -q "^server $gw" /etc/chrony/chrony.conf; then
        sed -ri 's|^(pool .*)|# \1|' /etc/chrony/chrony.conf
        echo "server $gw iburst" >> /etc/chrony/chrony.conf
    fi
    systemctl enable --now chrony >/dev/null
    systemctl disable --now systemd-timesyncd 2>/dev/null || true
    info "chrony -> $gw"
}

sec_network() {
    log "3.x" "Network parameters (host is not a router) and unused protocols"
    backup /etc/sysctl.d/60-cis-network.conf /etc/modprobe.d/cis-network.conf
    cat > /etc/sysctl.d/60-cis-network.conf <<'EOF'
net.ipv4.ip_forward = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.tcp_syncookies = 1
net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
EOF
    sysctl -q --system
    : > /etc/modprobe.d/cis-network.conf
    for m in dccp tipc rds sctp; do
        printf 'install %s /bin/false\nblacklist %s\n' "$m" "$m" >> /etc/modprobe.d/cis-network.conf
    done
    info "redirects/source-routing off, martians logged, SYN cookies on; dccp/tipc/rds/sctp blocked"
}

sec_firewall() {
    log "4.x" "Host firewall (ufw): default deny inbound, explicit allows per role"
    apt-get -y -qq install ufw
    ufw --force reset >/dev/null
    ufw default deny incoming >/dev/null
    ufw default allow outgoing >/dev/null
    ufw default deny routed >/dev/null
    ufw logging low >/dev/null
    if [[ $ROLE == server ]]; then
        ufw allow from "$BASTION_IP" to any port 22 proto tcp comment 'SSH from bastion only' >/dev/null
        for net in "$USERS_NET" "$MGMT_NET" "$VPN_NET"; do
            ufw allow from "$net" to any port 80,443 proto tcp comment 'web app' >/dev/null
        done
    else
        for net in "$VPN_NET" "$MGMT_NET"; do
            ufw allow from "$net" to any port 22 proto tcp comment 'SSH (key + TOTP)' >/dev/null
        done
    fi
    ufw --force enable >/dev/null
    ufw status numbered | sed 's/^/    /'
}

sec_ssh() {
    log "5.1" "SSH server hardening"
    local home keys
    home=$(getent passwd "$ADMIN_USER" | cut -d: -f6)
    keys="$home/.ssh/authorized_keys"
    if [[ ! -s $keys ]]; then
        echo "    REFUSING: $keys is empty. Add your public key first (ssh-copy-id), or you will be locked out." >&2
        return 1
    fi
    local fwd=no
    [[ $ROLE == bastion ]] && fwd=yes   # ProxyJump needs TCP forwarding on the jump host
    backup /etc/ssh/sshd_config.d/01-cis-hardening.conf
    # sshd uses the FIRST value it reads, and Include sshd_config.d/* sits at the top of
    # sshd_config. Prefix 01- makes this file win over 50-cloud-init.conf (PasswordAuthentication yes).
    cat > /etc/ssh/sshd_config.d/01-cis-hardening.conf <<EOF
# CIS 5.1 - managed by harden-ubuntu.sh
LogLevel VERBOSE
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
PubkeyAuthentication yes
HostbasedAuthentication no
IgnoreRhosts yes
PermitUserEnvironment no
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding $fwd
GatewayPorts no
PermitTunnel no
MaxAuthTries 4
MaxSessions 10
MaxStartups 10:30:60
LoginGraceTime 60
ClientAliveInterval 300
ClientAliveCountMax 3
Banner /etc/issue.net
AllowUsers $ADMIN_USER
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256
KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256
EOF
    chmod 600 /etc/ssh/sshd_config.d/01-cis-hardening.conf
    chmod 600 /etc/ssh/sshd_config
    find /etc/ssh -name 'ssh_host_*_key' -exec chmod 600 {} \;
    find /etc/ssh -name 'ssh_host_*_key.pub' -exec chmod 644 {} \;
    sshd -t
    # Ubuntu 24.04 socket-activates sshd: reload if running, otherwise the next start reads it
    systemctl try-reload-or-restart ssh.service || true
    info "effective: $(sshd -T 2>/dev/null | grep -E '^(passwordauthentication|permitrootlogin|allowtcpforwarding|maxauthtries) ' | tr '\n' ' ')"
}

sec_sudo() {
    log "5.2" "sudo: use_pty, logging, short credential cache"
    backup /etc/sudoers.d/60-cis
    cat > /etc/sudoers.d/60-cis <<'EOF'
Defaults use_pty
Defaults logfile="/var/log/sudo.log"
Defaults timestamp_timeout=15
EOF
    chmod 440 /etc/sudoers.d/60-cis
    visudo -cq
    info "sudo log -> /var/log/sudo.log"
}

sec_pam() {
    log "5.3" "PAM: password quality, lockout after failed logins, password history"
    apt-get -y -qq install libpam-pwquality
    backup /etc/security/pwquality.conf /etc/security/faillock.conf
    set_kv /etc/security/pwquality.conf minlen 14 " = "
    set_kv /etc/security/pwquality.conf minclass 4 " = "
    set_kv /etc/security/pwquality.conf maxrepeat 3 " = "
    set_kv /etc/security/pwquality.conf dictcheck 1 " = "
    set_kv /etc/security/pwquality.conf enforce_for_root "" ""
    set_kv /etc/security/faillock.conf deny 5 " = "
    set_kv /etc/security/faillock.conf unlock_time 900 " = "
    set_kv /etc/security/faillock.conf fail_interval 900 " = "

    # Ubuntu 24.04 ships pam_faillock but no pam-auth-update profile for it; CIS has you add one.
    cat > /usr/share/pam-configs/faillock <<'EOF'
Name: Enable pam_faillock to deny access
Default: yes
Priority: 0
Auth-Type: Primary
Auth:
	[default=die]	pam_faillock.so authfail
EOF
    cat > /usr/share/pam-configs/faillock_notify <<'EOF'
Name: Notify of failed login attempts and reset count upon success
Default: yes
Priority: 1024
Auth-Type: Primary
Auth:
	requisite	pam_faillock.so preauth
Account-Type: Primary
Account:
	required	pam_faillock.so
EOF
    cat > /usr/share/pam-configs/pwhistory <<'EOF'
Name: pwhistory password history checking
Default: yes
Priority: 1023
Password-Type: Primary
Password:
	requisite	pam_pwhistory.so remember=24 enforce_for_root try_first_pass use_authtok
EOF
    # CIS 5.3.3.4: pam_unix must not accept empty passwords ("nullok")
    backup /usr/share/pam-configs/unix
    sed -ri 's/\s+nullok\b//' /usr/share/pam-configs/unix
    backup /etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-password
    pam-auth-update --enable faillock faillock_notify pwhistory pwquality --force >/dev/null
    info "pwquality minlen=14 minclass=4; faillock deny=5 unlock=15min; history=24"
}

sec_accounts() {
    log "5.4" "Account policy: password ageing, umask, shell timeout, locked system accounts"
    backup /etc/login.defs
    set_kv /etc/login.defs PASS_MAX_DAYS 365 " "
    set_kv /etc/login.defs PASS_MIN_DAYS 1 " "
    set_kv /etc/login.defs PASS_WARN_AGE 7 " "
    set_kv /etc/login.defs UMASK 027 " "
    set_kv /etc/login.defs ENCRYPT_METHOD YESCRYPT " "
    chage --mindays 1 --maxdays 365 --warndays 7 "$ADMIN_USER"
    useradd -D -f 45
    cat > /etc/profile.d/60-cis-timeout.sh <<'EOF'
# CIS 5.4.3 - idle shell timeout and restrictive umask
readonly TMOUT=900 2>/dev/null
export TMOUT
umask 027
EOF
    # root may only log in on the console; lock the password of root (use sudo)
    passwd -l root >/dev/null
    info "max age 365d, min 1d, warn 7d; TMOUT=900; umask 027; root password locked"
}

sec_logging() {
    log "6.1" "Logging: persistent, compressed journald; rsyslog"
    mkdir -p /etc/systemd/journald.conf.d
    printf '[Journal]\nStorage=persistent\nCompress=yes\nSystemMaxUse=500M\n' > /etc/systemd/journald.conf.d/60-cis.conf
    systemctl restart systemd-journald
    apt-get -y -qq install rsyslog
    systemctl enable --now rsyslog >/dev/null
    # Log files: no group write, no world access (wtmp/btmp/lastlog keep their utmp group rights)
    find /var/log -type f \( -name '*.log' -o -name syslog -o -name messages \) \
        -exec chmod g-wx,o-rwx {} + 2>/dev/null || true
}

sec_audit() {
    log "6.2" "auditd with CIS rule set"
    apt-get -y -qq install auditd audispd-plugins
    backup /etc/audit/auditd.conf
    set_kv /etc/audit/auditd.conf max_log_file 50 " = "
    set_kv /etc/audit/auditd.conf max_log_file_action keep_logs " = "
    set_kv /etc/audit/auditd.conf space_left_action email " = "
    set_kv /etc/audit/auditd.conf admin_space_left_action single " = "
    cat > /etc/audit/rules.d/60-cis.rules <<'EOF'
## CIS 6.2.3 - managed by harden-ubuntu.sh
-b 8192
-f 1
# changes to sudoers / privilege escalation
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d -p wa -k scope
-a always,exit -F arch=b64 -C euid!=uid -F auid!=unset -S execve -k user_emulation
-w /var/log/sudo.log -p wa -k sudo_log_file
# time changes
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change
-w /etc/localtime -p wa -k time-change
# network environment
-a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale
-w /etc/issue -p wa -k system-locale
-w /etc/issue.net -p wa -k system-locale
-w /etc/hosts -p wa -k system-locale
-w /etc/netplan -p wa -k system-locale
# identity
-w /etc/group -p wa -k identity
-w /etc/passwd -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity
# logins and sessions
-w /var/log/lastlog -p wa -k logins
-w /var/run/faillock -p wa -k logins
-w /var/run/utmp -p wa -k session
-w /var/log/wtmp -p wa -k session
-w /var/log/btmp -p wa -k session
# permission changes
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -k perm_mod
# failed file access
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -k access
# mounts, deletions, kernel modules
-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -k mounts
-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -k delete
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k kernel_modules
-w /etc/apparmor/ -p wa -k MAC-policy
-w /etc/apparmor.d/ -p wa -k MAC-policy
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/ssh/sshd_config.d -p wa -k sshd
# make the configuration immutable until reboot (must be last)
-e 2
EOF
    # audit processes that start before auditd
    backup /etc/default/grub
    if ! grep -q 'audit=1' /etc/default/grub; then
        sed -ri 's|^(GRUB_CMDLINE_LINUX=")(.*)"|\1\2 audit=1 audit_backlog_limit=8192"|' /etc/default/grub
        update-grub >/dev/null 2>&1 || true
    fi
    systemctl enable auditd >/dev/null
    augenrules --load >/dev/null 2>&1 || info "rules staged; they load on reboot (immutable mode already active)"
    info "$(grep -c '^-[aw]' /etc/audit/rules.d/60-cis.rules) audit rules installed"
}

sec_aide() {
    log "6.3" "File integrity monitoring (AIDE)"
    apt-get -y -qq install aide aide-common
    if [[ ! -f /var/lib/aide/aide.db ]]; then
        info "initialising AIDE database (takes a few minutes)..."
        aideinit -y -f >/dev/null 2>&1 || true
        [[ -f /var/lib/aide/aide.db.new ]] && cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db
    fi
    systemctl enable --now dailyaidecheck.timer >/dev/null 2>&1 || true
    info "AIDE db: $(ls -la /var/lib/aide/aide.db 2>/dev/null | awk '{print $5" bytes"}')"
}

sec_permissions() {
    log "7.1 / 2.4" "Permissions on sensitive files and cron"
    chmod 644 /etc/passwd /etc/group
    chown root:shadow /etc/shadow /etc/gshadow
    chmod 640 /etc/shadow /etc/gshadow
    chmod 600 /etc/passwd- /etc/group- /etc/shadow- /etc/gshadow- 2>/dev/null || true
    [[ -f /etc/crontab ]] && chmod 600 /etc/crontab
    for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d; do
        [[ -d $d ]] && chmod 700 "$d"
    done
    rm -f /etc/cron.deny /etc/at.deny
    echo root > /etc/cron.allow; echo root > /etc/at.allow
    chmod 640 /etc/cron.allow /etc/at.allow
    # Report (not auto-fix) world-writable files and unowned files
    local ww
    ww=$(df --local -P | awk 'NR>1 {print $6}' | xargs -I{} find {} -xdev -type f -perm -0002 2>/dev/null | wc -l)
    info "world-writable files remaining: $ww"
}

# ----------------------------------------------------------------------------------------------
echo "CIS hardening | role=$ROLE | admin user=$ADMIN_USER | backup dir=$BACKUP"
for s in "${SECTIONS[@]}"; do
    if want "$s"; then "sec_$s"; fi
done
echo
echo "Done. Backups: $BACKUP"
echo "Reboot now (sudo reboot) so /tmp, audit=1 and the immutable audit rules take effect,"
echo "then re-run Lynis:  sudo ../compliance/run-lynis.sh after"
