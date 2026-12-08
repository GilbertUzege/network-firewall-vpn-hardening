# CIS Benchmark mapping

Section numbers follow the **CIS Ubuntu Linux 24.04 LTS Benchmark** and the **CIS Microsoft Windows 11 Stand-alone Benchmark** chapter structure. Exact recommendation numbers shift between benchmark versions, so this table maps to chapters and setting names. Check them against the benchmark PDF version you downloaded (record it in the README).

## Linux (`linux/harden-ubuntu.sh`, Level 1 Server)

| CIS chapter | Control | Implementation | Verified by |
|---|---|---|---|
| 1.1 Filesystem | Disable cramfs, freevxfs, hfs, hfsplus, jffs2, udf, usb-storage | `/etc/modprobe.d/cis-filesystems.conf` (`install … /bin/false` + blacklist) | Lynis FILE-6430, `modprobe -n -v cramfs` |
| 1.1 Filesystem | `/tmp` separate, `nodev,nosuid,noexec` | `tmp.mount` tmpfs with options | `findmnt /tmp` |
| 1.1 Filesystem | `/dev/shm` `nodev,nosuid,noexec` | `/etc/fstab` + remount | `findmnt /dev/shm` |
| 1.2 Software updates | Automatic security updates | `unattended-upgrades`, `20auto-upgrades` | Lynis PKGS-7420 |
| 1.3 Mandatory access control | AppArmor enabled | Reported (on by default in Ubuntu) | `aa-status` |
| 1.5 Process hardening | ASLR, ptrace scope, no SUID core dumps | `/etc/sysctl.d/60-cis-kernel.conf`, limits, coredump.conf | Lynis KRNL-5820, KRNL-6000 |
| 1.7 Banners | `/etc/issue`, `/etc/issue.net`, MOTD without OS details | static banner, `update-motd.d` disabled | Lynis BANN-7126/7130 |
| 2.x Services | Remove avahi, cups, rpcbind, telnet, ftp, rsh, talk, ldap-utils, nis, snmpd | `apt purge` if present | `dpkg -l` |
| 2.3 Time sync | Single time daemon, internal source | chrony → pfSense; timesyncd disabled | `chronyc sources`, Lynis TIME-3104 |
| 3.x Network | Not a router; no redirects; no source routing; log martians; rp_filter; SYN cookies; no IPv6 RA | `/etc/sysctl.d/60-cis-network.conf` | Lynis KRNL-6000 |
| 3.x Network | Disable dccp, tipc, rds, sctp | `/etc/modprobe.d/cis-network.conf` | Lynis NETW-3200 |
| 4.x Host firewall | Default deny inbound, explicit allows | `ufw` per role (srv01: SSH only from bastion) | `ufw status`, Lynis FIRE-4512 |
| 5.1 SSH | Root login off, passwords off, MaxAuthTries 4, idle timeout, banner, no X11, strong ciphers/MACs/KEX, LogLevel VERBOSE, AllowUsers | `/etc/ssh/sshd_config.d/01-cis-hardening.conf` | `sshd -T`, Lynis SSH-7408 |
| 5.2 sudo | `use_pty`, sudo log file, 15-minute timeout | `/etc/sudoers.d/60-cis` | Lynis AUTH-9250, AUTH-9252 |
| 5.3 PAM | pwquality minlen 14 / minclass 4, faillock deny 5 unlock 900s, password history 24, no `nullok` | pam-auth-update profiles (`faillock`, `faillock_notify`, `pwhistory`) | tested with `pamtester`: 5 failures → locked |
| 5.4 Accounts | PASS_MAX 365 / MIN 1 / WARN 7, yescrypt, inactive 45d, umask 027, TMOUT 900, root password locked | `login.defs`, `useradd -D`, `/etc/profile.d/60-cis-timeout.sh` | Lynis AUTH-9286, AUTH-9328, SHLL-6230 |
| 6.1 Logging | Persistent, compressed journald; rsyslog; log file permissions | `journald.conf.d/60-cis.conf` | `journalctl --disk-usage` |
| 6.2 Auditing | auditd, `audit=1`, backlog 8192, ~40 rules (identity, sudo, time, network, logins, perms, failed access, mounts, deletions, modules, MAC, sshd), immutable `-e 2` | `/etc/audit/rules.d/60-cis.rules` | `auditctl -s` (enabled 2), Lynis ACCT-9630 |
| 6.3 Integrity | AIDE installed, initialised, daily check | `aide`, `dailyaidecheck.timer` | Lynis FINT-4350 |
| 7.1 File permissions | passwd/group 644, shadow/gshadow 640 root:shadow, cron 600/700, cron.allow/at.allow | `chmod` / `chown` | Lynis FILE-7524 |

**Documented exceptions**

| Control | Why not applied |
|---|---|
| Disable `squashfs` | Ubuntu's snapd needs it; removing it breaks snaps |
| Separate partitions for `/var`, `/var/log`, `/home` | Needs a reinstall with a custom layout; out of scope for a VM lab (Lynis will keep suggesting it) |
| GRUB bootloader password | Console access to a VirtualBox VM already implies host access; would block unattended reboots |
| `AllowTcpForwarding no` on the bastion | The jump host must forward for `ssh -J`. Compensated by `PermitOpen 10.10.30.10:22` |

## Windows (`windows/Harden-Windows.ps1`, Level 1 subset)

| CIS chapter | Controls |
|---|---|
| 1.1 Password policy | History 24, max age 365, min age 1, min length 14, complexity, no reversible encryption |
| 1.2 Account lockout | Threshold 5, duration 15 min, reset 15 min, Administrator lockout allowed |
| 2.3 Security options | Blank passwords console-only; force audit subcategories; hide last user; 900 s inactivity lock; logon banner; SMB client/server signing required; no plaintext SMB passwords; no anonymous SAM/share enumeration; Everyone ≠ Anonymous; restrict null sessions; no LM hash; NTLMv2 only (level 5); NTLM 128-bit + NTLMv2 session security; UAC (admin approval mode, secure desktop, deny elevation for standard users) |
| 9 Defender Firewall | All profiles on, inbound block, outbound allow, log dropped + allowed, 16 MB logs |
| 17 Advanced audit policy | Credential Validation, Security Group / User Account Management, PnP, Process Creation, Account Lockout, Logon/Logoff, Special Logon, File Share, Removable Storage, Policy Change, MPSSVC, Sensitive Privilege Use, Security State/System Extension, System Integrity |
| 18 Admin templates | No lock-screen camera/slideshow; SMBv1 server off and feature removed; SEHOP; NetBT P-node; WDigest off; LSA protection; LLMNR off; insecure guest logons off; command line in process events; Remote Assistance off; AutoPlay/AutoRun off; event log sizes; Defender PUA block; AlwaysInstallElevated off; PowerShell script block logging; PowerShell 2.0 removed; RDP (NLA, SSL, high encryption, no saved passwords, no drive redirection, always prompt, secure RPC); WinRM (no Basic/Digest/unencrypted, no RunAs storage) |
| Lab-specific | RDP firewall rules scoped to the MGMT subnet |

Independent verification: **HardeningKitty** with `finding_list_cis_microsoft_windows_11_enterprise_24h2_machine.csv` (before/after score in `windows/results/`).

## Network (pfSense)

These aren't CIS-numbered (no CIS benchmark covers pfSense), but they follow the same principles as the CIS Controls v8: **Control 4** (secure configuration: default creds removed, HTTPS-only admin, key-only SSH, console password), **Control 6** (access control management: MFA for remote and admin access), **Control 12** (network infrastructure management: segmentation, default-deny, admin interfaces only reachable from MGMT/VPN) and **Control 13** (network monitoring: logged block rules).
