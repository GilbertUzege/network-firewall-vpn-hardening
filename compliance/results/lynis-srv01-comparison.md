# Lynis compliance comparison: `srv01`

Lynis 3.1.7 on Ubuntu 24.04. Before: 2026-12-24 23:32:43, after: 2026-12-25 00:16:47.

| Metric | Before | After | Change |
|---|---|---|---|
| **Hardening index** | **61** | **81** | **+20** |
| Warnings | 2 | 1 | -1 |
| Suggestions | 35 | 25 | -10 |
| Tests executed | 262 | 270 | +8 |

## Warnings resolved (2)

| Test | Finding |
|---|---|
| [PKGS-7392](https://cisofy.com/lynis/controls/PKGS-7392/) | Found one or more vulnerable packages. |
| [FIRE-4512](https://cisofy.com/lynis/controls/FIRE-4512/) | iptables module(s) loaded, but no rules active |

## Warnings remaining (1)

| Test | Finding |
|---|---|
| [MAIL-8818](https://cisofy.com/lynis/controls/MAIL-8818/) | Found some information disclosure in SMTP banner (OS or software name) |

## New warnings (investigate) (1)

| Test | Finding |
|---|---|
| [MAIL-8818](https://cisofy.com/lynis/controls/MAIL-8818/) | Found some information disclosure in SMTP banner (OS or software name) |

## Suggestions resolved (16)

| Test | Finding |
|---|---|
| [KRNL-5820](https://cisofy.com/lynis/controls/KRNL-5820/) | If not required, consider explicit disabling of core dump in /etc/security/limits.conf file |
| [AUTH-9262](https://cisofy.com/lynis/controls/AUTH-9262/) | Install a PAM module for password strength testing like pam_cracklib or pam_passwdqc or libpam-passwdqc |
| [AUTH-9282](https://cisofy.com/lynis/controls/AUTH-9282/) | When possible set expire dates for all password protected accounts |
| [AUTH-9286](https://cisofy.com/lynis/controls/AUTH-9286/) | Configure minimum password age in /etc/login.defs |
| [AUTH-9286](https://cisofy.com/lynis/controls/AUTH-9286/) | Configure maximum password age in /etc/login.defs |
| [AUTH-9328](https://cisofy.com/lynis/controls/AUTH-9328/) | Default umask in /etc/login.defs could be more strict like 027 |
| [FILE-6310](https://cisofy.com/lynis/controls/FILE-6310/) | To decrease the impact of a full /tmp file system, place /tmp on a separate partition |
| [USB-1000](https://cisofy.com/lynis/controls/USB-1000/) | Disable drivers like USB storage when not used, to prevent unauthorized storage or data theft |
| [PKGS-7370](https://cisofy.com/lynis/controls/PKGS-7370/) | Install debsums utility for the verification of packages with known good database. |
| [PKGS-7392](https://cisofy.com/lynis/controls/PKGS-7392/) | Update your system with apt-get update, apt-get upgrade, apt-get dist-upgrade and/or unattended-upgrades |
| [NETW-3200](https://cisofy.com/lynis/controls/NETW-3200/) | Determine if protocol 'dccp' is really needed on this system |
| [NETW-3200](https://cisofy.com/lynis/controls/NETW-3200/) | Determine if protocol 'sctp' is really needed on this system |
| [NETW-3200](https://cisofy.com/lynis/controls/NETW-3200/) | Determine if protocol 'rds' is really needed on this system |
| [NETW-3200](https://cisofy.com/lynis/controls/NETW-3200/) | Determine if protocol 'tipc' is really needed on this system |
| [ACCT-9628](https://cisofy.com/lynis/controls/ACCT-9628/) | Enable auditd to collect audit information |
| [FINT-4350](https://cisofy.com/lynis/controls/FINT-4350/) | Install a file integrity tool to monitor changes to critical and sensitive files |

## Suggestions remaining (accepted risk or future work) (25)

| Test | Finding |
|---|---|
| [BOOT-5122](https://cisofy.com/lynis/controls/BOOT-5122/) | Set a password on GRUB boot loader to prevent altering boot configuration (e.g. boot in single user mode without password) |
| [BOOT-5264](https://cisofy.com/lynis/controls/BOOT-5264/) | Consider hardening system services (Run '/usr/bin/systemd-analyze security SERVICE' for each service) |
| [AUTH-9230](https://cisofy.com/lynis/controls/AUTH-9230/) | Configure password hashing rounds in /etc/login.defs |
| [FILE-6310](https://cisofy.com/lynis/controls/FILE-6310/) | To decrease the impact of a full /home file system, place /home on a separate partition |
| [FILE-6310](https://cisofy.com/lynis/controls/FILE-6310/) | To decrease the impact of a full /var file system, place /var on a separate partition |
| [NAME-4028](https://cisofy.com/lynis/controls/NAME-4028/) | Check DNS configuration for the dns domain name |
| [NAME-4404](https://cisofy.com/lynis/controls/NAME-4404/) | Add the IP name and FQDN to /etc/hosts for proper name resolving |
| [PKGS-7346](https://cisofy.com/lynis/controls/PKGS-7346/) | Purge old/removed packages (1 found) with aptitude purge or dpkg --purge command. This will cleanup old configuration files, cron jobs and startup scripts. |
| [PKGS-7370](https://cisofy.com/lynis/controls/PKGS-7370/) | Check debsums configuration and enable checking regularly via a cron job (CRON_CHECK in default file). |
| [PKGS-7394](https://cisofy.com/lynis/controls/PKGS-7394/) | Install package apt-show-versions for patch management purposes |
| [MAIL-8817](https://cisofy.com/lynis/controls/MAIL-8817/) | Found a configuration error in Postfix (/etc/postfix/main.cf) |
| [MAIL-8818](https://cisofy.com/lynis/controls/MAIL-8818/) | You are advised to hide the mail_name (option: smtpd_banner) from your postfix configuration. Use postconf -e or change your main.cf file (/etc/postfix/main.cf) |
| [FIRE-4513](https://cisofy.com/lynis/controls/FIRE-4513/) | Check iptables rules to see which rules are currently not used |
| [HTTP-6710](https://cisofy.com/lynis/controls/HTTP-6710/) | Disable weak protocol in nginx configuration |
| [SSH-7408](https://cisofy.com/lynis/controls/SSH-7408/) | Consider hardening SSH configuration (TCPKeepAlive (set YES to NO)) |
| [LOGG-2154](https://cisofy.com/lynis/controls/LOGG-2154/) | Enable logging to an external logging host for archiving purposes and additional protection |
| [BANN-7126](https://cisofy.com/lynis/controls/BANN-7126/) | Add a legal banner to /etc/issue, to warn unauthorized users |
| [BANN-7130](https://cisofy.com/lynis/controls/BANN-7130/) | Add legal banner to /etc/issue.net, to warn unauthorized users |
| [ACCT-9622](https://cisofy.com/lynis/controls/ACCT-9622/) | Enable process accounting |
| [ACCT-9626](https://cisofy.com/lynis/controls/ACCT-9626/) | Enable sysstat to collect accounting (disabled) |
| [FINT-4402](https://cisofy.com/lynis/controls/FINT-4402/) | Use SHA256 or SHA512 to create checksums in AIDE |
| [TOOL-5002](https://cisofy.com/lynis/controls/TOOL-5002/) | Determine if automation tools are present for system management |
| [FILE-7524](https://cisofy.com/lynis/controls/FILE-7524/) | Consider restricting file permissions (See screen output or log file) |
| [KRNL-6000](https://cisofy.com/lynis/controls/KRNL-6000/) | One or more sysctl values differ from the scan profile and could be tweaked |
| [HRDN-7230](https://cisofy.com/lynis/controls/HRDN-7230/) | Harden the system by installing at least one malware scanner, to perform periodic file system scans |
