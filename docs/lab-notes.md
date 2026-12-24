| 12 | Bastion TOTP: every code rejected ("Permission denied (keyboard-interactive)") though key auth passed | Phone codes were generated from a different secret than \~/.google\_authenticator (earlier or duplicate enrollment); the sshd log only showed a generic PAM failure | Deleted old app entries and the secret file, re-enrolled once and confirmed the first code during enrollment |

\## Rebuild (December 2026)



In December 2026 my host PC had to be reset, and the original lab VMs were lost.

I rebuilt the whole lab from scratch using this repository's documentation and scripts

(VirtualBox setup, switch script, firewall rules, WireGuard onboarding, MFA scripts).



\- All screenshots in `screenshots/` are from the rebuild.

\- Troubleshooting entries #1–#16 above are from the first build.

\- Some values differ from the first build (for example the Windows VM's DHCP address

&#x20; and VM names). The design, IP plan and security controls are the same.



\### Troubleshooting during the rebuild



| # | Problem | Cause | Fix |

|---|---------|-------|-----|

| 17 | Firewall log full of blocked UDP 123 from srv01, bastion and sw01 | They tried to reach Ubuntu's internet time servers; only NTP to pfSense is allowed | Set `NTP=` in `/etc/systemd/timesyncd.conf` to the pfSense interface address |

| 18 | Blocked UDP 443 from the Windows VM | Browser tried QUIC (HTTP/3); the rule allows TCP web ports only | Accepted by design; the browser falls back to TCP 443 |

| 19 | `wg-quick up` failed on Kali with `resolvconf: signature mismatch` | NetworkManager owns `/etc/resolv.conf` | Removed the `DNS =` line; lab hosts are reached by IP |

| 20 | "Permission denied" when writing `\~/.ssh/config` | A typo (`\~/ .ssh/config` with a space) made `chmod 600` hit the home folder | `chmod 750 \~` (Ubuntu) / `chmod 700 \~` (Kali); check paths for spaces |

| 21 | FreeRADIUS rejected correct PIN + code | QR code would not scan \[add your actual cause] | Entered the OTP secret manually \[add what fixed it] |

| 22 | RADIUS login succeeded but no group was shown | Local group `radius-admins` (Scope: Remote) was missing | Created the group with "WebCfg - All pages"; pfSense maps the RADIUS `Class` attribute to it |

