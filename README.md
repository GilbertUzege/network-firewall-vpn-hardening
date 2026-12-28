# Network Firewall \& VPN Hardening

**Designed a segmented network with pfSense, VLANs and WireGuard VPN, following CIS benchmark hardening, then proved every control with automated tests.**

!\[pfSense](https://img.shields.io/badge/pfSense-CE%202.9-212121) !\[WireGuard](https://img.shields.io/badge/WireGuard-VPN-88171A) !\[VLANs](https://img.shields.io/badge/802.1Q-VLANs-0A66C2) !\[CIS](https://img.shields.io/badge/CIS-Benchmarks-2E7D32) !\[Lynis](https://img.shields.io/badge/Lynis-3.1.7-555)

!\[Firewall rules](screenshots/06-pfsense-rules-users.png)

## 

## What I did

* **Segmented the network** into management, user, server and guest VLANs (802.1Q trunk from pfSense to a VLAN-aware switch) with **default-deny, least-privilege firewall rules**: 29 explicit rules across 6 interfaces, every one with a stated purpose.
* **Deployed a WireGuard VPN** for remote access with **MFA**: device key (WireGuard) plus TOTP on a hardened jump host, and TOTP on the pfSense admin GUI via FreeRADIUS.
* **Hardened Linux and Windows hosts against CIS Benchmarks** with my own idempotent scripts, and **measured compliance before and after** with Lynis (Linux) and HardeningKitty (Windows).
* **Validated the design with tests, not assumptions:** a 37-case segmentation matrix run from every zone, an external Nmap scan of the WAN, and a test showing the firewall (not the VPN client config) enforces the remote-access policy.

## 

## Results

| Check | Before | After |

|---|---|---|

| Lynis hardening index, srv01 (Ubuntu 24.04) | 61 | \*\*81\*\* (+20) |

| Lynis hardening index, bastion | 59 | \*\*79\*\* (+20) |

| Lynis warnings, srv01 / bastion | 2 / 2 | \*\*0 / 0\*\* |

| CIS controls applied by `Harden-Windows.ps1` (own script) | 23 / 110 | \*\*110 / 110\*\* |

| HardeningKitty score, win11 (CIS Windows 11 list, 1–6) | 3.29 | \*\*3.64\*\* |

| HardeningKitty checks passed | 165 / 647 (25.5%) | \*\*235 / 647 (36.3%)\*\* |

| Segmentation tests passed (all zones) | n/a | \*\*37 / 37\*\* |

| Open TCP ports on WAN (Nmap, all 65,535) | n/a | \*\*0\*\* |



"HardeningKitty uses the CIS Enterprise list (647 checks), including domain- and Enterprise-only controls that don't apply to a standalone Windows 11 Pro VM; my script implements a 110-control Level 1 subset."



Detailed reports: [`compliance/results/`](compliance/results/) · [`windows/results/`](windows/results/) · [`tests/results/`](tests/results/)

## 

## Architecture

```mermaid
flowchart LR
    K\["Remote user / attacker<br/>(kali, internet)"] -- "UDP 51820 only" --> P\["pfSense CE<br/>WireGuard 10.10.99.0/24"]
    P == "802.1Q trunk" ==> S\["VLAN switch (sw01)"]
    S --- M\["VLAN 10 MGMT<br/>bastion: SSH key + TOTP"]
    S --- U\["VLAN 20 USERS<br/>Windows 11, CIS hardened"]
    S --- V\["VLAN 30 SERVERS<br/>srv01 nginx, CIS hardened"]
    S --- G\["VLAN 40 GUEST<br/>internet only"]
```

|From → To|MGMT|USERS|SERVERS|GUEST|Firewall admin|Internet|
|-|-|-|-|-|-|-|
|**MGMT**|–|RDP/WinRM|SSH, HTTPS|✘|✔|web|
|**USERS**|✘|–|HTTPS to app only|✘|✘|web|
|**SERVERS**|✘|✘|–|✘|✘|updates|
|**GUEST**|✘|✘|✘|–|✘|✔|
|**VPN**|bastion SSH only|✘|app HTTPS only|✘|via tunnel + TOTP|✘|
|**Internet**|✘|✘|✘|✘|✘|–|

Full design: [`docs/architecture.md`](docs/architecture.md) · Rule set with rationale: [`docs/firewall-rules.md`](docs/firewall-rules.md) · CIS control mapping: [`docs/cis-mapping.md`](docs/cis-mapping.md)

## 

## Key design decisions

* **No untagged traffic anywhere on the trunk, VLAN 1 removed from every switch port**, which removes the double-tagging VLAN-hopping vector.
* **"Block internal, then allow internet."** Each zone's internet rule comes *after* a logged block to all RFC1918 ranges, because "any" in a firewall rule includes your other VLANs.
* **Servers never initiate connections to other zones.** A compromised web server can't pivot to MGMT or USERS, and if it tries, it shows up in the firewall log.
* **DNS can't bypass the firewall.** Each zone may only query its own pfSense gateway; outbound 53 is blocked.
* **Honest MFA.** WireGuard has no built-in MFA. Instead of claiming it, the VPN policy lets remote users reach only a bastion that demands *SSH key + TOTP*, and the bastion may only forward to the server's SSH port (`PermitOpen`). The pfSense GUI requires *PIN + TOTP* through FreeRADIUS.
* **Silent edge.** The only WAN rule is UDP 51820, and WireGuard doesn't answer unauthenticated packets, so an Nmap scan finds nothing.
* **Defence in depth on hosts.** Every host has its own default-deny firewall (ufw / Windows Defender Firewall) matching the network policy, so one wrong pfSense rule doesn't open a hole.

## 

## Evidence

|||
|-|-|
|!\[VLAN switch table](screenshots/04-sw01-vlan-show.png)|!\[WireGuard tunnel](screenshots/08-pfsense-wireguard-status.png)|
|VLAN membership on the switch (trunk + access ports)|WireGuard handshake on pfSense|
|!\[Bastion TOTP](screenshots/09-bastion-mfa-login.png)|!\[Nmap WAN](screenshots/12-nmap-wan.png)|
|Key + TOTP login on the bastion|External scan: everything filtered|
|!\[Lynis after](screenshots/10-lynis-comparison-srv01.png)|!\[HardeningKitty after](screenshots/11-hardeningkitty-comparison.png)|
|Lynis after CIS hardening|HardeningKitty after CIS hardening|

## 

## Tech stack

pfSense CE 2.9 · WireGuard · 802.1Q VLANs (Linux VLAN-aware bridge) · FreeRADIUS (TOTP) · CIS Benchmarks (Ubuntu 24.04, Windows 11) · Lynis · HardeningKitty · Bash · PowerShell · Python · VirtualBox · Ubuntu Server 24.04 · Windows 11 · Kali Linux

## 

## Repository layout

|Path|What it is|
|-|-|
|[`docs/LAB-GUIDE.md`](docs/LAB-GUIDE.md)|Step-by-step build guide (reproducible from scratch)|
|`virtualbox/New-LabVMs.ps1`|Creates the networks and VMs and wires every NIC|
|`switch/setup-switch.sh`|Turns an Ubuntu VM into an 802.1Q switch (trunk + access ports)|
|`pfsense/sanitize\_config.py`|Redacts secrets (password hashes, WireGuard keys, TOTP seeds) from the exported config|
|`pfsense/config-sanitized.xml`|The pfSense configuration, secrets removed |
|`vpn/new-peer.sh`|Client-side WireGuard onboarding (private key never leaves the device)|
|`bastion/setup-bastion-mfa.sh`|SSH key + TOTP on the jump host|
|`linux/harden-ubuntu.sh`|CIS Ubuntu 24.04 L1 hardening, 15 sections, idempotent, with backups|
|`linux/setup-webapp.sh`|nginx with TLS 1.2+/HSTS and security headers|
|`windows/Harden-Windows.ps1`|CIS Windows 11 L1 subset: audit or apply|
|`windows/Invoke-CisAudit.ps1`|HardeningKitty CIS audit and before/after comparison|
|`compliance/run-lynis.sh`, `lynis\_compare.py`|Lynis runs and Markdown before/after report|
|`tests/`|Expected-policy matrix and test runners (Bash + PowerShell)|

## 

| `compliance/run-lynis.sh`, `lynis\_compare.py` | Lynis runs and Markdown before/after report |

| `tests/` | Expected-policy matrix and test runners (Bash + PowerShell) |



\## Accepted risks



| Finding | Recommendation | Decision |

|---|---|---|

| Lynis FILE-6310 | Separate partitions for /home, /tmp, /var | Accepted in the lab (needs a reinstall); planned for production |

| Lynis BOOT-5122 | GRUB bootloader password | Accepted: console only reachable via the hypervisor |

| Lynis HRDN-7230 | Malware scanner | Future work (e.g. ClamAV) |

| Lynis LOGG-2154 | Remote logging | Future work: forward logs to the SIEM |

| HardeningKitty (remaining findings) | Enterprise/domain-only controls | Not applicable to a standalone Windows 11 Pro VM |

| QUIC (UDP 443) blocked | Allow HTTP/3 | Accepted by design: clients fall back to TCP 443 |





## What I learned

\* \*\*I learned that a test result is only evidence if you know where it ran.\*\* Two of my segmentation "failures" were not firewall problems: I ran the SERVERS test on the bastion, and the GUEST test while the Windows VM was still on the USERS VLAN. The results matched the zone I was actually in, not the zone I meant to test. Since then I check the hostname or IP before every test, and the test scripts record both in each result file.



\* \*\*I learned that time is a security dependency, not just a convenience.\*\* After restoring VMs from saved state, every correct TOTP code was rejected and `git pull` failed with a TLS certificate error, because the VMs' clocks were days behind. chrony only steps the clock at startup by default, so I diagnosed it with `date -u` and `chronyc tracking`, fixed it with `chronyc makestep`, and made it permanent with `makestep 1 -1`. Earlier, `tcpdump -v` showed pfSense itself replying with "clock unsynchronized", which is why chrony correctly refused its time.



\* \*\*I learned that default-deny logging is one of the best debugging tools.\*\* The firewall log showed traffic I had not planned for: three hosts trying to reach Ubuntu's internet NTP servers instead of pfSense, and Windows trying QUIC (UDP 443). Without logged blocks, these would have failed silently. The same log gave me proof that the anti-pivot rule works: srv01's SSH attempts to the bastion were blocked and recorded.



\* \*\*I learned that the firewall, not the client, has to enforce the policy.\*\* My VPN client only routes three addresses into the tunnel, so a blocked destination could pass simply because the client never sends traffic there. I widened the client's AllowedIPs to the whole lab (10.10.0.0/16) and re-ran the tests: all 6 still passed, which proves pfSense blocks out-of-policy access even if a user changes their own config.



\* \*\*I learned to report security numbers honestly.\*\* My Windows script shows 110/110 controls applied, but that only measures the controls I chose. The independent HardeningKitty audit uses the full CIS list of 647 checks, including Enterprise- and domain-only settings, and improved from 165 to 235 passed (25.5% to 36.3%). Both numbers are true; presenting only the first one would overstate the result.



## Next steps

* Forward pfSense firewall logs and the hosts' auditd logs to the SIEM from my [SOC home lab](https://github.com/GilbertUzege) and alert on cross-VLAN block events.
* Add Suricata on the pfSense WAN and SERVERS interfaces.
* Replace the self-signed certificates with an internal CA.



## ⚠️ Disclaimer

Built and tested in an isolated VirtualBox lab. The "internet" is a private VirtualBox NAT Network, which is why *Block private networks* is off on the WAN (it stays on in production). No real keys, secrets or TOTP seeds are published: the pfSense config was sanitised with `pfsense/sanitize\_config.py`.

