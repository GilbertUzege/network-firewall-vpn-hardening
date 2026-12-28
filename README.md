# Network Firewall & VPN Hardening

**Designed a segmented network with pfSense, VLANs and WireGuard VPN, following CIS benchmark hardening, then proved every control with automated tests.**

![pfSense](https://img.shields.io/badge/pfSense-CE%202.9-212121) ![WireGuard](https://img.shields.io/badge/WireGuard-VPN-88171A) ![VLANs](https://img.shields.io/badge/802.1Q-VLANs-0A66C2) ![CIS](https://img.shields.io/badge/CIS-Benchmarks-2E7D32) ![Lynis](https://img.shields.io/badge/Lynis-3.1.7-555)

<!-- TODO: replace with your best screenshot, e.g. the rules overview or the architecture -->
![Firewall rules](screenshots/06-rules-users.png)

## What I did

* **Segmented the network** into management, user, server and guest VLANs (802.1Q trunk from pfSense to a VLAN-aware switch) with **default-deny, least-privilege firewall rules**: 29 explicit rules across 6 interfaces, every one with a stated purpose.
* **Deployed a WireGuard VPN** for remote access with **MFA**: device key (WireGuard) plus TOTP on a hardened jump host, and TOTP on the pfSense admin GUI via FreeRADIUS.
* **Hardened Linux and Windows hosts against CIS Benchmarks** with my own idempotent scripts, and **measured compliance before and after** with Lynis (Linux) and HardeningKitty (Windows).
* **Validated the design with tests, not assumptions:** a 37-case segmentation matrix run from every zone, an external Nmap scan of the WAN, and a test showing the firewall (not the VPN client config) enforces the remote-access policy.

## Results

<!-- TODO: fill in with YOUR numbers from compliance/results, windows/results and tests/results -->

| Check | Before | After |
|---|---|---|
| Lynis hardening index, srv01 (Ubuntu 24.04) | `<!-- TODO -->` | `<!-- TODO -->` |
| Lynis hardening index, bastion | `<!-- TODO -->` | `<!-- TODO -->` |
| Lynis warnings, srv01 | `<!-- TODO -->` | `<!-- TODO -->` |
| HardeningKitty score, win11 (CIS Windows 11 list, 1–6) | `<!-- TODO -->` | `<!-- TODO -->` |
| HardeningKitty checks passed | `<!-- TODO -->` | `<!-- TODO -->` |
| Segmentation tests passed (all zones) | n/a | `<!-- TODO -->` / 37 |
| Open TCP ports on WAN (Nmap, all 65,535) | n/a | `<!-- TODO: 0 -->` |

Detailed reports: [`compliance/results/`](compliance/results/) · [`windows/results/`](windows/results/) · [`tests/results/`](tests/results/)

## Architecture

```mermaid
flowchart LR
    K["Remote user / attacker<br/>(kali, internet)"] -- "UDP 51820 only" --> P["pfSense CE<br/>WireGuard 10.10.99.0/24"]
    P == "802.1Q trunk" ==> S["VLAN switch (sw01)"]
    S --- M["VLAN 10 MGMT<br/>bastion: SSH key + TOTP"]
    S --- U["VLAN 20 USERS<br/>Windows 11, CIS hardened"]
    S --- V["VLAN 30 SERVERS<br/>srv01 nginx, CIS hardened"]
    S --- G["VLAN 40 GUEST<br/>internet only"]
```

| From → To | MGMT | USERS | SERVERS | GUEST | Firewall admin | Internet |
|---|---|---|---|---|---|---|
| **MGMT** | – | RDP/WinRM | SSH, HTTPS | ✘ | ✔ | web |
| **USERS** | ✘ | – | HTTPS to app only | ✘ | ✘ | web |
| **SERVERS** | ✘ | ✘ | – | ✘ | ✘ | updates |
| **GUEST** | ✘ | ✘ | ✘ | – | ✘ | ✔ |
| **VPN** | bastion SSH only | ✘ | app HTTPS only | ✘ | via tunnel + TOTP | ✘ |
| **Internet** | ✘ | ✘ | ✘ | ✘ | ✘ | – |

Full design: [`docs/architecture.md`](docs/architecture.md) · Rule set with rationale: [`docs/firewall-rules.md`](docs/firewall-rules.md) · CIS control mapping: [`docs/cis-mapping.md`](docs/cis-mapping.md)

## Key design decisions

* **No untagged traffic anywhere on the trunk, VLAN 1 removed from every switch port**, which removes the double-tagging VLAN-hopping vector.
* **"Block internal, then allow internet."** Each zone's internet rule comes *after* a logged block to all RFC1918 ranges, because "any" in a firewall rule includes your other VLANs.
* **Servers never initiate connections to other zones.** A compromised web server can't pivot to MGMT or USERS, and if it tries, it shows up in the firewall log.
* **DNS can't bypass the firewall.** Each zone may only query its own pfSense gateway; outbound 53 is blocked.
* **Honest MFA.** WireGuard has no built-in MFA. Instead of claiming it, the VPN policy lets remote users reach only a bastion that demands *SSH key + TOTP*, and the bastion may only forward to the server's SSH port (`PermitOpen`). The pfSense GUI requires *PIN + TOTP* through FreeRADIUS.
* **Silent edge.** The only WAN rule is UDP 51820, and WireGuard doesn't answer unauthenticated packets, so an Nmap scan finds nothing.
* **Defence in depth on hosts.** Every host has its own default-deny firewall (ufw / Windows Defender Firewall) matching the network policy, so one wrong pfSense rule doesn't open a hole.

## Evidence

<!-- TODO: add your screenshots here (file names are listed in docs/LAB-GUIDE.md) -->

| | |
|---|---|
| ![VLAN switch table](screenshots/04-switch-vlan-table.png) | ![WireGuard tunnel](screenshots/08-wireguard-tunnel.png) |
| VLAN membership on the switch (trunk + access ports) | WireGuard handshake on pfSense |
| ![Bastion TOTP](screenshots/09-bastion-totp-login.png) | ![Nmap WAN](screenshots/12-nmap-wan.png) |
| Key + TOTP login on the bastion | External scan: everything filtered |
| ![Lynis after](screenshots/10-lynis-after-srv01.png) | ![HardeningKitty after](screenshots/11-hardeningkitty-after.png) |
| Lynis after CIS hardening | HardeningKitty after CIS hardening |

## Tech stack

pfSense CE 2.9 · WireGuard · 802.1Q VLANs (Linux VLAN-aware bridge) · FreeRADIUS (TOTP) · CIS Benchmarks (Ubuntu 24.04, Windows 11) · Lynis · HardeningKitty · Bash · PowerShell · Python · VirtualBox · Ubuntu Server 24.04 · Windows 11 · Kali Linux

## Repository layout

| Path | What it is |
|---|---|
| [`docs/LAB-GUIDE.md`](docs/LAB-GUIDE.md) | Step-by-step build guide (reproducible from scratch) |
| `virtualbox/New-LabVMs.ps1` | Creates the networks and VMs and wires every NIC |
| `switch/setup-switch.sh` | Turns an Ubuntu VM into an 802.1Q switch (trunk + access ports) |
| `pfsense/sanitize_config.py` | Redacts secrets (password hashes, WireGuard keys, TOTP seeds) from the exported config |
| `pfsense/config-sanitized.xml` | The pfSense configuration, secrets removed <!-- TODO: add after step 13 --> |
| `vpn/new-peer.sh` | Client-side WireGuard onboarding (private key never leaves the device) |
| `bastion/setup-bastion-mfa.sh` | SSH key + TOTP on the jump host |
| `linux/harden-ubuntu.sh` | CIS Ubuntu 24.04 L1 hardening, 15 sections, idempotent, with backups |
| `linux/setup-webapp.sh` | nginx with TLS 1.2+/HSTS and security headers |
| `windows/Harden-Windows.ps1` | CIS Windows 11 L1 subset: audit or apply |
| `windows/Invoke-CisAudit.ps1` | HardeningKitty CIS audit and before/after comparison |
| `compliance/run-lynis.sh`, `lynis_compare.py` | Lynis runs and Markdown before/after report |
| `tests/` | Expected-policy matrix and test runners (Bash + PowerShell) |

## What I learned

<!-- TODO: write 3-5 bullets in your own words. Prompts:
     - Which segmentation test failed the first time, and why?
     - Which Lynis / HardeningKitty finding did you accept as a risk, and why?
     - What surprised you about WireGuard (silent port, cryptokey routing, no MFA)?
     - What would you change for production (HA pair, central logging to the SIEM, 802.1X, IDS)? -->

## Next steps

* Forward pfSense firewall logs and the hosts' auditd logs to the SIEM from my [SOC home lab](https://github.com/GilbertUzege) and alert on cross-VLAN block events.
* Add Suricata on the pfSense WAN and SERVERS interfaces.
* Replace the self-signed certificates with an internal CA.

## ⚠️ Disclaimer

Built and tested in an isolated VirtualBox lab. The "internet" is a private VirtualBox NAT Network, which is why *Block private networks* is off on the WAN (it stays on in production). No real keys, secrets or TOTP seeds are published: the pfSense config was sanitised with `pfsense/sanitize_config.py`.
