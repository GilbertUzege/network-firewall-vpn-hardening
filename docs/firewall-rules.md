# Firewall rule set (least privilege)

## How pfSense evaluates rules (read this first)

* Rules apply on the **interface where traffic enters** the firewall. A rule on the USERS tab controls traffic *from* USERS hosts.
* Rules run **top to bottom, first match wins**. That's why the specific "pass DNS to the firewall" rule sits above the broad "block anything to the firewall" rule.
* Every interface ends in an **implicit deny**. Anything not explicitly allowed is dropped. The explicit `Block … (log)` rules aren't needed for security; they exist so blocked lateral-movement attempts appear in **Status → System Logs → Firewall** as evidence.
* pfSense is **stateful**. When USERS opens HTTPS to srv01, the reply traffic is allowed automatically, so the SERVERS tab needs no "allow reply to USERS" rule.
* **Interface-group tabs** (e.g. the `WireGuard` tab) are evaluated *before* the per-interface tab. Keep the `WireGuard` group tab **empty** and put VPN rules on the assigned `VPN` interface tab, otherwise you'll hit confusing results.

## Aliases (Firewall → Aliases)

| Name | Type | Content | Purpose |
|---|---|---|---|
| `PRIVATE_NETS` | Network | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | "Anything internal", used to block lateral movement before allowing internet |
| `LAB_NETS` | Network | `10.10.0.0/16` | Every lab zone |
| `HOST_BASTION` | Host | `10.10.10.10` | Jump host |
| `HOST_SRV01` | Host | `10.10.30.10` | Web/app server |
| `WEB_PORTS` | Port | `80`, `443` | Browsing and package updates |
| `FW_ADMIN_PORTS` | Port | `22`, `443` | pfSense SSH + web GUI |
| `WIN_ADMIN_PORTS` | Port | `3389`, `5985`, `5986` | RDP + WinRM for admins |

Using aliases means the rule table reads like a policy ("USERS may reach HOST_SRV01 on WEB_PORTS"), and an IP change happens in one place.

## Traffic policy matrix

`✔` = allowed (only the listed ports), `✘` = blocked and logged.

| From ↓ / To → | MGMT | USERS | SERVERS | GUEST | pfSense GUI/SSH | Internet |
|---|---|---|---|---|---|---|
| **MGMT** | (same L2) | ✔ 3389/5985/5986 | ✔ 22 (any), 443 (srv01) | ✘ | ✔ 22/443 | ✔ 80/443 |
| **USERS** | ✘ | (same L2) | ✔ srv01 80/443 only | ✘ | ✘ | ✔ 80/443 |
| **SERVERS** | ✘ | ✘ | (same L2) | ✘ | ✘ | ✔ 80/443 (updates) |
| **GUEST** | ✘ | ✘ | ✘ | (same L2) | ✘ | ✔ any |
| **VPN** | ✔ bastion:22 only | ✘ | ✔ srv01:443 only | ✘ | ✔ 443 via 10.10.99.1 (TOTP) | ✘ (split tunnel) |
| **WAN** | ✘ | ✘ | ✘ | ✘ | ✘ | — (only UDP 51820 to WAN address) |

Every zone may also query DNS (53) and NTP (123) on **its own** pfSense gateway address. Because public DNS is blocked (it isn't port 80/443), hosts can't bypass the firewall's DNS resolver.

## Rules per interface

Create these in exactly this order. `(log)` means tick **Log packets that are handled by this rule**.

### WAN

| # | Action | Proto | Source | Destination | Port | Description |
|---|---|---|---|---|---|---|
| 1 | Pass | UDP | any | WAN address | 51820 | WireGuard remote access |

Interface settings: **Block bogon networks** = on. **Block private networks** = *off*, because in this lab the "internet" is the private VirtualBox NAT Network 10.0.2.0/24. In production this stays **on**. Note it as a documented lab deviation.

### MGMT (VLAN 10, the interface pfSense calls LAN)

| # | Action | Proto | Source | Destination | Port | Description |
|---|---|---|---|---|---|---|
| 1 | Pass | TCP | MGMT subnets | This Firewall | FW_ADMIN_PORTS | Admin access to pfSense |
| 2 | Pass | TCP/UDP | MGMT subnets | MGMT address | 53 | DNS |
| 3 | Pass | UDP | MGMT subnets | MGMT address | 123 | NTP |
| 4 | Pass | TCP | MGMT subnets | SERVERS subnets | 22 | Admin SSH to servers |
| 5 | Pass | TCP | MGMT subnets | HOST_SRV01 | 443 | Check the app |
| 6 | Pass | TCP | MGMT subnets | USERS subnets | WIN_ADMIN_PORTS | Workstation admin |
| 7 | Block (log) | any | MGMT subnets | PRIVATE_NETS | any | No other internal access |
| 8 | Pass | TCP | MGMT subnets | any | WEB_PORTS | Updates |

After rule 1 exists, disable the auto-generated anti-lockout rule (**System → Advanced → Admin Access → Anti-lockout**), so admin access is controlled by your own explicit rule.

### USERS (VLAN 20)

| # | Action | Proto | Source | Destination | Port | Description |
|---|---|---|---|---|---|---|
| 1 | Pass | TCP/UDP | USERS subnets | USERS address | 53 | DNS |
| 2 | Pass | UDP | USERS subnets | USERS address | 123 | NTP |
| 3 | Pass | TCP | USERS subnets | HOST_SRV01 | WEB_PORTS | Business app |
| 4 | Block (log) | any | USERS subnets | This Firewall | any | No admin surfaces from users |
| 5 | Block (log) | any | USERS subnets | PRIVATE_NETS | any | No lateral movement |
| 6 | Pass | TCP | USERS subnets | any | WEB_PORTS | Internet browsing |

### SERVERS (VLAN 30)

| # | Action | Proto | Source | Destination | Port | Description |
|---|---|---|---|---|---|---|
| 1 | Pass | TCP/UDP | SERVERS subnets | SERVERS address | 53 | DNS |
| 2 | Pass | UDP | SERVERS subnets | SERVERS address | 123 | NTP |
| 3 | Block (log) | any | SERVERS subnets | This Firewall | any | |
| 4 | Block (log) | any | SERVERS subnets | PRIVATE_NETS | any | Servers never initiate internal connections (stops pivoting) |
| 5 | Pass | TCP | SERVERS subnets | any | WEB_PORTS | OS updates |

### GUEST (VLAN 40)

| # | Action | Proto | Source | Destination | Port | Description |
|---|---|---|---|---|---|---|
| 1 | Pass | TCP/UDP | GUEST subnets | GUEST address | 53 | DNS |
| 2 | Block (log) | any | GUEST subnets | This Firewall | any | |
| 3 | Block (log) | any | GUEST subnets | PRIVATE_NETS | any | Internet only |
| 4 | Pass | TCP/UDP | GUEST subnets | any | any | Internet |

### VPN (assigned WireGuard interface `tun_wg0`)

| # | Action | Proto | Source | Destination | Port | Description |
|---|---|---|---|---|---|---|
| 1 | Pass | TCP/UDP | VPN subnets | VPN address | 53 | DNS over the tunnel |
| 2 | Pass | TCP | VPN subnets | HOST_BASTION | 22 | Jump host (key + TOTP) |
| 3 | Pass | TCP | VPN subnets | HOST_SRV01 | 443 | Business app |
| 4 | Pass | TCP | VPN subnets | VPN address | 443 | pfSense GUI (RADIUS TOTP) |
| 5 | Block (log) | any | VPN subnets | any | any | Everything else |

## Host-based firewalls (defence in depth)

The pfSense rules are the network layer. Each host also filters for itself, so if a pfSense rule is ever too loose, the host still says no:

| Host | Inbound allowed (ufw / Windows Defender Firewall) |
|---|---|
| srv01 | 22 from 10.10.10.10 only; 80/443 from 10.10.20.0/24, 10.10.10.0/24, 10.10.99.0/24 |
| bastion | 22 from 10.10.99.0/24 and 10.10.10.0/24 |
| win11 | RDP 3389 from 10.10.10.0/24 only (if RDP is enabled at all) |

## Hardening of pfSense itself

| Setting | Where | Value |
|---|---|---|
| Admin password | System → User Manager | long, unique; default `pfsense` removed |
| Named admin account | System → User Manager | personal admin in `admins` group; `admin` disabled for GUI |
| GUI protocol | System → Advanced → Admin Access | HTTPS only, HSTS on |
| GUI MFA | System → User Manager → Settings | Authentication server = FreeRADIUS (PIN + TOTP), local fallback for console |
| SSH | System → Advanced → Admin Access | enabled, **public key only**, reachable only via MGMT rule |
| Login protection | System → Advanced → Admin Access | defaults (sshguard), threshold 30 |
| DNS | Services → DNS Resolver | DNSSEC on, resolver mode |
| NTP | Services → NTP | enabled, upstream pool |
| UPnP | Services → UPnP & NAT-PMP | disabled |
| Console menu | System → Advanced → Admin Access | password-protect the console |
| Config backups | Diagnostics → Backup & Restore | encrypted export after each milestone |
