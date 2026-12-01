# Architecture

## Design goals

1. **Segmentation.** Each trust zone gets its own VLAN and subnet, so a compromised guest phone or user laptop can't reach servers or management interfaces directly.
2. **Default deny.** Every pfSense interface blocks by default. Each allow rule exists for a stated business reason (see [firewall-rules.md](firewall-rules.md)).
3. **No exposed admin surfaces.** The only port open on the WAN is WireGuard (UDP 51820), and WireGuard stays silent to unauthenticated packets, so a port scan can't even confirm it's there.
4. **MFA for remote access.** WireGuard authenticates the *device* (its private key). A second factor, a time-based one-time password (TOTP), is required before a remote user reaches anything sensitive.
5. **Hardened endpoints.** Linux and Windows hosts are configured against CIS Benchmarks, and compliance is measured before and after (Lynis for Linux, HardeningKitty for Windows).

## Topology

```mermaid
flowchart TB
    subgraph WAN["WAN: VirtualBox NAT Network 'lab-wan' (10.0.2.0/24) = the 'internet'"]
        KALI["kali<br/>remote worker + external attacker<br/>WireGuard client 10.10.99.2"]
    end

    PF["pfSense CE 2.9<br/>WAN: DHCP on lab-wan<br/>WireGuard tun_wg0: 10.10.99.1/24<br/>Trunk: em1 (802.1Q tagged VLANs 10/20/30/40)"]

    KALI -- "UDP 51820 (WireGuard) only" --> PF

    SW["sw01: Linux bridge 'switch'<br/>vlan_filtering=1<br/>trunk port + 4 access ports"]
    PF == "lab-trunk (tagged 10,20,30,40)" ==> SW

    subgraph V10["VLAN 10 MGMT 10.10.10.0/24"]
        BAS["bastion 10.10.10.10<br/>SSH key + TOTP"]
    end
    subgraph V20["VLAN 20 USERS 10.10.20.0/24 (DHCP)"]
        WIN["win11 workstation<br/>CIS hardened"]
    end
    subgraph V30["VLAN 30 SERVERS 10.10.30.0/24"]
        SRV["srv01 10.10.30.10<br/>nginx (HTTPS) + SSH<br/>CIS hardened, Lynis audited"]
    end
    subgraph V40["VLAN 40 GUEST 10.10.40.0/24 (DHCP)"]
        GST["guest device<br/>internet only"]
    end

    SW -- "access port VLAN 10 (lab-mgmt)" --- BAS
    SW -- "access port VLAN 20 (lab-users)" --- WIN
    SW -- "access port VLAN 30 (lab-servers)" --- SRV
    SW -- "access port VLAN 40 (lab-guest)" --- GST
```

## Addressing plan

| Zone | VLAN | Subnet | Gateway (pfSense) | DHCP | Hosts |
|---|---|---|---|---|---|
| WAN | none | 10.0.2.0/24 (VirtualBox NAT Network) | 10.0.2.1 (VirtualBox) | VirtualBox | pfSense WAN, kali |
| MGMT | 10 | 10.10.10.0/24 | 10.10.10.1 | .100–.120 (admin laptop during setup) | bastion 10.10.10.10 |
| USERS | 20 | 10.10.20.0/24 | 10.10.20.1 | .100–.199 | win11 |
| SERVERS | 30 | 10.10.30.0/24 | 10.10.30.1 | none (static only) | srv01 10.10.30.10 |
| GUEST | 40 | 10.10.40.0/24 | 10.10.40.1 | .100–.199 | any test device |
| VPN | none | 10.10.99.0/24 | 10.10.99.1 | none (one /32 per peer) | kali 10.10.99.2 |

The `10.10.0.0/16` supernet means a single alias (`LAB_NETS`) covers every internal zone in rules. Gateways are always `.1`, so you can tell what an address is just by reading it.

## Why a "switch VM"?

A real network has a managed switch with **access ports** (untagged, one VLAN, where end devices plug in) and a **trunk port** (802.1Q tagged, carries every VLAN, uplinks to the firewall). VirtualBox has no managed switch, so `sw01` plays that role: a small Ubuntu VM running a Linux bridge with VLAN filtering turned on.

```
            ┌───────────────── sw01 (Linux bridge "switch", vlan_filtering=1) ────────────────┐
pfSense em1 ┤ enp0s3  TRUNK   tagged: 10,20,30,40   (no untagged/PVID)                         │
            │ enp0s8  ACCESS  PVID 10 untagged  →  lab-mgmt     →  bastion                     │
            │ enp0s9  ACCESS  PVID 20 untagged  →  lab-users    →  win11                       │
            │ enp0s10 ACCESS  PVID 30 untagged  →  lab-servers  →  srv01                       │
            │ enp0s16 ACCESS  PVID 40 untagged  →  lab-guest    →  guest device              │
            └──────────────────────────────────────────────────────────────────────────────────┘
```

End hosts never see VLAN tags. Like real laptops and servers, they just plug into "their" network. Moving a VM to a different VirtualBox internal network is the same as re-patching a cable to a different switch port, and the guide uses that to show segmentation working.

## Remote access and MFA flow

WireGuard has **no built-in MFA**: it authenticates peers only by public key. Rather than claim otherwise, this lab layers the second factor where it can be enforced:

```mermaid
sequenceDiagram
    participant K as Remote user (kali)
    participant P as pfSense (WireGuard + rules)
    participant B as bastion (MGMT)
    participant S as srv01 (SERVERS)
    K->>P: WireGuard handshake (factor 1: device private key)
    Note over P: Unknown key = packet silently dropped
    K->>P: TCP 22 to 10.10.10.10
    Note over P: VPN rules allow ONLY bastion:22,<br/>srv01:443 and pfSense GUI:443
    P->>B: forwarded
    B->>K: SSH public-key check (key on disk)
    B->>K: "Verification code:" (factor 2: TOTP on phone)
    K->>B: 6-digit code
    K->>S: ssh -J bastion srv01 (bastion PermitOpen allows srv01:22 only)
    Note over S: srv01 host firewall accepts SSH only from 10.10.10.10
```

* **Something you have, #1:** the WireGuard private key on the device.
* **Something you have, #2:** the TOTP secret on the phone (Google Authenticator / Aegis / Microsoft Authenticator).
* **Something you know:** the SSH key passphrase.
* The **pfSense web GUI** is also protected with TOTP by authenticating against the FreeRADIUS package (PIN + Google Authenticator code).

## VirtualBox resource budget

| VM | vCPU | RAM | Disk | NICs |
|---|---|---|---|---|
| pfsense | 1 | 1 GB | 16 GB | NAT Network lab-wan, intnet lab-trunk (promiscuous allow-all) |
| sw01 | 1 | 512 MB | 10 GB | lab-trunk + lab-mgmt + lab-users + lab-servers + lab-guest (all promiscuous allow-all) |
| srv01 | 1 | 1.5 GB | 20 GB | lab-servers |
| bastion | 1 | 1 GB | 10 GB | lab-mgmt |
| win11 (reuse) | 2 | 4 GB | 64 GB | lab-users (lab-mgmt during setup) |
| kali (reuse) | 2 | 2 GB | — | NAT Network lab-wan |

About 10 GB of RAM is enough if everything runs at once. You can power off kali or win11 when you're not testing from them.
