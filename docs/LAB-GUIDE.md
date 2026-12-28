# Lab guide: Network Firewall & VPN Hardening

Build a segmented network behind pfSense, give remote users WireGuard access with a second factor, harden the Linux and Windows hosts against CIS Benchmarks, and **prove** each control with a test. Every step ends with the screenshot to take for the portfolio (📸), saved under `screenshots/` with the given file name.

**Time:** about 6–8 hours, easily split over 3 sessions (steps 1–5, 6–9, 10–13).
**Host:** Windows with VirtualBox 7.x, about 10 GB RAM free and 80 GB disk.

> **Concept boxes** (💡) explain the *why* behind each step. Read them: they're what interviewers ask about.

---

## Contents

0. [Downloads and prerequisites](#0-downloads-and-prerequisites)
1. [Create the VirtualBox networks and VMs](#1-create-the-virtualbox-networks-and-vms)
2. [Install pfSense and create the VLANs](#2-install-pfsense-and-create-the-vlans)
3. [Build the Ubuntu base image and clone it](#3-build-the-ubuntu-base-image-and-clone-it)
4. [Turn sw01 into a VLAN switch](#4-turn-sw01-into-a-vlan-switch)
5. [Configure and harden pfSense](#5-configure-and-harden-pfsense)
6. [Firewall rules: least privilege](#6-firewall-rules-least-privilege)
7. [Bring up srv01 and bastion](#7-bring-up-srv01-and-bastion)
8. [WireGuard remote access](#8-wireguard-remote-access)
9. [MFA: bastion TOTP and pfSense GUI TOTP](#9-mfa-bastion-totp-and-pfsense-gui-totp)
10. [CIS hardening: Linux + Lynis](#10-cis-hardening-linux--lynis)
11. [CIS hardening: Windows + HardeningKitty](#11-cis-hardening-windows--hardeningkitty)
12. [Validate everything](#12-validate-everything)
13. [Publish to GitHub](#13-publish-to-github)
14. [Troubleshooting](#14-troubleshooting)

---

## 0. Downloads and prerequisites

| What | Where | Notes |
|---|---|---|
| VirtualBox 7.x | virtualbox.org | Already installed from the SOC lab |
| pfSense CE (Netgate Installer, **AMD64 ISO**) | pfsense.org/download → Netgate Store, $0 checkout | It's an *online* installer: it downloads pfSense CE 2.9 during install, so the WAN NIC needs internet (the lab gives it that) |
| Ubuntu Server 24.04 LTS ISO | ubuntu.com/download/server | 24.04 because the CIS Ubuntu 24.04 benchmark exists for it |
| Windows 11 VM | reuse your SOC-lab VM, or the Windows 11 Enterprise evaluation | Must **not** be domain-joined for this lab (or the GPOs override local settings); snapshot it first |
| Kali VM | reuse from the pentest lab | Plays the remote worker *and* the external attacker |
| Authenticator app on your phone | Aegis, Google Authenticator or Microsoft Authenticator | For TOTP |
| CIS Benchmarks (PDF, free) | cisecurity.org → CIS Benchmarks → Ubuntu Linux 24.04 LTS, Microsoft Windows 11 Stand-alone | Register for the free PDFs; note the **version** you downloaded for the README |

**Put the kit on GitHub first** so every VM can `git clone` it. Create an empty public repo `network-firewall-vpn-hardening` on your account, then on the Windows host:

```powershell
cd C:\labs\network-firewall-vpn-hardening        # the unzipped kit
git init -b main
git add .
git add --chmod=+x "*.sh" "*.py"     # Windows doesn't store the Linux executable bit; this sets it in Git
git commit -m "Lab kit: scripts, rule set and guide"
git remote add origin https://github.com/GilbertUzege/network-firewall-vpn-hardening.git
git push -u origin main
```
The README still has `<!-- TODO -->` placeholders at this point; you fill them with your real results in step 13.

> 💡 **Why VLANs instead of separate physical networks?** A VLAN (802.1Q) adds a 4-byte tag with a VLAN ID to each Ethernet frame, so one cable (a *trunk*) can carry several isolated networks. The switch only delivers a frame to ports in the same VLAN, so devices in different VLANs can't talk at Layer 2. To cross VLANs, traffic must be *routed* through the firewall, which is where we enforce policy. That's network segmentation.

---

## 1. Create the VirtualBox networks and VMs

Open PowerShell in the repo's `virtualbox` folder:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\New-LabVMs.ps1 -Stage Networks
.\New-LabVMs.ps1 -Stage Create -PfSenseIso "C:\ISO\netgate-installer-amd64.iso" -UbuntuIso "C:\ISO\ubuntu-24.04.3-live-server-amd64.iso"
```

This creates:
* NAT Network **lab-wan** (10.0.2.0/24): the lab "internet".
* VM **pfsense**: NIC1 → lab-wan (WAN, `em0`), NIC2 → internal network **lab-trunk** with promiscuous mode *Allow All* (`em1`, the VLAN trunk).
* VM **ubuntu-base**: NIC1 → VirtualBox NAT, used only to install and patch the template.

> 💡 **Promiscuous mode "Allow All".** A normal NIC drops frames that aren't addressed to its own MAC. A switch port and a firewall trunk must accept frames for *every* MAC behind them, so those NICs need promiscuous mode. End hosts don't.

📸 `01-virtualbox-vms.png`: VirtualBox Manager showing the VMs.

---

## 2. Install pfSense and create the VLANs

1. Start **pfsense**. In the Netgate Installer: accept the terms → **Install pfSense**.
2. When asked for the interface to use for installation connectivity, pick **em0** (WAN) with **DHCP**. It gets a 10.0.2.x address from lab-wan.
3. In the version list choose **pfSense CE** (the current 2.9.x release), then disk: **ZFS**, **stripe**, the 16 GB disk → install. Remove the ISO (*Devices → Optical Drives → Remove disk*) and reboot.
4. At the console menu choose **1) Assign Interfaces**:

   ```
   Should VLANs be set up now? y
   Parent interface: em1   VLAN tag: 10    (repeat for 20, 30, 40; empty line to finish)
   WAN interface: em0
   LAN interface: em1.10
   Optional 1:    em1.20
   Optional 2:    em1.30
   Optional 3:    em1.40
   ```
5. Choose **2) Set interface(s) IP address** → LAN:
   * IPv4 `10.10.10.1`, mask `24`, no upstream gateway, no IPv6
   * Enable DHCP on LAN: **y**, range `10.10.10.100` – `10.10.10.120`
   * Revert to HTTP for the webConfigurator: **n**

> 💡 **Why is LAN on a VLAN and not untagged?** Nothing on this trunk is untagged ("native VLAN"). An untagged native VLAN is a classic VLAN-hopping vector (double tagging), so every frame on the trunk carries an explicit tag. The switch config in step 4 does the same.

📸 `02-pfsense-console-interfaces.png`: the console showing WAN em0, LAN em1.10, OPT1–3.

---

## 3. Build the Ubuntu base image and clone it

1. Start **ubuntu-base** and install Ubuntu Server 24.04: minimized install is fine, **OpenSSH server: yes**, user **`gilbert`** (use your own name throughout), no snaps.
2. After the first boot, patch it and add the tools the lab needs:

   ```bash
   sudo apt update && sudo apt -y full-upgrade
   sudo apt -y install netcat-openbsd dnsutils curl git nmap
   git clone https://github.com/GilbertUzege/network-firewall-vpn-hardening.git ~/lab
   sudo shutdown -h now
   ```
   Every clone inherits `~/lab`. If a script says *Permission denied*, run `chmod +x ~/lab/*/*.sh` (or call it with `bash script.sh`). Run `git -C ~/lab pull` on a VM if you change the repo later.
3. On the host:

   ```powershell
   .\New-LabVMs.ps1 -Stage Clone
   .\New-LabVMs.ps1 -Stage Attach -WindowsVm "<your Windows VM name>" -KaliVm "<your Kali VM name>"
   .\New-LabVMs.ps1 -Stage Status
   ```
   Clone makes **linked clones** `sw01`, `srv01`, `bastion` and wires their NICs. Attach moves your Windows VM to **lab-mgmt** (temporarily, as an admin laptop) and Kali to **lab-wan**.

4. **Make each clone unique.** Clones share the hostname, machine-id and SSH host keys of the base. Start **srv01**, log in at the console and run:

   ```bash
   sudo hostnamectl set-hostname srv01
   sudo rm -f /etc/machine-id /var/lib/dbus/machine-id && sudo systemd-machine-id-setup
   sudo rm -f /etc/ssh/ssh_host_* && sudo dpkg-reconfigure openssh-server
   sudo tee /etc/netplan/50-cloud-init.yaml >/dev/null <<'EOF'
   network:
     version: 2
     ethernets:
       enp0s3:
         addresses: [10.10.30.10/24]
         routes: [{to: default, via: 10.10.30.1}]
         nameservers: {addresses: [10.10.30.1], search: [lab.internal]}
   EOF
   sudo chmod 600 /etc/netplan/50-cloud-init.yaml && sudo netplan apply
   ```

   Repeat on **bastion** with hostname `bastion`, address `10.10.10.10/24`, gateway and DNS `10.10.10.1`.
   On **sw01** only do the hostname, machine-id and SSH-key lines (its networking comes in step 4).

> 💡 **Why regenerate SSH host keys?** Host keys identify a server to SSH clients. If every clone has the same key, a client can't tell them apart, and one compromised clone exposes the key of all of them.

📸 `03-virtualbox-status.png`: output of `-Stage Status` (shows every NIC → network mapping and promiscuous mode).

---

## 4. Turn sw01 into a VLAN switch

On **sw01** (console):

```bash
ip -br link        # note interface names and MACs; compare with -Stage Status
cd ~/lab/switch
sudo ./setup-switch.sh --install
```

The default port map in `/etc/lab-switch.conf` is NIC1 `enp0s3` = trunk, NIC2–4 `enp0s8/9/10` = VLANs 10/20/30, NIC5 `enp0s16` = VLAN 40. If `ip -br link` shows different names, edit the file and run `sudo ./setup-switch.sh --apply`.

Check it:

```bash
sudo ./setup-switch.sh --show
ping -c 2 10.10.10.1     # the switch's own management IP 10.10.10.2 reaches pfSense over VLAN 10
```

Expected `bridge vlan show`: `enp0s3` has 10, 20, 30, 40 (tagged), and each access port has exactly one VLAN marked **PVID Egress Untagged**.

> 💡 **Access vs trunk port.** A frame arriving untagged on the VLAN 20 access port gets tagged 20 (that's the *PVID*), travels up the trunk to pfSense tagged 20, and pfSense sees it on `em1.20` (USERS). Replies come back tagged 20 and the switch strips the tag on the way out of the access port (*egress untagged*). The host never knows VLANs exist.

📸 `04-switch-vlan-table.png`: output of `--show`.

---

## 5. Configure and harden pfSense

Boot **win11** (now on lab-mgmt). It should get `10.10.10.10x` by DHCP. Browse to **https://10.10.10.1** (accept the self-signed certificate), log in `admin` / `pfsense`.

### 5.1 Setup wizard
* Hostname `fw01`, domain `lab.internal`, keep DNS override off (we run the resolver), time zone `Europe/Zurich`.
* WAN: DHCP. **Untick "Block RFC1918 Private Networks"** (our "internet" is 10.0.2.0/24, see the note in `docs/firewall-rules.md`); keep **Block bogon networks** ticked.
* LAN stays 10.10.10.1/24. Set a long admin password (password manager).

### 5.2 Interfaces
**Interfaces → OPT1/2/3**, for each: tick *Enable*, rename, static IPv4:

| Interface | Description | IPv4 |
|---|---|---|
| LAN (em1.10) | `MGMT` | 10.10.10.1/24 |
| OPT1 (em1.20) | `USERS` | 10.10.20.1/24 |
| OPT2 (em1.30) | `SERVERS` | 10.10.30.1/24 |
| OPT3 (em1.40) | `GUEST` | 10.10.40.1/24 |

### 5.3 DHCP, DNS, NTP
* **Services → DHCP Server**: USERS range `.100–.199`, GUEST range `.100–.199`, SERVERS **off** (servers are static, so a rogue device in the server VLAN gets no address). MGMT: keep the small `.100–.120` range for now.
* **Services → DNS Resolver**: enabled, **DNSSEC** ticked, network interfaces *All*.
* **Services → NTP**: enabled on all internal interfaces.

### 5.4 Harden the firewall itself
Follow the *Hardening of pfSense itself* table in [`firewall-rules.md`](firewall-rules.md#hardening-of-pfsense-itself):
1. **System → User Manager**: add your own user (e.g. `gilbert`) in group **admins**, then log out and back in as that user. Edit `admin`: tick *Disabled* (it stays usable on the console).
2. **System → Advanced → Admin Access**: protocol HTTPS, *HSTS* on, *Console menu → Password protect the console menu* ticked. **Secure Shell**: enable, *SSHd Key Only* = **Public Key Only**, and paste your SSH public key into your user's *Authorized SSH Keys*.
3. **Services → UPnP & NAT-PMP**: make sure it's disabled.
4. **Diagnostics → Backup & Restore**: download an **encrypted** backup (password in your password manager). Repeat after every milestone.

📸 `05-pfsense-dashboard.png`: dashboard showing version, interfaces up.
📸 `05-pfsense-interfaces.png`: Interfaces → Assignments.

---

## 6. Firewall rules: least privilege

Everything you need is in **[`docs/firewall-rules.md`](firewall-rules.md)**. Do it in this order:

1. **Firewall → Aliases**: create the 7 aliases (`PRIVATE_NETS`, `LAB_NETS`, `HOST_BASTION`, `HOST_SRV01`, `WEB_PORTS`, `FW_ADMIN_PORTS`, `WIN_ADMIN_PORTS`).
2. **Firewall → Rules**, tab by tab (MGMT, USERS, SERVERS, GUEST), create the rules **in the listed order**. Delete the default *"Default allow LAN to any"* rules on MGMT. New OPT interfaces start with no rules, so they block everything until you add rules.
3. MGMT tab: once rule 1 (admin access) exists, **System → Advanced → Admin Access → Anti-lockout: tick "Disable webConfigurator anti-lockout rule"**. Refresh the GUI to confirm you still have access (if not: console option 7/8 or *Reset* the rules from the console).
4. Leave the WAN tab empty for now (WireGuard rule comes in step 8). WAN has only the implicit deny.

> 💡 **Least privilege, applied to networks.** Each rule answers "who needs to reach what, on which port, and why?". Anything without an answer is denied by default. The `Block → PRIVATE_NETS` rule *above* the internet-allow rule is the key trick: "internet" in a rule means *any*, and *any* includes your other VLANs, so you remove the internal ranges first.

> 💡 **Why log the block rules?** Firewall logs are detection data. A server suddenly trying to connect to the MGMT VLAN is a strong sign of compromise (lateral movement). In the SOC lab you'd forward these logs to Splunk.

📸 `06-rules-users.png`, `06-rules-servers.png`, `06-rules-guest.png`, `06-rules-mgmt.png`, `06-aliases.png`.

---

## 7. Bring up srv01 and bastion

### srv01
```bash
cd ~/lab/linux && sudo ./setup-webapp.sh      # nginx, HTTPS, TLS 1.2+, security headers
```
From win11 (still on MGMT), browse to **https://10.10.30.10**: the app loads (MGMT rule 5).

### bastion
Nothing to install yet. Check it reaches pfSense: `nc -zv 10.10.10.1 443`.

Keep **win11 on lab-mgmt** until step 9 is finished: it's your admin laptop until pfSense can be administered over the VPN. It moves to USERS in step 11.

---

## 8. WireGuard remote access

> 💡 **How WireGuard works (and why it's quiet).** Each side has a Curve25519 key pair. A peer is identified *only* by its public key, and the server holds a list of allowed peers and, for each, which tunnel IPs it may use ("cryptokey routing"). WireGuard never answers a packet that isn't from a known key, so to a port scanner UDP 51820 looks exactly like a closed, filtered port.

### 8.1 pfSense side (from win11 on MGMT)
1. **System → Package Manager → Available Packages**: install **WireGuard**.
2. **VPN → WireGuard → Settings**: tick *Enable WireGuard*, save.
3. **VPN → WireGuard → Tunnels → Add**: *Description* `remote-access`, *Listen port* `51820`, click **Generate** for the keys, leave *Interface Addresses* empty. Save. Copy the **public key**.
4. **Interfaces → Assignments**: add `tun_wg0` → enable it, description **`VPN`**, IPv4 static `10.10.99.1/24`. Save, apply.
5. **Firewall → Rules → WAN**: add the single WAN rule from `firewall-rules.md` (UDP, any → WAN address, 51820).
6. **Firewall → Rules → VPN**: add the 5 VPN rules. Make sure the **WireGuard** group tab stays **empty**.
7. **Status → Interfaces**: note the **WAN IP** (10.0.2.x). Kali will use it as the endpoint.

### 8.2 Kali side (remote worker)
```bash
git clone https://github.com/GilbertUzege/network-firewall-vpn-hardening.git ~/lab && cd ~/lab/vpn
sudo ./new-peer.sh --server-pubkey '<tunnel public key>' --endpoint <pfSense WAN IP>
```
The script generates the client key pair **on Kali** (the private key never leaves the machine) and prints the block to paste into **VPN → WireGuard → Peers → Add Peer** (tunnel `tun_wg0`, *Dynamic endpoint*, public key, *Allowed IPs* `10.10.99.2/32`). Save, apply. Then:

```bash
sudo wg-quick up wg0
sudo wg show                          # "latest handshake: X seconds ago" = tunnel up
curl -sk https://10.10.30.10 | head   # the app, through the tunnel
```

> 💡 **Split tunnel.** The client's `AllowedIPs` contains only the three hosts the policy allows, so the user's normal internet traffic doesn't go through the office. Note that this is a *client* setting, and the client is not trusted: the real enforcement is the pfSense VPN rules. Step 12 proves that by widening AllowedIPs and watching pfSense block anyway.

📸 `08-wireguard-tunnel.png` (VPN → WireGuard → Status with a handshake), `08-kali-wg-show.png`, `08-rules-vpn.png`, `08-rules-wan.png`.

---

## 9. MFA: bastion TOTP and pfSense GUI TOTP

### 9.1 SSH keys first (from Kali, tunnel up)
```bash
ssh-keygen -t ed25519 -C "gilbert@kali-remote"         # set a passphrase (something you know)
ssh-copy-id gilbert@10.10.10.10                        # bastion: still accepts passwords at this point
ssh-copy-id -o ProxyJump=gilbert@10.10.10.10 gilbert@10.10.30.10   # srv01, via bastion
```
Also copy the public key to **bastion → srv01** if you want to SSH onward from the bastion itself.

### 9.2 Harden bastion, then add TOTP
On **bastion** (keep this SSH session open the whole time):
```bash
cd ~/lab/linux && sudo ./harden-ubuntu.sh --role bastion --only ssh,firewall
cd ~/lab/bastion && sudo ./setup-bastion-mfa.sh --system
./setup-bastion-mfa.sh --enroll       # scan the QR code with your phone
```
(The full CIS run for bastion happens in step 10; here we only need SSH + host firewall.)

From a **second** Kali terminal:
```bash
ssh gilbert@10.10.10.10
# Authorized use only...
# (key accepted, passphrase asked)
# Verification code: ******     <- from the phone
```
Then the full remote-admin path, bastion as a jump host:
```bash
ssh -J gilbert@10.10.10.10 gilbert@10.10.30.10
```
Try a **wrong code**: the login must fail. Then `sudo ./setup-bastion-mfa.sh --verify` on bastion.

> 💡 **Why the bastion holds the second factor.** WireGuard has no MFA. By allowing VPN users to reach *only* the bastion (plus the HTTPS app), every administrative session must pass key + TOTP there. The bastion also restricts where it forwards (`PermitOpen 10.10.30.10:22`), and srv01 only accepts SSH from the bastion's IP. Three layers enforce the same path.

📸 `09-bastion-totp-login.png` (the "Verification code" prompt and successful login), `09-bastion-wrong-code.png`, `09-bastion-verify.png`. **Never** screenshot the QR code or scratch codes.

### 9.3 TOTP on the pfSense web GUI (FreeRADIUS)
Use win11 (still on lab-mgmt), or Kali with the tunnel up at **https://10.10.99.1**.

1. **System → Package Manager**: install **freeradius3**.
2. **Services → FreeRADIUS → Interfaces → Add**: IP `127.0.0.1`, port `1812`, type *Authentication*.
3. **Services → FreeRADIUS → NAS / Clients → Add**: IP `127.0.0.1`, shortname `pfsense`, a long **shared secret**.
4. **Services → FreeRADIUS → Users → Add**: username `gilbert-mfa`; leave *Password* empty; tick **One-Time Password**, method **Google-Authenticator**, click **Generate** next to *Init-Secret*, set a **PIN** (4–8 digits), click **Generate QR Code** and scan it. In *Additional RADIUS Attributes (REPLY-ITEM)* enter `Class := "radius-admins"`.
5. **System → User Manager → Groups → Add**: name `radius-admins`, scope **Remote**, assign privilege **WebCfg - All pages**.
6. **System → User Manager → Authentication Servers → Add**: type **RADIUS**, hostname `127.0.0.1`, the shared secret, services *Authentication*, port `1812`, timeout `5`.
7. **Diagnostics → Authentication**: server *FreeRADIUS*, user `gilbert-mfa`, password = **PIN followed by the 6-digit code** (e.g. `4821` + `123456` = `4821123456`). Expect *authenticated successfully* and group `radius-admins`.
8. **System → User Manager → Settings**: *Authentication Server* = the RADIUS server → Save. Log out and log in as `gilbert-mfa` with PIN+code.

The local `gilbert` account stays as a fallback (pfSense falls back to the local database when RADIUS is unreachable) and the console keeps working. Keep that local password strong and offline.

📸 `09-pfsense-auth-test.png` (Diagnostics → Authentication success), `09-pfsense-login-mfa.png`.

---

## 10. CIS hardening: Linux + Lynis

Do this on **srv01** and on **bastion**. Snapshot both VMs first (*Machine → Take Snapshot*: `pre-cis`).

```bash
cd ~/lab/compliance
sudo ./run-lynis.sh before                 # baseline
cd ~/lab/linux
sudo ./harden-ubuntu.sh --role server      # on bastion:  --role bastion
sudo reboot
cd ~/lab/compliance
sudo ./run-lynis.sh after
python3 lynis_compare.py results/lynis-before-$(hostname -s).dat results/lynis-after-$(hostname -s).dat \
    | tee results/lynis-$(hostname -s)-comparison.md
```

Re-test the bastion MFA login after the reboot (the hardening run keeps your MFA config).

What the script implements (see [`cis-mapping.md`](cis-mapping.md) for the control-by-control table): automatic security updates; blocked legacy filesystem and network kernel modules; `/tmp` and `/dev/shm` with `nodev,nosuid,noexec`; ASLR, ptrace and core-dump restrictions; banners; removed legacy services; chrony; anti-spoofing/redirect sysctls; `ufw` default deny; SSH hardening; sudo logging; pwquality, faillock and password history; password ageing, umask and idle timeout; persistent journald; auditd with ~40 CIS rules in immutable mode; AIDE file-integrity monitoring; file permissions.

> 💡 **Why the Lynis score isn't 100.** Lynis checks far more than CIS L1, including things that don't apply (a separate `/var` partition needs a reinstall; a malware scanner; GRUB password). The goal isn't 100; it's that **every remaining item is either fixed or a documented, accepted risk**. Pick 3–5 remaining suggestions and explain in the README why you accepted them. That's what a real compliance review looks like.

📸 `10-lynis-before-srv01.png`, `10-lynis-after-srv01.png` (the *Hardening index* box at the end of each run), and the same for bastion.

---

## 11. CIS hardening: Windows + HardeningKitty

### 11.1 Move win11 into USERS
From now on pfSense is administered over the VPN (https://10.10.99.1 from Kali, with TOTP), so win11 becomes a normal user workstation. Shut it down (or hot-swap): VirtualBox *Settings → Network → Adapter 1 → Internal Network* `lab-users`. In Windows: `ipconfig /renew`. It now gets `10.10.20.10x`. Browse to **https://10.10.30.10** (app loads) and **https://10.10.20.1** (pfSense GUI must **not** load).

📸 `11-win11-app-ok-gui-blocked.png`: browser with the app loaded next to the pfSense GUI timing out.

### 11.2 Audit, harden, re-audit
Elevated PowerShell on win11. Get the kit with `git clone` (if Git is installed) or download the repo zip from GitHub, then go to its `windows` folder. Snapshot the VM first.

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\Invoke-CisAudit.ps1 -Label before     # HardeningKitty, CIS Windows 11 list, read-only audit
.\Harden-Windows.ps1                    # this script's own audit (before)
.\Harden-Windows.ps1 -Mode Apply        # backup + apply about 110 CIS L1 settings
Restart-Computer
```
After the reboot:
```powershell
.\Harden-Windows.ps1                    # should now report (nearly) 100% of its own controls
.\Invoke-CisAudit.ps1 -Label after
.\Invoke-CisAudit.ps1 -Compare          # writes results\hardeningkitty-<PC>-comparison.md
```

> 💡 **Audit tool ≠ hardening tool.** `Harden-Windows.ps1` checks its own list, so 100% there only proves the script did what it says. HardeningKitty uses an independent list built from the CIS benchmark (several hundred checks), so its before/after score is the honest measure. Lynis is Linux/Unix only, which is why Windows uses HardeningKitty.

> ⚠️ **Lockout policy is now active:** 5 wrong passwords lock the account for 15 minutes, including the local admin. Minimum password length 14 applies at your next password change.

📸 `11-hardeningkitty-before.png`, `11-hardeningkitty-after.png` (the score line), `11-harden-windows-after.png`.

---

## 12. Validate everything

This is the step that turns a configuration into evidence. Run every test and keep the generated `tests/results/*.md` files for the repo.

### 12.1 Segmentation matrix
| Run on | Command |
|---|---|
| bastion (MGMT) | `cd ~/lab/tests && ./segmentation-test.sh mgmt` |
| srv01 (SERVERS) | `./segmentation-test.sh servers` |
| win11 (USERS) | `.\Test-Segmentation.ps1 -Zone users` |
| win11 moved to **lab-guest** (`ipconfig /renew` → 10.10.40.x) | `.\Test-Segmentation.ps1 -Zone guest` |
| kali, tunnel **up** | `./segmentation-test.sh vpn` |

Every row should **PASS**. A FAIL means either a rule is wrong or the expectation is. Fix it and note the fix in the README. That's a good story for an interview.

### 12.2 Prove the server enforces the VPN policy, not the client
On Kali, widen the split tunnel so *all* lab networks go through the tunnel, then re-run:
```bash
sudo wg-quick down wg0
sudo ./new-peer.sh --server-pubkey '<same key>' --endpoint <WAN IP> --allowed-ips "10.10.0.0/16"   # keeps the same key
sudo wg-quick up wg0 && cd ~/lab/tests && ./segmentation-test.sh vpn
```
Still all PASS, and **Status → System Logs → Firewall** now shows the VPN block rule dropping 10.10.99.2 → 10.10.20.1 etc. Put AllowedIPs back to the default afterwards.

📸 `12-firewall-log-vpn-blocks.png`.

### 12.3 External attack surface (Kali = internet attacker, tunnel down)
```bash
sudo wg-quick down wg0
WAN=<pfSense WAN IP>
sudo nmap -Pn -sS -p- --min-rate 2000 $WAN -oN ~/lab/tests/results/nmap-wan-tcp.txt
sudo nmap -Pn -sU -p 51820,53,123,161,500 $WAN -oN ~/lab/tests/results/nmap-wan-udp.txt
WAN_IP=$WAN ./segmentation-test.sh wan
```
Expected: **all 65535 TCP ports filtered**, UDP 51820 `open|filtered` (WireGuard stays silent), nothing else.

📸 `12-nmap-wan.png`.

### 12.4 Guest isolation and logging
While win11 is on lab-guest, browse to https://10.10.30.10 (must fail) and to any public site (must work). Then in pfSense **Status → System Logs → Firewall**, filter on source `10.10.40.` to show the logged blocks.

📸 `12-guest-blocked-log.png`, `12-segmentation-results.png` (one of the test outputs).

Move win11 back to **lab-users** afterwards.

---

## 13. Publish to GitHub

1. **pfSense config**: *Diagnostics → Backup & Restore*, untick *Encrypt*, download, then on any Linux VM or WSL:
   ```bash
   python3 pfsense/sanitize_config.py ~/Downloads/config-fw01.lab.internal-*.xml pfsense/config-sanitized.xml
   grep -inE 'key|secret|pass|hash|psk|prv' pfsense/config-sanitized.xml   # review: only REDACTED / public keys
   rm ~/Downloads/config-fw01.lab.internal-*.xml                            # delete the raw export
   ```
2. Collect the results into the repo on the host. The easiest route is pulling everything to Kali over the VPN, then copying to the host (shared folder or USB):
   ```bash
   scp -J gilbert@10.10.10.10 'gilbert@10.10.30.10:lab/compliance/results/*.{dat,txt,md}' ~/lab/compliance/results/
   scp 'gilbert@10.10.10.10:lab/compliance/results/*.{dat,txt,md}' ~/lab/compliance/results/
   scp -J gilbert@10.10.10.10 'gilbert@10.10.30.10:lab/tests/results/*' ~/lab/tests/results/
   scp 'gilbert@10.10.10.10:lab/tests/results/*' ~/lab/tests/results/
   ```
   From win11 copy `windows\results\` (HardeningKitty CSVs, comparison `.md`, Harden-Windows CSVs) and `tests\results\`. **Don't** publish the Lynis/HardeningKitty `.log` files or the `windows\results\backup-*` folders (`.gitignore` already excludes them).
3. Put the screenshots in `screenshots/` with the names used above.
4. Fill in the **Results** table and the `<!-- TODO -->` spots in `README.md` with **your** numbers.
5. Check for secrets one last time, then commit and push as yourself:
   ```bash
   git status
   grep -rIinE 'privatekey|presharedkey|BEGIN (OPENSSH|EC|RSA) PRIVATE|google_authenticator' . --exclude-dir=.git
   git add . && git commit -m "Network firewall & VPN hardening lab: pfSense VLANs, WireGuard + TOTP, CIS hardening" && git push
   ```
6. **Shut down** (or delete) the lab VMs when you're done. Nothing here costs money, but it uses RAM and disk.

---

## 14. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Netgate Installer can't reach the internet | NAT Network not started or WAN NIC wrong | `VBoxManage natnetwork start --netname lab-wan`; installer must use `em0` |
| No DHCP on win11 / nothing on VLANs | Promiscuous mode not *Allow All* on pfSense NIC2 or sw01 NICs, or sw01 port names wrong | `-Stage Status`; `sudo ./setup-switch.sh --show`; edit `/etc/lab-switch.conf` |
| sw01 has the right VLANs but no traffic passes | Cloned netplan put an IP on the trunk port | `ls /etc/netplan` must be empty after `--install`; `ip -br addr` shows IPs only on `switch.10` |
| Locked out of pfSense GUI after removing anti-lockout | MGMT rule 1 missing or wrong order | Console → *8) Shell* → `pfctl -d` (disables the firewall temporarily), fix the rule, then reboot or `pfctl -e` |
| VPN handshake never happens | WAN rule missing, wrong endpoint IP, or the peer's public key pasted wrong | `sudo wg show` on Kali; *Status → WireGuard*; check *Firewall → Rules → WAN* |
| Handshake OK but no traffic | Rules on the **WireGuard** group tab, or VPN interface not assigned | Group tab must be empty; rules on the **VPN** tab |
| `wg-quick up` complains about `resolvconf` | Not installed on Kali | `sudo apt install openresolv` |
| Bastion asks for a password instead of the code | `00-bastion-mfa.conf` overridden, or `--system` not run | `sudo sshd -T \| grep -i authenticationmethods` must show `publickey,keyboard-interactive` |
| TOTP codes always rejected | Clock skew | `timedatectl` on bastion; chrony must sync to `10.10.10.1` (pfSense NTP) |
| pfSense RADIUS login works but shows no menu | `Class` attribute missing or group name mismatch | Diagnostics → Authentication shows the groups returned; group scope must be *Remote* |
| `harden-ubuntu.sh` stops at "REFUSING" | No SSH key in `authorized_keys` | `ssh-copy-id` first (step 9.1). This guard exists so you can't lock yourself out |
| `apt` fails on srv01 | SERVERS only allows DNS to pfSense and 80/443 out | Check the resolver; `nc -zv archive.ubuntu.com 80` |
| HardeningKitty download fails | win11 not on lab-users, or GitHub blocked | Download the zip on the host and copy it to `windows\tools\` |
