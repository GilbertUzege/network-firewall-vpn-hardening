<#
.SYNOPSIS
    Builds the VirtualBox side of the Network Firewall & VPN Hardening lab.

.DESCRIPTION
    Run on the Windows host in PowerShell (no admin rights needed), from the repo's virtualbox\ folder.
    Stages, run in order:

      -Stage Networks   Create the NAT Network "lab-wan" (the lab's "internet").
      -Stage Create     Create empty VMs "pfsense" and "ubuntu-base" and attach the install ISOs.
      -Stage Clone      After Ubuntu is installed on ubuntu-base and it is shut down: linked-clone
                        it into sw01, srv01 and bastion, and wire up every NIC.
      -Stage Attach     Re-cable your existing Windows 11 and Kali VMs into the lab.
      -Stage Status     Print every lab VM's NIC wiring (handy screenshot).

    Internal networks (lab-trunk, lab-mgmt, lab-users, lab-servers, lab-guest) do not need to be
    created: VirtualBox creates an internal network the first time a NIC references its name.

.EXAMPLE
    .\New-LabVMs.ps1 -Stage Networks
    .\New-LabVMs.ps1 -Stage Create -PfSenseIso C:\ISO\pfSense-CE-2.9.0-RELEASE-amd64.iso -UbuntuIso C:\ISO\ubuntu-24.04.3-live-server-amd64.iso
    .\New-LabVMs.ps1 -Stage Clone
    .\New-LabVMs.ps1 -Stage Attach -WindowsVm "WIN11" -KaliVm "kali-linux"
    .\New-LabVMs.ps1 -Stage Status
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Networks', 'Create', 'Clone', 'Attach', 'Status')]
    [string]$Stage,

    [string]$PfSenseIso,
    [string]$UbuntuIso,
    [string]$WindowsVm = 'win11',
    [string]$KaliVm = 'kali',
    [string]$VmFolder = (Join-Path $HOME 'VirtualBox VMs\fw-vpn-lab'),
    [string]$VBoxManage = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path $VBoxManage)) {
    $cmd = Get-Command VBoxManage -ErrorAction SilentlyContinue
    if ($cmd) { $VBoxManage = $cmd.Source } else { throw "VBoxManage not found. Pass -VBoxManage <path>." }
}

function VBox {
    # Runs VBoxManage and stops the script if it fails.
    & $VBoxManage @args
    if ($LASTEXITCODE -ne 0) { throw "VBoxManage $($args -join ' ') failed (exit $LASTEXITCODE)" }
}

function Test-VmExists([string]$Name) {
    $list = & $VBoxManage list vms
    return [bool]($list | Select-String -SimpleMatch "`"$Name`"")
}

function New-EmptyVm {
    param([string]$Name, [string]$OsType, [int]$MemoryMB, [int]$DiskMB, [string]$Iso)
    if (Test-VmExists $Name) { Write-Host "[skip] $Name already exists"; return }
    Write-Host "[+] Creating $Name"
    VBox createvm --name $Name --ostype $OsType --basefolder $VmFolder --register
    VBox modifyvm $Name --memory $MemoryMB --cpus 1 --vram 16 --graphicscontroller vmsvga --audio-enabled off --usb-ohci off --boot1 dvd --boot2 disk --boot3 none --boot4 none
    $disk = Join-Path $VmFolder "$Name\$Name.vdi"
    VBox createmedium disk --filename $disk --size $DiskMB --format VDI
    VBox storagectl $Name --name SATA --add sata --controller IntelAhci --portcount 2
    VBox storageattach $Name --storagectl SATA --port 0 --device 0 --type hdd --medium $disk
    if ($Iso) {
        if (-not (Test-Path $Iso)) { throw "ISO not found: $Iso" }
        VBox storageattach $Name --storagectl SATA --port 1 --device 0 --type dvddrive --medium $Iso
    }
}

function Set-Nic {
    # Wires NIC number $N of VM $Vm to an internal network or the NAT network.
    param([string]$Vm, [int]$N, [string]$Mode, [string]$Network, [switch]$Promisc)
    $nicArgs = @("--nic$N", $Mode, "--nic-type$N", '82540EM', "--cable-connected$N", 'on')
    switch ($Mode) {
        'intnet'     { $nicArgs += @("--intnet$N", $Network) }
        'natnetwork' { $nicArgs += @("--nat-network$N", $Network) }
    }
    # Switch and firewall trunk ports must accept frames for other MAC addresses.
    $nicArgs += @("--nic-promisc$N", ($(if ($Promisc) { 'allow-all' } else { 'deny' })))
    VBox modifyvm $Vm @nicArgs
}

function Clear-Nics([string]$Vm) {
    foreach ($n in 1..8) { VBox modifyvm $Vm "--nic$n" none }
}

switch ($Stage) {

    'Networks' {
        $existing = & $VBoxManage natnetwork list
        if ($existing | Select-String -SimpleMatch 'lab-wan') {
            Write-Host '[skip] NAT Network lab-wan already exists'
        } else {
            Write-Host '[+] Creating NAT Network lab-wan (10.0.2.0/24, DHCP on)'
            VBox natnetwork add --netname lab-wan --network '10.0.2.0/24' --enable --dhcp on
        }
        & $VBoxManage natnetwork start --netname lab-wan 2>$null | Out-Null   # harmless if already running
        Write-Host 'Done. Internal networks are created automatically when VMs reference them.'
    }

    'Create' {
        if (-not $PfSenseIso -or -not $UbuntuIso) { throw 'Pass -PfSenseIso and -UbuntuIso' }
        New-Item -ItemType Directory -Force -Path $VmFolder | Out-Null

        New-EmptyVm -Name 'pfsense' -OsType 'FreeBSD_64' -MemoryMB 1024 -DiskMB 16384 -Iso $PfSenseIso
        Clear-Nics 'pfsense'
        Set-Nic -Vm 'pfsense' -N 1 -Mode natnetwork -Network 'lab-wan'          # em0 = WAN
        Set-Nic -Vm 'pfsense' -N 2 -Mode intnet -Network 'lab-trunk' -Promisc    # em1 = VLAN trunk

        New-EmptyVm -Name 'ubuntu-base' -OsType 'Ubuntu_64' -MemoryMB 2048 -DiskMB 20480 -Iso $UbuntuIso
        Clear-Nics 'ubuntu-base'
        # The base image needs internet during install and patching; clones get rewired later.
        Set-Nic -Vm 'ubuntu-base' -N 1 -Mode nat
        Write-Host ''
        Write-Host 'Next: install pfSense and Ubuntu (see LAB-GUIDE step 2-3), shut ubuntu-base down,'
        Write-Host 'take a snapshot named "clean", then run:  .\New-LabVMs.ps1 -Stage Clone'
    }

    'Clone' {
        if (-not (Test-VmExists 'ubuntu-base')) { throw 'ubuntu-base not found. Run -Stage Create first.' }
        $snaps = & $VBoxManage snapshot ubuntu-base list --machinereadable 2>$null
        if (-not ($snaps | Select-String -SimpleMatch '"clean"')) {
            Write-Host '[+] Taking snapshot "clean" of ubuntu-base'
            VBox snapshot ubuntu-base take clean
        }
        $plan = @(
            @{ Name = 'sw01';    Mem = 1024  },
            @{ Name = 'srv01';   Mem = 1536 },
            @{ Name = 'bastion'; Mem = 1024 }
        )
        foreach ($vm in $plan) {
            if (Test-VmExists $vm.Name) { Write-Host "[skip] $($vm.Name) already exists"; continue }
            Write-Host "[+] Linked clone ubuntu-base -> $($vm.Name)"
            VBox clonevm ubuntu-base --snapshot clean --options link --name $vm.Name --basefolder $VmFolder --register
            VBox modifyvm $vm.Name --memory $vm.Mem
            Clear-Nics $vm.Name
        }
        # sw01: NIC1 trunk to pfSense, NIC2-5 access ports. NIC5 can only be set from the CLI.
        Set-Nic -Vm 'sw01' -N 1 -Mode intnet -Network 'lab-trunk'   -Promisc
        Set-Nic -Vm 'sw01' -N 2 -Mode intnet -Network 'lab-mgmt'    -Promisc
        Set-Nic -Vm 'sw01' -N 3 -Mode intnet -Network 'lab-users'   -Promisc
        Set-Nic -Vm 'sw01' -N 4 -Mode intnet -Network 'lab-servers' -Promisc
        Set-Nic -Vm 'sw01' -N 5 -Mode intnet -Network 'lab-guest'   -Promisc
        # Servers: one NIC on their access network.
        Set-Nic -Vm 'srv01'   -N 1 -Mode intnet -Network 'lab-servers'
        Set-Nic -Vm 'bastion' -N 1 -Mode intnet -Network 'lab-mgmt'
        Write-Host 'Done. Run -Stage Status to review the wiring.'
    }

    'Attach' {
        foreach ($name in @($WindowsVm, $KaliVm)) {
            if (-not (Test-VmExists $name)) { throw "VM '$name' not found. Pass -WindowsVm / -KaliVm with your VM names." }
        }
        Write-Host "[+] $WindowsVm -> lab-mgmt (setup phase; the guide moves it to lab-users later)"
        Clear-Nics $WindowsVm
        Set-Nic -Vm $WindowsVm -N 1 -Mode intnet -Network 'lab-mgmt'
        Write-Host "[+] $KaliVm -> lab-wan (outside the firewall)"
        Clear-Nics $KaliVm
        Set-Nic -Vm $KaliVm -N 1 -Mode natnetwork -Network 'lab-wan'
        Write-Host 'Tip: snapshot both VMs first if you want to restore their old networking later.'
    }

    'Status' {
        $vms = @('pfsense', 'sw01', 'srv01', 'bastion', $WindowsVm, $KaliVm)
        foreach ($vm in $vms) {
            if (-not (Test-VmExists $vm)) { Write-Host ("{0,-10} (not created)" -f $vm); continue }
            $info = & $VBoxManage showvminfo $vm --machinereadable
            $state = ($info | Select-String '^VMState=').ToString().Split('=')[1].Trim('"')
            Write-Host ("{0,-10} state={1}" -f $vm, $state)
            foreach ($n in 1..8) {
                $mode = $info | Select-String "^nic$n="
                if (-not $mode) { continue }
                $mode = $mode.ToString().Split('=')[1].Trim('"')
                if ($mode -eq 'none') { continue }
                $net = ''
                $i = $info | Select-String "^intnet$n="
                $nn = $info | Select-String "^(nat-network|natnetwork|natnet)$n="
                if ($i) { $net = $i.ToString().Split('=')[1].Trim('"') }
                elseif ($nn) { $net = $nn.ToString().Split('=')[1].Trim('"') }
                $mac = ($info | Select-String "^macaddress$n=").ToString().Split('=')[1].Trim('"')
                $promisc = $info | Select-String "^(nic-promisc|nicpromisc)$n="
                $p = if ($promisc) { $promisc.ToString().Split('=')[1].Trim('"') } else { '' }
                Write-Host ("    nic{0}: {1,-10} {2,-12} mac={3} promisc={4}" -f $n, $mode, $net, $mac, $p)
            }
        }
    }
}
