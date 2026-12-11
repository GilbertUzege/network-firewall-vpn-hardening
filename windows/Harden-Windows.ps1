<#
.SYNOPSIS
    Audit or apply a CIS Microsoft Windows 11 Stand-alone Benchmark (Level 1) baseline subset.

.DESCRIPTION
    Covers about 110 Level 1 checks: password and lockout policy, advanced audit policy,
    LSA/NTLM hardening, UAC, SMB signing and SMBv1 removal, LLMNR/NetBIOS, RDP, WinRM, Defender
    Firewall, AutoRun, PowerShell logging and event log sizes.

    -Mode Audit  (default) reports compliance only; nothing is changed.
    -Mode Apply  backs up current settings, applies the baseline and then re-audits.

    The full compliance score is measured independently with HardeningKitty and the official
    CIS finding list (see LAB-GUIDE step 9). This script is the *remediation*; HardeningKitty is the *audit*.

    Run in an elevated PowerShell on the Windows 11 lab VM (standalone/workgroup, NOT domain-joined;
    on a domain, settings like these belong in Group Policy).

.EXAMPLE
    Set-ExecutionPolicy -Scope Process Bypass
    .\Harden-Windows.ps1                 # audit
    .\Harden-Windows.ps1 -Mode Apply     # remediate (then reboot)
#>
[CmdletBinding()]
param(
    [ValidateSet('Audit', 'Apply')][string]$Mode = 'Audit',
    [string]$MgmtSubnet = '10.10.10.0/24',
    [string]$OutDir = (Join-Path $PSScriptRoot 'results')
)

$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an elevated (Administrator) PowerShell.'
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

# ------------------------------------------------------------------------------------------------
# 1. Registry-based controls: Section, Title, Path, Name, Type, Value
# ------------------------------------------------------------------------------------------------
$lsa  = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$sys  = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$fw   = 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall'
$ts   = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
$winrm = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM'

$registryControls = @(
    # --- 2.3 Security Options ----------------------------------------------------------------
    @{ S='2.3.1';  T='Accounts: Limit local use of blank passwords to console only'; P=$lsa; N='LimitBlankPasswordUse'; Ty='DWord'; V=1 }
    @{ S='2.3.2';  T='Audit: Force audit policy subcategory settings'; P=$lsa; N='SCENoApplyLegacyAuditPolicy'; Ty='DWord'; V=1 }
    @{ S='2.3.7';  T="Interactive logon: Don't display last signed-in"; P=$sys; N='DontDisplayLastUserName'; Ty='DWord'; V=1 }
    @{ S='2.3.7';  T='Interactive logon: Machine inactivity limit (900s)'; P=$sys; N='InactivityTimeoutSecs'; Ty='DWord'; V=900 }
    @{ S='2.3.7';  T='Interactive logon: Message title for users'; P=$sys; N='LegalNoticeCaption'; Ty='String'; V='Authorized use only' }
    @{ S='2.3.7';  T='Interactive logon: Message text for users'; P=$sys; N='LegalNoticeText'; Ty='String'; V='All activity on this system is logged and monitored.' }
    @{ S='2.3.8';  T='MS network client: Digitally sign communications (always)'; P='HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; N='RequireSecuritySignature'; Ty='DWord'; V=1 }
    @{ S='2.3.8';  T='MS network client: Send unencrypted password to 3rd-party SMB servers = Disabled'; P='HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'; N='EnablePlainTextPassword'; Ty='DWord'; V=0 }
    @{ S='2.3.9';  T='MS network server: Digitally sign communications (always)'; P='HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; N='RequireSecuritySignature'; Ty='DWord'; V=1 }
    @{ S='2.3.10'; T='Network access: No anonymous enumeration of SAM accounts'; P=$lsa; N='RestrictAnonymousSAM'; Ty='DWord'; V=1 }
    @{ S='2.3.10'; T='Network access: No anonymous enumeration of SAM accounts and shares'; P=$lsa; N='RestrictAnonymous'; Ty='DWord'; V=1 }
    @{ S='2.3.10'; T='Network access: Let Everyone permissions apply to anonymous = Disabled'; P=$lsa; N='EveryoneIncludesAnonymous'; Ty='DWord'; V=0 }
    @{ S='2.3.10'; T='Network access: Restrict anonymous access to Named Pipes and Shares'; P='HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; N='RestrictNullSessAccess'; Ty='DWord'; V=1 }
    @{ S='2.3.11'; T='Network security: Do not store LAN Manager hash'; P=$lsa; N='NoLMHash'; Ty='DWord'; V=1 }
    @{ S='2.3.11'; T='Network security: LAN Manager auth level = NTLMv2 only, refuse LM & NTLM'; P=$lsa; N='LmCompatibilityLevel'; Ty='DWord'; V=5 }
    @{ S='2.3.11'; T='Network security: Minimum session security for NTLM SSP clients'; P="$lsa\MSV1_0"; N='NTLMMinClientSec'; Ty='DWord'; V=537395200 }
    @{ S='2.3.11'; T='Network security: Minimum session security for NTLM SSP servers'; P="$lsa\MSV1_0"; N='NTLMMinServerSec'; Ty='DWord'; V=537395200 }
    @{ S='2.3.17'; T='UAC: Admin Approval Mode for the built-in Administrator'; P=$sys; N='FilterAdministratorToken'; Ty='DWord'; V=1 }
    @{ S='2.3.17'; T='UAC: Elevation prompt for admins = consent on secure desktop'; P=$sys; N='ConsentPromptBehaviorAdmin'; Ty='DWord'; V=2 }
    @{ S='2.3.17'; T='UAC: Elevation prompt for standard users = automatically deny'; P=$sys; N='ConsentPromptBehaviorUser'; Ty='DWord'; V=0 }
    @{ S='2.3.17'; T='UAC: Run all administrators in Admin Approval Mode'; P=$sys; N='EnableLUA'; Ty='DWord'; V=1 }
    @{ S='2.3.17'; T='UAC: Switch to the secure desktop when prompting'; P=$sys; N='PromptOnSecureDesktop'; Ty='DWord'; V=1 }
    # --- 9 Windows Defender Firewall -----------------------------------------------------------
    foreach ($fwProfile in 'DomainProfile', 'PrivateProfile', 'PublicProfile') {
        @{ S='9'; T="Firewall ${fwProfile}: state = On"; P="$fw\$fwProfile"; N='EnableFirewall'; Ty='DWord'; V=1 }
        @{ S='9'; T="Firewall ${fwProfile}: inbound = Block (default)"; P="$fw\$fwProfile"; N='DefaultInboundAction'; Ty='DWord'; V=1 }
        @{ S='9'; T="Firewall ${fwProfile}: outbound = Allow (default)"; P="$fw\$fwProfile"; N='DefaultOutboundAction'; Ty='DWord'; V=0 }
        @{ S='9'; T="Firewall ${fwProfile}: log dropped packets"; P="$fw\$fwProfile\Logging"; N='LogDroppedPackets'; Ty='DWord'; V=1 }
        @{ S='9'; T="Firewall ${fwProfile}: log successful connections"; P="$fw\$fwProfile\Logging"; N='LogSuccessfulConnections'; Ty='DWord'; V=1 }
        @{ S='9'; T="Firewall ${fwProfile}: log size 16384 KB"; P="$fw\$fwProfile\Logging"; N='LogFileSize'; Ty='DWord'; V=16384 }
    }
    # --- 18 Administrative Templates ----------------------------------------------------------
    @{ S='18.1';  T='Prevent enabling lock screen camera'; P='HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization'; N='NoLockScreenCamera'; Ty='DWord'; V=1 }
    @{ S='18.1';  T='Prevent enabling lock screen slide show'; P='HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization'; N='NoLockScreenSlideshow'; Ty='DWord'; V=1 }
    @{ S='18.4';  T='Configure SMB v1 server = Disabled'; P='HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'; N='SMB1'; Ty='DWord'; V=0 }
    @{ S='18.4';  T='Enable Structured Exception Handling Overwrite Protection (SEHOP)'; P='HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel'; N='DisableExceptionChainValidation'; Ty='DWord'; V=0 }
    @{ S='18.4';  T='NetBT NodeType = P-node (no NetBIOS broadcasts)'; P='HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters'; N='NodeType'; Ty='DWord'; V=2 }
    @{ S='18.4';  T='WDigest Authentication = Disabled (no cleartext creds in LSASS)'; P='HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'; N='UseLogonCredential'; Ty='DWord'; V=0 }
    @{ S='18.4';  T='LSA protection (RunAsPPL)'; P=$lsa; N='RunAsPPL'; Ty='DWord'; V=1 }
    @{ S='18.6';  T='Turn off multicast name resolution (LLMNR)'; P='HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'; N='EnableMulticast'; Ty='DWord'; V=0 }
    @{ S='18.6';  T='Enable insecure guest logons = Disabled'; P='HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation'; N='AllowInsecureGuestAuth'; Ty='DWord'; V=0 }
    @{ S='18.9';  T='Include command line in process creation events'; P="$sys\Audit"; N='ProcessCreationIncludeCmdLine_Enabled'; Ty='DWord'; V=1 }
    @{ S='18.9';  T='Configure Offer Remote Assistance = Disabled'; P=$ts; N='fAllowUnsolicited'; Ty='DWord'; V=0 }
    @{ S='18.9';  T='Configure Solicited Remote Assistance = Disabled'; P=$ts; N='fAllowToGetHelp'; Ty='DWord'; V=0 }
    @{ S='18.10'; T='AutoPlay: disallow for non-volume devices'; P='HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer'; N='NoAutoplayfornonVolume'; Ty='DWord'; V=1 }
    @{ S='18.10'; T='AutoRun default behaviour = do not execute'; P='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'; N='NoAutorun'; Ty='DWord'; V=1 }
    @{ S='18.10'; T='Turn off AutoPlay on all drives'; P='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'; N='NoDriveTypeAutoRun'; Ty='DWord'; V=255 }
    @{ S='18.10'; T='Event Log: Application max size 32768 KB'; P='HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application'; N='MaxSize'; Ty='DWord'; V=32768 }
    @{ S='18.10'; T='Event Log: Security max size 196608 KB'; P='HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security'; N='MaxSize'; Ty='DWord'; V=196608 }
    @{ S='18.10'; T='Event Log: System max size 32768 KB'; P='HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\System'; N='MaxSize'; Ty='DWord'; V=32768 }
    @{ S='18.10'; T='Defender: detect potentially unwanted applications (PUA) = Block'; P='HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'; N='PUAProtection'; Ty='DWord'; V=1 }
    @{ S='18.10'; T='Windows Installer: Always install with elevated privileges = Disabled'; P='HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer'; N='AlwaysInstallElevated'; Ty='DWord'; V=0 }
    @{ S='18.10'; T='PowerShell Script Block Logging = Enabled'; P='HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; N='EnableScriptBlockLogging'; Ty='DWord'; V=1 }
    @{ S='18.10'; T='RDP: Do not allow passwords to be saved'; P=$ts; N='DisablePasswordSaving'; Ty='DWord'; V=1 }
    @{ S='18.10'; T='RDP: Do not allow drive redirection'; P=$ts; N='fDisableCdm'; Ty='DWord'; V=1 }
    @{ S='18.10'; T='RDP: Always prompt for password upon connection'; P=$ts; N='fPromptForPassword'; Ty='DWord'; V=1 }
    @{ S='18.10'; T='RDP: Require secure RPC communication'; P=$ts; N='fEncryptRPCTraffic'; Ty='DWord'; V=1 }
    @{ S='18.10'; T='RDP: Require SSL security layer'; P=$ts; N='SecurityLayer'; Ty='DWord'; V=2 }
    @{ S='18.10'; T='RDP: Require Network Level Authentication'; P=$ts; N='UserAuthentication'; Ty='DWord'; V=1 }
    @{ S='18.10'; T='RDP: Client connection encryption level = High'; P=$ts; N='MinEncryptionLevel'; Ty='DWord'; V=3 }
    @{ S='18.10'; T='WinRM client: Allow Basic authentication = Disabled'; P="$winrm\Client"; N='AllowBasic'; Ty='DWord'; V=0 }
    @{ S='18.10'; T='WinRM client: Allow unencrypted traffic = Disabled'; P="$winrm\Client"; N='AllowUnencryptedTraffic'; Ty='DWord'; V=0 }
    @{ S='18.10'; T='WinRM client: Disallow Digest authentication'; P="$winrm\Client"; N='AllowDigest'; Ty='DWord'; V=0 }
    @{ S='18.10'; T='WinRM service: Allow Basic authentication = Disabled'; P="$winrm\Service"; N='AllowBasic'; Ty='DWord'; V=0 }
    @{ S='18.10'; T='WinRM service: Allow unencrypted traffic = Disabled'; P="$winrm\Service"; N='AllowUnencryptedTraffic'; Ty='DWord'; V=0 }
    @{ S='18.10'; T='WinRM service: Disallow WinRM from storing RunAs credentials'; P="$winrm\Service"; N='DisableRunAs'; Ty='DWord'; V=1 }
)

# ------------------------------------------------------------------------------------------------
# 2. Account policies (secedit): CIS section 1
# ------------------------------------------------------------------------------------------------
$accountPolicy = [ordered]@{
    'PasswordHistorySize'       = @{ S='1.1.1'; T='Enforce password history = 24';            V=24 }
    'MaximumPasswordAge'        = @{ S='1.1.2'; T='Maximum password age = 365 days';          V=365 }
    'MinimumPasswordAge'        = @{ S='1.1.3'; T='Minimum password age = 1 day';             V=1 }
    'MinimumPasswordLength'     = @{ S='1.1.4'; T='Minimum password length = 14';             V=14 }
    'PasswordComplexity'        = @{ S='1.1.5'; T='Password must meet complexity requirements'; V=1 }
    'ClearTextPassword'         = @{ S='1.1.7'; T='Store passwords using reversible encryption = Disabled'; V=0 }
    'LockoutBadCount'           = @{ S='1.2.2'; T='Account lockout threshold = 5';            V=5 }
    'LockoutDuration'           = @{ S='1.2.1'; T='Account lockout duration = 15 minutes';    V=15 }
    'AllowAdministratorLockout' = @{ S='1.2.3'; T='Allow Administrator account lockout';      V=1 }
    'ResetLockoutCount'         = @{ S='1.2.4'; T='Reset lockout counter after 15 minutes';   V=15 }
    'EnableGuestAccount'        = @{ S='2.3.1'; T='Accounts: Guest account status = Disabled'; V=0 }
}

# ------------------------------------------------------------------------------------------------
# 3. Advanced audit policy (auditpol, GUIDs so it works on any display language): CIS section 17
# ------------------------------------------------------------------------------------------------
$g = '-69AE-11D9-BED3-505054503030'
$auditPolicy = @(
    @{ S='17.1.1'; T='Credential Validation';            G="{0CCE923F$g}"; Want='Success and Failure' }
    @{ S='17.2.5'; T='Security Group Management';        G="{0CCE9237$g}"; Want='Success' }
    @{ S='17.2.6'; T='User Account Management';          G="{0CCE9235$g}"; Want='Success and Failure' }
    @{ S='17.3.1'; T='Plug and Play Events';             G="{0CCE9248$g}"; Want='Success' }
    @{ S='17.3.2'; T='Process Creation';                 G="{0CCE922B$g}"; Want='Success' }
    @{ S='17.5.1'; T='Account Lockout';                  G="{0CCE9217$g}"; Want='Failure' }
    @{ S='17.5.3'; T='Logoff';                           G="{0CCE9216$g}"; Want='Success' }
    @{ S='17.5.4'; T='Logon';                            G="{0CCE9215$g}"; Want='Success and Failure' }
    @{ S='17.5.5'; T='Other Logon/Logoff Events';        G="{0CCE921C$g}"; Want='Success and Failure' }
    @{ S='17.5.6'; T='Special Logon';                    G="{0CCE921B$g}"; Want='Success' }
    @{ S='17.6.1'; T='Detailed File Share';              G="{0CCE9244$g}"; Want='Failure' }
    @{ S='17.6.2'; T='File Share';                       G="{0CCE9224$g}"; Want='Success and Failure' }
    @{ S='17.6.3'; T='Other Object Access Events';       G="{0CCE9227$g}"; Want='Success and Failure' }
    @{ S='17.6.4'; T='Removable Storage';                G="{0CCE9245$g}"; Want='Success and Failure' }
    @{ S='17.7.1'; T='Audit Policy Change';              G="{0CCE922F$g}"; Want='Success' }
    @{ S='17.7.2'; T='Authentication Policy Change';     G="{0CCE9230$g}"; Want='Success' }
    @{ S='17.7.4'; T='MPSSVC Rule-Level Policy Change';  G="{0CCE9232$g}"; Want='Success and Failure' }
    @{ S='17.8.1'; T='Sensitive Privilege Use';          G="{0CCE9228$g}"; Want='Success and Failure' }
    @{ S='17.9.3'; T='Security State Change';            G="{0CCE9210$g}"; Want='Success' }
    @{ S='17.9.4'; T='Security System Extension';        G="{0CCE9211$g}"; Want='Success' }
    @{ S='17.9.5'; T='System Integrity';                 G="{0CCE9212$g}"; Want='Success and Failure' }
)

# ------------------------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------------------------
function Get-RegValue([string]$Path, [string]$Name) {
    try { return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { return $null }
}

function Get-SeceditPolicy {
    $tmp = Join-Path $env:TEMP "secpol-$stamp.inf"
    secedit /export /cfg $tmp /areas SECURITYPOLICY /quiet | Out-Null
    $map = @{}
    foreach ($line in Get-Content $tmp) {
        if ($line -match '^\s*(\w+)\s*=\s*(.+?)\s*$') { $map[$matches[1]] = $matches[2].Trim('"') }
    }
    Remove-Item $tmp -Force
    return $map
}

function Get-AuditSetting([string]$Guid) {
    # /r = CSV report. "Inclusion Setting" is e.g. "Success and Failure" / "No Auditing" (English UI)
    $csv = auditpol /get /subcategory:$Guid /r | Where-Object { $_.Trim() } | ConvertFrom-Csv
    return ($csv | Select-Object -First 1).'Inclusion Setting'
}

function Get-OptionalFeatureState([string]$Name) {
    try { return (Get-WindowsOptionalFeature -Online -FeatureName $Name -ErrorAction Stop).State.ToString() } catch { return 'NotPresent' }
}

function Invoke-Audit {
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($c in $registryControls) {
        $actual = Get-RegValue $c.P $c.N
        $rows.Add([pscustomobject]@{ Section=$c.S; Control=$c.T; Expected="$($c.V)"; Actual=$(if ($null -eq $actual) { '(not set)' } else { "$actual" }); Compliant=("$actual" -eq "$($c.V)") })
    }
    $sec = Get-SeceditPolicy
    foreach ($k in $accountPolicy.Keys) {
        $c = $accountPolicy[$k]; $actual = $sec[$k]
        $rows.Add([pscustomobject]@{ Section=$c.S; Control=$c.T; Expected="$($c.V)"; Actual=$(if ($null -eq $actual) { '(not set)' } else { $actual }); Compliant=("$actual" -eq "$($c.V)") })
    }
    foreach ($a in $auditPolicy) {
        $actual = Get-AuditSetting $a.G
        $ok = switch ($a.Want) {
            'Success and Failure' { $actual -eq 'Success and Failure' }
            'Success'             { $actual -match 'Success' }
            'Failure'             { $actual -match 'Failure' }
        }
        $rows.Add([pscustomobject]@{ Section=$a.S; Control="Audit $($a.T)"; Expected="includes $($a.Want)"; Actual=$actual; Compliant=[bool]$ok })
    }
    foreach ($f in @(@{ N='SMB1Protocol'; T='SMBv1 feature removed' }, @{ N='MicrosoftWindowsPowerShellV2Root'; T='PowerShell 2.0 engine removed (downgrade attacks)' })) {
        $state = Get-OptionalFeatureState $f.N
        $rows.Add([pscustomobject]@{ Section='18.x'; Control=$f.T; Expected='Disabled'; Actual=$state; Compliant=($state -in 'Disabled', 'DisabledWithPayloadRemoved', 'NotPresent') })
    }
    $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
    $rows.Add([pscustomobject]@{ Section='18.10'; Control='Defender real-time protection on'; Expected='True'; Actual="$($mp.RealTimeProtectionEnabled)"; Compliant=[bool]$mp.RealTimeProtectionEnabled })
    $rdpRules = Get-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction SilentlyContinue | Where-Object Enabled -eq 'True'
    $rdpScope = ($rdpRules | Get-NetFirewallAddressFilter | Select-Object -ExpandProperty RemoteAddress -Unique) -join ','
    $rdpOk = (-not $rdpRules) -or ($rdpScope -eq $MgmtSubnet -or $rdpScope -eq ($MgmtSubnet -replace '/24', '/255.255.255.0'))
    $rows.Add([pscustomobject]@{ Section='lab'; Control="RDP firewall rules scoped to MGMT ($MgmtSubnet) or disabled"; Expected=$MgmtSubnet; Actual=$(if ($rdpRules) { $rdpScope } else { 'RDP rules disabled' }); Compliant=[bool]$rdpOk })
    return $rows
}

function Invoke-Apply {
    $backup = Join-Path $OutDir "backup-$stamp"
    New-Item -ItemType Directory -Force -Path $backup | Out-Null
    Write-Host "[+] Backing up current settings to $backup"
    try { Checkpoint-Computer -Description "Before CIS hardening $stamp" -RestorePointType MODIFY_SETTINGS -ErrorAction Stop } catch { Write-Warning "No restore point created: $($_.Exception.Message). Take a VirtualBox snapshot instead." }
    secedit /export /cfg (Join-Path $backup 'secpol.inf') /quiet | Out-Null
    auditpol /backup /file:(Join-Path $backup 'auditpol.csv') | Out-Null
    $i = 0
    foreach ($p in ($registryControls | ForEach-Object { $_.P } | Sort-Object -Unique)) {
        if (-not (Test-Path $p)) { continue }   # key doesn't exist yet: nothing to back up
        $regPath = $p -replace '^HKLM:\\', 'HKLM\'
        $i++
        try { & reg.exe export $regPath (Join-Path $backup ("reg-{0:d3}.reg" -f $i)) /y | Out-Null } catch { Write-Warning "Backup of $regPath failed" }
    }

    Write-Host '[+] Registry controls'
    foreach ($c in $registryControls) {
        if (-not (Test-Path $c.P)) { New-Item -Path $c.P -Force | Out-Null }
        New-ItemProperty -Path $c.P -Name $c.N -PropertyType $c.Ty -Value $c.V -Force | Out-Null
    }

    Write-Host '[+] Account policies (secedit)'
    $inf = Join-Path $env:TEMP "cis-account-$stamp.inf"
    $body = @('[Unicode]', 'Unicode=yes', '[System Access]')
    foreach ($k in $accountPolicy.Keys) { $body += "$k = $($accountPolicy[$k].V)" }
    $body += @('[Version]', 'signature="$CHICAGO$"', 'Revision=1')
    $body | Set-Content -Encoding Unicode $inf
    secedit /configure /db (Join-Path $env:TEMP "cis-$stamp.sdb") /cfg $inf /areas SECURITYPOLICY /quiet | Out-Null
    Remove-Item $inf -Force

    Write-Host '[+] Advanced audit policy (auditpol)'
    foreach ($a in $auditPolicy) {
        $succ = if ($a.Want -match 'Success') { 'enable' } else { 'disable' }
        $fail = if ($a.Want -match 'Failure') { 'enable' } else { 'disable' }
        auditpol /set /subcategory:$($a.G) /success:$succ /failure:$fail | Out-Null
    }

    Write-Host '[+] Removing SMBv1 and PowerShell 2.0'
    foreach ($f in 'SMB1Protocol', 'MicrosoftWindowsPowerShellV2Root') {
        if ((Get-OptionalFeatureState $f) -eq 'Enabled') { Disable-WindowsOptionalFeature -Online -FeatureName $f -NoRestart | Out-Null }
    }

    Write-Host '[+] Defender and firewall (local store, takes effect immediately)'
    Set-MpPreference -DisableRealtimeMonitoring $false -PUAProtection Enabled
    Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -LogBlocked True -LogAllowed True -LogMaxSizeKilobytes 16384
    # Remote Desktop group (language-independent resource ID): only reachable from MGMT
    Get-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction SilentlyContinue | Set-NetFirewallRule -RemoteAddress $MgmtSubnet
}

# ------------------------------------------------------------------------------------------------
if ($Mode -eq 'Apply') { Invoke-Apply }

$rows = Invoke-Audit
$csvPath = Join-Path $OutDir ("windows-cis-{0}-{1}-{2}.csv" -f $env:COMPUTERNAME, $Mode.ToLower(), $stamp)
$rows | Export-Csv -NoTypeInformation -Encoding UTF8 $csvPath
$rows | Format-Table Section, Control, Expected, Actual, Compliant -AutoSize | Out-String -Width 220 | Write-Host
$ok = ($rows | Where-Object Compliant).Count
$pct = [math]::Round(100 * $ok / $rows.Count, 1)
Write-Host ("Compliant: {0}/{1} ({2}%)  ->  {3}" -f $ok, $rows.Count, $pct, $csvPath) -ForegroundColor Cyan
if ($Mode -eq 'Apply') { Write-Host 'Reboot now so LSA protection, SMB and feature changes take effect, then re-run the audit and HardeningKitty.' -ForegroundColor Yellow }
