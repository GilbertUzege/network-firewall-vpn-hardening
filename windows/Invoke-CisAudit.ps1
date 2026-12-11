<#
.SYNOPSIS
    Independent CIS compliance audit of the Windows 11 VM with HardeningKitty (Lynis doesn't run on Windows).

.DESCRIPTION
    Downloads HardeningKitty (scipag/HardeningKitty, MIT licence) on first use, runs it in Audit mode
    (read-only) against the CIS Microsoft Windows 11 finding list, and saves a labelled report.
    With -Compare it turns a before and an after report into a Markdown table for the repo.

    HardeningKitty ships CIS *Enterprise* lists. On a standalone VM a few domain-only findings will
    always fail; the before/after delta is what demonstrates the hardening.

.EXAMPLE
    .\Invoke-CisAudit.ps1 -Label before
    .\Harden-Windows.ps1 -Mode Apply ; Restart-Computer
    .\Invoke-CisAudit.ps1 -Label after
    .\Invoke-CisAudit.ps1 -Compare
#>
[CmdletBinding(DefaultParameterSetName = 'Audit')]
param(
    [Parameter(ParameterSetName = 'Audit', Mandatory)][ValidatePattern('^[a-z0-9-]+$')][string]$Label,
    [Parameter(ParameterSetName = 'Compare')][switch]$Compare,
    [string]$FindingList = 'finding_list_cis_microsoft_windows_11_enterprise_24h2_machine.csv',
    [string]$ToolDir = (Join-Path $PSScriptRoot 'tools'),
    [string]$OutDir = (Join-Path $PSScriptRoot 'results')
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $ToolDir, $OutDir | Out-Null

function Get-KittyScore($rows) {
    # Same formula HardeningKitty prints: Passed=4, Low=2, Medium=1, High=0 points, scaled to 1..6
    $p = @($rows | Where-Object Severity -eq 'Passed').Count
    $l = @($rows | Where-Object Severity -eq 'Low').Count
    $m = @($rows | Where-Object Severity -eq 'Medium').Count
    $h = @($rows | Where-Object Severity -eq 'High').Count
    $total = $p + $l + $m + $h
    $score = if ($total) { [math]::Round((($p * 4 + $l * 2 + $m) / ($total * 4)) * 5 + 1, 2) } else { 0 }
    [pscustomobject]@{ Total = $total; Passed = $p; Low = $l; Medium = $m; High = $h; Score = $score
                       PassRate = if ($total) { [math]::Round(100 * $p / $total, 1) } else { 0 } }
}

if ($Compare) {
    $before = Get-ChildItem $OutDir -Filter "hardeningkitty-before-$env:COMPUTERNAME.csv" | Select-Object -First 1
    $after  = Get-ChildItem $OutDir -Filter "hardeningkitty-after-$env:COMPUTERNAME.csv" | Select-Object -First 1
    if (-not $before -or -not $after) { throw "Need hardeningkitty-before-*.csv and hardeningkitty-after-*.csv in $OutDir" }
    $b = Import-Csv $before.FullName; $a = Import-Csv $after.FullName
    $sb = Get-KittyScore $b; $sa = Get-KittyScore $a
    $stillFailing = @{}
    foreach ($r in ($a | Where-Object Severity -ne 'Passed')) { $stillFailing[$r.ID] = $true }
    $fixed = @($b | Where-Object { $_.Severity -ne 'Passed' -and -not $stillFailing.ContainsKey($_.ID) } | ForEach-Object { $_.ID } | Select-Object -Unique)
    $md = @("# HardeningKitty CIS audit: ``$env:COMPUTERNAME``", '',
            "Finding list: ``$FindingList``", '',
            '| Metric | Before | After | Change |', '|---|---|---|---|',
            "| **HardeningKitty score (1-6)** | **$($sb.Score)** | **$($sa.Score)** | **$([math]::Round($sa.Score - $sb.Score, 2))** |",
            "| Checks passed | $($sb.Passed) / $($sb.Total) ($($sb.PassRate)%) | $($sa.Passed) / $($sa.Total) ($($sa.PassRate)%) | +$($sa.Passed - $sb.Passed) |",
            "| High severity failures | $($sb.High) | $($sa.High) | $($sa.High - $sb.High) |",
            "| Medium severity failures | $($sb.Medium) | $($sa.Medium) | $($sa.Medium - $sb.Medium) |",
            "| Low severity failures | $($sb.Low) | $($sa.Low) | $($sa.Low - $sb.Low) |", '',
            "## Findings fixed ($(@($fixed).Count))", '', '| ID | Category | Name |', '|---|---|---|')
    foreach ($id in $fixed) { $r = $b | Where-Object ID -eq $id | Select-Object -First 1; $md += "| $($r.ID) | $($r.Category) | $($r.Name) |" }
    $md += '', '## High severity findings still failing (accepted risk / future work)', '', '| ID | Category | Name | Result | Recommended |', '|---|---|---|---|---|'
    foreach ($r in ($a | Where-Object Severity -eq 'High')) { $md += "| $($r.ID) | $($r.Category) | $($r.Name) | $($r.Result) | $($r.Recommended) |" }
    $outMd = Join-Path $OutDir "hardeningkitty-$env:COMPUTERNAME-comparison.md"
    $md | Set-Content -Encoding UTF8 $outMd
    Write-Host ("Score {0} -> {1} | passed {2} -> {3} of {4} | {5}" -f $sb.Score, $sa.Score, $sb.Passed, $sa.Passed, $sa.Total, $outMd) -ForegroundColor Cyan
    return
}

# --- Audit -------------------------------------------------------------------------------------
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run elevated: many CIS checks (secedit, auditpol) need admin rights.'
}
$kittyDir = Get-ChildItem $ToolDir -Directory -Filter 'HardeningKitty*' -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $kittyDir) {
    Write-Host '[+] Downloading HardeningKitty from github.com/scipag/HardeningKitty'
    $zip = Join-Path $ToolDir 'HardeningKitty.zip'
    Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/scipag/HardeningKitty/archive/refs/heads/master.zip' -OutFile $zip
    Expand-Archive -Path $zip -DestinationPath $ToolDir -Force
    Remove-Item $zip
    $kittyDir = Get-ChildItem $ToolDir -Directory -Filter 'HardeningKitty*' | Select-Object -First 1
    Get-ChildItem $kittyDir.FullName -Recurse | Unblock-File
}
Import-Module (Join-Path $kittyDir.FullName 'HardeningKitty.psd1') -Force
$list = Join-Path $kittyDir.FullName "lists\$FindingList"
if (-not (Test-Path $list)) { throw "Finding list not found: $list. Pick one from $($kittyDir.FullName)\lists" }

$report = Join-Path $OutDir "hardeningkitty-$Label-$env:COMPUTERNAME.csv"
$log    = Join-Path $OutDir "hardeningkitty-$Label-$env:COMPUTERNAME.log"
Remove-Item $report, $log -ErrorAction SilentlyContinue
Invoke-HardeningKitty -Mode Audit -Log -LogFile $log -Report -ReportFile $report -FileFindingList $list -SkipRestorePoint

$s = Get-KittyScore (Import-Csv $report)
Write-Host ''
Write-Host ("[{0}] HardeningKitty score {1}/6 | passed {2}/{3} ({4}%) | high {5} medium {6} low {7}" -f $Label, $s.Score, $s.Passed, $s.Total, $s.PassRate, $s.High, $s.Medium, $s.Low) -ForegroundColor Cyan
Write-Host "Report: $report"
