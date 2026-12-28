<#
.SYNOPSIS
    Windows version of segmentation-test.sh: tests the firewall policy from the USERS or GUEST zone.

.EXAMPLE
    .\Test-Segmentation.ps1 -Zone users      # win11 on lab-users
    .\Test-Segmentation.ps1 -Zone guest      # after moving win11's NIC to lab-guest
#>
param(
    [Parameter(Mandatory)][ValidateSet('users', 'guest', 'mgmt')][string]$Zone,
    [string]$Matrix = (Join-Path $PSScriptRoot 'expected-matrix.csv'),
    [int]$TimeoutMs = 3000
)

function Test-Tcp([string]$HostName, [int]$Port, [int]$Timeout) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $task = $client.ConnectAsync($HostName, $Port)
        return ($task.Wait($Timeout) -and $client.Connected)
    } catch { return $false } finally { $client.Dispose() }
}

$resultsDir = Join-Path $PSScriptRoot 'results'
New-Item -ItemType Directory -Force -Path $resultsDir | Out-Null
$out = Join-Path $resultsDir ("{0}-{1}.md" -f $Zone, (Get-Date -Format 'yyyyMMdd-HHmmss'))
$ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' }).IPAddress -join ', '

$lines = @("# Segmentation test: zone ``$Zone``", '', "Host: ``$env:COMPUTERNAME`` / $ip / $(Get-Date -Format o)", '',
           '| Target | Host | Port | Expected | Observed | Result |', '|---|---|---|---|---|---|')
$pass = 0; $fail = 0

foreach ($row in (Import-Csv $Matrix | Where-Object { $_.from -eq $Zone })) {
    if ($row.proto -eq 'tcp') {
        $observed = if (Test-Tcp $row.host ([int]$row.port) $TimeoutMs) { 'ALLOW' } else { 'BLOCK' }
    } else {
        $observed = if (Test-Connection -ComputerName $row.host -Count 2 -Quiet) { 'ALLOW' } else { 'BLOCK' }
    }
    if ($observed -eq $row.expect) { $result = 'PASS'; $pass++; $color = 'Green' } else { $result = 'FAIL'; $fail++; $color = 'Red' }
    Write-Host ("{0,-28} {1,-16} {2,-8} {3,-6} {4,-6} " -f $row.target, $row.host, "$($row.proto)/$($row.port)", $row.expect, $observed) -NoNewline
    Write-Host $result -ForegroundColor $color
    $lines += "| $($row.target) | $($row.host) | $($row.proto)/$($row.port) | $($row.expect) | $observed | $result |"
}
$lines += '', "**$pass passed, $fail failed**"
$lines | Set-Content -Encoding UTF8 $out
Write-Host "`n$pass passed, $fail failed -> $out"
