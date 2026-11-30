param(
    [string]$Directory = '',
    [switch]$SkipIPv6,
    [switch]$SkipTCP,
    [switch]$SkipGui
)
$ErrorActionPreference = 'Stop'
if (!$SkipTCP) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'TCP MTR smoke checks need Administrator for direct ICMP reception. Open PowerShell as Administrator, or use -SkipTCP to run only ICMP and GUI checks.'
        }
    } finally {
        $identity.Dispose()
    }
}
if ([string]::IsNullOrWhiteSpace($Directory)) {
    $packageRoot = Split-Path $PSScriptRoot -Parent
    if (Test-Path (Join-Path $packageRoot 'mtr4win.exe')) {
        $Directory = $packageRoot
    } else {
        $Directory = Join-Path $packageRoot 'dist/windows-amd64'
    }
}
$cli = Join-Path $Directory 'mtr4win-cli.exe'
$gui = Join-Path $Directory 'mtr4win.exe'
if (!(Test-Path $cli) -or !(Test-Path $gui)) { throw 'Build the Windows binaries first.' }
function Test-Loopback {
    param([string]$Address, [string]$FamilyFlag)
    $json = & $cli --host $Address $FamilyFlag --count 3 --max-hops 3 --no-dns --format json
    if ($LASTEXITCODE -ne 0) { throw "Loopback process failed for $Address" }
    $result = ($json -join "`n") | ConvertFrom-Json
    if ($result.observation.destination.destination_replies -ne 3) {
        throw "Expected 3 destination replies for $Address. Inspect native ICMP/API errors in the report."
    }
    if ($result.observation.route_changed) { throw "Loopback was incorrectly marked as a changing route: $Address" }
    Write-Host "PASS: native ICMP $Address"
}
function Test-TCP-Loopback {
    param([string]$Address, [string]$FamilyFlag)
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Parse($Address), 0)
    $listener.Start(32)
    $port = $listener.LocalEndpoint.Port
    try {
        foreach ($state in @('connected', 'refused')) {
            if ($state -eq 'refused') { $listener.Stop() }
            $json = & $cli --host $Address $FamilyFlag --tcp-port $port --count 3 --max-hops 3 --no-dns --format json
            if ($LASTEXITCODE -ne 0) { throw "TCP MTR process failed for $Address ($state)" }
            $result = ($json -join "`n") | ConvertFrom-Json
            $observation = $result.observation
            if ($observation.tcp_backend -ne 'raw-icmp') {
                throw 'TCP smoke check did not use the direct ICMP receiver.'
            }
            if ($observation.destination.destination_replies -ne 3 -or $observation.tcp_stats.$state -ne 3) {
                throw "Expected 3 TCP destination responses for $Address ($state). Inspect native socket/API errors."
            }
            if (@($observation.hops).Count -ne 1 -or $observation.hops[0].ttl -ne 1 -or $observation.hops[0].received -ne 3) {
                throw "TCP loopback should respond at TTL 1 for $Address ($state)."
            }
            if ($observation.hops[0].timeouts -ne 0 -or $observation.route_changed) {
                throw "TCP $state was incorrectly treated as loss or route change."
            }
            Write-Host "PASS: native TCP MTR $Address port $port ($state)"
        }
    } finally {
        $listener.Stop()
    }
}
Test-Loopback '127.0.0.1' '--ipv4'
if (!$SkipTCP) { Test-TCP-Loopback '127.0.0.1' '--ipv4' }
if (!$SkipIPv6) {
    Test-Loopback '::1' '--ipv6'
    if (!$SkipTCP) { Test-TCP-Loopback '::1' '--ipv6' }
}
if (!$SkipGui) {
    $process = Start-Process -FilePath $gui -ArgumentList '--demo' -PassThru
    try {
        Start-Sleep -Milliseconds 1800
        $process.Refresh()
        if ($process.HasExited) { throw 'GUI exited during startup.' }
        if ($process.MainWindowHandle -eq 0) { throw 'GUI main window was not created.' }
        Write-Host 'PASS: GUI started in offline demo mode'
        $process.CloseMainWindow() | Out-Null
        if (!$process.WaitForExit(5000)) { throw 'GUI did not exit after Close.' }
    } finally {
        $process.Refresh()
        if (!$process.HasExited) { Stop-Process -Id $process.Id }
    }
}
Write-Host 'Smoke checks complete.'
