#Requires -Version 5.1
<#
.SYNOPSIS
Inspect or opt in to two Windows Firewall rules for TCP MTR hop replies.
.DESCRIPTION
With no arguments, or with -Status, this script only reads local firewall rules.
-Enable requires an already elevated PowerShell window and allows incoming
ICMPv4 Time Exceeded (type 11, code 0) and ICMPv6 Time Exceeded (type 3, code 0).
The rules apply to all programs, addresses, interfaces and firewall profiles.
They do not allow ICMP Echo Requests or open TCP/UDP ports.

Microsoft's inbound ICMP rule guidance uses All programs. A program-specific
rule is not assumed to match an ICMP error about a TCP socket reliably.
These are persistent local rules. They may help when Windows Firewall filters
router replies, but do not prove that filtering caused a missing hop. Explicit
block rules, organizational policy, other firewalls and routers can still stop
replies. Windows can also discard ICMP errors it cannot match to a TCP socket.

-Remove rolls back only the two rules created by this script. Existing rules
with the same names must match the ownership marker and filters before any
rule is changed or removed. Nothing here disables the firewall or elevates
the current process automatically.
.EXAMPLE
.\tcp-firewall.ps1
.EXAMPLE
.\tcp-firewall.ps1 -Enable
.EXAMPLE
.\tcp-firewall.ps1 -Remove
.LINK
https://learn.microsoft.com/powershell/module/netsecurity/new-netfirewallrule
.LINK
https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/configure#create-an-inbound-icmp-rule
#>
[CmdletBinding(DefaultParameterSetName = 'Status')]
param(
    [Parameter(ParameterSetName = 'Status')][switch]$Status,
    [Parameter(ParameterSetName = 'Enable')][switch]$Enable,
    [Parameter(ParameterSetName = 'Remove')][switch]$Remove
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'This helper requires Windows and the NetSecurity PowerShell module.'
}

$operation = 'Status'
if ($Enable) { $operation = 'Enable' }
if ($Remove) { $operation = 'Remove' }
if ($operation -ne 'Status') {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw "-$operation requires an elevated PowerShell window. Open PowerShell with Run as administrator and rerun this command. No settings were changed."
        }
    } finally {
        $identity.Dispose()
    }
}
Import-Module NetSecurity -ErrorAction Stop

$ruleGroup = 'mtr4win TCP MTR'
$ruleDefinitions = @(
    @{
        Name = 'mtr4win-TCP-MTR-ICMPv4-TimeExceeded-v1'
        DisplayName = 'mtr4win TCP MTR: IPv4 Time Exceeded'
        Protocol = 'ICMPv4'
        ProtocolNumber = '1'
        IcmpType = '11:0'
    },
    @{
        Name = 'mtr4win-TCP-MTR-ICMPv6-TimeExceeded-v1'
        DisplayName = 'mtr4win TCP MTR: IPv6 Time Exceeded'
        Protocol = 'ICMPv6'
        ProtocolNumber = '58'
        IcmpType = '3:0'
    }
)
foreach ($definition in $ruleDefinitions) {
    $definition.Description = "Managed by mtr4win scripts/tcp-firewall.ps1, schema 1. Allows inbound $($definition.Protocol) $($definition.IcmpType) for all programs and profiles. Roll back with tcp-firewall.ps1 -Remove."
}

function Test-SingleValue {
    param($Value, [string]$Expected)
    $values = @($Value)
    return ($values.Count -eq 1 -and [string]$values[0] -eq $Expected)
}

function Assert-OwnedRule {
    param($Rule, [hashtable]$Definition)
    # Validate both ownership metadata and network filters. A matching name
    # alone never authorizes this script to overwrite or delete another rule.
    $mismatches = @()
    foreach ($property in @('Name', 'DisplayName', 'Description')) {
        if ([string]$Rule.$property -ne [string]$Definition[$property]) {
            $mismatches += $property
        }
    }
    if ([string]$Rule.Group -ne $ruleGroup) { $mismatches += 'Group' }
    if ([string]$Rule.Direction -ne 'Inbound') { $mismatches += 'Direction' }
    if ([string]$Rule.Action -ne 'Allow') { $mismatches += 'Action' }
    if ([string]$Rule.Profile -ne 'Any') { $mismatches += 'Profile' }
    if ([string]$Rule.EdgeTraversalPolicy -ne 'Block') { $mismatches += 'EdgeTraversalPolicy' }

    $port = $Rule | Get-NetFirewallPortFilter -ErrorAction Stop
    if ([string]$port.Protocol -notin @($Definition.Protocol, $Definition.ProtocolNumber)) {
        $mismatches += 'Protocol'
    }
    if (!(Test-SingleValue $port.IcmpType $Definition.IcmpType)) { $mismatches += 'IcmpType' }
    if (!(Test-SingleValue $port.LocalPort 'Any')) { $mismatches += 'LocalPort' }
    if (!(Test-SingleValue $port.RemotePort 'Any')) { $mismatches += 'RemotePort' }

    $address = $Rule | Get-NetFirewallAddressFilter -ErrorAction Stop
    if (!(Test-SingleValue $address.LocalAddress 'Any')) { $mismatches += 'LocalAddress' }
    if (!(Test-SingleValue $address.RemoteAddress 'Any')) { $mismatches += 'RemoteAddress' }
    $application = $Rule | Get-NetFirewallApplicationFilter -ErrorAction Stop
    if (!(Test-SingleValue $application.Program 'Any')) { $mismatches += 'Program' }
    $service = $Rule | Get-NetFirewallServiceFilter -ErrorAction Stop
    if (!(Test-SingleValue $service.Service 'Any')) { $mismatches += 'Service' }
    $interface = $Rule | Get-NetFirewallInterfaceFilter -ErrorAction Stop
    if (!(Test-SingleValue $interface.InterfaceAlias 'Any')) { $mismatches += 'InterfaceAlias' }
    $interfaceType = $Rule | Get-NetFirewallInterfaceTypeFilter -ErrorAction Stop
    if ([string]$interfaceType.InterfaceType -ne 'Any') { $mismatches += 'InterfaceType' }
    $security = $Rule | Get-NetFirewallSecurityFilter -ErrorAction Stop
    if ([string]$security.Authentication -ne 'NotRequired') { $mismatches += 'Authentication' }
    if ([string]$security.Encryption -ne 'NotRequired') { $mismatches += 'Encryption' }
    if ([string]$security.OverrideBlockRules -ne 'False') { $mismatches += 'OverrideBlockRules' }

    if ($mismatches.Count -gt 0) {
        throw "Rule '$($Definition.Name)' conflicts with this helper ($($mismatches -join ', ')). No rules were changed. Inspect the existing rule manually; this helper will not replace or remove it."
    }
}

# Read the local store once. Enumerating it avoids suppressing access/service
# errors when an individual rule is absent. GPO rules are never mutated.
$ruleNames = @($ruleDefinitions | ForEach-Object { $_.Name })
$existingRules = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop |
    Where-Object { $_.Name -in $ruleNames })
$byName = @{}
foreach ($definition in $ruleDefinitions) {
    $matchingRules = @($existingRules | Where-Object { $_.Name -eq $definition.Name })
    if ($matchingRules.Count -gt 1) {
        throw "More than one local rule has name '$($definition.Name)'. No rules were changed."
    }
    if ($matchingRules.Count -eq 1) {
        Assert-OwnedRule $matchingRules[0] $definition
        $byName[$definition.Name] = $matchingRules[0]
    }
}

if ($operation -eq 'Status') {
    Write-Host 'Status only: local firewall rules; no settings changed.'
    $rows = foreach ($definition in $ruleDefinitions) {
        $state = 'Absent'
        if ($byName.ContainsKey($definition.Name)) {
            $state = 'Disabled'
            if ([string]$byName[$definition.Name].Enabled -eq 'True') { $state = 'Enabled' }
        }
        [pscustomobject]@{ Name = $definition.Name; State = $state; ICMP = $definition.IcmpType }
    }
    $rows | Format-Table -AutoSize
    Write-Host 'These entries do not establish the effective policy or prove that hop replies can arrive.'
    Write-Host 'Optional change (administrator): .\tcp-firewall.ps1 -Enable'
    Write-Host 'Rollback (administrator):        .\tcp-firewall.ps1 -Remove'
    return
}

if ($operation -eq 'Enable') {
    Write-Host 'Allowing incoming ICMPv4 11:0 and ICMPv6 3:0 for all programs, addresses, interfaces and profiles.'
    Write-Host 'Scope: Time Exceeded only; no ping Echo Request rules or TCP/UDP ports.'
}
try {
    foreach ($definition in $ruleDefinitions) {
        if ($operation -eq 'Remove') {
            if ($byName.ContainsKey($definition.Name)) {
                Remove-NetFirewallRule -PolicyStore PersistentStore -Name $definition.Name -ErrorAction Stop
                Write-Host "Removed: $($definition.Name)"
            } else {
                Write-Host "Already absent: $($definition.Name)"
            }
            continue
        }
        if ($byName.ContainsKey($definition.Name)) {
            if ([string]$byName[$definition.Name].Enabled -ne 'True') {
                Enable-NetFirewallRule -PolicyStore PersistentStore -Name $definition.Name -ErrorAction Stop | Out-Null
                Write-Host "Enabled: $($definition.Name)"
            } else {
                Write-Host "Already enabled: $($definition.Name)"
            }
            continue
        }
        $parameters = @{
            PolicyStore = 'PersistentStore'
            Name = $definition.Name
            DisplayName = $definition.DisplayName
            Description = $definition.Description
            Group = $ruleGroup
            Direction = 'Inbound'
            Action = 'Allow'
            Enabled = 'True'
            Profile = 'Any'
            Protocol = $definition.Protocol
            IcmpType = $definition.IcmpType
            LocalAddress = 'Any'
            RemoteAddress = 'Any'
            InterfaceType = 'Any'
            EdgeTraversalPolicy = 'Block'
            Authentication = 'NotRequired'
            Encryption = 'NotRequired'
            OverrideBlockRules = $false
            ErrorAction = 'Stop'
        }
        New-NetFirewallRule @parameters | Out-Null
        Write-Host "Created: $($definition.Name)"
    }
} catch {
    Write-Warning 'The operation did not finish. Any successful changes printed above remain in place. Inspect with -Status; use -Remove to remove this helper''s rules.'
    throw
}
if ($operation -eq 'Enable') {
    Write-Host 'Local rules are enabled. Retry TCP MTR; policy or network filtering can still prevent hop replies.'
    Write-Host 'Rollback (administrator): .\tcp-firewall.ps1 -Remove'
} else {
    Write-Host 'Only this helper''s two local rules were removed or were already absent.'
}
