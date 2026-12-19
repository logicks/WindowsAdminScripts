# This file is generated from Module/ServerGuard/Public/ActiveDirectory/Audit-LDAPCommunications.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Audits LDAP/LDAPS communications from Windows Firewall event logs.

.DESCRIPTION
    Parses Windows Filtering Platform Connection Permitted events (Event ID 5156) to identify:
      - Client IP addresses communicating with domain controllers over secure LDAP ports
      - Domain controllers not observed handling any secure LDAP (636/3269) traffic

    Two subnet-scoping modes are available (mutually exclusive):
      ExcludedSubnetPath (default) - audit all clients EXCEPT those inside specified subnets
      IncludedSubnetPath           - audit only clients INSIDE specified subnets

    Two event log source modes are available (mutually exclusive):
      Path (default) - read from a pre-exported .evtx file
      LogName        - query a live Windows event log by name

    The event log is read one event at a time, so memory use stays flat no matter how
    large the log is. The event ID and the LDAPS ports are filtered inside the event log
    query itself, so events on other ports are never read. Only the SourceAddress,
    DestAddress and DestPort fields are pulled from each event, by name.

    Event log query filters don't work on some forwarded event logs, for example exported
    ForwardedEvents logs from Windows Server 2025. If a filtered read of an exported file
    finds no events, the script reads the file again without a query filter and checks
    the event ID and port of each event itself. Use -NoQueryFilter to skip the filtered
    read and go straight to that.

.PARAMETER EventId
    Windows Filtering Platform event ID to parse. Defaults to 5156
    (Filtering Platform Connection Permitted). Only the WFP events that record both
    a source and a destination address and port are accepted:
      5156 - connection permitted (default)
      5157 - connection blocked
      5152 - packet dropped
      5153 - packet blocked by a more restrictive filter
    With 5157, 5152 or 5153 the report lists clients whose secure LDAP traffic was
    blocked or dropped, rather than traffic the DCs handled.

.PARAMETER ExcludedIPPath
    Path to a newline-delimited list of individual DC IP addresses. These are the
    domain controllers being monitored; they are also never reported as client IPs.
    Lines beginning with '#' and blank lines are ignored. Defaults to ExcludeDCIPs.txt
    next to the script.

    Example file contents:
      # Domain controllers to monitor
      10.0.0.10
      10.0.0.11

.PARAMETER ExcludedSubnetPath
    Path to a newline-delimited text file of CIDR subnets. Client IPs that fall within
    any listed subnet are excluded from results. Mutually exclusive with IncludedSubnetPath.

    File syntax:
      - One CIDR range per line in the format <address>/<prefix-length>
        (IPv4 or IPv6; a bare address matches only itself)
      - Lines beginning with '#' and blank lines are ignored
      - Ranges of any size are supported; addresses are not enumerated

    Defaults to ExcludeSubnets.txt next to the script.

    Example file contents:
      # Corporate headquarters
      10.0.0.0/8
      192.168.1.0/24
      172.16.32.0/20
      fd00::/8

.PARAMETER IncludedSubnetPath
    Path to a newline-delimited text file of CIDR subnets. Only client IPs that fall within
    at least one listed subnet are included in results. Mutually exclusive with ExcludedSubnetPath.

    File syntax:
      - One CIDR range per line in the format <address>/<prefix-length>
        (IPv4 or IPv6; a bare address matches only itself)
      - Lines beginning with '#' and blank lines are ignored

    Example file contents:
      # Branch office range
      10.10.0.0/16
      192.168.50.0/24

.PARAMETER Path
    Path to the .evtx event log file to analyse. Defaults to ForwardedEvents.evtx
    next to the script. Mutually exclusive with -LogName.

.PARAMETER LogName
    Name of a live Windows event log to query (e.g. 'Security' or
    'ForwardedEvents'). Mutually exclusive with -Path.

    Note: querying a live log may be significantly slower than using a
    pre-exported .evtx file, particularly on busy domain controllers where
    the Security log is large and actively being written to.

.PARAMETER LdapsPorts
    Destination port numbers considered secure LDAP. Defaults to 636 and 3269.
    Up to 20 ports are filtered inside the event log query; with more than that, every
    event with the chosen ID is read and the ports are checked as each one is processed.
    Pass an empty array (@()) to skip port filtering when the EVTX is already pre-filtered.

.PARAMETER NoQueryFilter
    Reads every event in the log and checks the event ID and port in the script, instead
    of filtering in the event log query. Use it when query filters fail on your logs, as
    they can on forwarded events from Windows Server 2025. It is slower, because every
    event in the log is read.

.PARAMETER PassThru
    Emit the structured [LdapAuditResult] object to the pipeline instead of the
    formatted console report.  Useful for downstream processing or export.
    When specified, the console report is suppressed.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Audit-LDAPCommunications.ps1

    Runs with defaults: ExcludeSubnets.txt, ExcludeDCIPs.txt, ForwardedEvents.evtx.

.EXAMPLE
    .\Audit-LDAPCommunications.ps1 -IncludedSubnetPath C:\LDAPAudit\IncludeSubnets.txt

    Scopes results to clients inside the specified subnets.

.EXAMPLE
    .\Audit-LDAPCommunications.ps1 -LogName Security

    Queries the live Security log on the local machine instead of an .evtx file.
    A performance warning is emitted before querying begins.

.EXAMPLE
    $result = .\Audit-LDAPCommunications.ps1 -PassThru
    $result.ClientIPs | Export-Csv -Path .\LdapClients.csv -NoTypeInformation

    Captures the structured result object and exports the client IP list.

.OUTPUTS
    PSCustomObject  - emitted only when -PassThru is specified.
    TypeName: LdapAuditResult

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own
    risk and test it thoroughly in a non-production environment first.
#>
#Requires -Version 5.1

[CmdletBinding(DefaultParameterSetName = 'ExcludedSubnet')]
param (
    # Only these WFP events carry SourceAddress, DestAddress and DestPort.
    [ValidateSet(5152, 5153, 5156, 5157)]
    [int] $EventId = 5156,

    [string] $ExcludedIPPath = (Join-Path -Path $(if ($PSCommandPath) { $PSScriptRoot } else { (Get-Location).Path }) -ChildPath 'ExcludeDCIPs.txt'),

    [Parameter(ParameterSetName = 'ExcludedSubnet')]
    [string] $ExcludedSubnetPath = (Join-Path -Path $(if ($PSCommandPath) { $PSScriptRoot } else { (Get-Location).Path }) -ChildPath 'ExcludeSubnets.txt'),

    [Parameter(ParameterSetName = 'IncludedSubnet', Mandatory)]
    [string] $IncludedSubnetPath,

    # -Path and -LogName are mutually exclusive; this is enforced in the script body
    # rather than with parameter sets, so that -LogName can be used on its own.
    [string] $Path = (Join-Path -Path $(if ($PSCommandPath) { $PSScriptRoot } else { (Get-Location).Path }) -ChildPath 'ForwardedEvents.evtx'),

    [ValidateNotNullOrEmpty()]
    [string] $LogName,

    [ValidateRange(1, 65535)]
    [int[]]  $LdapsPorts = @(636, 3269),

    [switch] $NoQueryFilter,

    [switch] $PassThru,

    [switch] $AcceptDisclaimer
)

#region Shared helpers (from Module/ServerGuard/Private)
function Confirm-Disclaimer {
    # Shows the disclaimer and asks the user to accept it. Returns $true when the script may go on.
    # -Accepted skips the prompt, for unattended runs with -AcceptDisclaimer. Once accepted, it isn't asked again in
    # the same module session, so a pipeline of several commands asks only once.
    param(
        [switch]$Accepted
    )
    if ($Accepted) { $script:DisclaimerAccepted = $true }
    if (Get-Variable -Name DisclaimerAccepted -Scope Script -ValueOnly -ErrorAction SilentlyContinue) { return $true }
    $disclaimer = @"

DISCLAIMER:
This Sample Code is provided for the purpose of illustration only and is not
intended to be used in a production environment. THIS SAMPLE CODE AND ANY
RELATED INFORMATION ARE PROVIDED "AS IS" WITHOUT WARRANTY OF ANY KIND, EITHER
EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE IMPLIED WARRANTIES OF
MERCHANTABILITY AND/OR FITNESS FOR A PARTICULAR PURPOSE.

"@
    Write-Host -Object $disclaimer -ForegroundColor Yellow
    $response = Read-Host -Prompt 'Do you accept the disclaimer and wish to continue? (Y/N)'
    if ($response -notin @('Y', 'Yes')) {
        Write-Host -Object 'Script execution cancelled.' -ForegroundColor Red
        return $false
    }
    $script:DisclaimerAccepted = $true
    return $true
}
#endregion

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)) {
    return
}

# Loads the System.Diagnostics.Eventing.Reader types on PowerShell 7, where they are
# not available until the module that holds Get-WinEvent is imported.
Import-Module -Name Microsoft.PowerShell.Diagnostics

#region HelperFunctions

function ConvertTo-Network {
    <#
    .SYNOPSIS
        Normalises IP/subnet input into a consistent network descriptor object.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory, Position = 0)]
        [string] $IPAddress,

        [Parameter(Position = 1)]
        [AllowNull()]
        [string] $SubnetMask
    )

    $validSubnetMaskValues = @(
        '0.0.0.0',       '128.0.0.0',     '192.0.0.0',     '224.0.0.0',
        '240.0.0.0',     '248.0.0.0',     '252.0.0.0',     '254.0.0.0',
        '255.0.0.0',     '255.128.0.0',   '255.192.0.0',   '255.224.0.0',
        '255.240.0.0',   '255.248.0.0',   '255.252.0.0',   '255.254.0.0',
        '255.255.0.0',   '255.255.128.0', '255.255.192.0', '255.255.224.0',
        '255.255.240.0', '255.255.248.0', '255.255.252.0', '255.255.254.0',
        '255.255.255.0',     '255.255.255.128', '255.255.255.192',
        '255.255.255.224',   '255.255.255.240', '255.255.255.248',
        '255.255.255.252',   '255.255.255.254', '255.255.255.255'
    )

    $network = [PSCustomObject]@{
        IPAddress  = $null
        SubnetMask = $null
        MaskLength = 0
    }
    $network | Add-Member -MemberType ScriptMethod -Name ToString -Force -Value {
        '{0}/{1}' -f $this.IPAddress, $this.MaskLength
    }

    if (-not $PSBoundParameters.ContainsKey('SubnetMask') -or $SubnetMask -eq '') {
        $IPAddress, $SubnetMask = $IPAddress.Split([char[]]'\/ ', [StringSplitOptions]::RemoveEmptyEntries)
    }

    while ($IPAddress.Split('.').Count -lt 4) { $IPAddress += '.0' }

    if ([IPAddress]::TryParse($IPAddress, [ref]$null)) {
        $network.IPAddress = [IPAddress]$IPAddress
    }
    else {
        $PSCmdlet.ThrowTerminatingError(
            [System.Management.Automation.ErrorRecord]::new(
                [ArgumentException]'Invalid IP address.',
                'InvalidIPAddress',
                [System.Management.Automation.ErrorCategory]::InvalidArgument,
                $IPAddress
            )
        )
    }

    if ($null -eq $SubnetMask -or $SubnetMask -eq '') {
        $network.SubnetMask = [IPAddress]$validSubnetMaskValues[32]
        $network.MaskLength = 32
    }
    else {
        $maskLength = 0
        if ([int32]::TryParse($SubnetMask, [ref]$maskLength)) {
            if ($maskLength -ge 0 -and $maskLength -le 32) {
                $network.SubnetMask = [IPAddress]$validSubnetMaskValues[$maskLength]
                $network.MaskLength = $maskLength
            }
            else {
                $PSCmdlet.ThrowTerminatingError(
                    [System.Management.Automation.ErrorRecord]::new(
                        [ArgumentException]'Mask length out of range (expecting 0 to 32).',
                        'InvalidMaskLength',
                        [System.Management.Automation.ErrorCategory]::InvalidArgument,
                        $SubnetMask
                    )
                )
            }
        }
        else {
            while ($SubnetMask.Split('.').Count -lt 4) { $SubnetMask += '.0' }
            $maskLength = $validSubnetMaskValues.IndexOf($SubnetMask)
            if ($maskLength -ge 0) {
                $network.SubnetMask = [IPAddress]$SubnetMask
                $network.MaskLength = $maskLength
            }
            else {
                $PSCmdlet.ThrowTerminatingError(
                    [System.Management.Automation.ErrorRecord]::new(
                        [ArgumentException]'Invalid subnet mask.',
                        'InvalidSubnetMask',
                        [System.Management.Automation.ErrorCategory]::InvalidArgument,
                        $SubnetMask
                    )
                )
            }
        }
    }

    $network
}

function ConvertTo-SubnetFilter {
    <#
    .SYNOPSIS
        Converts a CIDR string into a descriptor used for subnet membership tests.
    .DESCRIPTION
        IPv4 entries accept every format ConvertTo-Network understands
        ('10.0.0.0/8', '10/8', '10.0.0.0 255.0.0.0', a bare address for a /32).
        IPv6 entries use '<address>/<prefix-length>' (a bare address is a /128).
        Only the network bytes and prefix length are kept, so a range of any size
        costs the same to store and test; addresses are never enumerated.
    .EXAMPLE
        ConvertTo-SubnetFilter -Cidr '192.168.1.0/24'
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory, Position = 0, ValueFromPipeline)]
        [string] $Cidr
    )
    process {
        $entry = $Cidr.Trim()

        if ($entry.Contains(':')) {
            $addressText, $prefixText = $entry.Split('/', 2)
            $address = $null
            if (-not [IPAddress]::TryParse($addressText.Trim(), [ref]$address) -or
                $address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
                throw "Invalid IPv6 subnet '$Cidr'."
            }
            $prefixLength = 128
            if ($null -ne $prefixText -and
                (-not [int]::TryParse($prefixText.Trim(), [ref]$prefixLength) -or
                 $prefixLength -lt 0 -or $prefixLength -gt 128)) {
                throw "Invalid IPv6 prefix length in '$Cidr' (expecting 0 to 128)."
            }
        }
        else {
            $network      = ConvertTo-Network -IPAddress $entry
            $address      = $network.IPAddress
            $prefixLength = $network.MaskLength
        }

        $networkBytes = Get-MaskedBytes -Bytes $address.GetAddressBytes() -PrefixLength $prefixLength

        [PSCustomObject]@{
            Text          = $entry
            AddressFamily = $address.AddressFamily
            NetworkBytes  = $networkBytes
            PrefixLength  = $prefixLength
        }
    }
}

function Get-MaskedBytes {
    <#
    .SYNOPSIS
        Returns a copy of an address byte array with all bits after the prefix cleared.
    #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param (
        [Parameter(Mandatory)] [byte[]] $Bytes,
        [Parameter(Mandatory)] [int]    $PrefixLength
    )

    $masked = [byte[]]::new($Bytes.Length)
    for ($i = 0; $i -lt $Bytes.Length; $i++) {
        $bitsInByte = [Math]::Min([Math]::Max($PrefixLength - ($i * 8), 0), 8)
        $mask       = [byte]((0xFF -shl (8 - $bitsInByte)) -band 0xFF)
        $masked[$i] = $Bytes[$i] -band $mask
    }
    , $masked
}

function ConvertTo-UInt32 {
    <#
    .SYNOPSIS
        Returns the four bytes of an IPv4 address as one UInt32, most significant byte first.
    #>
    param ([byte[]] $Bytes)
    ([uint32]$Bytes[0] -shl 24) -bor ([uint32]$Bytes[1] -shl 16) -bor ([uint32]$Bytes[2] -shl 8) -bor [uint32]$Bytes[3]
}

function New-SubnetMatcher {
    <#
    .SYNOPSIS
        Builds lookup structures for fast subnet membership tests.
    .DESCRIPTION
        IPv4 host entries (/32) go into a HashSet. Other IPv4 ranges are stored as UInt32
        network and mask pairs in two arrays, so a test is one AND and one compare per
        range. IPv6 ranges keep their masked network bytes.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Subnets
    )

    $hosts4 = [System.Collections.Generic.HashSet[uint32]]::new()
    $nets4  = [System.Collections.Generic.List[uint32]]::new()
    $masks4 = [System.Collections.Generic.List[uint32]]::new()
    $v6     = [System.Collections.Generic.List[object]]::new()

    foreach ($subnet in $Subnets) {
        if ($subnet.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
            $network = ConvertTo-UInt32 -Bytes $subnet.NetworkBytes
            if ($subnet.PrefixLength -eq 32) {
                [void]$hosts4.Add($network)
            }
            else {
                $mask = if ($subnet.PrefixLength -eq 0) { [uint32]0 }
                        else { [uint32](([uint64][uint32]::MaxValue -shl (32 - $subnet.PrefixLength)) -band [uint32]::MaxValue) }
                $nets4.Add($network)
                $masks4.Add($mask)
            }
        }
        else {
            $v6.Add($subnet)
        }
    }

    [PSCustomObject]@{
        Hosts4   = $hosts4
        Nets4    = $nets4.ToArray()
        Masks4   = $masks4.ToArray()
        Subnets6 = $v6.ToArray()
    }
}

function Test-IPInSubnet {
    <#
    .SYNOPSIS
        Returns $true when an address falls inside any subnet in a matcher from New-SubnetMatcher.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $IPAddress,
        [Parameter(Mandatory)] [PSCustomObject] $Matcher
    )

    $address = $null
    if (-not [IPAddress]::TryParse($IPAddress, [ref]$address)) { return $false }
    $bytes = $address.GetAddressBytes()

    if ($address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $value = ConvertTo-UInt32 -Bytes $bytes
        if ($Matcher.Hosts4.Contains($value)) { return $true }
        $nets  = $Matcher.Nets4
        $masks = $Matcher.Masks4
        for ($i = 0; $i -lt $nets.Length; $i++) {
            if (($value -band $masks[$i]) -eq $nets[$i]) { return $true }
        }
        return $false
    }

    # IPv6: compare the address with each network byte by byte, masking only the
    # byte where the prefix ends
    foreach ($subnet in $Matcher.Subnets6) {
        if ($subnet.AddressFamily -ne $address.AddressFamily) { continue }
        $network   = $subnet.NetworkBytes
        $remaining = $subnet.PrefixLength
        $isMatch   = $true
        for ($i = 0; $i -lt $bytes.Length -and $remaining -gt 0; $i++) {
            $bits = [Math]::Min($remaining, 8)
            $mask = (0xFF -shl (8 - $bits)) -band 0xFF
            if (($bytes[$i] -band $mask) -ne $network[$i]) { $isMatch = $false; break }
            $remaining -= $bits
        }
        if ($isMatch) { return $true }
    }
    $false
}

function Get-IPSortKey {
    <#
    .SYNOPSIS
        Returns a string that sorts IPv4 addresses numerically, then IPv6 addresses,
        then anything that is not a valid address.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $IPAddress
    )

    $address = $null
    if (-not [IPAddress]::TryParse($IPAddress, [ref]$address)) { return "9|$IPAddress" }
    $familyRank = if ($address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { 4 } else { 6 }
    '{0}|{1}' -f $familyRank, [BitConverter]::ToString($address.GetAddressBytes())
}

function Read-ListFile {
    <#
    .SYNOPSIS
        Reads a newline-delimited list file, ignoring blank lines and '#' comments.
        Throws a clear error naming the parameter when the file does not exist.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param (
        [Parameter(Mandatory)] [string] $FilePath,
        [Parameter(Mandatory)] [string] $ParameterName
    )

    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        throw "File not found for -${ParameterName}: '$FilePath'. Create the file or pass a different path with -$ParameterName."
    }
    [string[]](Get-Content -LiteralPath $FilePath |
        Where-Object { $_ -match '\S' -and $_ -notmatch '^\s*#' } |
        ForEach-Object { $_.Trim() })
}

#endregion HelperFunctions

#region DataProcessing

function Invoke-LdapAudit {
    <#
    .SYNOPSIS
        Performs a single-pass analysis of LDAP event data and returns a structured result.

    .DESCRIPTION
        Reads the event log once as a stream, collecting the unique addresses seen and,
        for each monitored DC, the unique addresses it talked to. Subnet filtering and
        DC-activity analysis are then performed in memory on those sets.

        Performance characteristics:
          - Events are read one at a time with EventLogReader and disposed straight away,
            so memory depends on the number of unique addresses, not the number of events.
          - The event ID and ports are filtered by the event log query (FilterXPath),
            or by the script itself when -FilterInScript is set.
          - SourceAddress, DestAddress and DestPort are selected by field name, so the
            code does not depend on the position of fields in the event.
          - DC IP and port lookups use HashSet for O(1) membership tests.
          - Subnet membership is tested once per unique address. IPv4 host entries are
            a HashSet lookup and IPv4 ranges are one AND and compare each, so large
            ranges (e.g. a /8) cost nothing extra.
          - Peers are only recorded for monitored DCs; client-only connections are
            irrelevant to the DC-activity check and are discarded.

    .OUTPUTS
        PSCustomObject  (TypeName: LdapAuditResult)
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param (
        [Parameter(Mandatory)] [string]   $EventLogPath,
        [Parameter(Mandatory)] [string]   $FilterXPath,
        [Parameter(Mandatory)] [string[]] $DcIpList,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Subnets,
        [Parameter(Mandatory)]
        [ValidateSet('Exclude', 'Include')]
                               [string]   $SubnetFilterMode,
                               [int[]]    $LdapsPorts = @(),
                               [int]      $EventId = 5156,
                               [switch]   $FilterInScript,
                               [switch]   $IsLiveLog
    )

    # Build O(1) lookup structures
    $dcHashSet = [System.Collections.Generic.HashSet[string]]::new(
        [string[]]$DcIpList, [StringComparer]::OrdinalIgnoreCase)

    $portHashSet = [System.Collections.Generic.HashSet[int]]::new([int[]]$LdapsPorts)

    # Unique addresses seen, and for each monitored DC the unique addresses it talked to
    $allAddresses = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $dcPeers      = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.HashSet[string]]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    $eventCount   = 0
    $skippedCount = 0

    # Fields are selected by name, so their position in the event does not matter.
    # A field the event does not have comes back as $null.
    $fieldNames = 'SourceAddress', 'DestAddress', 'DestPort'
    $selector   = [System.Diagnostics.Eventing.Reader.EventLogPropertySelector]::new(
        [string[]]($fieldNames | ForEach-Object { "Event/EventData/Data[@Name='$_']" }))

    if ($IsLiveLog) {
        Write-Warning -Message "Querying a live event log may be significantly slower than using a pre-exported .evtx file, particularly on busy domain controllers where the log is large and actively being written to."
        $pathType = [System.Diagnostics.Eventing.Reader.PathType]::LogName
    }
    else {
        $pathType = [System.Diagnostics.Eventing.Reader.PathType]::FilePath
    }

    $reader = $null
    try {
        try {
            $query  = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new($EventLogPath, $pathType, $FilterXPath)
            $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
            $reader.BatchSize = 512
        }
        catch {
            $inner = $_.Exception
            while ($inner.InnerException) { $inner = $inner.InnerException }
            throw "Could not open the event log '$EventLogPath': $($inner.Message)"
        }

        # ReadEvent returns $null when there are no more events, including when nothing
        # matched at all, so an empty result needs no error handling.
        while ($null -ne ($record = $reader.ReadEvent())) {
            # With no query filter, every event comes back, so check the ID here
            if ($FilterInScript -and $record.Id -ne $EventId) {
                $record.Dispose()
                continue
            }

            try {
                $values = $record.GetPropertyValues($selector)
            }
            finally {
                $record.Dispose()
            }

            $destPort = 0
            if ($null -eq $values[0] -or $null -eq $values[1] -or
                -not [int]::TryParse([string]$values[2], [ref]$destPort)) {
                $skippedCount++
                continue
            }
            $srcAddr  = [string]$values[0]
            $destAddr = [string]$values[1]

            # Backstop port filter. Normally the query has already done this, but it is
            # needed when there were too many ports to put in the query.
            if ($portHashSet.Count -gt 0 -and -not $portHashSet.Contains($destPort)) { continue }

            $eventCount++
            if ($srcAddr)  { [void]$allAddresses.Add($srcAddr) }
            if ($destAddr) { [void]$allAddresses.Add($destAddr) }

            # Record peers only for monitored DCs. Two plain checks, so nothing is
            # allocated per event.
            if ($dcHashSet.Contains($destAddr)) {
                $peers = $null
                if (-not $dcPeers.TryGetValue($destAddr, [ref]$peers)) {
                    $peers = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                    $dcPeers[$destAddr] = $peers
                }
                [void]$peers.Add($srcAddr)
            }
            if ($dcHashSet.Contains($srcAddr)) {
                $peers = $null
                if (-not $dcPeers.TryGetValue($srcAddr, [ref]$peers)) {
                    $peers = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                    $dcPeers[$srcAddr] = $peers
                }
                [void]$peers.Add($destAddr)
            }
        }
    }
    finally {
        if ($reader) { $reader.Dispose() }
        $selector.Dispose()
    }

    Write-Verbose -Message "Events matched (after port filter): $eventCount"

    if ($skippedCount -gt 0) {
        Write-Warning -Message "$skippedCount event(s) were skipped because they did not contain $($fieldNames -join ', ') data."
    }

    # Apply subnet filter to produce the set of client IPs.
    #   Exclude: keep addresses outside every listed subnet.
    #   Include: keep addresses inside at least one listed subnet.
    # DC IPs are never reported as clients in either mode.
    $clientIPs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $wantInside = $SubnetFilterMode -eq 'Include'
    $matcher    = New-SubnetMatcher -Subnets $Subnets

    foreach ($address in $allAddresses) {
        if ($dcHashSet.Contains($address)) { continue }
        if ((Test-IPInSubnet -IPAddress $address -Matcher $matcher) -eq $wantInside) {
            [void]$clientIPs.Add($address)
        }
    }

    Write-Verbose -Message "Unique client IPs after subnet filter: $($clientIPs.Count)"

    # Identify active DCs (communicated with at least one client IP)
    $activeDcIPs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($dcIp in $dcPeers.Keys) {
        if ($clientIPs.Overlaps($dcPeers[$dcIp])) { [void]$activeDcIPs.Add($dcIp) }
    }

    # Collect DCs absent from secure LDAP traffic
    $inactiveDcs = [System.Collections.Generic.List[string]]::new()
    foreach ($dcIp in $DcIpList) {
        if (-not $activeDcIPs.Contains($dcIp)) { $inactiveDcs.Add($dcIp) }
    }

    # Return pure data - no Write-Host, no formatting
    [PSCustomObject]@{
        PSTypeName       = 'LdapAuditResult'
        EventLogPath     = $EventLogPath
        SubnetFilterMode = $SubnetFilterMode
        LdapsPorts       = $LdapsPorts
        EventsProcessed  = $eventCount
        ClientIPs        = [string[]]($clientIPs   | Sort-Object -Property { Get-IPSortKey -IPAddress $_ })
        ClientIPCount    = $clientIPs.Count
        InactiveDcs      = [string[]]($inactiveDcs | Sort-Object -Property { Get-IPSortKey -IPAddress $_ })
        InactiveDcCount  = $inactiveDcs.Count
        ActiveDcCount    = $activeDcIPs.Count
        TotalDcCount     = $DcIpList.Count
    }
}

#endregion DataProcessing

#region FormattedOutput

function Write-LdapAuditReport {
    <#
    .SYNOPSIS
        Renders a human-readable LDAP audit report to the host.

    .DESCRIPTION
        Accepts an [LdapAuditResult] object from Invoke-LdapAudit and writes a structured
        console report using Write-Host.  No pipeline output is emitted by this function;
        pipeline output is the caller's responsibility.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory, ValueFromPipeline)]
        [PSCustomObject] $AuditResult
    )
    process {
        $hr         = '-' * 64
        $portsLabel = if ($AuditResult.LdapsPorts.Count -gt 0) {
            ($AuditResult.LdapsPorts | Sort-Object) -join '/'
        }
        else { 'all ports' }

        Write-Host -Object ''
        Write-Host -Object $hr -ForegroundColor DarkCyan
        Write-Host -Object ('  LDAP Communications Audit  {0}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm')) -ForegroundColor Cyan
        Write-Host -Object $hr -ForegroundColor DarkCyan
        Write-Host -Object ('  Log Source    : {0}' -f $AuditResult.EventLogPath)
        Write-Host -Object ('  Filter Mode   : {0}' -f $AuditResult.SubnetFilterMode)
        Write-Host -Object ('  Ports Scoped  : {0}' -f $portsLabel)
        Write-Host -Object ('  Events Parsed : {0:N0}' -f $AuditResult.EventsProcessed)

        # Client IPs section
        Write-Host -Object ''
        Write-Host -Object $hr -ForegroundColor DarkCyan
        Write-Host -Object ('  Client IPs on port {0}  [{1} unique addresses]' -f $portsLabel, $AuditResult.ClientIPCount) -ForegroundColor Yellow
        Write-Host -Object $hr -ForegroundColor DarkCyan

        if ($AuditResult.ClientIPCount -gt 0) {
            $AuditResult.ClientIPs | ForEach-Object { Write-Host -Object ('    {0}' -f $_) }
        }
        else {
            Write-Host -Object '    (no client IPs matched the filter criteria)' -ForegroundColor DarkGray
        }

        # DC status section
        Write-Host -Object ''
        Write-Host -Object $hr -ForegroundColor DarkCyan
        $dcStatusColor = if ($AuditResult.InactiveDcCount -gt 0) { 'Red' } else { 'Green' }
        Write-Host -Object (
            '  DCs with NO observed LDAPS/{0} traffic  [{1} of {2} monitored DCs]' -f
            $portsLabel, $AuditResult.InactiveDcCount, $AuditResult.TotalDcCount
        ) -ForegroundColor $dcStatusColor
        Write-Host -Object $hr -ForegroundColor DarkCyan

        if ($AuditResult.InactiveDcCount -gt 0) {
            $AuditResult.InactiveDcs | ForEach-Object {
                Write-Host -Object ('    {0}' -f $_) -ForegroundColor Red
            }
        }
        else {
            Write-Host -Object '    All monitored DCs observed handling secure LDAP traffic.' -ForegroundColor Green
        }

        Write-Host -Object $hr -ForegroundColor DarkCyan
        Write-Host -Object ''
    }
}

#endregion FormattedOutput

# Main

# Resolve the log source. -Path and -LogName are mutually exclusive.
$isLiveLog = $PSBoundParameters.ContainsKey('LogName')
if ($isLiveLog -and $PSBoundParameters.ContainsKey('Path')) {
    throw 'The -Path and -LogName parameters cannot be used together. Pass one or the other.'
}
if (-not $isLiveLog -and -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    throw "File not found for -Path: '$Path'. Export the event log to this path, pass a different file with -Path, or query a live log with -LogName."
}
# EventLogReader resolves relative paths against the process directory rather than the
# current PowerShell location, so pass it a full path.
$logSource = if ($isLiveLog) { $LogName } else { (Resolve-Path -LiteralPath $Path).ProviderPath }

# Load DC IP list - blank lines and comment lines are stripped
[string[]]$dcIpList = Read-ListFile -FilePath $ExcludedIPPath -ParameterName 'ExcludedIPPath'
if (-not $dcIpList) {
    throw "No DC IP addresses found in '$ExcludedIPPath'. Add one domain controller IP per line."
}

Write-Verbose -Message "DC IPs loaded: $($dcIpList.Count) entries from '$ExcludedIPPath'"

# Parse the subnet file into network descriptors (ranges are not expanded)
if ($PSCmdlet.ParameterSetName -eq 'IncludedSubnet') {
    $filterMode     = 'Include'
    $subnetFilePath = $IncludedSubnetPath
    $subnetParam    = 'IncludedSubnetPath'
}
else {
    $filterMode     = 'Exclude'
    $subnetFilePath = $ExcludedSubnetPath
    $subnetParam    = 'ExcludedSubnetPath'
}

Write-Verbose -Message "Subnet mode: $filterMode  ('$subnetFilePath')"

$subnets = [System.Collections.Generic.List[object]]::new()
foreach ($line in (Read-ListFile -FilePath $subnetFilePath -ParameterName $subnetParam)) {
    try {
        $subnets.Add((ConvertTo-SubnetFilter -Cidr $line))
    }
    catch {
        throw "Invalid subnet '$line' in '$subnetFilePath': $($_.Exception.Message)"
    }
}

Write-Verbose -Message "Subnets loaded: $($subnets.Count)"

# Filter the event ID and the ports in the query itself, so the event log service
# skips everything else. The service rejects queries with more than about 20 terms,
# so with more ports than that only the event ID is filtered here and Invoke-LdapAudit
# checks the port of each event instead.
$maxPortsInQuery = 20
$uniquePorts     = @($LdapsPorts | Sort-Object -Unique)
if ($uniquePorts.Count -gt 0 -and $uniquePorts.Count -le $maxPortsInQuery) {
    $portTerms   = ($uniquePorts | ForEach-Object { "Data[@Name='DestPort']=$_" }) -join ' or '
    $filterXPath = "*[System[EventID=$EventId] and EventData[$portTerms]]"
}
else {
    if ($uniquePorts.Count -gt $maxPortsInQuery) {
        Write-Verbose -Message "More than $maxPortsInQuery ports given; ports will be checked per event instead of in the query."
    }
    $filterXPath = "*[System[EventID=$EventId]]"
}

Write-Verbose -Message "Event log query: $filterXPath"

# Compute (pure data, no formatting)
$auditParams = @{
    EventLogPath     = $logSource
    DcIpList         = $dcIpList
    Subnets          = $subnets.ToArray()
    SubnetFilterMode = $filterMode
    LdapsPorts       = $LdapsPorts
    EventId          = $EventId
    IsLiveLog        = $isLiveLog
    Verbose          = ($VerbosePreference -ne 'SilentlyContinue')
}

if ($NoQueryFilter) {
    Write-Verbose -Message 'Reading every event and filtering in the script (-NoQueryFilter).'
    $auditResult = Invoke-LdapAudit @auditParams -FilterXPath '*' -FilterInScript
}
else {
    $auditResult = Invoke-LdapAudit @auditParams -FilterXPath $filterXPath

    # Query filters can fail on forwarded events (seen with Windows Server 2025), which
    # looks the same as a log with no matching events. For a file, read it again and
    # filter in the script before reporting that nothing was found.
    if ($auditResult.EventsProcessed -eq 0 -and -not $isLiveLog) {
        Write-Warning -Message "The filtered query found no events in '$logSource'. Reading every event in the file and filtering in the script instead. This takes longer."
        $auditResult = Invoke-LdapAudit @auditParams -FilterXPath '*' -FilterInScript
    }
}

if ($auditResult.EventsProcessed -eq 0) {
    Write-Warning -Message "No events matching event ID $EventId on the LDAPS ports were found in '$logSource'."
}

# Format and display (suppressed when -PassThru is set)
if (-not $PassThru) { $auditResult | Write-LdapAuditReport }

# Optional pipeline output
if ($PassThru) { $auditResult }
