# This file is generated from Module/ServerGuard/Public/PKI/Get-CAHealth.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Checks the health of one or more ADCS Certificate Authorities: CA certificates, CRLs, CDP and AIA
    locations, the CA service and the CA database.

.DESCRIPTION
    For each CA, this script runs these checks and returns one object per check result. Nothing is
    changed.

      Connection     The CA answers requests over DCOM, the same way certutil -ping tests it.
      CACertificate  Each CA signing certificate, its state and when it expires.
      CRL            The current base and delta CRLs the CA holds, and whether they have expired or
                     are overdue for a new publication.
      CDP            Every CRL distribution point URL the CA puts in the certificates it issues. The
                     script downloads the CRL from each one and checks that it can be read, that it
                     was signed by this CA's key, that it hasn't expired and that it isn't older
                     than the CA's current CRL.
      DeltaCDP       The delta CRL locations named in each base CRL, checked the same way.
      AIA            Every AIA URL the CA puts in the certificates it issues. The script downloads
                     the certificate from each one and checks that it's this CA's certificate.
      Service        The Certificate Services (CertSvc) service on the CA server.
      Database       The size of the CA database and its log files.
      DatabaseDisk   The free space on the drives that hold the database and the logs.

    The Connection, CACertificate, CRL, CDP, DeltaCDP and AIA checks talk to the CA and to the URLs
    from the machine running the script. The Service, Database and DatabaseDisk checks run on the
    CA server, locally or through PowerShell remoting.

    HTTP, HTTPS, LDAP and file (UNC) locations are checked. Other kinds of URL are listed with a
    Status of Info.

    Each result has a Status:
      OK       Nothing wrong was found.
      Warning  Something needs attention soon, such as a CA certificate or CRL close to expiring,
               a CRL that is overdue, a location holding an older CRL, or low disk space.
      Error    Something is broken now, such as an expired CRL or CA certificate, a location that
               can't be reached, a CRL signed by another key, or a stopped CA service.
      Info     Something worth knowing that isn't a problem.

    Output properties:
        CertificationAuthority, ComputerName, Check, Target, Status, Message, Expires, DaysLeft,
        SizeMB, Config

    Expires is in local time. It is the NotAfter date for certificates and the NextUpdate date for
    CRLs. DaysLeft is the number of days from now until Expires. SizeMB is set on Database and
    DatabaseDisk results.

.PARAMETER CAConfig
    The CAs to check, as config strings in the form "Server\CA Name". Also accepts these values:

        Default  The default CA for this machine (default)
        Local    The CA on this machine
        All      Every enterprise CA registered in Active Directory

    Accepts pipeline input, and pipeline input by the property names CAConfig, Config and
    ConfigString.

.PARAMETER ComputerName
    The CA server. Used with -CertificationAuthority to build the config string. These two
    parameters take pipeline input by property name, so the output of Get-CATemplateDetails.ps1
    can be piped in. Each CA is checked once, however many rows it has.

.PARAMETER CertificationAuthority
    The CA name. Used with -ComputerName.

.PARAMETER CACertificateWarningDays
    Warn when the current CA certificate expires within this many days. A CA can't issue a
    certificate that outlives its own, so this should be longer than the longest template validity
    period. Default: 180.

.PARAMETER CrlWarningPercent
    Warn when a CRL has less than this share of its lifetime left. Default: 20.

.PARAMETER DiskWarningPercent
    Warn when a drive that holds the CA database or logs has less than this share free. Default: 10.

.PARAMETER TimeoutSeconds
    How long to wait for each URL to answer. Default: 15.

.PARAMETER SkipUrlCheck
    Don't download anything from the CDP and AIA locations.

.PARAMETER SkipServerCheck
    Don't check the CA service and database on the CA server. Use this when PowerShell remoting to
    the CA server isn't available.

.PARAMETER Credential
    Optional. Account to use for PowerShell remoting to the CA server. It isn't used for the DCOM,
    HTTP or LDAP checks, which run as the current user.

.PARAMETER UseSSL
    Connect to WinRM on the CA server over HTTPS.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Get-CAHealth.ps1
    Checks the default CA.

.EXAMPLE
    .\Get-CAHealth.ps1 -CAConfig All | Where-Object { $_.Status -ne 'OK' }
    Checks every enterprise CA and shows only the results that need attention.

.EXAMPLE
    .\Get-CAHealth.ps1 -CAConfig 'CA01.contoso.com\Contoso Issuing CA 1' -SkipServerCheck
    Checks one CA without connecting to it over PowerShell remoting.

.EXAMPLE
    'CA01.contoso.com\Contoso Issuing CA 1', 'CA02.contoso.com\Contoso Issuing CA 2' | .\Get-CAHealth.ps1
    Checks two CAs given on the pipeline.

.EXAMPLE
    .\Get-CATemplateDetails.ps1 -CAConfig All | .\Get-CAHealth.ps1 -AcceptDisclaimer
    Checks every CA that Get-CATemplateDetails.ps1 reported on.

.EXAMPLE
    .\Get-CAHealth.ps1 -CAConfig All | Where-Object { $_.Check -in 'CDP', 'DeltaCDP', 'AIA' } | Format-Table -Property Status, Target, Message -Wrap
    Shows the results for every CDP and AIA location.

.EXAMPLE
    .\Get-CAHealth.ps1 -CAConfig All -AcceptDisclaimer | Export-Csv -Path C:\Reports\ca-health.csv -NoTypeInformation
    Saves the results to a CSV file.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at
    your own risk and test it thoroughly in a non-production environment first.

    The CA checks need the Read permission on the CA, which Authenticated Users have by default.
    LDAP locations need read access to the Public Key Services container in AD. The server checks
    need local administrator rights on the CA server.

    ICertRequest2::GetCAProperty and the property IDs it takes
        https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest2-getcaproperty
        https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/7c715f9f-db50-41c3-abfc-0021c6390d4e

    CRL format (RFC 5280 section 5)
        https://www.rfc-editor.org/rfc/rfc5280#section-5
#>
#Requires -Version 5.1

[CmdletBinding(DefaultParameterSetName = 'Config')]
param(
    [Parameter(ParameterSetName = 'Config', Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('Config', 'ConfigString')]
    [string[]]$CAConfig,

    [Parameter(ParameterSetName = 'Name', Mandatory = $true, ValueFromPipelineByPropertyName = $true)]
    [string]$ComputerName,

    [Parameter(ParameterSetName = 'Name', Mandatory = $true, ValueFromPipelineByPropertyName = $true)]
    [string]$CertificationAuthority,

    [ValidateRange(1, 3650)]
    [int]$CACertificateWarningDays = 180,

    [ValidateRange(1, 99)]
    [int]$CrlWarningPercent = 20,

    [ValidateRange(1, 99)]
    [int]$DiskWarningPercent = 10,

    [ValidateRange(1, 300)]
    [int]$TimeoutSeconds = 15,

    [switch]$SkipUrlCheck,

    [switch]$SkipServerCheck,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [switch]$AcceptDisclaimer
)

begin {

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

function Get-EnterpriseCAConfigStrings {
    # The config strings ("server\CA name") of every enterprise CA in Active Directory. Empty when there are none.
    $certConfig = New-Object -ComObject CertificateAuthority.Config
    $configs = New-Object -TypeName 'System.Collections.Generic.List[string]'
    try {
        $null = $certConfig.Reset(0)
        while ($certConfig.Next() -ne -1) { $configs.Add([string]$certConfig.GetField('Config')) }
    }
    finally { $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($certConfig) }
    return , $configs.ToArray()
}

function Get-SingleCAConfigString {
    # The config string of one CA, picked with a CertificateAuthority.Config constant (0 default, 1 prompt, 3 local).
    param([int]$Constant)
    $certConfig = New-Object -ComObject CertificateAuthority.Config
    try { return [string]$certConfig.GetConfig($Constant) }
    finally { $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($certConfig) }
}

function Invoke-RemoteWorker {
    # Runs a worker script block on each computer: here, without remoting, for this computer (also when no
    # computer is named), and through Invoke-Command for the rest, over WinRM (-ComputerName) or SSH (-HostName,
    # PowerShell 7). The worker gets $Options.
    # By default it returns Results, Missing (the computers that did not answer) and Errors (remoting errors),
    # and every result gets a ComputerName property with the name the caller used. Remoting errors are written
    # as warnings unless -ReturnErrors is set, for commands that report them their own way.
    # -Stream writes the results as they come instead, without the properties remoting adds, for workers that
    # return finished output objects. Remoting errors then go to the error stream.
    param(
        [Parameter(Mandatory = $true)]
        [scriptblock]$Worker,

        [hashtable]$Options = @{},

        [AllowEmptyCollection()]
        [string[]]$ComputerName,

        [System.Management.Automation.PSCredential]$Credential,

        [switch]$UseSSL,

        [string]$ConfigurationName,

        [string[]]$HostName,

        [string]$UserName,

        [string]$KeyFilePath,

        [int]$ThrottleLimit = 32,

        [switch]$Stream,

        [switch]$ReturnErrors
    )
    $named = @($ComputerName | Where-Object { $_ } | Select-Object -Unique)
    $localNamed = @($named | Where-Object { Test-LocalComputer -Name $_ })
    $HostName = @($HostName | Where-Object { $_ } | Select-Object -Unique)
    $calls = New-Object -TypeName 'System.Collections.Generic.List[hashtable]'
    $remote = @($named | Where-Object { -not (Test-LocalComputer -Name $_) })
    if ($remote.Count -gt 0) {
        $call = @{ ComputerName = $remote }
        if ($Credential) { $call.Credential = $Credential }
        if ($UseSSL) { $call.UseSSL = $true }
        if ($ConfigurationName) { $call.ConfigurationName = $ConfigurationName }
        $calls.Add($call)
    }
    if ($HostName.Count -gt 0) {
        if ($PSVersionTable.PSVersion.Major -lt 7) { throw '-HostName needs PowerShell 7 or later.' }
        $call = @{ HostName = $HostName }
        if ($UserName) { $call.UserName = $UserName }
        if ($KeyFilePath) { $call.KeyFilePath = $KeyFilePath }
        $calls.Add($call)
    }

    $results = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $missing = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $errors = New-Object -TypeName 'System.Collections.Generic.List[object]'
    if ($localNamed.Count -gt 0 -or $calls.Count -eq 0) {
        # The name the caller used for this computer, so piped objects keep it. '.', localhost and loopback
        # addresses become the computer name.
        $given = @($localNamed | Where-Object { $_ -notin @('.', 'localhost', '127.0.0.1', '::1') })
        $name = if ($given.Count -gt 0) { $given[0] } else { [Environment]::MachineName }
        foreach ($r in @(& $Worker -Options $Options)) {
            if ($Stream) { $r; continue }
            $r | Add-Member -NotePropertyName ComputerName -NotePropertyValue $name -Force
            $results.Add($r)
        }
    }
    foreach ($call in $calls) {
        $call.ScriptBlock = $Worker
        $call.ArgumentList = @(, $Options)
        $call.ThrottleLimit = $ThrottleLimit
        if ($Stream) {
            Invoke-Command @call -ErrorAction Continue | Select-Object -Property * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName
            continue
        }
        $icmErrors = @()
        $answers = @(Invoke-Command @call -ErrorAction SilentlyContinue -ErrorVariable icmErrors)
        foreach ($e in @($icmErrors)) {
            $target = if ($e.OriginInfo -and $e.OriginInfo.PSComputerName) { $e.OriginInfo.PSComputerName } elseif ($e.TargetObject -is [string]) { $e.TargetObject } else { '' }
            $errors.Add([pscustomobject]@{ ComputerName = $target; Message = $e.Exception.Message })
            if (-not $ReturnErrors) { Write-Warning -Message "Remoting error: $($e.Exception.Message)" }
        }
        foreach ($r in $answers) {
            $r | Add-Member -NotePropertyName ComputerName -NotePropertyValue $r.PSComputerName -Force
            $results.Add($r)
        }
        $answered = @($answers | ForEach-Object { $_.PSComputerName })
        $asked = if ($call.ContainsKey('ComputerName')) { $call.ComputerName } else { $call.HostName }
        foreach ($t in $asked) { if ($answered -notcontains $t) { $missing.Add($t) } }
    }
    if (-not $Stream) { return [pscustomobject]@{ Results = $results.ToArray(); Missing = $missing.ToArray(); Errors = $errors.ToArray() } }
}

function Register-OutputFormat {
    # Makes sure PowerShell knows the table view for an output type. The module loads its views from the Formats
    # folder when it is imported, so this does nothing there. A standalone script carries the views it needs in
    # $OutputFormats (added by Module/build.ps1) and loads them for the current session.
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$TypeName
    )
    # GetValue returns $null when the variable is missing, without adding an error to the caller's -ErrorVariable.
    $formats = $ExecutionContext.SessionState.PSVariable.GetValue('OutputFormats')
    foreach ($t in $TypeName) {
        if (Get-FormatData -TypeName $t -ErrorAction SilentlyContinue) { continue }
        if (-not $formats -or -not $formats.Contains($t)) { continue }
        # PowerShell reads every loaded view file again whenever another one is added, so the file has to stay.
        # Its name has a hash of the content, so the same view is written once and a changed view gets a new file.
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $hash = -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($formats[$t]))[0..7] | ForEach-Object { $_.ToString('x2') }) }
        finally { $sha.Dispose() }
        $folder = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath 'ServerGuard'
        New-Item -ItemType Directory -Path $folder -Force -WhatIf:$false -Confirm:$false | Out-Null
        $file = Join-Path -Path $folder -ChildPath "$t.$hash.Format.ps1xml"
        if (-not (Test-Path -LiteralPath $file)) { [IO.File]::WriteAllText($file, $formats[$t]) }
        Update-FormatData -PrependPath $file
    }
}

function Test-LocalComputer {
    # True when a computer name means this computer: no name, '.', localhost, a loopback address, the computer
    # name or a full DNS name that starts with it. Commands run the worker here, without remoting, for these.
    param(
        [AllowEmptyString()]
        [string]$Name
    )
    $me = [Environment]::MachineName
    return (-not $Name) -or ($Name -in @('.', 'localhost', '127.0.0.1', '::1')) -or ($Name -ieq $me) -or ($Name -like "$me.*")
}

$OutputFormats = @{
    'ServerGuard.CAHealth' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.CAHealth</Name>
            <ViewSelectedBy><TypeName>ServerGuard.CAHealth</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>CertificationAuthority</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Check</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Status</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Target</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Message</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>CertificationAuthority</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Check</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Status</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Target</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Message</PropertyName></TableColumnItem>
                        </TableColumnItems>
                    </TableRowEntry>
                </TableRowEntries>
            </TableControl>
        </View>
    </ViewDefinitions>
</Configuration>
'@
}
#endregion
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $script:Cancelled = -not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)
    if ($script:Cancelled) { return }
    Register-OutputFormat -TypeName 'ServerGuard.CAHealth'

    #region --- Constants ---

    $CAConfigMap = @{
        Default = 0   # CC_DEFAULTCONFIG
        Local   = 3   # CC_LOCALCONFIG
    }

    # ICertRequest2::GetCAProperty property IDs, types and flags
    $CR_PROP_CASIGCERTCOUNT = 0x0B
    $CR_PROP_CASIGCERT      = 0x0C
    $CR_PROP_BASECRL        = 0x11
    $CR_PROP_DELTACRL       = 0x12
    $CR_PROP_CACERTSTATE    = 0x13
    $CR_PROP_CERTCDPURLS    = 0x29
    $CR_PROP_CERTAIAURLS    = 0x2A
    $PROPTYPE_LONG   = 1
    $PROPTYPE_BINARY = 3
    $PROPTYPE_STRING = 4
    $CR_OUT_BASE64   = 1

    # CA certificate states (CA_DISP_*)
    $CertStateNames = @{ 0 = 'Incomplete'; 1 = 'Error'; 2 = 'Revoked'; 3 = 'Valid'; 4 = 'Invalid'; 5 = 'Under submission' }

    $OID_CrlNumber      = '2.5.29.20'
    $OID_DeltaIndicator = '2.5.29.27'
    $OID_AuthorityKeyId = '2.5.29.35'
    $OID_FreshestCrl    = '2.5.29.46'
    $OID_NextCrlPublish = '1.3.6.1.4.1.311.21.4'
    $OID_SubjectKeyId   = '2.5.29.14'

    # Windows PowerShell 5.1 can default to old TLS versions for HTTPS locations
    if ($PSVersionTable.PSEdition -ne 'Core') {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    }

    $OutputTypeName = 'ServerGuard.CAHealth'
    Update-TypeData -TypeName $OutputTypeName -DefaultDisplayPropertySet CertificationAuthority, Check, Status, Target, Message -Force

    #endregion

    #region --- Output ---

    function New-Result {
        param(
            [object]$CA,
            [string]$Check,
            [string]$Target,
            [ValidateSet('OK', 'Warning', 'Error', 'Info')]
            [string]$Status,
            [string]$Message,
            [Nullable[datetime]]$ExpiresUtc,
            [Nullable[double]]$SizeMB
        )
        $expires  = $null
        $daysLeft = $null
        if ($null -ne $ExpiresUtc) {
            $utc      = [datetime]$ExpiresUtc
            $expires  = $utc.ToLocalTime()
            $daysLeft = [math]::Round(($utc - [datetime]::UtcNow).TotalDays, 1)
        }
        [pscustomobject]@{
            PSTypeName             = $OutputTypeName
            CertificationAuthority = $CA.Name
            ComputerName           = $CA.Server
            Check                  = $Check
            Target                 = $Target
            Status                 = $Status
            Message                = $Message
            Expires                = $expires
            DaysLeft               = $daysLeft
            SizeMB                 = $SizeMB
            Config                 = $CA.Config
        }
    }

    function Format-Date {
        param([datetime]$Utc)
        return $Utc.ToLocalTime().ToString('yyyy-MM-dd HH:mm')
    }

    #endregion

    #region --- DER and CRL parsing ---

    function Read-DerElement {
        # Reads the tag and length at Offset. Returns the tag, where the content starts, its length
        # and where the element ends.
        param([byte[]]$Data, [int]$Offset)
        if ($Offset + 2 -gt $Data.Length) { throw 'The data ends in the middle of a DER element.' }
        $tag = $Data[$Offset]
        $pos = $Offset + 1
        $len = [int]$Data[$pos]
        $pos++
        if ($len -band 0x80) {
            $count = $len -band 0x7F
            if ($count -lt 1 -or $count -gt 4) { throw 'The data has a DER length this script cannot read.' }
            $len = 0
            for ($i = 0; $i -lt $count; $i++) { $len = ($len * 256) + $Data[$pos + $i] }
            $pos += $count
        }
        if ($pos + $len -gt $Data.Length) { throw 'A DER element runs past the end of the data.' }
        [pscustomobject]@{ Tag = $tag; Start = $pos; Length = $len; End = $pos + $len; Offset = $Offset }
    }

    function Get-DerChildren {
        param([byte[]]$Data, [object]$Element)
        $children = New-Object -TypeName 'System.Collections.Generic.List[object]'
        $pos = $Element.Start
        while ($pos -lt $Element.End) {
            $child = Read-DerElement -Data $Data -Offset $pos
            $children.Add($child)
            $pos = $child.End
        }
        return , $children.ToArray()
    }

    function Get-DerBytes {
        # Returns the content bytes of an element, or the whole element with -Whole.
        param([byte[]]$Data, [object]$Element, [switch]$Whole)
        $from = if ($Whole) { $Element.Offset } else { $Element.Start }
        $count = $Element.End - $from
        $out = New-Object -TypeName 'byte[]' -ArgumentList $count
        [Array]::Copy($Data, $from, $out, 0, $count)
        return , $out
    }

    function ConvertFrom-DerOid {
        param([byte[]]$Bytes)
        $parts = New-Object -TypeName 'System.Collections.Generic.List[string]'
        $value = [long]0
        $first = $true
        foreach ($b in $Bytes) {
            $value = ($value * 128) + ($b -band 0x7F)
            if (-not ($b -band 0x80)) {
                if ($first) {
                    $top = [math]::Min([math]::Floor($value / 40), 2)
                    $parts.Add([string]$top)
                    $parts.Add([string]($value - (40 * $top)))
                    $first = $false
                }
                else { $parts.Add([string]$value) }
                $value = 0
            }
        }
        return ($parts -join '.')
    }

    function ConvertFrom-DerTime {
        param([byte[]]$Data, [object]$Element)
        $text = [System.Text.Encoding]::ASCII.GetString($Data, $Element.Start, $Element.Length)
        $text = $text.TrimEnd('Z')
        if ($text.Contains('.')) { $text = $text.Substring(0, $text.IndexOf('.')) }
        $style = [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
        $culture = [System.Globalization.CultureInfo]::InvariantCulture
        if ($Element.Tag -eq 0x17) {
            # UTCTime: two-digit years from 50 are 19xx, below 50 are 20xx (RFC 5280)
            $year = [int]$text.Substring(0, 2)
            $century = if ($year -ge 50) { '19' } else { '20' }
            $text = $century + $text
        }
        if ($text.Length -eq 12) { $text += '00' }
        return [datetime]::ParseExact($text, 'yyyyMMddHHmmss', $culture, $style)
    }

    function ConvertTo-HexString {
        param([byte[]]$Bytes)
        if ($null -eq $Bytes) { return $null }
        return ([System.BitConverter]::ToString($Bytes) -replace '-', '')
    }

    function ConvertFrom-DerInteger {
        param([byte[]]$Bytes)
        # Big-endian two's complement to BigInteger
        $little = [byte[]]$Bytes.Clone()
        [Array]::Reverse($little)
        return [System.Numerics.BigInteger]::new($little)
    }

    function Find-DerUris {
        # Returns every URI (GeneralName tag [6]) inside an element, at any depth.
        param([byte[]]$Data, [object]$Element)
        $uris = New-Object -TypeName 'System.Collections.Generic.List[string]'
        foreach ($child in (Get-DerChildren -Data $Data -Element $Element)) {
            if ($child.Tag -eq 0x86) {
                $uris.Add([System.Text.Encoding]::ASCII.GetString($Data, $child.Start, $child.Length))
            }
            elseif ($child.Tag -band 0x20) {
                foreach ($u in (Find-DerUris -Data $Data -Element $child)) { $uris.Add($u) }
            }
        }
        return , $uris.ToArray()
    }

    function ConvertFrom-CrlBytes {
        # Reads the parts of a DER encoded CRL that the checks need.
        param([byte[]]$Data)

        $root = Read-DerElement -Data $Data -Offset 0
        if ($root.Tag -ne 0x30) { throw 'The data is not a DER encoded CRL.' }
        $parts = Get-DerChildren -Data $Data -Element $root
        if ($parts.Count -ne 3 -or $parts[0].Tag -ne 0x30) { throw 'The data is not a DER encoded CRL.' }
        $tbs = Get-DerChildren -Data $Data -Element $parts[0]

        $i = 0
        if ($tbs[$i].Tag -eq 0x02) { $i++ }    # version
        $i++                                   # signature algorithm
        $issuer = Get-DerBytes -Data $Data -Element $tbs[$i] -Whole
        $i++
        $thisUpdate = ConvertFrom-DerTime -Data $Data -Element $tbs[$i]
        $i++
        $nextUpdate = $null
        if ($i -lt $tbs.Count -and $tbs[$i].Tag -in 0x17, 0x18) {
            $nextUpdate = ConvertFrom-DerTime -Data $Data -Element $tbs[$i]
            $i++
        }
        $revoked = 0
        if ($i -lt $tbs.Count -and $tbs[$i].Tag -eq 0x30) {
            $revoked = (Get-DerChildren -Data $Data -Element $tbs[$i]).Count
            $i++
        }

        $crl = [pscustomobject]@{
            Issuer         = $issuer
            ThisUpdate     = $thisUpdate
            NextUpdate     = $nextUpdate
            RevokedCount   = $revoked
            CrlNumber      = $null
            IsDelta        = $false
            BaseCrlNumber  = $null
            AuthorityKeyId = $null
            NextPublish    = $null
            FreshestUris   = @()
            Hash           = $null
        }

        if ($i -lt $tbs.Count -and $tbs[$i].Tag -eq 0xA0) {
            $extSeq = (Get-DerChildren -Data $Data -Element $tbs[$i])[0]
            foreach ($ext in (Get-DerChildren -Data $Data -Element $extSeq)) {
                $fields = Get-DerChildren -Data $Data -Element $ext
                $oid = ConvertFrom-DerOid -Bytes (Get-DerBytes -Data $Data -Element $fields[0])
                $octet = $fields[$fields.Count - 1]
                $value = Read-DerElement -Data $Data -Offset $octet.Start
                switch ($oid) {
                    $OID_CrlNumber { $crl.CrlNumber = ConvertFrom-DerInteger -Bytes (Get-DerBytes -Data $Data -Element $value) }
                    $OID_DeltaIndicator {
                        $crl.IsDelta = $true
                        $crl.BaseCrlNumber = ConvertFrom-DerInteger -Bytes (Get-DerBytes -Data $Data -Element $value)
                    }
                    $OID_AuthorityKeyId {
                        foreach ($f in (Get-DerChildren -Data $Data -Element $value)) {
                            if ($f.Tag -eq 0x80) { $crl.AuthorityKeyId = ConvertTo-HexString -Bytes (Get-DerBytes -Data $Data -Element $f) }
                        }
                    }
                    $OID_NextCrlPublish {
                        if ($value.Tag -in 0x17, 0x18) { $crl.NextPublish = ConvertFrom-DerTime -Data $Data -Element $value }
                    }
                    $OID_FreshestCrl { $crl.FreshestUris = Find-DerUris -Data $Data -Element $value }
                }
            }
        }

        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $crl.Hash = ConvertTo-HexString -Bytes $sha.ComputeHash($Data) }
        finally { $sha.Dispose() }
        return $crl
    }

    function ConvertFrom-PemOrDer {
        # Files at CDP and AIA locations are usually DER, but some are saved as Base64 (PEM).
        param([byte[]]$Data, [string]$Label)
        if ($Data.Length -gt 0 -and $Data[0] -eq 0x30) { return , $Data }
        $text = [System.Text.Encoding]::ASCII.GetString($Data)
        $match = [regex]::Match($text, "-----BEGIN [A-Z0-9 ]+-----(?<b64>[A-Za-z0-9+/=\s]+)-----END")
        if ($match.Success) { return , [Convert]::FromBase64String(($match.Groups['b64'].Value -replace '\s', '')) }
        $clean = $text -replace '\s', ''
        if ($clean -match '^[A-Za-z0-9+/=]+$') { return , [Convert]::FromBase64String($clean) }
        throw "The $Label is not in DER or Base64 format."
    }

    #endregion

    #region --- Certificates ---

    function Get-SubjectKeyId {
        param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
        foreach ($ext in $Certificate.Extensions) {
            if ($ext.Oid.Value -eq $OID_SubjectKeyId) {
                return ([System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]$ext).SubjectKeyIdentifier.ToUpperInvariant()
            }
        }
        return $null
    }

    function ConvertTo-CertificateList {
        # Turns a downloaded AIA file, which can hold a certificate or a PKCS #7 bundle, into certificates.
        param([byte[]]$Data)
        $collection = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2Collection
        try { $collection.Import($Data) }
        catch {
            $der = ConvertFrom-PemOrDer -Data $Data -Label 'certificate'
            $collection.Import($der)
        }
        return , @($collection)
    }

    #endregion

    #region --- CA access ---

    function New-CARequest {
        return (New-Object -ComObject CertificateAuthority.Request)
    }

    function Get-CAProperty {
        # Thin wrapper over ICertRequest2::GetCAProperty, so binary values come back as bytes.
        param([object]$Request, [string]$Config, [int]$PropId, [int]$Index, [int]$Type)
        if ($Type -eq $PROPTYPE_BINARY) {
            $b64 = $Request.GetCAProperty($Config, $PropId, $Index, $Type, $CR_OUT_BASE64)
            return , [Convert]::FromBase64String(($b64 -replace '\s', ''))
        }
        return $Request.GetCAProperty($Config, $PropId, $Index, $Type, 0)
    }

    #endregion

    #region --- Downloads ---

    function Get-UrlContent {
        # Downloads one CDP or AIA location. Returns a list of byte arrays, because an LDAP
        # attribute can hold more than one value.
        param([string]$Url, [string]$Attribute)

        $uri = [uri]$Url
        switch ($uri.Scheme) {
            { $_ -in 'http', 'https' } {
                $request = [System.Net.WebRequest]::Create($uri)
                $request.Timeout = $TimeoutSeconds * 1000
                $request.ReadWriteTimeout = $TimeoutSeconds * 1000
                $request.CachePolicy = New-Object -TypeName System.Net.Cache.RequestCachePolicy -ArgumentList ([System.Net.Cache.RequestCacheLevel]::NoCacheNoStore)
                $response = $request.GetResponse()
                try {
                    $stream = $response.GetResponseStream()
                    $memory = New-Object -TypeName System.IO.MemoryStream
                    $stream.CopyTo($memory)
                    return , @(, $memory.ToArray())
                }
                finally { $response.Dispose() }
            }
            'ldap' {
                # ldap:///CN=...,DC=contoso,DC=com?certificateRevocationList?base?objectClass=cRLDistributionPoint
                $rest = $Url.Substring(7)
                $query = ''
                if ($rest.Contains('?')) {
                    $query = $rest.Substring($rest.IndexOf('?') + 1)
                    $rest = $rest.Substring(0, $rest.IndexOf('?'))
                }
                $attr = ($query.Split('?')[0])
                if (-not $attr) { $attr = $Attribute }
                $hostPart = ''
                $dn = $rest
                if (-not $rest.StartsWith('/')) {
                    $slash = $rest.IndexOf('/')
                    if ($slash -gt 0) { $hostPart = $rest.Substring(0, $slash); $dn = $rest.Substring($slash) }
                }
                $dn = [uri]::UnescapeDataString($dn.TrimStart('/'))
                $path = if ($hostPart) { "LDAP://$hostPart/$dn" } else { "LDAP://$dn" }
                $entry = New-Object -TypeName System.DirectoryServices.DirectoryEntry -ArgumentList $path
                try {
                    $values = $entry.Properties[$attr]
                    $list = New-Object -TypeName 'System.Collections.Generic.List[byte[]]'
                    foreach ($v in $values) { $list.Add([byte[]]$v) }
                    if ($list.Count -eq 0) { throw "The object has no value in its $attr attribute." }
                    return , $list.ToArray()
                }
                finally { $entry.Dispose() }
            }
            'file' {
                return , @(, [System.IO.File]::ReadAllBytes($uri.LocalPath))
            }
            default { throw "URLs of type $($uri.Scheme) are not checked." }
        }
    }

    function Get-DownloadErrorMessage {
        param([System.Management.Automation.ErrorRecord]$ErrorRecord, [string]$Url)
        $ex = $ErrorRecord.Exception
        while ($ex.InnerException -and $ex -is [System.Management.Automation.MethodInvocationException]) { $ex = $ex.InnerException }
        $msg = "Can't download it: $($ex.Message)"
        if ($ex -is [System.Net.WebException] -and $ex.Response -and [int]$ex.Response.StatusCode -eq 404 -and $Url.Contains('+')) {
            $msg += " The URL has a '+' in it. IIS rejects that unless allowDoubleEscaping is turned on for the virtual directory."
        }
        return $msg
    }

    #endregion

    #region --- Checks ---

    function Test-CrlTiming {
        # Returns the status and message about when a CRL expires or should have been replaced.
        param([object]$Crl)
        $now = [datetime]::UtcNow
        if ($null -eq $Crl.NextUpdate) {
            return 'OK', 'The CRL has no NextUpdate date, so it never expires.'
        }
        if ($Crl.NextUpdate -le $now) {
            return 'Error', ("The CRL expired on {0}. Clients that check revocation will reject certificates from this CA." -f (Format-Date -Utc $Crl.NextUpdate))
        }
        if ($null -ne $Crl.NextPublish -and $Crl.NextPublish -le $now) {
            return 'Warning', ("A new CRL was due on {0} but this one is still the latest. It expires on {1}." -f (Format-Date -Utc $Crl.NextPublish), (Format-Date -Utc $Crl.NextUpdate))
        }
        $life = ($Crl.NextUpdate - $Crl.ThisUpdate).TotalSeconds
        $left = ($Crl.NextUpdate - $now).TotalSeconds
        if ($life -gt 0 -and ($left / $life) * 100 -lt $CrlWarningPercent) {
            return 'Warning', ("The CRL has less than {0} percent of its lifetime left. It expires on {1}." -f $CrlWarningPercent, (Format-Date -Utc $Crl.NextUpdate))
        }
        return 'OK', ("The CRL is valid until {0}." -f (Format-Date -Utc $Crl.NextUpdate))
    }

    function Get-CrlLabel {
        param([object]$Crl)
        $kind = if ($Crl.IsDelta) { 'Delta CRL' } else { 'Base CRL' }
        $number = if ($null -ne $Crl.CrlNumber) { " number $($Crl.CrlNumber)" } else { '' }
        return "$kind$number"
    }

    function Test-PublishedCrl {
        # Compares a CRL downloaded from a CDP location with what the CA itself holds.
        param([object]$CA, [string]$Check, [string]$Url, [object]$Crl, [hashtable]$CACrls, [string[]]$CAKeyIds, [byte[][]]$CASubjects, [bool]$ExpectDelta)

        $keyMatches = $false
        if ($Crl.AuthorityKeyId) { $keyMatches = $CAKeyIds -contains $Crl.AuthorityKeyId }
        else {
            foreach ($s in $CASubjects) {
                if ((ConvertTo-HexString -Bytes $s) -eq (ConvertTo-HexString -Bytes $Crl.Issuer)) { $keyMatches = $true }
            }
        }
        $label = Get-CrlLabel -Crl $Crl
        if (-not $keyMatches) {
            return New-Result -CA $CA -Check $Check -Target $Url -Status 'Error' -ExpiresUtc $Crl.NextUpdate `
                -Message "The $label at this location was not issued by this CA's key. The location may be shared with another CA, or hold a CRL from an old key."
        }
        if ($Crl.IsDelta -ne $ExpectDelta) {
            $expected = if ($ExpectDelta) { 'a delta CRL' } else { 'a base CRL' }
            return New-Result -CA $CA -Check $Check -Target $Url -Status 'Error' -ExpiresUtc $Crl.NextUpdate `
                -Message "Expected $expected, but the location holds a $label."
        }

        $status, $message = Test-CrlTiming -Crl $Crl
        $key = '{0}|{1}' -f $Crl.AuthorityKeyId, $Crl.IsDelta
        if ($CACrls.ContainsKey($key) -and $null -ne $Crl.CrlNumber) {
            $current = $CACrls[$key]
            if ($null -ne $current.CrlNumber -and $Crl.CrlNumber -lt $current.CrlNumber) {
                $message = "This location has $label, but the CA's current CRL is number $($current.CrlNumber). Publishing to this location may be failing. $message"
                if ($status -eq 'OK') { $status = 'Warning' }
            }
        }
        return New-Result -CA $CA -Check $Check -Target $Url -Status $status -ExpiresUtc $Crl.NextUpdate -Message "$label. $message"
    }

    function Test-CAServer {
        # Checks the CA service, database and free disk space on the CA server.
        param([object]$CA)

        $worker = {
            $ErrorActionPreference = 'Stop'
            $out = @{ Service = $null; StartType = $null; DBDirectory = $null; LogDirectory = $null; DBBytes = $null; LogBytes = $null; Drives = @(); Error = $null }
            try {
                $svc = Get-Service -Name CertSvc -ErrorAction SilentlyContinue
                if ($svc) {
                    $out.Service = [string]$svc.Status
                    $out.StartType = [string](Get-CimInstance -ClassName Win32_Service -Filter "Name='CertSvc'").StartMode
                }
                $cfg = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration' -ErrorAction SilentlyContinue
                if ($cfg) {
                    $out.DBDirectory = [string]$cfg.DBDirectory
                    $out.LogDirectory = [string]$cfg.DBLogDirectory
                    if ($out.DBDirectory -and (Test-Path -LiteralPath $out.DBDirectory)) {
                        $out.DBBytes = [long](Get-ChildItem -LiteralPath $out.DBDirectory -Filter '*.edb' -File | Measure-Object -Property Length -Sum).Sum
                    }
                    if ($out.LogDirectory -and (Test-Path -LiteralPath $out.LogDirectory)) {
                        $out.LogBytes = [long](Get-ChildItem -LiteralPath $out.LogDirectory -Filter '*.log' -File | Measure-Object -Property Length -Sum).Sum
                    }
                    $roots = @($out.DBDirectory, $out.LogDirectory | Where-Object { $_ } | ForEach-Object { [System.IO.Path]::GetPathRoot($_) } | Select-Object -Unique)
                    $out.Drives = @(foreach ($r in $roots) {
                        $d = New-Object -TypeName System.IO.DriveInfo -ArgumentList $r
                        @{ Name = $d.Name; Free = $d.AvailableFreeSpace; Size = $d.TotalSize }
                    })
                }
            }
            catch { $out.Error = $_.Exception.Message }
            return $out
        }

        $run = Invoke-RemoteWorker -Worker $worker -ComputerName $CA.Server -Credential $Credential -UseSSL:$UseSSL -ReturnErrors
        if ($run.Results.Count -eq 0) {
            $reason = (@($run.Errors | ForEach-Object { $_.Message }) -join ' ').Trim()
            if (-not $reason) { $reason = 'The server did not answer.' }
            New-Result -CA $CA -Check 'Service' -Target $CA.Server -Status 'Warning' `
                -Message "Can't connect over PowerShell remoting, so the service and database weren't checked: $reason Use -SkipServerCheck to leave these checks out."
            return
        }
        $info = $run.Results[0]

        if ($info.Error) {
            New-Result -CA $CA -Check 'Service' -Target $CA.Server -Status 'Warning' -Message "The server checks failed: $($info.Error)"
        }

        if (-not $info.Service) {
            New-Result -CA $CA -Check 'Service' -Target 'CertSvc' -Status 'Error' -Message 'The Certificate Services service is not installed on this server.'
            return
        }
        if ($info.Service -eq 'Running') {
            New-Result -CA $CA -Check 'Service' -Target 'CertSvc' -Status 'OK' -Message "The service is running. Start type: $($info.StartType)."
        }
        else {
            New-Result -CA $CA -Check 'Service' -Target 'CertSvc' -Status 'Error' -Message "The service is $($info.Service). Start type: $($info.StartType). The CA can't issue certificates or publish CRLs."
        }

        if ($null -ne $info.DBBytes) {
            $dbMB = [math]::Round($info.DBBytes / 1MB, 1)
            $logText = if ($null -ne $info.LogBytes) { " The log files in $($info.LogDirectory) use $([math]::Round($info.LogBytes / 1MB, 1)) MB." } else { '' }
            New-Result -CA $CA -Check 'Database' -Target $info.DBDirectory -Status 'Info' -SizeMB $dbMB `
                -Message "The database is $dbMB MB.$logText"
        }
        elseif ($info.DBDirectory) {
            New-Result -CA $CA -Check 'Database' -Target $info.DBDirectory -Status 'Warning' -Message 'The database folder could not be read.'
        }

        foreach ($d in $info.Drives) {
            if (-not $d.Size) { continue }
            $freeMB = [math]::Round($d.Free / 1MB, 0)
            $pct = [math]::Round(($d.Free / $d.Size) * 100, 1)
            $status = if ($pct -lt $DiskWarningPercent) { 'Warning' } else { 'OK' }
            New-Result -CA $CA -Check 'DatabaseDisk' -Target $d.Name -Status $status -SizeMB $freeMB `
                -Message ("{0} GB free of {1} GB ({2} percent)." -f [math]::Round($d.Free / 1GB, 1), [math]::Round($d.Size / 1GB, 1), $pct)
        }
    }

    function Test-CA {
        param([string]$Config)

        $parts = $Config.Split('\')
        $CA = [pscustomobject]@{
            Config = $Config
            Server = $parts[0]
            Name   = if ($parts.Count -gt 1) { $parts[1] } else { $Config }
        }
        Write-Verbose -Message "Checking $Config"

        if (-not $SkipServerCheck) { Test-CAServer -CA $CA }

        $request = $null
        try {
            $request = New-CARequest
            $count = [int](Get-CAProperty -Request $request -Config $Config -PropId $CR_PROP_CASIGCERTCOUNT -Index 0 -Type $PROPTYPE_LONG)
        }
        catch {
            New-Result -CA $CA -Check 'Connection' -Target $Config -Status 'Error' `
                -Message "The CA did not answer: $($_.Exception.Message) The CA service may be stopped, or a firewall may block DCOM."
            return
        }
        New-Result -CA $CA -Check 'Connection' -Target $Config -Status 'OK' -Message "The CA answered. It has $count CA certificate(s)."

        # CA certificates
        $certs = New-Object -TypeName 'System.Collections.Generic.List[object]'
        for ($i = 0; $i -lt $count; $i++) {
            try {
                $bytes = Get-CAProperty -Request $request -Config $Config -PropId $CR_PROP_CASIGCERT -Index $i -Type $PROPTYPE_BINARY
                $cert = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $bytes)
                $state = 3
                try { $state = [int](Get-CAProperty -Request $request -Config $Config -PropId $CR_PROP_CACERTSTATE -Index $i -Type $PROPTYPE_LONG) } catch { Write-Verbose -Message "Couldn't read the state of CA certificate $i." }
                $certs.Add([pscustomobject]@{ Index = $i; Certificate = $cert; State = $state; KeyId = (Get-SubjectKeyId -Certificate $cert) })
            }
            catch {
                New-Result -CA $CA -Check 'CACertificate' -Target "Certificate $i" -Status 'Warning' -Message "Can't read the CA certificate: $($_.Exception.Message)"
            }
        }

        $now = [datetime]::UtcNow
        $latest = $count - 1
        foreach ($c in $certs) {
            $cert = $c.Certificate
            $notAfter = $cert.NotAfter.ToUniversalTime()
            $target = "Certificate $($c.Index): $($cert.Thumbprint)"
            $stateName = if ($CertStateNames.ContainsKey($c.State)) { $CertStateNames[$c.State] } else { "State $($c.State)" }
            if ($c.State -eq 2) {
                New-Result -CA $CA -Check 'CACertificate' -Target $target -Status 'Error' -ExpiresUtc $notAfter -Message "The CA certificate $($cert.Subject) has been revoked."
            }
            elseif ($c.Index -ne $latest) {
                if ($notAfter -le $now) {
                    New-Result -CA $CA -Check 'CACertificate' -Target $target -Status 'Info' -ExpiresUtc $notAfter -Message ("An older CA certificate that expired on {0}. A newer one replaced it." -f (Format-Date -Utc $notAfter))
                }
                else {
                    New-Result -CA $CA -Check 'CACertificate' -Target $target -Status 'OK' -ExpiresUtc $notAfter -Message ("An older CA certificate, valid until {0}. Certificates it signed still need its CRL." -f (Format-Date -Utc $notAfter))
                }
            }
            elseif ($notAfter -le $now) {
                New-Result -CA $CA -Check 'CACertificate' -Target $target -Status 'Error' -ExpiresUtc $notAfter -Message ("The current CA certificate expired on {0}. Renew it now." -f (Format-Date -Utc $notAfter))
            }
            elseif ($c.State -ne 3) {
                New-Result -CA $CA -Check 'CACertificate' -Target $target -Status 'Warning' -ExpiresUtc $notAfter -Message "The CA reports its current certificate as $stateName."
            }
            elseif (($notAfter - $now).TotalDays -lt $CACertificateWarningDays) {
                New-Result -CA $CA -Check 'CACertificate' -Target $target -Status 'Warning' -ExpiresUtc $notAfter -Message ("The current CA certificate expires on {0}. Certificates it issues can't be valid past that date, so renew it soon." -f (Format-Date -Utc $notAfter))
            }
            else {
                New-Result -CA $CA -Check 'CACertificate' -Target $target -Status 'OK' -ExpiresUtc $notAfter -Message ("The current CA certificate is valid until {0}." -f (Format-Date -Utc $notAfter))
            }
        }

        # Only keys whose certificate hasn't expired still need a working CRL
        $live = @($certs | Where-Object { $_.Certificate.NotAfter.ToUniversalTime() -gt $now -and $_.State -ne 2 })
        $keyIds = @($certs | Where-Object { $_.KeyId } | ForEach-Object { $_.KeyId })
        $subjects = [byte[][]]@($certs | ForEach-Object { , $_.Certificate.SubjectName.RawData })

        # CRLs held by the CA, keyed by key id and base or delta
        $caCrls = @{}
        $seen = @{}
        foreach ($c in $live) {
            foreach ($kind in @(@{ Prop = $CR_PROP_BASECRL; Delta = $false }, @{ Prop = $CR_PROP_DELTACRL; Delta = $true })) {
                try { $bytes = Get-CAProperty -Request $request -Config $Config -PropId $kind.Prop -Index $c.Index -Type $PROPTYPE_BINARY }
                catch {
                    if (-not $kind.Delta -and $c.Index -eq $latest) {
                        New-Result -CA $CA -Check 'CRL' -Target "Certificate $($c.Index)" -Status 'Warning' -Message "Can't read the base CRL from the CA: $($_.Exception.Message)"
                    }
                    continue
                }
                try { $crl = ConvertFrom-CrlBytes -Data $bytes }
                catch {
                    New-Result -CA $CA -Check 'CRL' -Target "Certificate $($c.Index)" -Status 'Warning' -Message "Can't read the CRL the CA returned: $($_.Exception.Message)"
                    continue
                }
                if ($seen.ContainsKey($crl.Hash)) { continue }
                $seen[$crl.Hash] = $true
                if (-not $crl.AuthorityKeyId) { $crl.AuthorityKeyId = $c.KeyId }
                $caCrls['{0}|{1}' -f $crl.AuthorityKeyId, $crl.IsDelta] = $crl
                $status, $message = Test-CrlTiming -Crl $crl
                New-Result -CA $CA -Check 'CRL' -Target ("Certificate {0}: {1}" -f $c.Index, (Get-CrlLabel -Crl $crl)) -Status $status -ExpiresUtc $crl.NextUpdate `
                    -Message ("{0} It lists {1} revoked certificate(s)." -f $message, $crl.RevokedCount)
            }
        }

        if ($SkipUrlCheck) { return }

        # CDP locations, and the delta CRL locations named in each base CRL
        $checkedUrls = @{}
        foreach ($c in $live) {
            try { $cdpText = [string](Get-CAProperty -Request $request -Config $Config -PropId $CR_PROP_CERTCDPURLS -Index $c.Index -Type $PROPTYPE_STRING) }
            catch {
                New-Result -CA $CA -Check 'CDP' -Target "Certificate $($c.Index)" -Status 'Warning' -Message "Can't read the CDP URLs from the CA: $($_.Exception.Message)"
                continue
            }
            $urls = @($cdpText -split "[`r`n`0]+" | Where-Object { $_.Trim() } | ForEach-Object { $_.Trim() })
            if ($urls.Count -eq 0 -and $c.Index -eq $latest) {
                New-Result -CA $CA -Check 'CDP' -Target "Certificate $($c.Index)" -Status 'Warning' -Message 'The CA puts no CDP URLs in the certificates it issues, so clients have no way to check revocation.'
            }
            foreach ($url in $urls) {
                if ($checkedUrls.ContainsKey($url)) { continue }
                $checkedUrls[$url] = $true
                $scheme = ([uri]$url).Scheme
                if ($scheme -notin 'http', 'https', 'ldap', 'file') {
                    New-Result -CA $CA -Check 'CDP' -Target $url -Status 'Info' -Message "URLs of type $scheme are not checked."
                    continue
                }
                try { $contents = Get-UrlContent -Url $url -Attribute 'certificateRevocationList' }
                catch {
                    New-Result -CA $CA -Check 'CDP' -Target $url -Status 'Error' -Message (Get-DownloadErrorMessage -ErrorRecord $_ -Url $url)
                    continue
                }
                try { $crl = ConvertFrom-CrlBytes -Data (ConvertFrom-PemOrDer -Data $contents[0] -Label 'CRL') }
                catch {
                    New-Result -CA $CA -Check 'CDP' -Target $url -Status 'Error' -Message "The file at this location is not a CRL this script can read: $($_.Exception.Message)"
                    continue
                }
                Test-PublishedCrl -CA $CA -Check 'CDP' -Url $url -Crl $crl -CACrls $caCrls -CAKeyIds $keyIds -CASubjects $subjects -ExpectDelta $false

                foreach ($deltaUrl in $crl.FreshestUris) {
                    if ($checkedUrls.ContainsKey($deltaUrl)) { continue }
                    $checkedUrls[$deltaUrl] = $true
                    $dScheme = ([uri]$deltaUrl).Scheme
                    if ($dScheme -notin 'http', 'https', 'ldap', 'file') {
                        New-Result -CA $CA -Check 'DeltaCDP' -Target $deltaUrl -Status 'Info' -Message "URLs of type $dScheme are not checked."
                        continue
                    }
                    try { $dContents = Get-UrlContent -Url $deltaUrl -Attribute 'deltaRevocationList' }
                    catch {
                        New-Result -CA $CA -Check 'DeltaCDP' -Target $deltaUrl -Status 'Error' -Message (Get-DownloadErrorMessage -ErrorRecord $_ -Url $deltaUrl)
                        continue
                    }
                    try { $delta = ConvertFrom-CrlBytes -Data (ConvertFrom-PemOrDer -Data $dContents[0] -Label 'CRL') }
                    catch {
                        New-Result -CA $CA -Check 'DeltaCDP' -Target $deltaUrl -Status 'Error' -Message "The file at this location is not a CRL this script can read: $($_.Exception.Message)"
                        continue
                    }
                    Test-PublishedCrl -CA $CA -Check 'DeltaCDP' -Url $deltaUrl -Crl $delta -CACrls $caCrls -CAKeyIds $keyIds -CASubjects $subjects -ExpectDelta $true
                }
            }
        }

        # AIA locations
        $checkedUrls = @{}
        foreach ($c in $live) {
            try { $aiaText = [string](Get-CAProperty -Request $request -Config $Config -PropId $CR_PROP_CERTAIAURLS -Index $c.Index -Type $PROPTYPE_STRING) }
            catch {
                New-Result -CA $CA -Check 'AIA' -Target "Certificate $($c.Index)" -Status 'Warning' -Message "Can't read the AIA URLs from the CA: $($_.Exception.Message)"
                continue
            }
            $urls = @($aiaText -split "[`r`n`0]+" | Where-Object { $_.Trim() } | ForEach-Object { $_.Trim() })
            if ($urls.Count -eq 0 -and $c.Index -eq $latest) {
                New-Result -CA $CA -Check 'AIA' -Target "Certificate $($c.Index)" -Status 'Warning' -Message 'The CA puts no AIA URLs in the certificates it issues, so clients that lack the CA certificate cannot build the chain.'
            }
            foreach ($url in $urls) {
                if ($checkedUrls.ContainsKey($url)) { continue }
                $checkedUrls[$url] = $true
                $scheme = ([uri]$url).Scheme
                if ($scheme -notin 'http', 'https', 'ldap', 'file') {
                    New-Result -CA $CA -Check 'AIA' -Target $url -Status 'Info' -Message "URLs of type $scheme are not checked."
                    continue
                }
                try { $contents = Get-UrlContent -Url $url -Attribute 'cACertificate' }
                catch {
                    New-Result -CA $CA -Check 'AIA' -Target $url -Status 'Error' -Message (Get-DownloadErrorMessage -ErrorRecord $_ -Url $url)
                    continue
                }
                $found = New-Object -TypeName 'System.Collections.Generic.List[object]'
                try {
                    foreach ($blob in $contents) { foreach ($x in (ConvertTo-CertificateList -Data $blob)) { $found.Add($x) } }
                }
                catch {
                    New-Result -CA $CA -Check 'AIA' -Target $url -Status 'Error' -Message "The file at this location is not a certificate this script can read: $($_.Exception.Message)"
                    continue
                }
                $thumbs = @($found | ForEach-Object { $_.Thumbprint })
                if ($thumbs -contains $c.Certificate.Thumbprint) {
                    $notAfter = $c.Certificate.NotAfter.ToUniversalTime()
                    New-Result -CA $CA -Check 'AIA' -Target $url -Status 'OK' -ExpiresUtc $notAfter -Message "The location has the CA certificate $($c.Certificate.Thumbprint)."
                }
                else {
                    $have = if ($thumbs.Count) { $thumbs -join ', ' } else { 'nothing' }
                    New-Result -CA $CA -Check 'AIA' -Target $url -Status 'Error' `
                        -Message "The location doesn't have the CA certificate $($c.Certificate.Thumbprint). It has $have. Publish the current CA certificate there."
                }
            }
        }

        if ($request -and [System.Runtime.InteropServices.Marshal]::IsComObject($request)) {
            $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($request)
        }
    }

    #endregion

    $configs = New-Object -TypeName 'System.Collections.Generic.List[string]'
}

process {
    if ($script:Cancelled) { return }
    $items = @()
    if ($PSCmdlet.ParameterSetName -eq 'Name') { $items = @("$ComputerName\$CertificationAuthority") }
    elseif ($CAConfig) { $items = $CAConfig }
    foreach ($item in $items) {
        if (-not $item) { continue }
        if (-not $configs.Contains($item)) { $configs.Add($item) }
    }
}

end {
    if ($script:Cancelled) { return }
    if ($configs.Count -eq 0) { $configs.Add('Default') }

    # Turn the named values into config strings
    $resolved = New-Object -TypeName 'System.Collections.Generic.List[string]'
    foreach ($item in $configs) {
        $list = switch ($item) {
            'All' {
                $found = Get-EnterpriseCAConfigStrings
                if ($found.Count -eq 0) { Write-Warning -Message 'No enterprise CAs were found in Active Directory.' }
                $found
            }
            'Default' { Get-SingleCAConfigString -Constant $CAConfigMap.Default }
            'Local'   { Get-SingleCAConfigString -Constant $CAConfigMap.Local }
            default   { $item }
        }
        foreach ($c in $list) {
            if (-not $c.Contains('\')) {
                Write-Warning -Message "Skipping '$c'. A CA config string looks like Server\CA Name."
                continue
            }
            if (-not $resolved.Contains($c)) { $resolved.Add($c) }
        }
    }

    $n = 0
    foreach ($config in $resolved) {
        $n++
        Write-Progress -Activity 'Checking CA health' -Status "$config ($n of $($resolved.Count))" -PercentComplete (($n - 1) * 100 / $resolved.Count)
        try { Test-CA -Config $config }
        catch { Write-Warning -Message "Checking $config failed: $($_.Exception.Message)" }
    }
    Write-Progress -Activity 'Checking CA health' -Completed
}
