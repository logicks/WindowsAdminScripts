# This file is generated from Module/ServerGuard/Public/PKI/Test-CAConfiguration.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Checks Active Directory Certificate Services (ADCS) CAs for weak or risky settings.

.DESCRIPTION
    Reads the configuration of each CA on the target servers and reports settings that weaken the CA. Nothing
    is changed.

    What it checks:
      * Signing hash. The hash the CA uses to sign certificates and CRLs. MD5 and SHA-1 are reported as High.
      * CA certificate. The key type and size, the signature algorithm and how long it has left. RSA keys
        smaller than 2048 bits and ECC keys smaller than 256 bits are reported as High.
      * EDITF_ATTRIBUTESUBJECTALTNAME2. When this policy flag is on, anyone who can enroll can add any subject
        alternative name to a request, such as a domain admin's UPN (ESC6).
      * Request encryption. Without IF_ENFORCEENCRYPTICERTREQUEST the CA accepts unencrypted RPC requests, so
        NTLM authentication to it can be relayed (ESC11).
      * Security extension. When the CA leaves out the szOID_NTDS_CA_SECURITY_EXT extension (OID
        1.3.6.1.4.1.311.25.2), domain controllers can't use strong certificate mapping (ESC16).
      * Auditing. The CA audit filter and the "Audit Certification Services" policy. Both are needed for the
        CA to write events to the Security log.
      * Web enrollment. Certificate Services Web Enrollment (CertSrv) and Certificate Enrollment Web Service
        (CES) apps in IIS that accept HTTP or don't require Extended Protection for Authentication, so NTLM can
        be relayed to them (ESC8).
      * Key storage and role separation, reported as Info.

    Each finding is returned as an object, so you can filter, sort or export the results in the pipeline.

.PARAMETER ComputerName
    CA servers to check through PowerShell remoting. Accepts pipeline input, including objects with a
    ComputerName or DNSHostName property such as the output of Get-CATemplateDetails.ps1. Without it, and
    without -AllEnterpriseCA, the local server is checked.

.PARAMETER AllEnterpriseCA
    Finds every enterprise CA registered in Active Directory and checks each one.

.PARAMETER FailOnSeverity
    End with an error when a finding of this severity or higher is found: High, Medium or Low.

.PARAMETER Credential
    Optional. Account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Test-CAConfiguration.ps1
    Checks the CA on this server.

.EXAMPLE
    .\Test-CAConfiguration.ps1 -AllEnterpriseCA | Where-Object { $_.Severity -in 'High', 'Medium' }
    Checks every enterprise CA in the forest and shows only High and Medium findings.

.EXAMPLE
    'CA01.contoso.com', 'CA02.contoso.com' | .\Test-CAConfiguration.ps1 -AcceptDisclaimer |
        Export-Csv -Path .\ca-config.csv -NoTypeInformation
    Checks two CAs and saves every finding to a CSV file.

.EXAMPLE
    .\Test-CAConfiguration.ps1 -ComputerName CA01.contoso.com -FailOnSeverity High -AcceptDisclaimer
    Checks one CA and ends with an error if there is a High finding.

.NOTES
    Needs local administrator rights on each CA server. Provided as a sample, as is and without warranty. It is
    not supported by Microsoft. Use it at your own risk and test it thoroughly in a non-production environment
    first.

.LINK
    https://learn.microsoft.com/windows-server/identity/ad-cs/

.LINK
    https://support.microsoft.com/topic/kb5005413-mitigating-ntlm-relay-attacks-on-active-directory-certificate-services-ad-cs-3612b773-4043-4aa9-b23d-b87910cd3429

.LINK
    https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf
#>
#Requires -Version 5.1

[CmdletBinding(DefaultParameterSetName = 'ByName')]
param(
    [Parameter(ParameterSetName = 'ByName', Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('DNSHostName', 'CN', 'Server')]
    [string[]]$ComputerName,

    [Parameter(ParameterSetName = 'All', Mandatory = $true)]
    [switch]$AllEnterpriseCA,

    [ValidateSet('Low', 'Medium', 'High')]
    [string]$FailOnSeverity,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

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

function Get-RemotingParameter {
    # The remoting parameters a command was called with, as a splat for Invoke-RemoteWorker.
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$BoundParameters
    )
    $splat = @{}
    foreach ($name in @('Credential', 'UseSSL', 'ConfigurationName', 'HostName', 'UserName', 'KeyFilePath', 'ThrottleLimit')) {
        if ($BoundParameters.Keys -contains $name) { $splat[$name] = $BoundParameters[$name] }
    }
    return $splat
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
    'ServerGuard.CAConfigurationFinding' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.CAConfigurationFinding</Name>
            <ViewSelectedBy><TypeName>ServerGuard.CAConfigurationFinding</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>CAName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Check</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Setting</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Severity</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>CAName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Check</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Setting</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Severity</PropertyName></TableColumnItem>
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
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'
    $cancelled = $false

    $cancelled = -not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)
    Register-OutputFormat -TypeName 'ServerGuard.CAConfigurationFinding'

    $severityRank = @{ OK = 0; Info = 1; Low = 2; Medium = 3; High = 4 }
    $targets = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $typeName = 'ServerGuard.CAConfigurationFinding'
    Update-TypeData -TypeName $typeName -DefaultDisplayPropertySet ComputerName, CAName, Check, Setting, Severity -Force

    #region Worker: runs on each CA server (locally or through Invoke-Command) ----------------------------------
    $Worker = {
        param(
            [Parameter(Mandatory = $true)]
            [hashtable]$Options
        )
        Set-StrictMode -Version 2.0
        $ErrorActionPreference = 'Stop'

        $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
        $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; Rows = @(); Warnings = @(); Error = '' }

    # ---- Registry ----
    function Get-RegValue([string]$Path, [string]$Name) {
        # The value, or $null when the key or the value is missing. An array value comes back unrolled.
        try { return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name }
        catch { return $null }
    }

    # ---- Certificate helpers shared by the PKI and IIS workers ----
    function Read-DerLength([byte[]]$Data, [ref]$Pos) {
        $l = [int]$Data[$Pos.Value]; $Pos.Value++
        if ($l -band 0x80) {
            $n = $l -band 0x7F; $l = 0
            for ($k = 0; $k -lt $n; $k++) { $l = ($l -shl 8) -bor $Data[$Pos.Value]; $Pos.Value++ }
        }
        return $l
    }

    function Get-DerChildren([byte[]]$Data, [int]$Start, [int]$End) {
        # Splits the content of a DER structure into its child elements.
        $list = New-Object -TypeName 'System.Collections.Generic.List[object]'
        $pos = $Start
        while ($pos -lt $End -and $pos -lt $Data.Length) {
            $tag = [int]$Data[$pos]; $pos++
            $len = Read-DerLength -Data $Data -Pos ([ref]$pos)
            $list.Add([pscustomobject]@{ Tag = $tag; Start = $pos; End = $pos + $len })
            $pos += $len
        }
        $list.ToArray()
    }

    function Get-SanName([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert, [switch]$IncludeIp) {
        # DNS names from the Subject Alternative Name extension (dNSName is [2]), and IP addresses ([7]) with -IncludeIp.
        $names = New-Object -TypeName 'System.Collections.Generic.List[string]'
        $ext = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | Select-Object -First 1
        if ($ext) {
            try {
                $d = $ext.RawData
                $outer = @(Get-DerChildren -Data $d -Start 0 -End $d.Length)
                if ($outer.Count -gt 0) {
                    foreach ($c in (Get-DerChildren -Data $d -Start $outer[0].Start -End $outer[0].End)) {
                        $len = $c.End - $c.Start
                        if ($c.Tag -eq 0x82) { $names.Add([Text.Encoding]::ASCII.GetString($d, $c.Start, $len)) }
                        elseif ($IncludeIp -and $c.Tag -eq 0x87 -and ($len -eq 4 -or $len -eq 16)) {
                            $ip = New-Object -TypeName byte[] -ArgumentList $len
                            [Array]::Copy($d, $c.Start, $ip, 0, $len)
                            $names.Add(([Net.IPAddress]$ip).ToString())
                        }
                    }
                }
            }
            catch { $null = $_ }
        }
        return , $names.ToArray()
    }

    function Get-DnsNames([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert, [switch]$IncludeIp) {
        # The Subject Alternative Names, or the DNS name in the subject when there are none.
        $names = Get-SanName -Cert $Cert -IncludeIp:$IncludeIp
        if ($names.Count -gt 0) { return , $names }
        $cn = $Cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::DnsName, $false)
        if ($cn) { return , @($cn) }
        return , @()
    }

    function Test-HostNameMatch([string]$HostName, [string[]]$Names) {
        # True when a name matches the host name, also through a wildcard for one label (*.contoso.com).
        foreach ($n in $Names) {
            if ($n -ieq $HostName) { return $true }
            if ($n -like '`*.*') {
                $suffix = $n.Substring(1)
                if ($HostName.Length -gt $suffix.Length -and $HostName.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase) -and $HostName.Substring(0, $HostName.Length - $suffix.Length) -notmatch '\.') { return $true }
            }
        }
        return $false
    }

    function Get-TemplateName([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
        # Version 2 and later templates (1.3.6.1.4.1.311.21.7). Windows shows "<label>=Name(OID), ..." when it can
        # resolve the OID. The label is translated, so it is not matched.
        $v2 = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.311.21.7' } | Select-Object -First 1
        if ($v2) {
            $text = $v2.Format($false)
            if ($text -match '^[^=]+=(.*?)\(([\d.]+)\)') {
                $name = $Matches[1].Trim()
                if ($name) { return $name } else { return $Matches[2] }
            }
            # No readable text, so decode the template OID itself (DER: SEQUENCE { OID, INTEGER, INTEGER }).
            try {
                $d = $v2.RawData
                $outer = @(Get-DerChildren -Data $d -Start 0 -End $d.Length)
                $oid = @(Get-DerChildren -Data $d -Start $outer[0].Start -End $outer[0].End)[0]
                if ($oid.Tag -eq 0x06) {
                    $parts = New-Object -TypeName 'System.Collections.Generic.List[string]'
                    $parts.Add([string][Math]::Floor($d[$oid.Start] / 40)); $parts.Add([string]($d[$oid.Start] % 40))
                    [long]$v = 0
                    for ($i = $oid.Start + 1; $i -lt $oid.End; $i++) {
                        $v = ($v -shl 7) -bor ($d[$i] -band 0x7F)
                        if (-not ($d[$i] -band 0x80)) { $parts.Add([string]$v); $v = 0 }
                    }
                    return ($parts -join '.')
                }
            }
            catch { $null = $_ }
            return ''
        }
        # Version 1 templates (1.3.6.1.4.1.311.20.2) hold the name as a BMPString or UTF8String.
        $v1 = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.311.20.2' } | Select-Object -First 1
        if ($v1) {
            try {
                $d = $v1.RawData
                $pos = 1
                $len = Read-DerLength -Data $d -Pos ([ref]$pos)
                if ($d[0] -eq 0x1E) { return [Text.Encoding]::BigEndianUnicode.GetString($d, $pos, $len) }
                return [Text.Encoding]::UTF8.GetString($d, $pos, $len)
            }
            catch { return $v1.Format($false) }
        }
        return ''
    }

    function Get-PublicKeyInfo([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
        # The key algorithm (RSA, ECDSA, DSA or the OID's name) and its size in bits, or 0 when it can't be read.
        $oid = $Cert.PublicKey.Oid
        $algorithm = switch ($oid.Value) {
            '1.2.840.113549.1.1.1' { 'RSA' }
            '1.2.840.10045.2.1' { 'ECDSA' }
            '1.2.840.10040.4.1' { 'DSA' }
            default { if ($oid.FriendlyName) { [string]$oid.FriendlyName } else { [string]$oid.Value } }
        }
        $size = 0
        $key = $null
        try {
            $key = switch ($algorithm) {
                'RSA' { [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert) }
                'ECDSA' { [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Cert) }
                'DSA' { [System.Security.Cryptography.X509Certificates.DSACertificateExtensions]::GetDSAPublicKey($Cert) }
            }
            # Some key classes hide the KeySize getter from PowerShell, so read it through the base class.
            if ($key) { $size = [int]([System.Security.Cryptography.AsymmetricAlgorithm].GetProperty('KeySize').GetValue($key)) }
        }
        catch { $size = 0 }
        finally { if ($key) { $key.Dispose() } }
        return [pscustomobject]@{ Algorithm = $algorithm; Size = $size }
    }

        # Reads the effective "Audit Certification Services" setting: 0 none, 1 success, 2 failure, 3 both.
        # auditpol /backup writes a numeric value that doesn't depend on the Windows display language.
        function Get-CertSvcAuditPolicy {
            $guid = '{0CCE9221-69AE-11D9-BED3-505054503030}'
            $file = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath ("caaudit-{0}.csv" -f [guid]::NewGuid())
            try {
                $null = & auditpol.exe /backup "/file:$file" 2>&1
                if (-not (Test-Path -LiteralPath $file)) { return $null }
                $lines = @(Get-Content -LiteralPath $file | Select-Object -Skip 1)
                $rows = @($lines | ConvertFrom-Csv -Header Machine, Target, Subcategory, Guid, Inclusion, Exclusion, Value)
                $row = @($rows | Where-Object { $_.Guid -eq $guid }) | Select-Object -First 1
                if ($row -and "$($row.Value)" -match '^\d+$') { return [int]$row.Value }
                return 0
            }
            catch { return $null }
            finally { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
        }

        # Finds CertSrv and CES apps in IIS and reads their SSL and Extended Protection settings.
        function Get-WebEnrollmentApp {
            $apps = New-Object -TypeName 'System.Collections.Generic.List[object]'
            $config = Join-Path -Path $env:windir -ChildPath 'System32\inetsrv\config\applicationHost.config'
            if (-not (Test-Path -LiteralPath $config -PathType Leaf)) { return , $apps.ToArray() }
            $doc = New-Object -TypeName System.Xml.XmlDocument
            try { $doc.Load($config) }
            catch { $warnings.Add("$config could not be read ($($_.Exception.GetBaseException().Message)). Web enrollment was not checked."); return , $apps.ToArray() }

            $locations = @($doc.SelectNodes('/configuration/location'))
            foreach ($site in @($doc.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
                $siteName = $site.GetAttribute('name')
                $protocols = @($site.SelectNodes('bindings/binding') | ForEach-Object { $_.GetAttribute('protocol') })
                foreach ($app in @($site.SelectNodes('application'))) {
                    $appPath = $app.GetAttribute('path')
                    if ($appPath -notmatch '^/certsrv$' -and $appPath -notmatch '_CES_') { continue }
                    # Settings for the app can sit on the server, the site or the app itself. The most specific wins.
                    $sslFlags = ''
                    $token = ''
                    $winAuth = ''
                    foreach ($scope in @('', $siteName, "$siteName$appPath")) {
                        foreach ($loc in @($locations | Where-Object { $_.GetAttribute('path').TrimEnd('/') -ieq $scope })) {
                            $access = $loc.SelectSingleNode('system.webServer/security/access')
                            if ($access -and $access.HasAttribute('sslFlags')) { $sslFlags = $access.GetAttribute('sslFlags') }
                            $wa = $loc.SelectSingleNode('system.webServer/security/authentication/windowsAuthentication')
                            if ($wa) {
                                if ($wa.HasAttribute('enabled')) { $winAuth = $wa.GetAttribute('enabled') }
                                $ep = $wa.SelectSingleNode('extendedProtection')
                                if ($ep -and $ep.HasAttribute('tokenChecking')) { $token = $ep.GetAttribute('tokenChecking') }
                            }
                        }
                    }
                    $apps.Add([pscustomobject]@{
                        Site           = $siteName
                        Path           = $appPath
                        HttpBinding    = ($protocols -contains 'http')
                        HttpsBinding   = ($protocols -contains 'https')
                        RequireSsl     = ($sslFlags -match '\bSsl\b')
                        TokenChecking  = $(if ($token) { $token } else { 'None' })
                        WindowsAuth    = ($winAuth -eq 'true')
                    })
                }
            }
            return , $apps.ToArray()
        }

        # Reads the CA certificate that is in use now (the last entry in CACertHash).
        function Get-CACertificateInfo([string]$CAKey) {
            $hashes = @(Get-RegValue -Path $CAKey -Name 'CACertHash')
            if ($hashes.Count -eq 0 -or -not $hashes[-1]) { return $null }
            $thumb = ($hashes[-1] -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
            $cert = $null
            foreach ($store in @('My', 'CA', 'Root')) {
                $p = "Cert:\LocalMachine\$store\$thumb"
                if (Test-Path -LiteralPath $p) { $cert = Get-Item -LiteralPath $p; break }
            }
            if (-not $cert) { return [pscustomobject]@{ Thumbprint = $thumb; Found = $false } }
            $key = Get-PublicKeyInfo -Cert $cert
            $keyAlg = switch ($key.Algorithm) { 'RSA' { 'RSA' } 'ECDSA' { 'ECC' } default { 'Other' } }
            $keySize = $key.Size
            return [pscustomobject]@{
                Found              = $true
                Thumbprint         = $cert.Thumbprint
                Subject            = $cert.Subject
                NotAfter           = $cert.NotAfter
                KeyAlgorithm       = $keyAlg
                KeySize            = $keySize
                SignatureAlgorithm = $cert.SignatureAlgorithm.FriendlyName
                SelfSigned         = ($cert.Subject -eq $cert.Issuer)
            }
        }

        function Get-CAData([string]$Name, [string]$Root, [bool]$IsActive, $AuditPolicy, [object[]]$WebApps, [string]$ServiceStatus) {
            $key = "$Root\$Name"
            $policyName = Get-RegValue -Path "$key\PolicyModules" -Name 'Active'
            if (-not $policyName) { $policyName = 'CertificateAuthority_MicrosoftDefault.Policy' }
            $policyKey = "$key\PolicyModules\$policyName"
            return [pscustomobject]@{
                Name                 = $Name
                Active               = $IsActive
                ServiceStatus        = $ServiceStatus
                CAType               = Get-RegValue -Path $key -Name 'CAType'
                CNGHashAlgorithm     = Get-RegValue -Path "$key\CSP" -Name 'CNGHashAlgorithm'
                HashAlgorithm        = Get-RegValue -Path "$key\CSP" -Name 'HashAlgorithm'
                Provider             = Get-RegValue -Path "$key\CSP" -Name 'Provider'
                PolicyModule         = $policyName
                EditFlags            = Get-RegValue -Path $policyKey -Name 'EditFlags'
                DisableExtensionList = @(Get-RegValue -Path $policyKey -Name 'DisableExtensionList' | Where-Object { $_ })
                InterfaceFlags       = Get-RegValue -Path $key -Name 'InterfaceFlags'
                AuditFilter          = Get-RegValue -Path $key -Name 'AuditFilter'
                RoleSeparation       = Get-RegValue -Path $key -Name 'RoleSeparationEnabled'
                ValidityPeriod       = Get-RegValue -Path $key -Name 'ValidityPeriod'
                ValidityPeriodUnits  = Get-RegValue -Path $key -Name 'ValidityPeriodUnits'
                AuditPolicy          = $AuditPolicy
                Certificate          = Get-CACertificateInfo -CAKey $key
                WebApps              = $WebApps
            }
        }

        # Turns the data read from one CA into findings. Kept free of system calls so it can be tested on its own.
        function Get-CAFinding {
            param([Parameter(Mandatory = $true)] $Data, [datetime]$Now = (Get-Date))

            $rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
            function Add-Finding([string]$Area, [string]$Check, [string]$Setting, [string]$Severity, [string]$Recommendation) {
                $rows.Add([pscustomobject]@{ CAName = $Data.Name; Area = $Area; Check = $Check; Setting = $Setting; Severity = $Severity; Recommendation = $Recommendation })
            }

            if (-not $Data.Active) {
                Add-Finding -Area 'General' -Check 'Active CA' -Setting 'Not the active CA' -Severity 'Info' -Recommendation 'This CA configuration exists in the registry but is not the one Certificate Services runs. Remove it if it is left over from an old install.'
            }
            if ($Data.ServiceStatus -and $Data.ServiceStatus -ne 'Running') {
                Add-Finding -Area 'General' -Check 'Certificate Services' -Setting $Data.ServiceStatus -Severity 'Info' -Recommendation 'The CA service is not running. The settings below take effect when it starts.'
            }

            # ---- Signing hash ----
            $hash = ''
            if ($Data.CNGHashAlgorithm) { $hash = [string]$Data.CNGHashAlgorithm }
            elseif ($null -ne $Data.HashAlgorithm) {
                $algIds = @{ 32771 = 'MD5'; 32772 = 'SHA1'; 32780 = 'SHA256'; 32781 = 'SHA384'; 32782 = 'SHA512'; 32770 = 'MD4'; 32769 = 'MD2' }
                $id = [int64]$Data.HashAlgorithm -band 0xFFFF
                $hash = if ($algIds.ContainsKey([int]$id)) { $algIds[[int]$id] } else { "ALG_ID $id" }
            }
            if (-not $hash) { Add-Finding -Area 'Cryptography' -Check 'Signing hash' -Setting 'Not set' -Severity 'Info' -Recommendation 'The hash the CA signs with could not be read.' }
            elseif ($hash -match '^(MD2|MD4|MD5|SHA1)$') { Add-Finding -Area 'Cryptography' -Check 'Signing hash' -Setting $hash -Severity 'High' -Recommendation "The CA signs certificates and CRLs with $hash, which is broken. Run certutil -setreg ca\csp\CNGHashAlgorithm SHA256 and restart the CA. Check first that every client supports SHA-256. A CA key in a legacy CSP must be moved to a key storage provider first." }
            else { Add-Finding -Area 'Cryptography' -Check 'Signing hash' -Setting $hash -Severity 'OK' -Recommendation '' }

            # ---- CA certificate ----
            $cert = $Data.Certificate
            if (-not $cert) { Add-Finding -Area 'CA certificate' -Check 'Certificate' -Setting 'Not found' -Severity 'Info' -Recommendation 'CACertHash is empty, so the CA certificate could not be checked.' }
            elseif (-not $cert.Found) { Add-Finding -Area 'CA certificate' -Check 'Certificate' -Setting "Thumbprint $($cert.Thumbprint) not in the machine stores" -Severity 'Medium' -Recommendation 'The CA certificate in CACertHash is not in the local machine certificate stores. The CA may not start. Install the certificate with certutil -installcert.' }
            else {
                $minSize = if ($cert.KeyAlgorithm -eq 'ECC') { 256 } else { 2048 }
                $keyText = "$($cert.KeyAlgorithm) $($cert.KeySize) bits"
                if ($cert.KeyAlgorithm -eq 'Other') { Add-Finding -Area 'CA certificate' -Check 'Key size' -Setting 'Unknown key type' -Severity 'Info' -Recommendation 'The key type of the CA certificate is not RSA or ECC.' }
                elseif ($cert.KeySize -lt $minSize) { Add-Finding -Area 'CA certificate' -Check 'Key size' -Setting $keyText -Severity 'High' -Recommendation "The CA key is too small. Renew the CA certificate with a new key of at least $minSize bits." }
                else { Add-Finding -Area 'CA certificate' -Check 'Key size' -Setting $keyText -Severity 'OK' -Recommendation '' }

                $sig = [string]$cert.SignatureAlgorithm
                if ($sig -match '^(md2|md4|md5|sha1)') {
                    if ($cert.SelfSigned) { Add-Finding -Area 'CA certificate' -Check 'Signature algorithm' -Setting $sig -Severity 'Low' -Recommendation 'This root CA certificate is signed with a weak hash. Clients trust a root by its thumbprint, so the risk is small, but some clients reject it. Plan to renew it with SHA-256.' }
                    else { Add-Finding -Area 'CA certificate' -Check 'Signature algorithm' -Setting $sig -Severity 'High' -Recommendation 'The issuing CA signed this certificate with a weak hash. Renew it once the parent CA signs with SHA-256.' }
                }
                else { Add-Finding -Area 'CA certificate' -Check 'Signature algorithm' -Setting $sig -Severity 'OK' -Recommendation '' }

                $days = [int][Math]::Floor(($cert.NotAfter - $Now).TotalDays)
                $expText = "$($cert.NotAfter.ToString('yyyy-MM-dd')) ($days days)"
                if ($days -lt 0) { Add-Finding -Area 'CA certificate' -Check 'Expiry' -Setting $expText -Severity 'High' -Recommendation 'The CA certificate has expired. Renew it now.' }
                elseif ($days -le 180) { Add-Finding -Area 'CA certificate' -Check 'Expiry' -Setting $expText -Severity 'Medium' -Recommendation 'The CA certificate expires within six months. Certificates it issues can not outlive it. Renew it soon.' }
                elseif ($days -le 365) { Add-Finding -Area 'CA certificate' -Check 'Expiry' -Setting $expText -Severity 'Low' -Recommendation 'The CA certificate expires within a year. Plan the renewal.' }
                else { Add-Finding -Area 'CA certificate' -Check 'Expiry' -Setting $expText -Severity 'OK' -Recommendation '' }
            }

            # ---- Policy module flags ----
            $policy = [string]$Data.PolicyModule
            if ($policy -ne 'CertificateAuthority_MicrosoftDefault.Policy') {
                Add-Finding -Area 'Policy module' -Check 'Policy module' -Setting $policy -Severity 'Info' -Recommendation 'The CA uses a custom policy module. The policy checks below read its registry settings but it may not use them.'
            }
            if ($null -eq $Data.EditFlags) { Add-Finding -Area 'Policy module' -Check 'EDITF_ATTRIBUTESUBJECTALTNAME2' -Setting 'EditFlags not set' -Severity 'Info' -Recommendation 'EditFlags could not be read.' }
            elseif (([int64]$Data.EditFlags -band 0x00040000) -ne 0) {
                Add-Finding -Area 'Policy module' -Check 'EDITF_ATTRIBUTESUBJECTALTNAME2' -Setting 'On' -Severity 'High' -Recommendation 'Anyone who can enroll can add any subject alternative name, such as an admin UPN, to a request (ESC6). Run certutil -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2 and restart the CA.'
            }
            else { Add-Finding -Area 'Policy module' -Check 'EDITF_ATTRIBUTESUBJECTALTNAME2' -Setting 'Off' -Severity 'OK' -Recommendation '' }

            $secExt = '1.3.6.1.4.1.311.25.2'
            if (@($Data.DisableExtensionList) -contains $secExt) {
                Add-Finding -Area 'Policy module' -Check 'Security extension' -Setting "$secExt in DisableExtensionList" -Severity 'High' -Recommendation 'The CA leaves the SID security extension out of every certificate, so domain controllers fall back to weak certificate mapping (ESC16). Run certutil -setreg policy\DisableExtensionList -1.3.6.1.4.1.311.25.2 and restart the CA.'
            }
            else { Add-Finding -Area 'Policy module' -Check 'Security extension' -Setting 'Included' -Severity 'OK' -Recommendation '' }

            # ---- RPC request encryption ----
            if ($null -eq $Data.InterfaceFlags) { Add-Finding -Area 'Interface' -Check 'Request encryption' -Setting 'InterfaceFlags not set' -Severity 'Info' -Recommendation 'InterfaceFlags could not be read.' }
            elseif (([int64]$Data.InterfaceFlags -band 0x200) -eq 0) {
                Add-Finding -Area 'Interface' -Check 'Request encryption' -Setting 'IF_ENFORCEENCRYPTICERTREQUEST off' -Severity 'High' -Recommendation 'The CA accepts unencrypted RPC requests, so NTLM authentication to it can be relayed (ESC11). Run certutil -setreg CA\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST and restart the CA. Very old clients such as Windows XP can no longer enroll.'
            }
            else { Add-Finding -Area 'Interface' -Check 'Request encryption' -Setting 'IF_ENFORCEENCRYPTICERTREQUEST on' -Severity 'OK' -Recommendation '' }

            # ---- Auditing ----
            $auditNames = @(
                @(1, 'start and stop'), @(2, 'backup and restore'), @(4, 'certificate requests'), @(8, 'revocations and CRLs'),
                @(16, 'security changes'), @(32, 'key archival'), @(64, 'configuration changes')
            )
            $filter = if ($null -eq $Data.AuditFilter) { 0 } else { [int64]$Data.AuditFilter }
            $missing = @($auditNames | Where-Object { ($filter -band $_[0]) -eq 0 } | ForEach-Object { $_[1] })
            if ($missing.Count -eq 0) { Add-Finding -Area 'Auditing' -Check 'CA audit filter' -Setting "AuditFilter=$filter" -Severity 'OK' -Recommendation '' }
            elseif ($missing.Count -eq 1 -and $missing[0] -eq 'start and stop') {
                Add-Finding -Area 'Auditing' -Check 'CA audit filter' -Setting "AuditFilter=$filter" -Severity 'Low' -Recommendation 'Start and stop events are not audited. Turning them on makes the CA hash its database at every start and stop, which can be slow on a large database.'
            }
            else {
                Add-Finding -Area 'Auditing' -Check 'CA audit filter' -Setting "AuditFilter=$filter" -Severity 'Medium' -Recommendation "These CA events are not audited: $($missing -join ', '). Run certutil -setreg CA\AuditFilter 127 and restart the CA."
            }
            if ($null -eq $Data.AuditPolicy) { Add-Finding -Area 'Auditing' -Check 'Audit Certification Services policy' -Setting 'Unknown' -Severity 'Info' -Recommendation 'The audit policy could not be read with auditpol.' }
            else {
                $policyText = switch ([int]$Data.AuditPolicy) { 0 { 'No auditing' } 1 { 'Success' } 2 { 'Failure' } 3 { 'Success and Failure' } default { "Value $($Data.AuditPolicy)" } }
                if ([int]$Data.AuditPolicy -eq 3) { Add-Finding -Area 'Auditing' -Check 'Audit Certification Services policy' -Setting $policyText -Severity 'OK' -Recommendation '' }
                else { Add-Finding -Area 'Auditing' -Check 'Audit Certification Services policy' -Setting $policyText -Severity 'Medium' -Recommendation 'The CA writes audit events only when this policy is on. Turn on success and failure for Audit Certification Services under Object Access in Advanced Audit Policy, through Group Policy.' }
            }

            # ---- Web enrollment (ESC8) ----
            foreach ($app in @($Data.WebApps)) {
                if (-not $app) { continue }
                $what = "$($app.Site)$($app.Path)"
                $httpOpen = $app.HttpBinding -and -not $app.RequireSsl
                $epa = $app.TokenChecking -eq 'Require'
                $setting = "HTTP $(if ($httpOpen) { 'allowed' } else { 'blocked' }), Extended Protection $($app.TokenChecking)"
                if ($httpOpen -or ($app.WindowsAuth -and -not $epa)) {
                    $fix = New-Object -TypeName 'System.Collections.Generic.List[string]'
                    if ($httpOpen) { $fix.Add('turn on Require SSL') }
                    if ($app.WindowsAuth -and -not $epa) { $fix.Add('set Extended Protection to Required for Windows Authentication') }
                    Add-Finding -Area 'Web enrollment' -Check $what -Setting $setting -Severity 'High' -Recommendation "NTLM authentication to this app can be relayed to get a certificate (ESC8). In IIS, $($fix -join ' and '). Remove the app if nobody uses it."
                }
                else { Add-Finding -Area 'Web enrollment' -Check $what -Setting $setting -Severity 'OK' -Recommendation '' }
            }

            # ---- Info ----
            if ($Data.Provider) {
                $soft = [string]$Data.Provider -match '^Microsoft (Software Key Storage Provider|.*Cryptographic Provider)'
                $note = if ($soft) { 'The CA private key is stored in software on this server. An HSM protects it better, especially for a root or a widely trusted issuing CA.' } else { '' }
                Add-Finding -Area 'Key storage' -Check 'Key storage provider' -Setting ([string]$Data.Provider) -Severity 'Info' -Recommendation $note
            }
            $rs = if ($null -ne $Data.RoleSeparation -and [int64]$Data.RoleSeparation -eq 1) { 'On' } else { 'Off' }
            Add-Finding -Area 'Roles' -Check 'Role separation' -Setting $rs -Severity 'Info' -Recommendation $(if ($rs -eq 'Off') { 'One account can hold more than one CA role, such as CA administrator and certificate manager. Turn on role separation if your policy needs it.' } else { '' })

            return , $rows.ToArray()
        }

        try {
            $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
            $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
            if (-not $isAdmin) { throw "Session for '$($identity.Name)' is not running with administrator rights on this server." }

            $root = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
            if (-not (Test-Path -LiteralPath $root)) { throw 'Active Directory Certificate Services is not installed on this server.' }
            $active = Get-RegValue -Path $root -Name 'Active'
            $names = @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
            if ($names.Count -eq 0) { throw 'No CA is configured on this server.' }

            $svc = Get-Service -Name CertSvc -ErrorAction SilentlyContinue
            $status = if ($svc) { [string]$svc.Status } else { 'Not installed' }
            $auditPolicy = Get-CertSvcAuditPolicy
            $webApps = Get-WebEnrollmentApp

            $rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
            foreach ($name in $names) {
                $isActive = ($name -eq $active)
                $data = Get-CAData -Name $name -Root $root -IsActive $isActive -AuditPolicy $auditPolicy -WebApps $(if ($isActive) { $webApps } else { @() }) -ServiceStatus $status
                foreach ($r in (Get-CAFinding -Data $data)) { $rows.Add($r) }
            }
            $out.Rows = $rows.ToArray()
        }
        catch { $out.Error = $_.Exception.Message }
        $out.Warnings = @($warnings | Select-Object -Unique)
        return $out
    }
    #endregion

    function Get-EnterpriseCAHost {
        $rootDse = [adsi]'LDAP://RootDSE'
        $base = "CN=Enrollment Services,CN=Public Key Services,CN=Services,$($rootDse.configurationNamingContext)"
        $searcher = New-Object -TypeName System.DirectoryServices.DirectorySearcher -ArgumentList @([adsi]"LDAP://$base", '(objectClass=pKIEnrollmentService)', @('dNSHostName'))
        try { @($searcher.FindAll() | ForEach-Object { [string]$_.Properties['dnshostname'][0] } | Where-Object { $_ } | Sort-Object -Unique) }
        finally { $searcher.Dispose() }
    }
}

process {
    if ($cancelled) { return }
    foreach ($c in @($ComputerName)) {
        if ($c -and -not $targets.Contains($c)) { $targets.Add($c) }
    }
}

end {
    if ($cancelled) { return }

    if ($AllEnterpriseCA) {
        $found = @(Get-EnterpriseCAHost)
        if ($found.Count -eq 0) { throw 'No enterprise CAs were found in Active Directory.' }
        foreach ($f in $found) { $targets.Add($f) }
    }

    $checking = if ($targets.Count -gt 0) { $targets -join ', ' } else { "$env:COMPUTERNAME (local)" }
    Write-Verbose -Message "Checking $checking"
    $remoting = Get-RemotingParameter -BoundParameters $PSBoundParameters
    $run = Invoke-RemoteWorker -Worker $Worker -Options @{} -ComputerName $targets.ToArray() @remoting
    $results = $run.Results
    $missing = $run.Missing

    $all = New-Object -TypeName 'System.Collections.Generic.List[object]'
    foreach ($r in $results) {
        $server = $r.ComputerName
        if ($r.Error) { Write-Warning -Message "$($server): $($r.Error)" }
        foreach ($w in $r.Warnings) { Write-Warning -Message "$($server): $w" }
        foreach ($x in $r.Rows) {
            $finding = [pscustomobject]@{
                PSTypeName     = $typeName
                ComputerName   = $server
                CAName         = $x.CAName
                Area           = $x.Area
                Check          = $x.Check
                Setting        = $x.Setting
                Severity       = $x.Severity
                Recommendation = $x.Recommendation
            }
            $all.Add($finding)
            $finding
        }
    }
    foreach ($m in $missing) { Write-Warning -Message "$m did not answer." }

    $failedServers = @($missing) + @($results | Where-Object { $_.Error } | ForEach-Object { $_.ComputerName })
    if ($failedServers.Count -gt 0) { throw "The check did not finish on: $($failedServers -join ', ')." }
    if ($FailOnSeverity) {
        $bad = @($all | Where-Object { $severityRank[$_.Severity] -ge $severityRank[$FailOnSeverity] })
        if ($bad.Count -gt 0) { throw "$($bad.Count) findings of severity $FailOnSeverity or higher were found." }
    }
}
