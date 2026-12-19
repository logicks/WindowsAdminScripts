# This file is generated from Module/ServerGuard/Public/PKI/Find-OrphanedCertificate.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Finds certificates in the local machine certificate stores that nothing on the server uses.

.DESCRIPTION
    For each certificate in the stores you pick (My and WebHosting by default), this script looks for a
    service on the server that uses it. Nothing is changed.

    It checks these places:
      HTTP.sys     Every SSL binding, the same list "netsh http show sslcert" shows. This covers IIS, WinRM
                   over HTTPS, AD FS, Web Application Proxy, RD Gateway, Reporting Services and anything else
                   that serves HTTPS through HTTP.sys.
      IIS          HTTPS and FTPS certificates in applicationHost.config, including shared configuration.
      RDP          The certificate of each RDP listener.
      LDAPS / KDC  On a domain controller, certificates in the NTDS service store. If that store is empty, the
                   certificates Schannel can pick for LDAPS, and certificates with the KDC Authentication EKU.
      AD LDS       Certificates in the service store of each AD LDS instance.
      SQL Server   The certificate set for each SQL Server instance.
      WinRM        The certificate of each HTTPS listener.
      SSTP VPN     The certificate set for the SSTP service of Routing and Remote Access.
      AD CS        The CA certificates of a certification authority on the server.
      AD FS        Token signing and decryption certificates, when the AD FS module is installed.
      Services     Any other service certificate store that holds a copy of the certificate.
      Entra ID     Device registration and Intune enrollment certificates, which Windows manages itself.

    A certificate that none of these use gets one of these statuses:
      Expired       The certificate has expired.
      Replaced      A newer certificate with the same subject is in use, or is in the store. This is usually
                    the old certificate left behind after a renewal.
      NoPrivateKey  The certificate has no private key, so no service on the server can use it.
      NotForServers The certificate's EKUs don't allow server authentication. It may still be used by something
                    the script can't see, such as 802.1X, VPN client or IPsec authentication.
      Unused        A server certificate that nothing the script checks uses.

    Some programs keep their certificate setting somewhere the script can't read, for example Exchange, which
    stores it in Active Directory. Check before you remove a certificate.

.PARAMETER ComputerName
    Servers to check through PowerShell remoting. Accepts pipeline input, including objects with a
    ComputerName, DNSHostName or Name property such as the output of Get-ADComputer. Without it the local
    server is checked.

.PARAMETER StoreName
    The local machine stores to check. Default: My and WebHosting.

.PARAMETER IncludeInUse
    Also return the certificates that are in use, with the services that use them.

.PARAMETER Credential
    Optional. Account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Find-OrphanedCertificate.ps1
    Lists the certificates on this server that nothing uses.

.EXAMPLE
    .\Find-OrphanedCertificate.ps1 -ComputerName WEB01, WEB02 -IncludeInUse | Format-List
    Lists every certificate on both servers and what uses it.

.EXAMPLE
    Get-ADComputer -Filter 'OperatingSystem -like "*Server*"' | .\Find-OrphanedCertificate.ps1 -AcceptDisclaimer | Where-Object { $_.Status -in 'Expired', 'Replaced' } | Export-Csv -Path .\orphaned.csv -NoTypeInformation
    Finds expired and replaced certificates on every server in the domain and saves them to a CSV file.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('CN', 'DNSHostName', 'Name', 'Server')]
    [string[]]$ComputerName,

    [ValidateNotNullOrEmpty()]
    [string[]]$StoreName = @('My', 'WebHosting'),

    [switch]$IncludeInUse,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [switch]$AcceptDisclaimer
)

begin {

#region Shared helpers (from Module/ServerGuard/Private)
function Add-OutputType {
    # Gives each object a type name, so PowerShell shows it with the table view for that type.
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [object]$InputObject,

        [Parameter(Mandatory = $true)]
        [string]$TypeName
    )
    process {
        $InputObject.PSObject.TypeNames.Insert(0, $TypeName)
        $InputObject
    }
}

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
    'ServerGuard.OrphanedCertificate' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.OrphanedCertificate</Name>
            <ViewSelectedBy><TypeName>ServerGuard.OrphanedCertificate</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Status</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Thumbprint</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Subject</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Status</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Thumbprint</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Subject</PropertyName></TableColumnItem>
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
    # Per-server errors follow the caller's -ErrorAction. Everything else in the script stops on errors.
    $callerErrorAction = $ErrorActionPreference
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $cancelled = -not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)
    Register-OutputFormat -TypeName 'ServerGuard.OrphanedCertificate'

    $OutputTypeName = 'ServerGuard.OrphanedCertificate'
    Update-TypeData -TypeName $OutputTypeName -DefaultDisplayPropertySet ComputerName, Status, Thumbprint, Subject -Force
    $targets = New-Object -TypeName 'System.Collections.Generic.List[string]'

    #region Worker: runs on each target server (locally or through Invoke-Command) ---------------------------
    $Worker = {
        param(
            [Parameter(Mandatory = $true)]
            [hashtable]$Options
        )

        Set-StrictMode -Version 2.0
        $ErrorActionPreference = 'Stop'
        $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'

        $OID_ServerAuth = '1.3.6.1.5.5.7.3.1'
        $OID_AnyPurpose = '2.5.29.37.0'
        $OID_KdcAuth = '1.3.6.1.5.2.3.5'

        # ---- Small wrappers, so each source can be read on its own ----
    # ---- Registry ----
    function Get-RegValue([string]$Path, [string]$Name) {
        # The value, or $null when the key or the value is missing. An array value comes back unrolled.
        try { return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name }
        catch { return $null }
    }

    # ---- IIS: applicationHost.config, or the shared configuration when that is turned on ----
    function Get-IisConfig {
        $config = $null
        foreach ($dir in @('System32', 'Sysnative')) {
            $candidate = Join-Path -Path $env:windir -ChildPath "$dir\inetsrv\config\applicationHost.config"
            if (Test-Path -LiteralPath $candidate -PathType Leaf) { $config = $candidate; break }
        }
        if (-not $config) { return $null }
        $redirection = Join-Path -Path (Split-Path -Path $config -Parent) -ChildPath 'redirection.config'
        if (Test-Path -LiteralPath $redirection -PathType Leaf) {
            try {
                $r = New-Object -TypeName System.Xml.XmlDocument
                $r.Load($redirection)
                $node = $r.SelectSingleNode('/configuration/configurationRedirection')
                if ($node -and $node.GetAttribute('enabled') -eq 'true') {
                    $shared = Join-Path -Path ([Environment]::ExpandEnvironmentVariables($node.GetAttribute('path'))) -ChildPath 'applicationHost.config'
                    if (Test-Path -LiteralPath $shared -PathType Leaf) { $config = $shared }
                    else { $warnings.Add("IIS shared configuration is turned on, but $shared can't be read from this session. The local applicationHost.config was read instead and may be incomplete.") }
                }
            }
            catch { $warnings.Add("redirection.config could not be read ($($_.Exception.GetBaseException().Message)).") }
        }
        try {
            $doc = New-Object -TypeName System.Xml.XmlDocument
            $doc.Load($config)
            return $doc
        }
        catch {
            $warnings.Add("$config could not be read ($($_.Exception.GetBaseException().Message)).")
            return $null
        }
    }

    # ---- HTTP.sys certificate bindings ----
    function ConvertFrom-NetshSslCert([string[]]$Lines) {
        # Reads the output of "netsh http show sslcert". The labels are translated, so values are read by
        # position and pattern: the binding (IP and port, host name and port, or CCS port), the certificate hash,
        # the application ID, then the certificate store name. Entries are separated by blank lines.
        $blocks = New-Object -TypeName 'System.Collections.Generic.List[object]'
        $current = New-Object -TypeName 'System.Collections.Generic.List[string]'
        foreach ($line in @($Lines) + @('')) {
            if ([string]::IsNullOrWhiteSpace($line)) {
                if ($current.Count -gt 0) { $blocks.Add($current.ToArray()); $current.Clear() }
                continue
            }
            if ($line -match '^\s{2,}\S.*?:\s') { $current.Add(($line -split ':\s', 2)[1].Trim()) }
        }
        foreach ($values in $blocks) {
            $hashIndex = -1
            for ($k = 0; $k -lt $values.Count; $k++) { if ($values[$k] -match '^[0-9A-Fa-f]{40,}$') { $hashIndex = $k; break } }
            if ($hashIndex -lt 1) { continue }
            $appId = if ($values.Count -gt $hashIndex + 1 -and $values[$hashIndex + 1] -match '^\{[0-9A-Fa-f-]{36}\}$') { $values[$hashIndex + 1] } else { '' }
            $store = if ($values.Count -gt $hashIndex + 2 -and $values[$hashIndex + 2] -match '^[A-Za-z]+$') { $values[$hashIndex + 2] } else { '' }
            [pscustomobject]@{ Binding = $values[0]; Hash = $values[$hashIndex].ToUpperInvariant(); AppId = $appId; Store = $store }
        }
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

        function Get-RegSubKeyName([string]$Path) {
            if (-not (Test-Path -LiteralPath $Path)) { return @() }
            return @(Get-ChildItem -LiteralPath $Path -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
        }

        function Get-RegValueTable([string]$Path) {
            $table = @{}
            if (-not (Test-Path -LiteralPath $Path)) { return $table }
            $key = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
            if ($key) { foreach ($n in $key.GetValueNames()) { $table[$n] = $key.GetValue($n) } }
            return $table
        }

        function Get-NetshSslCert {
            $text = @(& netsh.exe http show sslcert 2>$null)
            if ($LASTEXITCODE -ne 0) { $warnings.Add('netsh http show sslcert failed, so HTTP.sys bindings were not checked.') }
            return $text
        }

        function Get-RdpListenerHash {
            $hashes = New-Object -TypeName 'System.Collections.Generic.List[object]'
            try {
                foreach ($s in @(Get-CimInstance -Namespace 'root\cimv2\TerminalServices' -ClassName 'Win32_TSGeneralSetting' -ErrorAction Stop)) {
                    if ($s.SSLCertificateSHA1Hash) { $hashes.Add([pscustomobject]@{ Listener = $s.TerminalName; Hash = $s.SSLCertificateSHA1Hash }) }
                }
            }
            catch { Write-Verbose -Message "Win32_TSGeneralSetting could not be read: $($_.Exception.Message)" }
            $root = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations'
            foreach ($w in @(Get-RegSubKeyName -Path $root)) {
                $h = Get-RegValue -Path "$root\$w" -Name 'SSLCertificateSHA1Hash'
                if ($h) { $hashes.Add([pscustomobject]@{ Listener = $w; Hash = $h }) }
            }
            return $hashes.ToArray()
        }

        function Get-AdfsCertificateThumbprint {
            if (-not (Get-Command -Name 'Get-AdfsCertificate' -ErrorAction SilentlyContinue)) { return @() }
            try { return @(Get-AdfsCertificate -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Type = [string]$_.CertificateType; Thumbprint = [string]$_.Thumbprint } }) }
            catch { $warnings.Add("AD FS certificates could not be read ($($_.Exception.Message)).") ; return @() }
        }

        function Get-StoreCertificate([string]$Store) {
            $s = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Store -ArgumentList @($Store, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
            try {
                $s.Open([System.Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly, OpenExistingOnly')
                return @($s.Certificates)
            }
            catch { return @() }
            finally { $s.Close() }
        }

        # ---- Parsing ----
        function ConvertTo-Thumbprint([object]$Value) {
            if ($null -eq $Value) { return '' }
            # Binary registry values come back from a function as an object array of bytes.
            if ($Value -is [array] -and $Value.Count -gt 0 -and $Value[0] -is [byte]) { return (($Value | ForEach-Object { ([byte]$_).ToString('X2') }) -join '') }
            $hex = ([string]$Value) -replace '[^0-9A-Fa-f]', ''
            return $hex.ToUpperInvariant()
        }

        function Get-Eku([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
            # Returns the EKU OIDs, or $null when the certificate has no EKU extension (any purpose).
            $ext = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | Select-Object -First 1
            if (-not $ext) { return $null }
            $eku = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension -ArgumentList @($ext, $ext.Critical)
            return , @($eku.EnhancedKeyUsages | ForEach-Object { [pscustomobject]@{ Oid = $_.Value; Name = if ($_.FriendlyName) { $_.FriendlyName } else { $_.Value } } })
        }

        # ---- What uses which certificate ----
        function Get-CertificateUse {
            # Returns one object per use: Thumbprint (SHA-1) or Sha256, and a description of the use.
            $uses = New-Object -TypeName 'System.Collections.Generic.List[object]'
            function Add-Use([string]$Thumbprint, [string]$UsedBy, [string]$Sha256 = '') {
                if (-not $Thumbprint -and -not $Sha256) { return }
                $uses.Add([pscustomobject]@{ Thumbprint = $Thumbprint; Sha256 = $Sha256; UsedBy = $UsedBy })
            }

            # HTTP.sys
            $appNames = @{
                '{4dc3e181-e14b-4a21-b022-59fc669b0914}' = 'IIS'
                '{afebb9ad-9b97-4a91-9ab5-daf4d59122f6}' = 'WinRM'
                '{5d89a20c-beab-4389-9447-324788eb944a}' = 'AD FS'
            }
            foreach ($b in @(ConvertFrom-NetshSslCert -Lines (Get-NetshSslCert))) {
                $app = if ($b.AppId -and $appNames.ContainsKey($b.AppId)) { $appNames[$b.AppId] } elseif ($b.AppId) { "app $($b.AppId)" } else { 'unknown app' }
                Add-Use -Thumbprint $b.Hash -UsedBy "HTTP.sys $($b.Binding) ($app)"
            }

            # IIS configuration
            $iis = Get-IisConfig
            if ($iis) {
                foreach ($site in @($iis.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
                    $siteName = $site.GetAttribute('name')
                    foreach ($b in @($site.SelectNodes("bindings/binding[@protocol='https']"))) {
                        Add-Use -Thumbprint (ConvertTo-Thumbprint -Value $b.GetAttribute('certificateHash')) -UsedBy "IIS site '$siteName' HTTPS binding $($b.GetAttribute('bindingInformation'))"
                    }
                    $ssl = $site.SelectSingleNode('ftpServer/security/ssl')
                    if ($ssl) { Add-Use -Thumbprint (ConvertTo-Thumbprint -Value $ssl.GetAttribute('serverCertHash')) -UsedBy "IIS FTP site '$siteName'" }
                }
                $ssl = $iis.SelectSingleNode('/configuration/system.applicationHost/sites/siteDefaults/ftpServer/security/ssl')
                if ($ssl) { Add-Use -Thumbprint (ConvertTo-Thumbprint -Value $ssl.GetAttribute('serverCertHash')) -UsedBy 'IIS FTP site defaults' }
            }

            # RDP listeners
            foreach ($r in @(Get-RdpListenerHash)) { Add-Use -Thumbprint (ConvertTo-Thumbprint -Value $r.Hash) -UsedBy "RDP listener $($r.Listener)" }

            # SQL Server instances
            $sqlRoot = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server'
            $instances = Get-RegValueTable -Path "$sqlRoot\Instance Names\SQL"
            foreach ($name in @($instances.Keys)) {
                $cert = Get-RegValue -Path "$sqlRoot\$($instances[$name])\MSSQLServer\SuperSocketNetLib" -Name 'Certificate'
                Add-Use -Thumbprint (ConvertTo-Thumbprint -Value $cert) -UsedBy "SQL Server instance $name"
            }

            # WinRM HTTPS listeners
            $wsman = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener'
            foreach ($l in @(Get-RegSubKeyName -Path $wsman)) {
                Add-Use -Thumbprint (ConvertTo-Thumbprint -Value (Get-RegValue -Path "$wsman\$l" -Name 'certThumbprint')) -UsedBy "WinRM listener $l"
            }

            # SSTP VPN
            $sstp = 'HKLM:\SYSTEM\CurrentControlSet\Services\SstpSvc\Parameters'
            Add-Use -Thumbprint (ConvertTo-Thumbprint -Value (Get-RegValue -Path $sstp -Name 'SHA1CertificateHash')) -UsedBy 'SSTP VPN'
            Add-Use -Sha256 (ConvertTo-Thumbprint -Value (Get-RegValue -Path $sstp -Name 'SHA256CertificateHash')) -UsedBy 'SSTP VPN'

            # AD CS
            $certSvc = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
            foreach ($ca in @(Get-RegSubKeyName -Path $certSvc)) {
                foreach ($h in @(Get-RegValue -Path "$certSvc\$ca" -Name 'CACertHash')) {
                    Add-Use -Thumbprint (ConvertTo-Thumbprint -Value $h) -UsedBy "AD CS certification authority '$ca'"
                }
            }

            # Service certificate stores (NTDS for LDAPS, ADAM_<instance> for AD LDS, and any other service)
            $services = 'HKLM:\SOFTWARE\Microsoft\Cryptography\Services'
            foreach ($svc in @(Get-RegSubKeyName -Path $services)) {
                $label = if ($svc -eq 'NTDS') { 'LDAPS (NTDS service store)' } elseif ($svc -like 'ADAM_*') { "AD LDS instance $($svc.Substring(5)) (service store)" } else { "$svc service certificate store" }
                foreach ($t in @(Get-RegSubKeyName -Path "$services\$svc\SystemCertificates\My\Certificates")) { Add-Use -Thumbprint (ConvertTo-Thumbprint -Value $t) -UsedBy $label }
            }

            # AD FS
            foreach ($a in @(Get-AdfsCertificateThumbprint)) { Add-Use -Thumbprint (ConvertTo-Thumbprint -Value $a.Thumbprint) -UsedBy "AD FS $($a.Type)" }

            return $uses.ToArray()
        }

        function Get-DomainControllerInfo {
            $isDc = Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
            $tcpip = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
            $hostName = [string](Get-RegValue -Path $tcpip -Name 'Hostname')
            $domain = [string](Get-RegValue -Path $tcpip -Name 'Domain')
            if (-not $domain) { $domain = [string](Get-RegValue -Path $tcpip -Name 'NV Domain') }
            $fqdn = if ($hostName -and $domain) { "$hostName.$domain" } else { $hostName }
            return [pscustomobject]@{ IsDomainController = $isDc; Fqdn = $fqdn }
        }

        # ---- Decide what each certificate is ----
        function Resolve-CertificateStatus([object[]]$Certificates, [object[]]$Uses, [object]$DomainController, [datetime]$Now) {
            # $Certificates: objects with Store and Certificate (X509Certificate2).
            $byThumb = @{}
            $bySha256 = @{}
            foreach ($u in $Uses) {
                if ($u.Thumbprint) { if (-not $byThumb.ContainsKey($u.Thumbprint)) { $byThumb[$u.Thumbprint] = New-Object -TypeName 'System.Collections.Generic.List[string]' }; $byThumb[$u.Thumbprint].Add($u.UsedBy) }
                if ($u.Sha256) { if (-not $bySha256.ContainsKey($u.Sha256)) { $bySha256[$u.Sha256] = New-Object -TypeName 'System.Collections.Generic.List[string]' }; $bySha256[$u.Sha256].Add($u.UsedBy) }
            }
            $sha256 = [System.Security.Cryptography.SHA256]::Create()
            $ntdsStoreUsed = @($Uses | Where-Object { $_.UsedBy -like 'LDAPS (NTDS*' }).Count -gt 0

            $rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
            foreach ($entry in $Certificates) {
                $cert = $entry.Certificate
                $thumb = $cert.Thumbprint.ToUpperInvariant()
                $usedBy = New-Object -TypeName 'System.Collections.Generic.List[string]'
                if ($byThumb.ContainsKey($thumb)) { $usedBy.AddRange($byThumb[$thumb]) }
                if ($bySha256.Count -gt 0) {
                    $h = ConvertTo-Thumbprint -Value $sha256.ComputeHash($cert.RawData)
                    if ($bySha256.ContainsKey($h)) { $usedBy.AddRange($bySha256[$h]) }
                }
                $eku = Get-Eku -Cert $cert
                $ekuOids = if ($null -eq $eku) { @() } else { @($eku | ForEach-Object { $_.Oid }) }
                $anyPurpose = ($null -eq $eku) -or ($ekuOids -contains $OID_AnyPurpose)
                $serverAuth = $anyPurpose -or ($ekuOids -contains $OID_ServerAuth)
                $valid = $cert.NotBefore -le $Now -and $cert.NotAfter -gt $Now
                $dnsNames = [string[]](Get-DnsNames -Cert $cert)

                # A domain controller picks its LDAPS and KDC certificates itself, so these can't be read from a setting.
                if ($DomainController.IsDomainController -and $entry.Store -eq 'My' -and $cert.HasPrivateKey -and $valid) {
                    if (-not $ntdsStoreUsed -and ($ekuOids -contains $OID_ServerAuth) -and $DomainController.Fqdn -and (Test-HostNameMatch -HostName $DomainController.Fqdn -Names $dnsNames)) {
                        $usedBy.Add('LDAPS (picked automatically by the domain controller)')
                    }
                    if ($ekuOids -contains $OID_KdcAuth) { $usedBy.Add('Kerberos KDC') }
                }

                # Certificates Windows enrolls and manages itself for Entra ID and Intune.
                if ($cert.Issuer -match 'CN=MS-Organization-Access\b') { $usedBy.Add('Entra ID device registration (managed by Windows)') }
                elseif ($cert.Issuer -match 'CN=MS-Organization-P2P-Access') { $usedBy.Add('Entra ID P2P sign-in (managed by Windows)') }
                elseif ($cert.Issuer -match 'CN=Microsoft Intune MDM Device CA') { $usedBy.Add('Intune enrollment (managed by Windows)') }

                $notes = New-Object -TypeName 'System.Collections.Generic.List[string]'
                $inUse = $usedBy.Count -gt 0
                $status = 'InUse'
                if (-not $inUse) {
                    $newer = @($Certificates | Where-Object { $_.Certificate.Subject -eq $cert.Subject -and $_.Certificate.Thumbprint -ne $cert.Thumbprint -and $_.Certificate.NotAfter -gt $cert.NotAfter } |
                        Sort-Object -Property @{ Expression = { $_.Certificate.NotAfter } } -Descending)
                    $newerInUse = @($newer | Where-Object { $byThumb.ContainsKey($_.Certificate.Thumbprint.ToUpperInvariant()) })
                    if ($cert.NotAfter -le $Now) {
                        $status = 'Expired'
                        $notes.Add("Expired on $($cert.NotAfter.ToString('yyyy-MM-dd')).")
                    }
                    if ($newerInUse.Count -gt 0) {
                        if ($status -eq 'InUse') { $status = 'Replaced' }
                        $n = $newerInUse[0].Certificate
                        $notes.Add("Replaced by $($n.Thumbprint) (expires $($n.NotAfter.ToString('yyyy-MM-dd'))), which is used by $($byThumb[$n.Thumbprint.ToUpperInvariant()][0]).")
                    }
                    elseif ($newer.Count -gt 0) {
                        if ($status -eq 'InUse') { $status = 'Replaced' }
                        $n = $newer[0].Certificate
                        $notes.Add("A newer certificate with the same subject, $($n.Thumbprint) (expires $($n.NotAfter.ToString('yyyy-MM-dd'))), is in the $($newer[0].Store) store.")
                    }
                    if (-not $cert.HasPrivateKey) {
                        if ($status -eq 'InUse') { $status = 'NoPrivateKey' }
                        $notes.Add('The certificate has no private key on this server, so no service here can use it.')
                    }
                    if (-not $serverAuth) {
                        if ($status -eq 'InUse') { $status = 'NotForServers' }
                        $notes.Add("Its EKUs ($(@($eku | ForEach-Object { $_.Name }) -join ', ')) don't allow server authentication. Windows may still use it for things this script can't see, such as 802.1X, VPN or IPsec.")
                    }
                    if ($status -eq 'InUse') {
                        $status = 'Unused'
                        $notes.Add('Nothing this script checks uses it. Some programs, such as Exchange, keep their certificate setting elsewhere.')
                    }
                }

                $daysLeft = [int][Math]::Floor(($cert.NotAfter - $Now).TotalDays)
                $rows.Add([pscustomobject]@{
                    ComputerName     = $env:COMPUTERNAME
                    Store            = $entry.Store
                    Thumbprint       = $thumb
                    Subject          = $cert.Subject
                    FriendlyName     = $cert.FriendlyName
                    Issuer           = $cert.Issuer
                    Template         = Get-TemplateName -Cert $cert
                    NotBefore        = $cert.NotBefore
                    NotAfter         = $cert.NotAfter
                    DaysLeft         = $daysLeft
                    HasPrivateKey    = $cert.HasPrivateKey
                    EnhancedKeyUsage = if ($null -eq $eku) { [string[]]@('Any purpose') } else { [string[]]@($eku | ForEach-Object { $_.Name }) }
                    DnsNames         = $dnsNames
                    InUse            = $inUse
                    Status           = $status
                    UsedBy           = [string[]]@($usedBy | Select-Object -Unique)
                    Notes            = [string[]]$notes.ToArray()
                })
            }
            $sha256.Dispose()
            return $rows.ToArray()
        }

        $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; Certificates = @(); Warnings = @(); Error = '' }
        try {
            $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
            $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
            if (-not $isAdmin) { throw "Session for '$($identity.Name)' is not running with administrator rights on this server." }

            $certs = New-Object -TypeName 'System.Collections.Generic.List[object]'
            foreach ($store in $Options['StoreName']) {
                foreach ($c in @(Get-StoreCertificate -Store $store)) { $certs.Add([pscustomobject]@{ Store = $store; Certificate = $c }) }
            }
            $uses = @(Get-CertificateUse)
            $out.Certificates = @(Resolve-CertificateStatus -Certificates $certs.ToArray() -Uses $uses -DomainController (Get-DomainControllerInfo) -Now (Get-Date))
        }
        catch { $out.Error = $_.Exception.Message }
        $out.Warnings = @($warnings | Select-Object -Unique)
        return $out
    }
    #endregion
}

process {
    if ($cancelled) { return }
    foreach ($c in @($ComputerName)) { if ($c -and -not $targets.Contains($c)) { $targets.Add($c) } }
}

end {
    if ($cancelled) { return }
    $remoting = Get-RemotingParameter -BoundParameters $PSBoundParameters
    $run = Invoke-RemoteWorker -Worker $Worker -Options @{ StoreName = [string[]]$StoreName } -ComputerName $targets.ToArray() @remoting

    foreach ($r in $run.Results) {
        foreach ($w in @($r.Warnings)) { Write-Warning -Message "$($r.Server): $w" }
        if ($r.Error) {
            Write-Error -Message "$($r.Server): $($r.Error)" -ErrorAction $callerErrorAction
            continue
        }
        foreach ($c in @($r.Certificates)) {
            if (-not $IncludeInUse -and $c.InUse) { continue }
            $c | Select-Object -Property ComputerName, Store, Thumbprint, Subject, FriendlyName, Issuer, Template, NotBefore, NotAfter, DaysLeft,
                HasPrivateKey, EnhancedKeyUsage, DnsNames, InUse, Status, UsedBy, Notes | Add-OutputType -TypeName $OutputTypeName
        }
    }
    foreach ($m in $run.Missing) { Write-Error -Message "$($m): the server did not answer, so it was not checked." -ErrorAction $callerErrorAction }
}
