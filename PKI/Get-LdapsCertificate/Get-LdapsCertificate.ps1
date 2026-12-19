# This file is generated from Module/ServerGuard/Public/PKI/Get-LdapsCertificate.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Checks the certificate each domain controller presents for LDAPS, and flags certificates that are expired,
    expiring, untrusted or wrong for the server.

.DESCRIPTION
    Connects to each domain controller on the LDAPS port (636 by default), completes a TLS handshake and checks
    the certificate the server presents. This is the certificate LDAPS clients really get, so it also catches a
    domain controller that still serves an old certificate after a new one was installed. Nothing is changed.

    The script needs no agent, remoting or admin rights on the domain controllers. It only needs to reach the
    LDAPS port. Chain trust is checked against the certificate stores of the machine that runs the script.

    What it flags:
      High    No TLS handshake on the port, so LDAPS doesn't work there.
      High    The certificate has expired or is not valid yet.
      High    The certificate has no Server Authentication EKU.
      High    The server name is not in the certificate.
      High    The certificate chain is not trusted on this machine.
      High    The certificate is revoked (only with -CheckRevocation).
      Medium  The certificate expires within -WarningDays days.
      Medium  The certificate is signed with SHA-1 or MD5, or has an RSA key under 2048 bits.
      Medium  The handshake used a TLS version older than 1.2.
      Medium  Revocation could not be checked (only with -CheckRevocation).
      Low     The certificate is self-signed.

    Without -ComputerName or pipeline input, the script finds the domain controllers of the current domain.
    Use -Domain for another domain, or -Forest for every domain in the forest.

    It returns one object per domain controller and port. Export them with Export-Csv or ConvertTo-Json.

.PARAMETER ComputerName
    Domain controllers to check. Accepts pipeline input, including objects from Get-ADDomainController
    (HostName) and Get-ADComputer (DNSHostName).

.PARAMETER Domain
    Find and check every domain controller in this domain.

.PARAMETER Forest
    Find and check every domain controller in every domain of the current forest.

.PARAMETER Port
    Ports to check. Default: 636. Add 3269 to check the global catalog port as well.

.PARAMETER WarningDays
    Flag certificates that expire within this many days. Default: 30.

.PARAMETER TimeoutSeconds
    How long to wait for each connection and handshake. Default: 5.

.PARAMETER CheckRevocation
    Also check whether the certificate or its issuers are revoked. This needs the machine that runs the script
    to reach the CRL or OCSP addresses in the certificates.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Get-LdapsCertificate.ps1
    Checks every domain controller in the current domain on port 636.

.EXAMPLE
    .\Get-LdapsCertificate.ps1 -Forest -Port 636, 3269 | Where-Object { $_.Severity -in 'High', 'Medium' }
    Checks LDAPS and the global catalog port on every domain controller in the forest and shows only problems.

.EXAMPLE
    Get-ADDomainController -Filter { Site -eq 'London' } | .\Get-LdapsCertificate.ps1 -WarningDays 60
    Checks the domain controllers in one site, using the ActiveDirectory module to pick them.

.EXAMPLE
    .\Get-LdapsCertificate.ps1 -Forest | Sort-Object -Property DaysLeft | Export-Csv -Path .\ldaps.csv -NoTypeInformation
    Exports the results for every domain controller, soonest expiry first.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding(DefaultParameterSetName = 'Computer')]
param(
    [Parameter(ParameterSetName = 'Computer', Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('DNSHostName', 'HostName', 'CN')]
    [string[]]$ComputerName,

    [Parameter(ParameterSetName = 'Domain', Mandatory = $true)]
    [string]$Domain,

    [Parameter(ParameterSetName = 'Forest', Mandatory = $true)]
    [switch]$Forest,

    [ValidateRange(1, 65535)]
    [int[]]$Port = @(636),

    [ValidateRange(1, 3650)]
    [int]$WarningDays = 30,

    [ValidateRange(1, 300)]
    [int]$TimeoutSeconds = 5,

    [switch]$CheckRevocation,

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

function Invoke-Parallel {
    # Runs a self-contained script block (such as a worker) once for each parameter set, up to ThrottleLimit at a
    # time, and returns the output in the order of the parameter sets. The script block runs in its own runspace,
    # so it can't call module functions or see the caller's variables. Warnings, verbose messages and errors are
    # passed on. Works the same in Windows PowerShell 5.1 and PowerShell 7.
    param(
        [Parameter(Mandatory = $true)]
        [scriptblock]$ScriptBlock,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [hashtable[]]$Parameters,

        [int]$ThrottleLimit = 16
    )
    if ($Parameters.Count -eq 0) { return }
    # One run gains nothing from a runspace.
    if ($Parameters.Count -eq 1) {
        $one = $Parameters[0]
        return & $ScriptBlock @one
    }
    # The runspaces get no host: a verbose message written to this session's host from another thread, while this
    # thread waits for the results, can hang the console. Their messages are read from their streams instead.
    $state = [initialsessionstate]::CreateDefault2()
    # The caller's -Verbose carries over, so the script block's verbose messages are kept.
    $state.Variables.Add((New-Object -TypeName System.Management.Automation.Runspaces.SessionStateVariableEntry -ArgumentList @('VerbosePreference', $VerbosePreference, '')))
    $pool = [runspacefactory]::CreateRunspacePool($state)
    $null = $pool.SetMaxRunspaces([Math]::Max(1, [Math]::Min($ThrottleLimit, $Parameters.Count)))
    $pool.Open()
    $runs = New-Object -TypeName 'System.Collections.Generic.List[object]'
    try {
        $code = $ScriptBlock.ToString()
        foreach ($p in $Parameters) {
            $ps = [powershell]::Create()
            $ps.RunspacePool = $pool
            $null = $ps.AddScript($code).AddParameters($p)
            $runs.Add([pscustomobject]@{ PowerShell = $ps; Handle = $ps.BeginInvoke() })
        }
        foreach ($r in $runs) {
            $output = $null
            try { $output = $r.PowerShell.EndInvoke($r.Handle) }
            catch { Write-Error -Message $_.Exception.GetBaseException().Message -ErrorAction Continue }
            foreach ($v in $r.PowerShell.Streams.Verbose) { Write-Verbose -Message $v.Message }
            foreach ($w in $r.PowerShell.Streams.Warning) { Write-Warning -Message $w.Message }
            foreach ($e in $r.PowerShell.Streams.Error) { Write-Error -ErrorRecord $e -ErrorAction Continue }
            if ($output) { foreach ($o in $output) { $o } }
        }
    }
    finally {
        foreach ($r in $runs) { $r.PowerShell.Dispose() }
        $pool.Dispose()
    }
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

$OutputFormats = @{
    'ServerGuard.LdapsCertificate' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.LdapsCertificate</Name>
            <ViewSelectedBy><TypeName>ServerGuard.LdapsCertificate</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Port</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Severity</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Subject</Label></TableColumnHeader>
                    <TableColumnHeader><Label>NotAfter</Label></TableColumnHeader>
                    <TableColumnHeader><Label>DaysLeft</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Thumbprint</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Port</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Severity</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Subject</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>NotAfter</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>DaysLeft</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Thumbprint</PropertyName></TableColumnItem>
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

    $script:cancelled = -not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)
    Register-OutputFormat -TypeName 'ServerGuard.LdapsCertificate'

    $defaultDisplay = [string[]]@('ComputerName', 'Port', 'Severity', 'Subject', 'NotAfter', 'DaysLeft', 'Thumbprint')
    $displaySet = New-Object -TypeName System.Management.Automation.PSPropertySet -ArgumentList @('DefaultDisplayPropertySet', $defaultDisplay)
    $standardMembers = [System.Management.Automation.PSMemberInfo[]]@($displaySet)
    $seen = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @([StringComparer]::OrdinalIgnoreCase)
    $script:inputCount = 0

    function Get-DomainControllerName {
        param([string]$DomainName, [switch]$WholeForest)
        $ad = [System.DirectoryServices.ActiveDirectory.DirectoryContextType]
        $domains = @()
        if ($WholeForest) {
            $domains = @([System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest().Domains)
        }
        elseif ($DomainName) {
            $context = New-Object -TypeName System.DirectoryServices.ActiveDirectory.DirectoryContext -ArgumentList @($ad::Domain, $DomainName)
            $domains = @([System.DirectoryServices.ActiveDirectory.Domain]::GetDomain($context))
        }
        else {
            $domains = @([System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain())
        }
        foreach ($d in $domains) {
            try { foreach ($dc in @($d.DomainControllers)) { $dc.Name } }
            catch { Write-Warning -Message "Could not list the domain controllers of $($d.Name): $($_.Exception.GetBaseException().Message)" }
        }
    }

    #region Worker: checks one server and port. It runs in its own runspace, so it sees only $Options. ----------
    $Worker = {
        param([hashtable]$Options)
        Set-StrictMode -Version 2.0
        $ErrorActionPreference = 'Stop'
        $TimeoutSeconds = [int]$Options['TimeoutSeconds']
        $WarningDays = [int]$Options['WarningDays']
        $CheckRevocation = [bool]$Options['CheckRevocation']
        $severityRank = @{ Info = 1; Low = 2; Medium = 3; High = 4 }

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

        function Get-PresentedCertificate {
            # Opens a TLS session and returns the certificate the server presents, whether or not it is trusted.
            param([string]$Server, [int]$PortNumber)
            $result = [pscustomobject]@{ Certificate = $null; Protocol = ''; Error = '' }
            $captured = @{ Cert = $null }
            $callback = [System.Net.Security.RemoteCertificateValidationCallback] {
                param($source, $certificate, $chain, $sslPolicyErrors)
                if ($certificate) { $captured.Cert = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @(, $certificate) }
                return $true
            }
            $tcp = New-Object -TypeName System.Net.Sockets.TcpClient
            $ssl = $null
            try {
                $connect = $tcp.BeginConnect($Server, $PortNumber, $null, $null)
                if (-not $connect.AsyncWaitHandle.WaitOne([TimeSpan]::FromSeconds($TimeoutSeconds))) {
                    throw "No answer on port $PortNumber within $TimeoutSeconds seconds."
                }
                $tcp.EndConnect($connect)
                $stream = $tcp.GetStream()
                $stream.ReadTimeout = $TimeoutSeconds * 1000
                $stream.WriteTimeout = $TimeoutSeconds * 1000
                $ssl = New-Object -TypeName System.Net.Security.SslStream -ArgumentList @($stream, $false, $callback)
                try {
                    # SslProtocols.None lets the operating system pick the protocols (.NET Framework 4.7 and later).
                    $ssl.AuthenticateAsClient($Server, $null, [System.Security.Authentication.SslProtocols]::None, $false)
                }
                catch [System.ArgumentException] {
                    $ssl.AuthenticateAsClient($Server, $null, [System.Security.Authentication.SslProtocols]'Tls12, Tls11, Tls', $false)
                }
                $result.Protocol = $ssl.SslProtocol.ToString()
            }
            catch {
                $result.Error = $_.Exception.GetBaseException().Message
            }
            finally {
                if ($ssl) { $ssl.Dispose() }
                $tcp.Close()
            }
            $result.Certificate = $captured.Cert
            return $result
        }

        function Test-LdapsServer {
            param([string]$Server, [int]$PortNumber)
            # A short name is checked as its full DNS name. A full name is checked as given, and also as the name DNS
            # returns, so an alias such as ldap.contoso.com that points at a DC isn't flagged by mistake.
            $namesToMatch = New-Object -TypeName 'System.Collections.Generic.List[string]'
            if ($Server.Contains('.')) { $namesToMatch.Add($Server.TrimEnd('.')) }
            try { $namesToMatch.Add([System.Net.Dns]::GetHostEntry($Server).HostName) } catch { Write-Verbose -Message "Could not resolve $Server ($($_.Exception.GetBaseException().Message))." }
            if ($namesToMatch.Count -eq 0) { $namesToMatch.Add($Server) }
            $fqdn = $namesToMatch[0]
            $isAddress = $false
            $parsed = $null
            if ([System.Net.IPAddress]::TryParse($Server, [ref]$parsed)) { $isAddress = $true }

            $row = [pscustomobject]@{
                ComputerName = $Server; Port = $PortNumber; Severity = ''; Protocol = ''
                Subject = ''; Issuer = ''; DnsNames = @(); Template = ''; NotBefore = $null; NotAfter = $null; DaysLeft = $null
                KeyAlgorithm = ''; KeySize = 0; SignatureAlgorithm = ''; ServerAuthentication = $null; ChainTrusted = $null
                Thumbprint = ''; Findings = @(); Certificate = $null
            }
            $f = New-Object -TypeName 'System.Collections.Generic.List[object]'

            $tls = Get-PresentedCertificate -Server $Server -PortNumber $PortNumber
            $cert = $tls.Certificate
            $row.Protocol = $tls.Protocol
            if (-not $cert) {
                $why = if ($tls.Error) { $tls.Error } else { 'The server sent no certificate.' }
                $f.Add(@('High', "No LDAPS on port $PortNumber. $why"))
            }
            else {
                if ($tls.Error) { Write-Verbose -Message "$($Server):$PortNumber handshake ended with: $($tls.Error)" }
                $now = Get-Date
                $row.Certificate = $cert
                $row.Thumbprint = $cert.Thumbprint
                $row.Subject = $cert.Subject
                $row.Issuer = $cert.Issuer
                $row.NotBefore = $cert.NotBefore
                $row.NotAfter = $cert.NotAfter
                $row.DaysLeft = [int][Math]::Floor(($cert.NotAfter - $now).TotalDays)
                $row.SignatureAlgorithm = $cert.SignatureAlgorithm.FriendlyName
                $row.DnsNames = [string[]](Get-DnsNames -Cert $cert)
                $row.Template = Get-TemplateName -Cert $cert
                $key = Get-PublicKeyInfo -Cert $cert
                $row.KeyAlgorithm = $key.Algorithm
                $row.KeySize = $key.Size

                # No EKU extension means any purpose.
                $eku = $cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | Select-Object -First 1
                $row.ServerAuthentication = (-not $eku) -or (@($eku.EnhancedKeyUsages | Where-Object { $_.Value -in @('1.3.6.1.5.5.7.3.1', '2.5.29.37.0') }).Count -gt 0)

                if ($cert.NotAfter -lt $now) { $f.Add(@('High', "The certificate expired on $($cert.NotAfter.ToString('yyyy-MM-dd')).")) }
                elseif ($row.DaysLeft -le $WarningDays) { $f.Add(@('Medium', "The certificate expires in $($row.DaysLeft) days, on $($cert.NotAfter.ToString('yyyy-MM-dd')).")) }
                if ($cert.NotBefore -gt $now) { $f.Add(@('High', "The certificate is not valid until $($cert.NotBefore.ToString('yyyy-MM-dd')).")) }
                if (-not $row.ServerAuthentication) { $f.Add(@('High', 'The certificate has no Server Authentication EKU, so LDAPS clients reject it.')) }
                if (-not $isAddress -and -not @($namesToMatch | Where-Object { Test-HostNameMatch -HostName $_ -Names $row.DnsNames })) {
                    $f.Add(@('High', "The name $fqdn is not in the certificate ($($row.DnsNames -join ', ')). Clients that connect by that name reject it."))
                }
                if ($row.SignatureAlgorithm -match '(?i)sha1|md5') { $f.Add(@('Medium', "The certificate is signed with $($row.SignatureAlgorithm).")) }
                if ($row.KeyAlgorithm -eq 'RSA' -and $row.KeySize -lt 2048) { $f.Add(@('Medium', "The RSA key is only $($row.KeySize) bits.")) }
                if ($row.Protocol -match '^(Ssl\d|Tls|Tls11)$') { $f.Add(@('Medium', "The handshake used $($row.Protocol). The server or this machine does not offer TLS 1.2 or later.")) }

                $chain = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Chain
                try {
                    $chain.ChainPolicy.RevocationMode = if ($CheckRevocation) { [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Online } else { [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck }
                    $chain.ChainPolicy.RevocationFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]::EntireChain
                    [void]$chain.Build($cert)
                    $status = @($chain.ChainStatus | ForEach-Object { $_.Status.ToString() } | Select-Object -Unique)
                    $trustProblems = @($status | Where-Object { $_ -notin @('NoError', 'NotTimeValid', 'RevocationStatusUnknown', 'OfflineRevocation', 'Revoked') })
                    $row.ChainTrusted = $trustProblems.Count -eq 0
                    if ($cert.Subject -eq $cert.Issuer) { $f.Add(@('Low', 'The certificate is self-signed.')) }
                    if (-not $row.ChainTrusted) { $f.Add(@('High', "The certificate chain is not trusted on this machine ($($trustProblems -join ', ')).")) }
                    if ($status -contains 'Revoked') { $f.Add(@('High', 'The certificate or one of its issuers is revoked.')) }
                    elseif ($status -contains 'RevocationStatusUnknown' -or $status -contains 'OfflineRevocation') { $f.Add(@('Medium', 'Revocation could not be checked. The CRL or OCSP address may be unreachable from this machine.')) }
                }
                finally { $chain.Reset() }
            }

            $row.Findings = [string[]]@($f | ForEach-Object { "$($_[0]): $($_[1])" })
            $top = @($f | ForEach-Object { $_[0] } | Sort-Object -Property @{ Expression = { $severityRank[$_] } } -Descending)
            $row.Severity = if ($top.Count -gt 0) { $top[0] } else { 'OK' }
            return $row
        }

        Write-Verbose -Message "Checking $($Options['Server']):$($Options['Port'])"
        Test-LdapsServer -Server $Options['Server'] -PortNumber ([int]$Options['Port'])
    }
    #endregion

    # The server and port pairs to check, once each.
    $checks = New-Object -TypeName 'System.Collections.Generic.List[hashtable]'
    function Add-Check {
        param([string]$Server)
        $Server = $Server.Trim()
        if (-not $Server) { return }
        foreach ($p in $Port) {
            if ($seen.Add("$($Server):$p")) { $checks.Add(@{ Server = $Server; Port = $p }) }
        }
    }
}

process {
    if ($script:cancelled) { return }
    if ($PSCmdlet.ParameterSetName -ne 'Computer') { return }
    foreach ($name in @($ComputerName)) {
        if ($null -eq $name) { continue }
        $script:inputCount++
        Add-Check -Server $name
    }
}

end {
    if ($script:cancelled) { return }
    # Find the domain controllers only when no names were given. ExpectingInput is not used here, because it
    # is also true when stdin is redirected, as with powershell.exe -File from a scheduled task.
    if ($script:inputCount -eq 0 -and -not $PSBoundParameters.ContainsKey('ComputerName')) {
        try {
            $names = @(if ($PSCmdlet.ParameterSetName -eq 'Forest') { Get-DomainControllerName -WholeForest }
                elseif ($PSCmdlet.ParameterSetName -eq 'Domain') { Get-DomainControllerName -DomainName $Domain }
                else { Get-DomainControllerName })
        }
        catch {
            throw "Could not find the domain controllers ($($_.Exception.GetBaseException().Message)). Run the script on a domain-joined machine or use -ComputerName."
        }
        if ($names.Count -eq 0) { Write-Warning -Message 'No domain controllers were found.'; return }
        Write-Verbose -Message "Found $($names.Count) domain controllers."
        foreach ($name in $names) { Add-Check -Server $name }
    }

    # Each server is checked in its own runspace, so servers that answer slowly are waited on at the same time.
    $parameterSets = @($checks | ForEach-Object {
            @{ Options = @{ Server = $_.Server; Port = $_.Port; TimeoutSeconds = $TimeoutSeconds; WarningDays = $WarningDays; CheckRevocation = [bool]$CheckRevocation } }
        })
    foreach ($row in @(Invoke-Parallel -ScriptBlock $Worker -Parameters $parameterSets)) {
        $row.PSObject.TypeNames.Insert(0, 'ServerGuard.LdapsCertificate')
        $row | Add-Member -MemberType MemberSet -Name PSStandardMembers -Value $standardMembers -Force
        $row
    }
}
