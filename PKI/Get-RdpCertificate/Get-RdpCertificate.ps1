# This file is generated from Module/ServerGuard/Public/PKI/Get-RdpCertificate.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Checks the certificate behind each Remote Desktop (RDP) listener on one or more servers.

.DESCRIPTION
    For each RDP listener, this script finds the certificate the listener uses for TLS and checks it. It returns
    one object per listener. Nothing is changed.

    There are two ways to check a server:

      Configuration  The default. The script runs on each server, locally or through PowerShell remoting, and
                     reads the listener settings from WMI and the registry. It shows where the certificate came
                     from (the default self-signed certificate, a Group Policy certificate template, or a
                     certificate set by hand), and the certificate is read from the local machine store.

      Network        With -Network, the script connects to the RDP port of each server from this machine and
                     reads the certificate the listener sends, the same way a Remote Desktop client does. It
                     needs no remoting and no admin rights on the target. It also shows which security layers and
                     which TLS version the listener accepts.

    What it flags:
      High    The certificate has expired, is not valid yet, can't be found in the store, or has no private key.
      High    The certificate has no Server Authentication EKU, so the listener can't use it.
      High    The listener only uses the RDP Security Layer, so TLS and the certificate aren't used at all.
      Medium  The certificate expires within -WarningDays days.
      Medium  The certificate is self-signed, so clients can't check who they are connecting to.
      Medium  The certificate is signed with SHA-1 or MD5, or has an RSA key under 2048 bits.
      Medium  The certificate chain can't be built to a trusted root.
      Medium  The server name is not in the certificate.
      Medium  Group Policy sets a certificate template, but the listener doesn't use a certificate from it.
      Low     The listener still accepts the RDP Security Layer for clients that don't ask for TLS.
      Low     Network Level Authentication (NLA) is not required.
      Info    Remote Desktop is turned off on the server.

    Revocation is not checked, so the script works on servers with no internet access.

.PARAMETER ComputerName
    Servers to check. Accepts pipeline input, including objects with a DNSHostName property such as the output
    of Get-ADComputer. Without it the local server is checked.

    In Configuration mode the servers are reached through PowerShell remoting. With -Network the script connects
    to the RDP port on each one.

.PARAMETER Network
    Connect to the RDP port of each server and check the certificate the listener sends, instead of reading the
    configuration through remoting.

.PARAMETER Port
    The RDP port to connect to with -Network. Default: 3389.

.PARAMETER TimeoutSeconds
    How long to wait for each server to answer with -Network. Default: 10.

.PARAMETER WarningDays
    Flag certificates that expire within this many days. Default: 30.

.PARAMETER Credential
    Optional. Account with local administrator rights on every target server, for remoting.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.OUTPUTS
    One object per RDP listener with these properties:
    ComputerName, Listener, Port, Mode, CertificateSource, Template, SecurityLayer, NlaRequired, TlsVersion,
    Thumbprint, Subject, Issuer, SelfSigned, NotBefore, NotAfter, DaysLeft, KeyAlgorithm, KeySize,
    SignatureAlgorithm, DnsNames, EnhancedKeyUsage, Severity and Findings.

    Severity is the highest severity among the findings, or OK when there are none.

.EXAMPLE
    .\Get-RdpCertificate.ps1
    Checks the RDP listeners on this server.

.EXAMPLE
    .\Get-RdpCertificate.ps1 -ComputerName RDS01, RDS02 | Where-Object { $_.DaysLeft -lt 60 }
    Lists the listeners on two servers whose certificate expires within 60 days.

.EXAMPLE
    Get-ADComputer -Filter 'OperatingSystem -like "*Server*"' | .\Get-RdpCertificate.ps1 -Network | Where-Object { $_.SelfSigned }
    Connects to RDP on every server in the domain and lists the ones that still use a self-signed certificate.

.EXAMPLE
    .\Get-RdpCertificate.ps1 -ComputerName (Get-Content -Path .\servers.txt) | Export-Csv -Path .\rdp-certificates.csv -NoTypeInformation
    Checks a list of servers and saves the results to a CSV file.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding(DefaultParameterSetName = 'Configuration')]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('CN', 'DNSHostName', 'Server')]
    [string[]]$ComputerName,

    [Parameter(Mandatory = $true, ParameterSetName = 'Network')]
    [switch]$Network,

    [Parameter(ParameterSetName = 'Network')]
    [ValidateRange(1, 65535)]
    [int]$Port = 3389,

    [Parameter(ParameterSetName = 'Network')]
    [ValidateRange(1, 300)]
    [int]$TimeoutSeconds = 10,

    [ValidateRange(1, 3650)]
    [int]$WarningDays = 30,

    [Parameter(ParameterSetName = 'Configuration')]
    [System.Management.Automation.PSCredential]$Credential,

    [Parameter(ParameterSetName = 'Configuration')]
    [switch]$UseSSL,

    [Parameter(ParameterSetName = 'Configuration')]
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
    'ServerGuard.RdpCertificate' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.RdpCertificate</Name>
            <ViewSelectedBy><TypeName>ServerGuard.RdpCertificate</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Listener</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Severity</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Subject</Label></TableColumnHeader>
                    <TableColumnHeader><Label>NotAfter</Label></TableColumnHeader>
                    <TableColumnHeader><Label>DaysLeft</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Thumbprint</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Findings</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Listener</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Severity</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Subject</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>NotAfter</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>DaysLeft</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Thumbprint</PropertyName></TableColumnItem>
                            <TableColumnItem><ScriptBlock>@($_.Findings) -join '; '</ScriptBlock></TableColumnItem>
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
    # Errors about single servers are reported with the caller's -ErrorAction, so one bad server doesn't stop the rest.
    $serverErrorAction = $ErrorActionPreference
    $ErrorActionPreference = 'Stop'

    $cancelled = -not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)
    Register-OutputFormat -TypeName 'ServerGuard.RdpCertificate'

    $targets = New-Object -TypeName 'System.Collections.Generic.List[string]'

    #region Worker: runs on each target server (Configuration) or on this machine (Network) -----------------------
    $Worker = {
        param(
            [Parameter(Mandatory = $true)]
            [hashtable]$Options
        )
        Set-StrictMode -Version 2.0
        $ErrorActionPreference = 'Stop'

        $WarningDays = [int]$Options['WarningDays']
        $out = [pscustomobject]@{ ComputerName = $env:COMPUTERNAME; Listeners = @(); Warnings = @(); Errors = @() }
        $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
        $errors = New-Object -TypeName 'System.Collections.Generic.List[string]'
        $listeners = New-Object -TypeName 'System.Collections.Generic.List[object]'

        $serverAuthOids = @('1.3.6.1.5.5.7.3.1', '1.3.6.1.4.1.311.54.1.2')    # Server Authentication, Remote Desktop Authentication

        function New-ListenerRow([string]$Computer, [string]$Listener, [object]$Port, [string]$Mode) {
            [pscustomobject]@{
                ComputerName = $Computer; Listener = $Listener; Port = $Port; Mode = $Mode
                CertificateSource = ''; Template = ''; SecurityLayer = ''; NlaRequired = $null; TlsVersion = ''
                Thumbprint = ''; Subject = ''; Issuer = ''; SelfSigned = $null; NotBefore = $null; NotAfter = $null; DaysLeft = $null
                KeyAlgorithm = ''; KeySize = 0; SignatureAlgorithm = ''; DnsNames = @(); EnhancedKeyUsage = @()
                Severity = 'OK'; Findings = @()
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

        function Add-CertificateFindings([object]$Row, [System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert, [string[]]$HostNames, [bool]$CheckPrivateKey, [System.Collections.Generic.List[object]]$Findings) {
            $now = Get-Date
            $Row.Thumbprint = $Cert.Thumbprint
            $Row.Subject = $Cert.Subject
            $Row.Issuer = $Cert.Issuer
            $Row.NotBefore = $Cert.NotBefore
            $Row.NotAfter = $Cert.NotAfter
            $Row.DaysLeft = [int][Math]::Floor(($Cert.NotAfter - $now).TotalDays)
            $Row.SignatureAlgorithm = $Cert.SignatureAlgorithm.FriendlyName
            if (-not $Row.SignatureAlgorithm) { $Row.SignatureAlgorithm = $Cert.SignatureAlgorithm.Value }
            # The Subject Alternative Names and the subject's common name.
            $dnsNames = [System.Collections.Generic.List[string]](Get-SanName -Cert $Cert)
            $cn = $Cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
            if ($cn -and -not $dnsNames.Contains($cn)) { $dnsNames.Add($cn) }
            $Row.DnsNames = $dnsNames.ToArray()
            $Row.SelfSigned = ($Cert.Subject -eq $Cert.Issuer)
            $key = Get-PublicKeyInfo -Cert $Cert
            $Row.KeyAlgorithm = $key.Algorithm
            $Row.KeySize = $key.Size

            $eku = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | Select-Object -First 1
            if ($eku) {
                $usages = @(([System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]$eku).EnhancedKeyUsages)
                $Row.EnhancedKeyUsage = [string[]]@($usages | ForEach-Object { if ($_.FriendlyName) { $_.FriendlyName } else { $_.Value } })
                if (-not @($usages | Where-Object { $serverAuthOids -contains $_.Value })) {
                    $Findings.Add(@('High', 'The certificate has no Server Authentication EKU, so Remote Desktop can not use it.'))
                }
            }
            else { $Row.EnhancedKeyUsage = [string[]]@('None (any purpose)') }

            if ($Cert.NotAfter -lt $now) { $Findings.Add(@('High', "The certificate expired on $($Cert.NotAfter.ToString('yyyy-MM-dd')).")) }
            elseif ($Row.DaysLeft -le $WarningDays) { $Findings.Add(@('Medium', "The certificate expires in $($Row.DaysLeft) days, on $($Cert.NotAfter.ToString('yyyy-MM-dd')).")) }
            if ($Cert.NotBefore -gt $now) { $Findings.Add(@('High', "The certificate is not valid until $($Cert.NotBefore.ToString('yyyy-MM-dd')).")) }
            if ($CheckPrivateKey -and -not $Cert.HasPrivateKey) { $Findings.Add(@('High', 'The certificate has no private key on this server, so the listener can not use it.')) }
            if ($Row.SignatureAlgorithm -match '(?i)sha1|md5') { $Findings.Add(@('Medium', "The certificate is signed with $($Row.SignatureAlgorithm).")) }
            if ($Row.KeyAlgorithm -eq 'RSA' -and $Row.KeySize -lt 2048) { $Findings.Add(@('Medium', "The RSA key is only $($Row.KeySize) bits.")) }
            $names = @($HostNames | Where-Object { $_ })
            if ($names.Count -gt 0 -and -not @($names | Where-Object { Test-HostNameMatch -HostName $_ -Names $Row.DnsNames })) {
                $Findings.Add(@('Medium', "The server name $($names -join ' or ') is not in the certificate ($($Row.DnsNames -join ', ')). Clients show a warning."))
            }
            if ($Row.SelfSigned) { $Findings.Add(@('Medium', 'The certificate is self-signed, so clients can not check who they connect to. Users learn to click through the warning.')) }
            else {
                $chain = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Chain
                try {
                    $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
                    if (-not $chain.Build($Cert)) {
                        $status = @($chain.ChainStatus | ForEach-Object { $_.Status.ToString() } | Where-Object { $_ -notin @('NotTimeValid', 'RevocationStatusUnknown', 'OfflineRevocation') } | Select-Object -Unique)
                        if ($status.Count -gt 0) { $Findings.Add(@('Medium', "The certificate chain is not trusted on $([Environment]::MachineName) ($($status -join ', ')).")) }
                    }
                }
                finally { $chain.Reset() }
            }
        }

        function Complete-Row([object]$Row, [System.Collections.Generic.List[object]]$Findings) {
            $rank = @{ Info = 1; Low = 2; Medium = 3; High = 4 }
            $Row.Findings = [string[]]@(foreach ($level in @('High', 'Medium', 'Low', 'Info')) { foreach ($x in $Findings) { if ($x[0] -eq $level) { "$($x[0]): $($x[1])" } } })
            $top = @($Findings | ForEach-Object { $_[0] } | Sort-Object -Property @{ Expression = { $rank[$_] } } -Descending)
            $Row.Severity = if ($top.Count -gt 0) { $top[0] } else { 'OK' }
            $Row
        }

        # ---- Configuration: read the listeners on this server ----
        function Get-StoreCertificate([string]$Thumbprint, [string[]]$Stores) {
            foreach ($s in $Stores) {
                $c = Get-Item -LiteralPath "Cert:\LocalMachine\$s\$Thumbprint" -ErrorAction SilentlyContinue
                if ($c) { return [pscustomobject]@{ Certificate = $c; Store = $s } }
            }
            return $null
        }

        function Get-ConfiguredListeners {
            $tsKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
            $policyKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
            $ts = Get-ItemProperty -LiteralPath $tsKey -ErrorAction SilentlyContinue
            $policy = Get-ItemProperty -LiteralPath $policyKey -ErrorAction SilentlyContinue
            # The comma keeps a REG_BINARY value in one piece instead of unrolling it into separate bytes.
            function Get-Value([object]$Item, [string]$Name) { if ($Item -and $Item.PSObject.Properties[$Name]) { return , $Item.$Name } return $null }

            $denied = Get-Value -Item $policy -Name 'fDenyTSConnections'
            if ($null -eq $denied) { $denied = Get-Value -Item $ts -Name 'fDenyTSConnections' }
            $template = [string](Get-Value -Item $policy -Name 'CertTemplateName')

            # Names to check the certificate against: the computer name and its DNS name.
            $props = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
            $hostNames = @($props.HostName)
            if ($props.DomainName) { $hostNames = @("$($props.HostName).$($props.DomainName)") + $hostNames }

            # The certificate in use per listener, from WMI. SSLCertificateSHA1HashType: 1 self-signed, 2 Group Policy, 3 custom.
            $wmi = @{}
            try {
                $settings = @(Get-CimInstance -Namespace 'root/cimv2/TerminalServices' -ClassName 'Win32_TSGeneralSetting' -ErrorAction Stop)
                foreach ($s in $settings) { $wmi[[string]$s.TerminalName] = $s }
            }
            catch { $warnings.Add("The Remote Desktop WMI settings could not be read ($($_.Exception.Message)). The certificate came from the registry instead.") }

            $stations = @(Get-ChildItem -LiteralPath "$tsKey\WinStations" -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -ne 'Console' })
            if ($stations.Count -eq 0) { throw 'No Remote Desktop listeners were found in the registry.' }
            foreach ($station in $stations) {
                $name = $station.PSChildName
                $reg = Get-ItemProperty -LiteralPath $station.PSPath
                $port = Get-Value -Item $reg -Name 'PortNumber'
                if ($null -eq $port) { continue }
                $row = New-ListenerRow -Computer $env:COMPUTERNAME -Listener $name -Port ([int]$port) -Mode 'Configuration'
                $f = New-Object -TypeName 'System.Collections.Generic.List[object]'
                $row.Template = $template
                if ($denied -eq 1) { $f.Add(@('Info', 'Remote Desktop is turned off on this server, so the listener does not accept connections.')) }

                # Security layer and NLA: Group Policy wins over the listener setting.
                $layer = Get-Value -Item $policy -Name 'SecurityLayer'
                if ($null -eq $layer) { $layer = Get-Value -Item $reg -Name 'SecurityLayer' }
                $row.SecurityLayer = switch ($layer) { 0 { 'RDP' } 1 { 'Negotiate' } 2 { 'TLS' } $null { 'Negotiate' } default { "Unknown ($layer)" } }
                $nla = Get-Value -Item $policy -Name 'UserAuthentication'
                if ($null -eq $nla) { $nla = Get-Value -Item $reg -Name 'UserAuthentication' }
                $row.NlaRequired = ($nla -eq 1)
                if ($row.SecurityLayer -eq 'RDP') { $f.Add(@('High', 'The listener uses the RDP Security Layer, so TLS and the certificate are not used. Clients can not check the server.')) }
                elseif ($row.SecurityLayer -eq 'Negotiate') { $f.Add(@('Low', 'The listener still accepts the RDP Security Layer from clients that do not ask for TLS.')) }
                if (-not $row.NlaRequired) { $f.Add(@('Low', 'Network Level Authentication (NLA) is not required.')) }

                $thumb = ''
                $setting = if ($wmi.ContainsKey($name)) { $wmi[$name] } else { $null }
                if ($setting) {
                    $thumb = ([string]$setting.SSLCertificateSHA1Hash).ToUpperInvariant()
                    $row.CertificateSource = switch ([int]$setting.SSLCertificateSHA1HashType) { 1 { 'SelfSigned' } 2 { 'GroupPolicy' } 3 { 'Custom' } default { 'NotValid' } }
                }
                else {
                    $hash = Get-Value -Item $reg -Name 'SSLCertificateSHA1Hash'
                    if ($hash -is [byte[]] -and $hash.Length -gt 0) {
                        $thumb = (($hash | ForEach-Object { $_.ToString('X2') }) -join '')
                        $row.CertificateSource = 'Custom'
                    }
                    else {
                        $rd = @(Get-ChildItem -LiteralPath 'Cert:\LocalMachine\Remote Desktop' -ErrorAction SilentlyContinue | Sort-Object -Property NotAfter -Descending)
                        if ($rd.Count -gt 0) { $thumb = $rd[0].Thumbprint; $row.CertificateSource = 'SelfSigned' }
                    }
                }
                $thumb = $thumb -replace '[^0-9A-F]', ''

                if (-not $thumb) { $f.Add(@('High', 'No certificate is set for this listener and no self-signed Remote Desktop certificate was found.')) }
                else {
                    $found = Get-StoreCertificate -Thumbprint $thumb -Stores @('My', 'Remote Desktop')
                    if (-not $found) {
                        $row.Thumbprint = $thumb
                        $f.Add(@('High', "The certificate $thumb is not in the LocalMachine My or Remote Desktop store."))
                    }
                    else { Add-CertificateFindings -Row $row -Cert $found.Certificate -HostNames $hostNames -CheckPrivateKey $true -Findings $f }
                }
                if ($template -and $row.CertificateSource -ne 'GroupPolicy') {
                    $f.Add(@('Medium', "Group Policy asks for a certificate from the template '$template', but the listener does not use one. Check autoenrollment on this server."))
                }
                $listeners.Add((Complete-Row -Row $row -Findings $f))
            }
        }

        # ---- Network: connect to the RDP port like a client ----
        function Read-Exactly([System.IO.Stream]$Stream, [int]$Count) {
            $buffer = New-Object -TypeName byte[] -ArgumentList $Count
            $read = 0
            while ($read -lt $Count) {
                $n = $Stream.Read($buffer, $read, $Count - $read)
                if ($n -le 0) { throw 'The server closed the connection.' }
                $read += $n
            }
            return , $buffer
        }

        function Connect-Rdp([string]$HostName, [int]$Port, [int]$TimeoutMs) {
            $client = New-Object -TypeName System.Net.Sockets.TcpClient
            $task = $client.ConnectAsync($HostName, $Port)
            try {
                if (-not $task.Wait($TimeoutMs)) { throw "No answer on port $Port within $($TimeoutMs / 1000) seconds. The port may be closed, refused or blocked by a firewall." }
            }
            catch [System.AggregateException] { throw $_.Exception.GetBaseException() }
            $stream = $client.GetStream()
            $stream.ReadTimeout = $TimeoutMs
            $stream.WriteTimeout = $TimeoutMs
            return [pscustomobject]@{ Client = $client; Stream = $stream }
        }

        function Send-NegotiationRequest([System.IO.Stream]$Stream, [int]$Protocols) {
            # TPKT header, X.224 Connection Request, then RDP_NEG_REQ with the requested protocols
            # (0 RDP Security, 1 TLS, 2 CredSSP). See MS-RDPBCGR 2.2.1.1.
            [byte[]]$request = 0x03, 0x00, 0x00, 0x13, 0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, [byte]($Protocols -band 0xFF), 0x00, 0x00, 0x00
            $Stream.Write($request, 0, $request.Length)
            $Stream.Flush()
            $header = Read-Exactly -Stream $Stream -Count 4
            if ($header[0] -ne 3) { throw 'The server did not answer with an RDP connection confirm. Is this an RDP port?' }
            $length = ([int]$header[2] -shl 8) -bor $header[3]
            if ($length -lt 11 -or $length -gt 1024) { throw 'The server sent a connection confirm of an unexpected size.' }
            $body = Read-Exactly -Stream $Stream -Count ($length - 4)
            if (($body[1] -band 0xF0) -ne 0xD0) { throw 'The server did not answer with an RDP connection confirm. Is this an RDP port?' }
            # No negotiation data means an old server that only speaks the RDP Security Layer.
            if ($body.Length -lt 15) { return [pscustomobject]@{ Accepted = $true; Protocol = 0; Failure = 0 } }
            $value = [BitConverter]::ToInt32($body, 11)
            if ($body[7] -eq 0x02) { return [pscustomobject]@{ Accepted = $true; Protocol = $value; Failure = 0 } }
            if ($body[7] -eq 0x03) { return [pscustomobject]@{ Accepted = $false; Protocol = -1; Failure = $value } }
            throw "The server sent an unknown negotiation answer ($($body[7]))."
        }

        function Test-RdpProtocol([string]$HostName, [int]$Port, [int]$TimeoutMs, [int]$Protocols) {
            $c = Connect-Rdp -HostName $HostName -Port $Port -TimeoutMs $TimeoutMs
            try { return Send-NegotiationRequest -Stream $c.Stream -Protocols $Protocols }
            finally { $c.Stream.Dispose(); $c.Client.Dispose() }
        }

        function Get-RdpTlsCertificate([string]$HostName, [int]$Port, [int]$TimeoutMs) {
            $c = Connect-Rdp -HostName $HostName -Port $Port -TimeoutMs $TimeoutMs
            $ssl = $null
            try {
                $answer = Send-NegotiationRequest -Stream $c.Stream -Protocols 3
                if (-not $answer.Accepted -or $answer.Protocol -eq 0) { return $null }
                $callback = [System.Net.Security.RemoteCertificateValidationCallback] { param($s, $cert, $chain, $errors) $true }
                $ssl = New-Object -TypeName System.Net.Security.SslStream -ArgumentList @($c.Stream, $false, $callback)
                $protocols = [System.Security.Authentication.SslProtocols]::Tls12
                foreach ($p in @('Tls13', 'Tls11', 'Tls')) {
                    if ([enum]::GetNames([System.Security.Authentication.SslProtocols]) -contains $p) { $protocols = $protocols -bor [System.Security.Authentication.SslProtocols]$p }
                }
                $ssl.AuthenticateAsClient($HostName, $null, $protocols, $false)
                $cert = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @(, $ssl.RemoteCertificate)
                $version = switch -Regex ($ssl.SslProtocol.ToString()) { '^Tls13$' { 'TLS 1.3' } '^Tls12$' { 'TLS 1.2' } '^Tls11$' { 'TLS 1.1' } '^Tls$' { 'TLS 1.0' } default { $_ } }
                return [pscustomobject]@{ Certificate = $cert; TlsVersion = $version }
            }
            finally {
                if ($ssl) { $ssl.Dispose() }
                $c.Stream.Dispose(); $c.Client.Dispose()
            }
        }

        function Get-NetworkListener([string]$Target, [int]$Port, [int]$TimeoutMs) {
            $row = New-ListenerRow -Computer $Target -Listener "${Target}:$Port" -Port $Port -Mode 'Network'
            $f = New-Object -TypeName 'System.Collections.Generic.List[object]'
            $failure = @{ 1 = 'TLS required'; 2 = 'TLS not allowed'; 3 = 'no certificate on the server'; 4 = 'inconsistent flags'; 5 = 'NLA required'; 6 = 'TLS with user authentication required' }

            # Which security layers does the listener accept? Ask for each on its own connection.
            $rdpOnly = Test-RdpProtocol -HostName $Target -Port $Port -TimeoutMs $TimeoutMs -Protocols 0
            $tls = Test-RdpProtocol -HostName $Target -Port $Port -TimeoutMs $TimeoutMs -Protocols 1
            $rdpAllowed = $rdpOnly.Accepted -and $rdpOnly.Protocol -eq 0
            # A server that does not allow TLS either refuses it or answers with the RDP Security Layer (protocol 0).
            $tlsAllowed = ($tls.Accepted -and $tls.Protocol -ne 0) -or $tls.Failure -eq 5
            $row.NlaRequired = (-not $tls.Accepted -and $tls.Failure -eq 5) -or (-not $rdpOnly.Accepted -and $rdpOnly.Failure -eq 5)
            if (-not $row.NlaRequired -and -not $tls.Accepted -and -not $rdpOnly.Accepted) { $row.NlaRequired = $null }

            if (-not $tlsAllowed -and -not $rdpAllowed) {
                $reason = if ($failure.ContainsKey([int]$tls.Failure)) { $failure[[int]$tls.Failure] } else { "code $($tls.Failure)" }
                throw "The listener refused both TLS and the RDP Security Layer ($reason)."
            }
            $row.SecurityLayer = if (-not $tlsAllowed) { 'RDP' } elseif ($rdpAllowed) { 'Negotiate' } else { 'TLS' }
            if ($row.SecurityLayer -eq 'RDP') {
                $f.Add(@('High', 'The listener only uses the RDP Security Layer, so TLS and the certificate are not used. Clients can not check the server.'))
                return (Complete-Row -Row $row -Findings $f)
            }
            if ($row.SecurityLayer -eq 'Negotiate') { $f.Add(@('Low', 'The listener still accepts the RDP Security Layer from clients that do not ask for TLS.')) }
            if ($row.NlaRequired -eq $false) { $f.Add(@('Low', 'Network Level Authentication (NLA) is not required.')) }

            $tlsResult = Get-RdpTlsCertificate -HostName $Target -Port $Port -TimeoutMs $TimeoutMs
            if (-not $tlsResult) { throw 'The listener accepted TLS on its own but not when CredSSP was offered as well.' }
            $row.TlsVersion = $tlsResult.TlsVersion
            $names = if ($Target -as [System.Net.IPAddress]) { @() } else { @($Target) }
            Add-CertificateFindings -Row $row -Cert $tlsResult.Certificate -HostNames $names -CheckPrivateKey $false -Findings $f
            return (Complete-Row -Row $row -Findings $f)
        }

        if ($Options['Mode'] -eq 'Network') {
            foreach ($t in @($Options['Targets'])) {
                try { $listeners.Add((Get-NetworkListener -Target $t -Port ([int]$Options['Port']) -TimeoutMs (1000 * [int]$Options['TimeoutSeconds']))) }
                catch {
                    $msg = $_.Exception.GetBaseException().Message
                    $errors.Add("${t}: $msg")
                }
            }
        }
        else {
            $isAdmin = $true
            try {
                $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
                $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
            }
            catch { $isAdmin = $true }
            if (-not $isAdmin) { $errors.Add("The session is not running with administrator rights on $env:COMPUTERNAME.") }
            else {
                try { Get-ConfiguredListeners }
                catch { $errors.Add($_.Exception.Message) }
            }
        }
        $out.Listeners = $listeners.ToArray()
        $out.Warnings = @($warnings | Select-Object -Unique)
        $out.Errors = $errors.ToArray()
        return $out
    }
    #endregion
}

process {
    if ($cancelled) { return }
    foreach ($c in @($ComputerName)) { if ($c) { $targets.Add($c.Trim()) } }
}

end {
    if ($cancelled) { return }
    $list = @($targets | Select-Object -Unique)

    $columns = @('ComputerName', 'Listener', 'Port', 'Mode', 'CertificateSource', 'Template', 'SecurityLayer', 'NlaRequired', 'TlsVersion',
        'Thumbprint', 'Subject', 'Issuer', 'SelfSigned', 'NotBefore', 'NotAfter', 'DaysLeft', 'KeyAlgorithm', 'KeySize', 'SignatureAlgorithm',
        'DnsNames', 'EnhancedKeyUsage', 'Severity', 'Findings')
    $display = New-Object -TypeName System.Management.Automation.PSPropertySet -ArgumentList @('DefaultDisplayPropertySet', [string[]]@('ComputerName', 'Listener', 'Severity', 'Subject', 'NotAfter', 'DaysLeft', 'Thumbprint', 'Findings'))
    $standard = [System.Management.Automation.PSMemberInfo[]]@($display)

    if ($Network) {
        if ($list.Count -eq 0) { $list = @('localhost') }
        # Each server is probed in its own runspace, so servers that answer slowly are waited on at the same time.
        $parameterSets = @($list | ForEach-Object { @{ Options = @{ Mode = 'Network'; Targets = @($_); Port = $Port; TimeoutSeconds = $TimeoutSeconds; WarningDays = $WarningDays } } })
        $results = @(Invoke-Parallel -ScriptBlock $Worker -Parameters $parameterSets)
    }
    elseif ($list.Count -eq 0) {
        $results = @(& $Worker -Options @{ Mode = 'Configuration'; WarningDays = $WarningDays })
    }
    else {
        $remoting = Get-RemotingParameter -BoundParameters $PSBoundParameters
        $run = Invoke-RemoteWorker -Worker $Worker -Options @{ Mode = 'Configuration'; WarningDays = $WarningDays } -ComputerName $list -ReturnErrors @remoting
        $results = $run.Results
        foreach ($e in $run.Errors) {
            $target = if ($e.ComputerName) { $e.ComputerName } else { 'remoting' }
            Write-Error -Message "${target}: $($e.Message)" -ErrorAction $serverErrorAction
        }
        $failed = @($run.Errors | ForEach-Object { $_.ComputerName })
        foreach ($m in @($run.Missing | Where-Object { $failed -notcontains $_ })) { Write-Error -Message "${m}: the server did not answer." -ErrorAction $serverErrorAction }
    }

    foreach ($r in $results) {
        $source = $r.ComputerName
        foreach ($w in @($r.Warnings)) { Write-Warning -Message "${source}: $w" }
        foreach ($e in @($r.Errors)) {
            $text = if ($Network) { $e } else { "${source}: $e" }
            Write-Error -Message $text -ErrorAction $serverErrorAction
        }
        foreach ($l in @($r.Listeners)) {
            $o = $l | Select-Object -Property $columns | Add-OutputType -TypeName 'ServerGuard.RdpCertificate'
            Add-Member -InputObject $o -MemberType MemberSet -Name PSStandardMembers -Value $standard -Force
            $o
        }
    }
}
