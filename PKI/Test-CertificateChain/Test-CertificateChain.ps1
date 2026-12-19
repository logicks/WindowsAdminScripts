# This file is generated from Module/ServerGuard/Public/PKI/Test-CertificateChain.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Checks that a certificate chains to a trusted root and is not revoked. The certificate can come from a
    certificate store, a file, the pipeline or a remote TLS endpoint.

.DESCRIPTION
    For each certificate, this script builds the chain with the Windows chain engine on the server that does the
    check, the same way Windows and .NET apps build it. It checks revocation for every certificate in the chain and
    returns one object per certificate with what it found. Nothing is changed.

    You can give it certificates in four ways:
      - A thumbprint, or a whole store, with -Thumbprint and -StoreName. With no input at all, it checks every
        certificate in the local machine Personal (My) store.
      - Certificate files with -Path. DER and Base64 (PEM) .cer and .crt files and .p7b bundles are read. When a
        file holds several certificates, the ones that issued another certificate in the file are used as
        intermediates and only the others are checked.
      - Certificate objects from the pipeline, for example from Get-ChildItem Cert:\LocalMachine\My.
      - A TLS endpoint with -Endpoint, such as a web site, an LDAPS port or any other service that starts TLS
        straight away. The script connects, reads the certificate the server sends, and checks it with the
        intermediates the server sent, like a client would. It also checks that the host name is in the
        certificate.

    With -ComputerName, the check runs on each of those servers through PowerShell remoting. That tells you
    whether those servers trust the chain and can reach the CRL and OCSP addresses. A thumbprint or store is read
    on the remote server. Files and certificate objects are read locally and sent to the remote server. An
    endpoint is contacted from the remote server.

    What it flags:
      High    The chain doesn't build to a trusted root, a certificate in the chain is revoked, expired or not yet
              valid, a signature is invalid, or the certificate is not valid for -Purpose.
      High    The host name of an endpoint is not in its certificate.
      High    The certificate, file or endpoint can't be read.
      Medium  Revocation could not be checked, usually because a CRL or OCSP address can't be reached.
      Medium  A certificate in the chain expires within -WarningDays days.
      Medium  A certificate below the root is signed with SHA-1 or MD5, or has an RSA key under 2048 bits.
      Medium  An endpoint didn't send its intermediate CA certificates. Clients that can't download them fail.
              This is only checked in PowerShell 7.
      Info    Revocation was not checked because -RevocationMode is NoCheck.

    Severity is OK when nothing was found.

    Each object has these properties:
      Server, Source, Target, Subject, Issuer, Thumbprint, NotBefore, NotAfter, DaysLeft, HasPrivateKey,
      Severity, Findings, ChainValid, ChainStatus, Chain, Purpose, RevocationMode, DnsNames, HostName,
      HostNameMatch, TlsProtocol, SentCertificates, CrlUrls, OcspUrls, CAIssuerUrls, Error

    Chain lists every certificate from the one checked up to the root, with its own status. The console shows a
    short table. Use Format-List * or Select-Object to see the rest.

.PARAMETER Thumbprint
    Thumbprints of certificates to check. Without -StoreName, every store in -StoreLocation is searched. Also
    taken from the Thumbprint property of piped objects.

.PARAMETER StoreName
    The store to read, such as My, WebHosting or "Remote Desktop". Without -Thumbprint, every certificate in the
    store is checked. Default: My.

.PARAMETER StoreLocation
    LocalMachine (default) or CurrentUser.

.PARAMETER Path
    Certificate files to check. Also taken from the FullName property of piped files.

.PARAMETER Certificate
    Certificate objects to check, usually from the pipeline.

.PARAMETER Endpoint
    TLS endpoints to connect to, as host, host:port or a URL such as https://www.contoso.com or ldaps://dc01.
    Without a port, -Port is used. A URL uses the usual port for its scheme (https 443, ldaps 636, smtps 465,
    imaps 993, pop3s 995, ftps 990) unless it names one.

.PARAMETER Port
    Port for endpoints that don't name one. Default: 443.

.PARAMETER ServerName
    The host name to send in SNI and to check against the certificate, when it differs from the address you
    connect to. For example, connect to a load balancer member by IP address and check the site name.

.PARAMETER Purpose
    What the certificate must be valid for: Any, ServerAuth, ClientAuth, CodeSigning or SmartcardLogon. Default:
    ServerAuth for endpoints and Any for everything else.

.PARAMETER RevocationMode
    Online (default) fetches CRLs and OCSP answers when needed. Offline uses only what the server has cached.
    NoCheck skips revocation.

.PARAMETER RevocationFlag
    Which certificates to check for revocation: ExcludeRoot (default), EntireChain or EndCertificateOnly.

.PARAMETER WarningDays
    Flag certificates in the chain that expire within this many days. Default: 30.

.PARAMETER TimeoutSeconds
    How long to wait to connect to an endpoint, for its TLS handshake, and for each CRL or OCSP download.
    Default: 10.

.PARAMETER ComputerName
    Servers to run the check on through PowerShell remoting. Without it the check runs on this computer. Also
    taken from the Server, DNSHostName or PSComputerName property of piped objects, so the output of
    Get-ADComputer can be piped in.

.PARAMETER Credential
    Optional. Account to connect with when -ComputerName is used.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Test-CertificateChain.ps1
    Checks every certificate in the local machine Personal store.

.EXAMPLE
    .\Test-CertificateChain.ps1 -Endpoint www.contoso.com, ldaps://dc01.contoso.com
    Connects to both endpoints and checks the certificate each one sends.

.EXAMPLE
    Get-ChildItem -Path Cert:\LocalMachine\My | Where-Object { $_.HasPrivateKey } | .\Test-CertificateChain.ps1
    Checks the local certificates that have a private key.

.EXAMPLE
    .\Test-CertificateChain.ps1 -Path C:\Temp\web.cer -ComputerName WEB01, WEB02 -Purpose ServerAuth
    Checks whether WEB01 and WEB02 trust the certificate in web.cer and can check its revocation.

.EXAMPLE
    .\Test-CertificateChain.ps1 -ComputerName WEB01, WEB02 -StoreName WebHosting | Where-Object { $_.Severity -eq 'High' }
    Lists the certificates in the WebHosting store on both servers that have a serious problem.

.EXAMPLE
    Get-Content -Path .\sites.txt | .\Test-CertificateChain.ps1 -WarningDays 60 |
        Select-Object -Property Target, Severity, Subject, NotAfter, @{ Name = 'Findings'; Expression = { $_.Findings -join ' | ' } } |
        Export-Csv -Path .\chains.csv -NoTypeInformation
    Checks every endpoint listed in sites.txt, one per line, and saves the results to a CSV file.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding(DefaultParameterSetName = 'Store')]
param(
    [Parameter(ParameterSetName = 'Store', ValueFromPipelineByPropertyName = $true)]
    [string[]]$Thumbprint,

    [Parameter(ParameterSetName = 'Store')]
    [string]$StoreName,

    [Parameter(ParameterSetName = 'Store')]
    [ValidateSet('LocalMachine', 'CurrentUser')]
    [string]$StoreLocation = 'LocalMachine',

    [Parameter(ParameterSetName = 'Path', Mandatory = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('FullName')]
    [string[]]$Path,

    [Parameter(ParameterSetName = 'Certificate', Mandatory = $true, ValueFromPipeline = $true)]
    [System.Security.Cryptography.X509Certificates.X509Certificate2[]]$Certificate,

    [Parameter(ParameterSetName = 'Endpoint', Mandatory = $true, ValueFromPipeline = $true)]
    [Alias('Uri')]
    [string[]]$Endpoint,

    [Parameter(ParameterSetName = 'Endpoint')]
    [ValidateRange(1, 65535)]
    [int]$Port = 443,

    [Parameter(ParameterSetName = 'Endpoint')]
    [string]$ServerName,

    [ValidateSet('Any', 'ServerAuth', 'ClientAuth', 'CodeSigning', 'SmartcardLogon')]
    [string]$Purpose,

    [ValidateSet('Online', 'Offline', 'NoCheck')]
    [string]$RevocationMode = 'Online',

    [ValidateSet('ExcludeRoot', 'EntireChain', 'EndCertificateOnly')]
    [string]$RevocationFlag = 'ExcludeRoot',

    [ValidateRange(1, 3650)]
    [int]$WarningDays = 30,

    [ValidateRange(1, 300)]
    [int]$TimeoutSeconds = 10,

    [Parameter(ValueFromPipelineByPropertyName = $true)]
    [Alias('Server', 'DNSHostName', 'PSComputerName')]
    [string[]]$ComputerName,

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
    'ServerGuard.CertificateChainResult' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.CertificateChainResult</Name>
            <ViewSelectedBy><TypeName>ServerGuard.CertificateChainResult</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>Severity</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Server</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Target</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Subject</Label></TableColumnHeader>
                    <TableColumnHeader><Label>DaysLeft</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Findings</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>Severity</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Server</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Target</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Subject</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>DaysLeft</PropertyName></TableColumnItem>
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
    $ErrorActionPreference = 'Stop'

    $script:cancelled = -not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)
    Register-OutputFormat -TypeName 'ServerGuard.CertificateChainResult'

    $OutputTypeName = 'ServerGuard.CertificateChainResult'
    $purposeOids = @{
        ServerAuth     = '1.3.6.1.5.5.7.3.1'
        ClientAuth     = '1.3.6.1.5.5.7.3.2'
        CodeSigning    = '1.3.6.1.5.5.7.3.3'
        SmartcardLogon = '1.3.6.1.4.1.311.20.2.2'
    }
    $schemePorts = @{ https = 443; ldaps = 636; smtps = 465; imaps = 993; pop3s = 995; ftps = 990 }


    # Work items, grouped by the servers that run them. The key '' means this computer.
    $groups = [ordered]@{}
    $script:itemId = 0


    function Add-Item([hashtable]$Item, [string[]]$Computers) {
        $names = @($Computers | Where-Object { $_ })
        $hasLocal = ($names.Count -eq 0) -or (@($names | Where-Object { Test-LocalComputer -Name $_ }).Count -gt 0)
        $remoteNames = @($names | Where-Object { -not (Test-LocalComputer -Name $_) } | Select-Object -Unique)
        $script:itemId++
        $Item['Id'] = $script:itemId
        $Item['Purpose'] = if ($Purpose) { $Purpose } elseif ($Item['Kind'] -eq 'Endpoint') { 'ServerAuth' } else { 'Any' }
        $Item['PurposeOid'] = if ($purposeOids.ContainsKey($Item['Purpose'])) { $purposeOids[$Item['Purpose']] } else { '' }
        if ($hasLocal) {
            if (-not $groups.Contains('')) { $groups[''] = New-Object -TypeName 'System.Collections.Generic.List[hashtable]' }
            $groups[''].Add($Item)
        }
        if ($remoteNames.Count -gt 0) {
            $key = ($remoteNames | Sort-Object) -join ','
            if (-not $groups.Contains($key)) { $groups[$key] = New-Object -TypeName 'System.Collections.Generic.List[hashtable]' }
            $groups[$key].Add($Item)
        }
    }

    function New-ErrorResult([string]$Source, [string]$Target, [string]$Message) {
        [pscustomobject]@{
            PSTypeName = $OutputTypeName
            Server = [Environment]::MachineName; Source = $Source; Target = $Target; Subject = ''; Issuer = ''; Thumbprint = ''
            NotBefore = $null; NotAfter = $null; DaysLeft = $null; HasPrivateKey = $null
            Severity = 'High'; Findings = @("High: $Message"); ChainValid = $false; ChainStatus = @(); Chain = @()
            Purpose = ''; RevocationMode = $RevocationMode; DnsNames = @(); HostName = ''; HostNameMatch = $null
            TlsProtocol = ''; SentCertificates = $null; CrlUrls = @(); OcspUrls = @(); CAIssuerUrls = @(); Error = $Message
        }
    }

    function Read-CertificateFile([string]$File) {
        # Returns every certificate in a DER, PEM or PKCS #7 file as raw bytes.
        $bytes = [IO.File]::ReadAllBytes($File)
        $text = [Text.Encoding]::ASCII.GetString($bytes)
        $found = New-Object -TypeName 'System.Collections.Generic.List[byte[]]'
        $pem = [regex]::Matches($text, '-----BEGIN (?:X509 |TRUSTED )?CERTIFICATE-----([A-Za-z0-9+/=\s]+?)-----END')
        if ($pem.Count -gt 0) {
            foreach ($m in $pem) { $found.Add([Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', ''))) }
            return $found.ToArray()
        }
        $pkcs7 = [regex]::Match($text, '-----BEGIN PKCS7-----([A-Za-z0-9+/=\s]+?)-----END')
        if ($pkcs7.Success) { $bytes = [Convert]::FromBase64String(($pkcs7.Groups[1].Value -replace '\s', '')) }
        elseif ($text -match '^\s*[A-Za-z0-9+/=\r\n]+\s*$') {
            try { $bytes = [Convert]::FromBase64String(($text -replace '\s', '')) } catch { $null = $_ }
        }
        $collection = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2Collection
        $collection.Import([byte[]]$bytes)
        foreach ($c in $collection) { $found.Add($c.RawData) }
        $found.ToArray()
    }

    #region Worker: runs on each server (locally or through Invoke-Command) ---------------------------------------
    $Worker = {
        param(
            [Parameter(Mandatory = $true)]
            [hashtable]$Options
        )
        Set-StrictMode -Version 2.0
        $ErrorActionPreference = 'Stop'

        $warningDays = [int]$Options['WarningDays']
        $timeout = [int]$Options['TimeoutSeconds']
        $revMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]$Options['RevocationMode']
        $revFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]$Options['RevocationFlag']
        $isCore = $PSVersionTable.PSEdition -eq 'Core'
        $results = New-Object -TypeName 'System.Collections.Generic.List[object]'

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

        function Get-UrisIn([byte[]]$Data, [int]$Start, [int]$End) {
            # Finds every uniformResourceIdentifier ([6]) inside a DER structure.
            $uris = New-Object -TypeName 'System.Collections.Generic.List[string]'
            foreach ($c in (Get-DerChildren -Data $Data -Start $Start -End $End)) {
                if ($c.Tag -eq 0x86) { $uris.Add([Text.Encoding]::ASCII.GetString($Data, $c.Start, $c.End - $c.Start)) }
                elseif ($c.Tag -band 0x20) { foreach ($u in (Get-UrisIn -Data $Data -Start $c.Start -End $c.End)) { $uris.Add($u) } }
            }
            $uris.ToArray()
        }

        function Get-CertificateUrls([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
            $r = @{ Crl = @(); Ocsp = @(); CAIssuers = @() }
            foreach ($ext in $Cert.Extensions) {
                try {
                    $d = $ext.RawData
                    if ($ext.Oid.Value -eq '2.5.29.31') {
                        $r.Crl = @(Get-UrisIn -Data $d -Start 0 -End $d.Length)
                    }
                    elseif ($ext.Oid.Value -eq '1.3.6.1.5.5.7.1.1') {
                        $outer = @(Get-DerChildren -Data $d -Start 0 -End $d.Length)
                        if ($outer.Count -eq 0) { continue }
                        foreach ($desc in (Get-DerChildren -Data $d -Start $outer[0].Start -End $outer[0].End)) {
                            $parts = @(Get-DerChildren -Data $d -Start $desc.Start -End $desc.End)
                            if ($parts.Count -lt 2 -or $parts[0].Tag -ne 0x06) { continue }
                            $oid = [BitConverter]::ToString($d, $parts[0].Start, $parts[0].End - $parts[0].Start)
                            $uris = @(Get-UrisIn -Data $d -Start $desc.Start -End $desc.End)
                            if ($oid -eq '2B-06-01-05-05-07-30-01') { $r.Ocsp += $uris }
                            elseif ($oid -eq '2B-06-01-05-05-07-30-02') { $r.CAIssuers += $uris }
                        }
                    }
                }
                catch { $null = $_ }
            }
            return $r
        }

        function Test-SelfSigned([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
            return ($Cert.SubjectName.RawData.Length -eq $Cert.IssuerName.RawData.Length) -and
                ([Convert]::ToBase64String($Cert.SubjectName.RawData) -eq [Convert]::ToBase64String($Cert.IssuerName.RawData))
        }

        function Open-Store([string]$Name, [string]$Location) {
            $s = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Store -ArgumentList @($Name, [System.Security.Cryptography.X509Certificates.StoreLocation]$Location)
            try { $s.Open([System.Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly, OpenExistingOnly'); return $s }
            catch { return $null }
        }

        function Get-Endpoint([string]$HostName, [int]$Port, [string]$Sni) {
            # Connects, does a TLS handshake and returns the certificate and the certificates the server sent.
            $state = @{ Cert = $null; Sent = $null }
            # In Windows PowerShell a plain TcpClient only speaks IPv4, so use a dual-mode socket there.
            $client = $null
            if (-not $isCore) {
                try {
                    $client = New-Object -TypeName System.Net.Sockets.TcpClient -ArgumentList ([System.Net.Sockets.AddressFamily]::InterNetworkV6)
                    $client.Client.DualMode = $true
                }
                catch { $client = $null }
            }
            if (-not $client) { $client = New-Object -TypeName System.Net.Sockets.TcpClient }
            $ssl = $null
            try {
                $connect = $client.BeginConnect($HostName, $Port, $null, $null)
                if (-not $connect.AsyncWaitHandle.WaitOne($timeout * 1000)) { throw "No answer on port $Port within $timeout seconds." }
                $client.EndConnect($connect)
                $stream = $client.GetStream()
                $stream.ReadTimeout = $timeout * 1000
                $stream.WriteTimeout = $timeout * 1000
                $callback = [System.Net.Security.RemoteCertificateValidationCallback] {
                    param($sender, $certificate, $chain, $errors)
                    if ($certificate) { $state.Cert = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @(, $certificate) }
                    # PowerShell 7 passes the certificates the server sent in ExtraStore. Windows PowerShell does not.
                    # A server that sends only its own certificate leaves ExtraStore empty, which is what the check looks for.
                    if ($isCore -and $chain) {
                        $sent = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2Collection
                        foreach ($c in $chain.ChainPolicy.ExtraStore) { $null = $sent.Add((New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @(, $c.RawData))) }
                        $state.Sent = $sent
                    }
                    return $true
                }
                $ssl = New-Object -TypeName System.Net.Security.SslStream -ArgumentList @($stream, $false, $callback)
                try {
                    $ssl.AuthenticateAsClient($Sni, $null, [System.Security.Authentication.SslProtocols]::None, $false)
                }
                catch [System.ArgumentException], [System.NotSupportedException] {
                    $ssl.Dispose()
                    $ssl = New-Object -TypeName System.Net.Security.SslStream -ArgumentList @($stream, $false, $callback)
                    $ssl.AuthenticateAsClient($Sni, $null, [System.Security.Authentication.SslProtocols]'Tls12, Tls11, Tls', $false)
                }
                if (-not $state.Cert -and $ssl.RemoteCertificate) { $state.Cert = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @(, $ssl.RemoteCertificate) }
                return [pscustomobject]@{ Certificate = $state.Cert; Sent = $state.Sent; Protocol = [string]$ssl.SslProtocol }
            }
            finally {
                if ($ssl) { $ssl.Dispose() }
                $client.Close()
            }
        }

        function Test-Chain {
            param(
                [System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert,
                [object[]]$Extra,
                [hashtable]$Item,
                [string]$Source,
                [string]$Target,
                [object]$HasPrivateKey,
                [object]$Tls
            )
            $f = New-Object -TypeName 'System.Collections.Generic.List[string]'
            $chain = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Chain
            $chain.ChainPolicy.RevocationMode = $revMode
            $chain.ChainPolicy.RevocationFlag = $revFlag
            $chain.ChainPolicy.UrlRetrievalTimeout = [TimeSpan]::FromSeconds($timeout)
            $chain.ChainPolicy.VerificationTime = Get-Date
            if ($Item['PurposeOid']) { $null = $chain.ChainPolicy.ApplicationPolicy.Add((New-Object -TypeName System.Security.Cryptography.Oid -ArgumentList $Item['PurposeOid'])) }
            foreach ($x in @($Extra)) { if ($x) { $null = $chain.ChainPolicy.ExtraStore.Add($x) } }

            $valid = $false
            try { $valid = $chain.Build($Cert) }
            catch { $f.Add("High: The chain could not be built ($($_.Exception.GetBaseException().Message)).") }

            $elements = New-Object -TypeName 'System.Collections.Generic.List[object]'
            $allStatus = New-Object -TypeName 'System.Collections.Generic.List[string]'
            $count = $chain.ChainElements.Count
            for ($i = 0; $i -lt $count; $i++) {
                $e = $chain.ChainElements[$i]
                $c = $e.Certificate
                $key = Get-PublicKeyInfo -Cert $c
                $flags = @($e.ChainElementStatus | ForEach-Object { [string]$_.Status } | Where-Object { $_ -and $_ -ne 'NoError' })
                foreach ($s in $flags) { if (-not $allStatus.Contains($s)) { $allStatus.Add($s) } }
                $role = if ($i -eq 0) { 'Certificate' } elseif ((Test-SelfSigned -Cert $c) -and $i -eq $count - 1) { 'Root' } else { 'Intermediate' }
                $elements.Add([pscustomobject]@{
                    Role = $role; Subject = $c.Subject; Thumbprint = $c.Thumbprint; NotAfter = $c.NotAfter
                    Signature = $c.SignatureAlgorithm.FriendlyName; Key = "$($key.Algorithm) $($key.Size)".Trim()
                    KeyAlgorithm = $key.Algorithm; KeySize = $key.Size; Status = ($flags -join ', ')
                })
            }
            foreach ($s in @($chain.ChainStatus | ForEach-Object { [string]$_.Status } | Where-Object { $_ -and $_ -ne 'NoError' })) {
                if (-not $allStatus.Contains($s)) { $allStatus.Add($s) }
            }

            # Chain problems, by element so the finding names the certificate.
            $medium = @('RevocationStatusUnknown', 'OfflineRevocation', 'HasWeakSignature')
            $ignore = @('NotTimeNested', 'NoError')
            $messages = @{
                NotTimeValid            = 'is expired or not yet valid'
                Revoked                 = 'is revoked'
                NotSignatureValid       = 'has an invalid signature'
                NotValidForUsage        = "is not valid for $($Item['Purpose'])"
                UntrustedRoot           = 'is not a trusted root on this server'
                PartialChain            = 'chains to an issuer that could not be found, so the chain stops short of a trusted root'
                ExplicitDistrust        = 'is explicitly distrusted on this server'
                Cyclic                  = 'is part of a chain that loops'
                RevocationStatusUnknown = 'could not be checked for revocation. Its CRL or OCSP server may be out of reach from this server'
                OfflineRevocation       = 'could not be checked for revocation. Its CRL or OCSP server may be out of reach from this server'
                HasWeakSignature        = 'has a weak signature'
            }
            for ($i = 0; $i -lt $elements.Count; $i++) {
                $el = $elements[$i]
                $name = if ($i -eq 0) { 'The certificate' } else { "$($el.Role) '$($el.Subject)'" }
                # Problems with one certificate are joined into one line per severity.
                $byLevel = @{ High = New-Object -TypeName 'System.Collections.Generic.List[string]'; Medium = New-Object -TypeName 'System.Collections.Generic.List[string]' }
                foreach ($s in @($el.Status -split ', ' | Where-Object { $_ -and $ignore -notcontains $_ })) {
                    # A usage problem is reported once for the whole chain.
                    if ($s -eq 'NotValidForUsage') { $line = "High: The certificate is not valid for $($Item['Purpose'])."; if (-not $f.Contains($line)) { $f.Add($line) }; continue }
                    $text = if ($messages.ContainsKey($s)) { $messages[$s] } else { "has chain status $s" }
                    $sev = if ($medium -contains $s) { 'Medium' } else { 'High' }
                    if (-not $byLevel[$sev].Contains($text)) { $byLevel[$sev].Add($text) }
                }
                foreach ($sev in 'High', 'Medium') {
                    $texts = $byLevel[$sev].ToArray()
                    if ($texts.Count -eq 0) { continue }
                    $joined = if ($texts.Count -eq 1) { $texts[0] } else { (($texts[0..($texts.Count - 2)]) -join ', ') + ' and ' + $texts[$texts.Count - 1] }
                    $line = "${sev}: $name $joined."
                    if (-not $f.Contains($line)) { $f.Add($line) }
                }
            }
            if ($elements.Count -gt 0) {
                $last = $elements[$elements.Count - 1]
                if ($allStatus.Contains('PartialChain') -and -not ($last.Status -match 'PartialChain')) {
                    $f.Add("High: The chain stops at '$($last.Subject)' because its issuer could not be found.")
                }
            }
            if (-not $valid -and $f.Count -eq 0) {
                $f.Add("High: The chain is not valid ($((@($allStatus) -join ', ')))." )
            }

            # Expiry and weak algorithms.
            $now = Get-Date
            for ($i = 0; $i -lt $elements.Count; $i++) {
                $el = $elements[$i]
                $name = if ($i -eq 0) { 'The certificate' } else { "$($el.Role) '$($el.Subject)'" }
                $days = [math]::Floor(($el.NotAfter - $now).TotalDays)
                if ($days -ge 0 -and $days -lt $warningDays) { $f.Add("Medium: $name expires in $days days, on $($el.NotAfter.ToString('yyyy-MM-dd')).") }
                if ($el.Role -ne 'Root') {
                    if ($el.Signature -match 'sha1|md5|md2') { $f.Add("Medium: $name is signed with $($el.Signature).") }
                    if ($el.KeyAlgorithm -eq 'RSA' -and $el.KeySize -gt 0 -and $el.KeySize -lt 2048) { $f.Add("Medium: $name has an RSA key of only $($el.KeySize) bits.") }
                }
            }
            if ($revMode -eq [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck) { $f.Add('Info: Revocation was not checked.') }

            # Endpoint checks.
            $dns = [string[]](Get-DnsNames -Cert $Cert -IncludeIp)
            $hostName = ''
            $match = $null
            $sentCount = $null
            if ($Tls) {
                $hostName = $Tls.HostName
                $isIp = $false
                $ipParsed = $null
                if ([Net.IPAddress]::TryParse($hostName, [ref]$ipParsed)) { $isIp = $true; $hostName = $ipParsed.ToString() }
                $match = Test-HostNameMatch -HostName $hostName -Names $dns
                if (-not $match) {
                    if ($isIp) { $f.Add("High: The IP address $hostName is not in the certificate. Use -ServerName to check a host name instead.") }
                    else { $f.Add("High: The host name $hostName is not in the certificate ($($dns -join ', ')).") }
                }
                if ($null -ne $Tls.Sent) {
                    $sentCount = @($Tls.Sent).Count
                    $sentPrints = @($Tls.Sent | ForEach-Object { $_.Thumbprint })
                    $missing = @($elements | Where-Object { $_.Role -eq 'Intermediate' -and $sentPrints -notcontains $_.Thumbprint })
                    if ($missing.Count -gt 0) {
                        $f.Add("Medium: The server didn't send the intermediate certificate '$($missing[0].Subject)'. Clients that can't download it will fail.")
                    }
                }
            }

            $urls = Get-CertificateUrls -Cert $Cert
            $rank = @{ Info = 1; Low = 2; Medium = 3; High = 4 }
            $severity = ''
            foreach ($line in $f) {
                $s = $line.Split(':')[0]
                if (-not $severity -or $rank[$s] -gt $rank[$severity]) { $severity = $s }
            }
            if (-not $severity) { $severity = 'OK' }
            [pscustomobject]@{
                Server = [Environment]::MachineName; Source = $Source; Target = $Target
                Subject = $Cert.Subject; Issuer = $Cert.Issuer; Thumbprint = $Cert.Thumbprint
                NotBefore = $Cert.NotBefore; NotAfter = $Cert.NotAfter; DaysLeft = [int][math]::Floor(($Cert.NotAfter - $now).TotalDays)
                HasPrivateKey = $HasPrivateKey; Severity = $severity; Findings = $f.ToArray()
                ChainValid = [bool]$valid; ChainStatus = $allStatus.ToArray(); Chain = $elements.ToArray()
                Purpose = $Item['Purpose']; RevocationMode = [string]$revMode
                DnsNames = $dns; HostName = $hostName; HostNameMatch = $match
                TlsProtocol = $(if ($Tls) { $Tls.Protocol } else { '' }); SentCertificates = $sentCount
                CrlUrls = @($urls.Crl); OcspUrls = @($urls.Ocsp); CAIssuerUrls = @($urls.CAIssuers); Error = ''
            }
            $chain.Reset()
        }

        function New-Failure([string]$Source, [string]$Target, [hashtable]$Item, [string]$Message) {
            [pscustomobject]@{
                Server = [Environment]::MachineName; Source = $Source; Target = $Target; Subject = ''; Issuer = ''; Thumbprint = ''
                NotBefore = $null; NotAfter = $null; DaysLeft = $null; HasPrivateKey = $null
                Severity = 'High'; Findings = @("High: $Message"); ChainValid = $false; ChainStatus = @(); Chain = @()
                Purpose = $Item['Purpose']; RevocationMode = [string]$revMode; DnsNames = @(); HostName = ''; HostNameMatch = $null
                TlsProtocol = ''; SentCertificates = $null; CrlUrls = @(); OcspUrls = @(); CAIssuerUrls = @(); Error = $Message
            }
        }

        $storeNames = @('My', 'WebHosting', 'Remote Desktop', 'CA', 'Root', 'AuthRoot', 'TrustedPeople', 'TrustedPublisher', 'AddressBook', 'Disallowed')
        foreach ($item in $Options['Items']) {
            try {
                switch ($item['Kind']) {
                    'Raw' {
                        $cert = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @(, [byte[]]$item['Raw'])
                        $extra = @(foreach ($b in @($item['Extra'])) { if ($b) { New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @(, [byte[]]$b) } })
                        $results.Add((Test-Chain -Cert $cert -Extra $extra -Item $item -Source $item['Source'] -Target $item['Target'] -HasPrivateKey $item['HasPrivateKey']))
                    }
                    'Store' {
                        $location = $item['StoreLocation']
                        $names = if ($item['StoreName']) { @($item['StoreName']) } else { $storeNames }
                        $print = ([string]$item['Thumbprint']) -replace '[^0-9A-Fa-f]', ''
                        $hits = New-Object -TypeName 'System.Collections.Generic.List[object]'
                        foreach ($n in $names) {
                            $store = Open-Store -Name $n -Location $location
                            if (-not $store) {
                                if ($item['StoreName']) { $results.Add((New-Failure -Source 'Store' -Target "$location\$n" -Item $item -Message "The store $location\$n could not be opened.")) }
                                continue
                            }
                            try {
                                foreach ($c in $store.Certificates) {
                                    if (-not $print -or $c.Thumbprint -ieq $print) { $hits.Add([pscustomobject]@{ Cert = $c; Store = $n }) }
                                }
                            }
                            finally { $store.Close() }
                            if ($print -and $hits.Count -gt 0) { break }
                        }
                        if ($print -and $hits.Count -eq 0) {
                            $where = if ($item['StoreName']) { "$location\$($item['StoreName'])" } else { "any $location store" }
                            $results.Add((New-Failure -Source 'Store' -Target $print -Item $item -Message "No certificate with thumbprint $print was found in $where."))
                        }
                        foreach ($h in $hits) {
                            $results.Add((Test-Chain -Cert $h.Cert -Extra @() -Item $item -Source 'Store' -Target "$location\$($h.Store)\$($h.Cert.Thumbprint)" -HasPrivateKey $h.Cert.HasPrivateKey))
                        }
                    }
                    'Endpoint' {
                        $target = $item['Target']
                        $sni = if ($item['ServerName']) { $item['ServerName'] } else { $item['Host'] }
                        try { $ep = Get-Endpoint -HostName $item['Host'] -Port $item['Port'] -Sni $sni }
                        catch {
                            $results.Add((New-Failure -Source 'Endpoint' -Target $target -Item $item -Message "Could not get a certificate from ${target}: $($_.Exception.GetBaseException().Message)"))
                            continue
                        }
                        if (-not $ep.Certificate) {
                            $results.Add((New-Failure -Source 'Endpoint' -Target $target -Item $item -Message "$target did not send a certificate."))
                            continue
                        }
                        $tls = [pscustomobject]@{ HostName = $sni; Protocol = $ep.Protocol; Sent = $ep.Sent }
                        $results.Add((Test-Chain -Cert $ep.Certificate -Extra @($ep.Sent) -Item $item -Source 'Endpoint' -Target $target -HasPrivateKey $null -Tls $tls))
                    }
                }
            }
            catch {
                $results.Add((New-Failure -Source $item['Kind'] -Target ([string]$item['Target']) -Item $item -Message $_.Exception.GetBaseException().Message))
            }
        }
        $results.ToArray()
    }
    #endregion
}

process {
    if ($script:cancelled) { return }
    switch ($PSCmdlet.ParameterSetName) {
        'Store' {
            if ($Thumbprint) {
                foreach ($t in $Thumbprint) {
                    Add-Item -Item @{ Kind = 'Store'; Thumbprint = $t; StoreName = $StoreName; StoreLocation = $StoreLocation; Target = $t } -Computers $ComputerName
                }
            }
            else {
                $name = if ($StoreName) { $StoreName } else { 'My' }
                Add-Item -Item @{ Kind = 'Store'; Thumbprint = ''; StoreName = $name; StoreLocation = $StoreLocation; Target = "$StoreLocation\$name" } -Computers $ComputerName
            }
        }
        'Path' {
            foreach ($p in $Path) {
                $files = @()
                try { $files = @(Resolve-Path -Path $p | ForEach-Object { $_.ProviderPath }) }
                catch { New-ErrorResult -Source 'File' -Target $p -Message "The file $p was not found."; continue }
                foreach ($file in $files) {
                    $raw = $null
                    try { $raw = @(Read-CertificateFile -File $file) }
                    catch { New-ErrorResult -Source 'File' -Target $file -Message "$file could not be read as a certificate ($($_.Exception.GetBaseException().Message))."; continue }
                    if ($raw.Count -eq 0) { New-ErrorResult -Source 'File' -Target $file -Message "$file holds no certificates."; continue }
                    $certs = @($raw | ForEach-Object { New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @(, [byte[]]$_) })
                    # Check only the certificates that didn't issue another certificate in the file.
                    $issuers = @($certs | ForEach-Object { $c = $_; $certs | Where-Object { $_.Thumbprint -ne $c.Thumbprint -and $_.Issuer -eq $c.Subject } | Select-Object -First 1 | ForEach-Object { $c.Thumbprint } })
                    $leaves = @($certs | Where-Object { $issuers -notcontains $_.Thumbprint })
                    if ($leaves.Count -eq 0) { $leaves = $certs }
                    foreach ($leaf in $leaves) {
                        $extra = @($certs | Where-Object { $_.Thumbprint -ne $leaf.Thumbprint } | ForEach-Object { , $_.RawData })
                        Add-Item -Item @{ Kind = 'Raw'; Raw = $leaf.RawData; Extra = $extra; Source = 'File'; Target = $file; HasPrivateKey = $null } -Computers $ComputerName
                    }
                }
            }
        }
        'Certificate' {
            foreach ($c in $Certificate) {
                $target = $c.Thumbprint
                if ($c.PSObject.Properties['PSPath'] -and $c.PSPath) { $target = ($c.PSPath -replace '^.*::', 'Cert:\') }
                Add-Item -Item @{ Kind = 'Raw'; Raw = $c.RawData; Extra = @(); Source = 'Certificate'; Target = $target; HasPrivateKey = $c.HasPrivateKey } -Computers $ComputerName
            }
        }
        'Endpoint' {
            foreach ($e in $Endpoint) {
                $text = ([string]$e).Trim()
                if (-not $text -or $text.StartsWith('#')) { continue }
                $h = $text
                $p = $Port
                if ($text -match '^(?<scheme>[a-z][a-z0-9+.-]*)://') {
                    try {
                        $u = [Uri]$text
                        $h = $u.Host.Trim('[', ']')
                        $scheme = $u.Scheme.ToLowerInvariant()
                        if ($text -match '^[a-z][a-z0-9+.-]*://(\[[^\]]+\]|[^/:]+):\d+') { $p = $u.Port }
                        elseif ($schemePorts.ContainsKey($scheme)) { $p = $schemePorts[$scheme] }
                    }
                    catch { New-ErrorResult -Source 'Endpoint' -Target $text -Message "$text is not a valid address."; continue }
                }
                elseif ($text -match '^\[(?<h>[^\]]+)\](:(?<p>\d+))?$') {
                    $h = $Matches['h']; if ($Matches['p']) { $p = [int]$Matches['p'] }
                }
                elseif ($text -match '^(?<h>[^:]+):(?<p>\d+)$') {
                    $h = $Matches['h']; $p = [int]$Matches['p']
                }
                if ($p -lt 1 -or $p -gt 65535) { New-ErrorResult -Source 'Endpoint' -Target $text -Message "$text has an invalid port."; continue }
                $shown = if ($h -match ':') { "[$h]:$p" } else { "${h}:$p" }
                Add-Item -Item @{ Kind = 'Endpoint'; Host = $h; Port = $p; ServerName = $ServerName; Target = $shown } -Computers $ComputerName
            }
        }
    }
}

end {
    if ($script:cancelled) { return }
    Update-TypeData -TypeName $OutputTypeName -DefaultDisplayPropertySet Severity, Server, Target, Subject, DaysLeft, Findings -Force

    $options = @{
        WarningDays    = $WarningDays
        TimeoutSeconds = $TimeoutSeconds
        RevocationMode = $RevocationMode
        RevocationFlag = $RevocationFlag
    }
    $props = 'Server', 'Source', 'Target', 'Subject', 'Issuer', 'Thumbprint', 'NotBefore', 'NotAfter', 'DaysLeft', 'HasPrivateKey',
        'Severity', 'Findings', 'ChainValid', 'ChainStatus', 'Chain', 'Purpose', 'RevocationMode', 'DnsNames', 'HostName',
        'HostNameMatch', 'TlsProtocol', 'SentCertificates', 'CrlUrls', 'OcspUrls', 'CAIssuerUrls', 'Error'

    $remoting = Get-RemotingParameter -BoundParameters $PSBoundParameters
    foreach ($key in @($groups.Keys)) {
        $items = $groups[$key].ToArray()
        $options['Items'] = $items
        $computers = @($key -split ',' | Where-Object { $_ })
        $where = if ($computers.Count -gt 0) { $computers -join ', ' } else { [Environment]::MachineName }
        Write-Verbose -Message "Checking $($items.Count) item(s) on $where."
        if ($computers.Count -eq 0 -and $items.Count -gt 1) {
            # On this computer each item is checked in its own runspace, so endpoints that answer slowly and CRL
            # downloads are waited on at the same time.
            $parameterSets = @($items | ForEach-Object { $one = $options.Clone(); $one['Items'] = @($_); @{ Options = $one } })
            $results = @(Invoke-Parallel -ScriptBlock $Worker -Parameters $parameterSets)
        }
        else {
            $run = Invoke-RemoteWorker -Worker $Worker -Options $options -ComputerName $computers -ReturnErrors @remoting
            foreach ($err in $run.Errors) {
                $who = if ($err.ComputerName) { " on $($err.ComputerName)" } else { '' }
                Write-Error -Message "Could not run the check$($who): $($err.Message)" -ErrorAction Continue
            }
            $results = $run.Results
        }
        foreach ($r in $results) {
            $o = [ordered]@{ PSTypeName = $OutputTypeName }
            foreach ($p in $props) { $o[$p] = $r.$p }
            # Keep the arrays as arrays after remoting.
            foreach ($p in 'Findings', 'ChainStatus', 'DnsNames', 'CrlUrls', 'OcspUrls', 'CAIssuerUrls') { $o[$p] = [string[]]@($r.$p | Where-Object { $null -ne $_ }) }
            $o['Chain'] = @(foreach ($el in @($r.Chain)) {
                if ($null -ne $el) {
                    [pscustomobject]@{ Role = $el.Role; Subject = $el.Subject; Thumbprint = $el.Thumbprint; NotAfter = $el.NotAfter; Signature = $el.Signature; Key = $el.Key; Status = $el.Status }
                }
            })
            [pscustomobject]$o
        }
    }
}
