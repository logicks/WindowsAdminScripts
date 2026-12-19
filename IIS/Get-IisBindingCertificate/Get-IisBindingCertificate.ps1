# This file is generated from Module/ServerGuard/Public/IIS/Get-IisBindingCertificate.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Lists the certificate behind every HTTPS binding in IIS on one or more servers, and flags certificates that
    are expiring or weak.

.DESCRIPTION
    For each HTTPS binding of each IIS site, this script finds the certificate the binding uses and checks it.
    Nothing is changed.

    It reads the bindings from IIS applicationHost.config, and the certificate each one really uses from the
    HTTP.sys SSL settings, through "netsh http show sslcert". It reports when the
    two don't agree. The certificate itself is read from the local machine certificate store.

    What it flags:
      High    The certificate has expired, can't be found in the store, or has no private key.
      High    HTTP.sys has no certificate for the binding, so HTTPS requests to it fail.
      Medium  The certificate expires within -WarningDays days.
      Medium  The host name of the binding is not in the certificate.
      Medium  The certificate is signed with SHA-1 or MD5, or has an RSA key under 2048 bits.
      Medium  The certificate chain can't be built to a trusted root.
      Medium  IIS and HTTP.sys name different certificates for the binding.
      Low     The certificate is self-signed.
      Info    The binding uses the Centralized Certificate Store. The script reports whether the .pfx file for the
              host name exists, but can't open it without its password.

    Revocation is not checked, so the script works on servers with no internet access.

    It returns one object per binding. Pipe them to Update-IisBindingCertificate to move the bindings to a new
    certificate, or to Where-Object, Sort-Object and Export-Csv. Objects from Get-IisApplication can be piped in
    to check only those sites.

.PARAMETER ComputerName
    Servers to check through PowerShell remoting. Without it the local server is checked. Accepts pipeline input,
    including objects with a ComputerName property.

.PARAMETER Site
    Only check the bindings of these sites. Wildcards are allowed. Accepts the Site property of piped objects.

.PARAMETER WarningDays
    Flag certificates that expire within this many days. Default: 30.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.


.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Get-IisBindingCertificate.ps1
    Lists the HTTPS bindings on this server and their certificates.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Get-IisBindingCertificate.ps1 -ComputerName $farm -WarningDays 60 | Where-Object { $_.DaysLeft -lt 60 }
    Lists the bindings on both servers whose certificates expire within 60 days.

.EXAMPLE
    Get-IisBindingCertificate -ComputerName $farm | Where-Object { $_.Thumbprint -eq $old } | Update-IisBindingCertificate -NewThumbprint $new
    Moves every binding on the farm that uses the old certificate to the new one.

.EXAMPLE
    Get-IisBindingCertificate -ComputerName $farm | Export-Csv -Path .\certificates.csv -NoTypeInformation
    Saves the results for Excel. Use ConvertTo-Json -Depth 4 for a JSON file.

.EXAMPLE
    Get-IisBindingCertificate -ComputerName $farm | Format-List -Property Site, Binding, Severity, Findings
    Shows what was found for each binding.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('Server', 'PSComputerName', 'CN')]
    [string[]]$ComputerName,

    [Parameter(ValueFromPipelineByPropertyName = $true)]
    [SupportsWildcards()]
    [string[]]$Site,

    [ValidateRange(1, 3650)]
    [int]$WarningDays = 30,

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
    'ServerGuard.IisBindingCertificate' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.IisBindingCertificate</Name>
            <ViewSelectedBy><TypeName>ServerGuard.IisBindingCertificate</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>Severity</Label></TableColumnHeader>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Site</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Binding</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Subject</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Expires</Label></TableColumnHeader>
                    <TableColumnHeader><Label>DaysLeft</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Thumbprint</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>Severity</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Site</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Binding</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Subject</PropertyName></TableColumnItem>
                            <TableColumnItem><ScriptBlock>if ($_.NotAfter) { $_.NotAfter.ToString('yyyy-MM-dd') }</ScriptBlock></TableColumnItem>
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
# Errors for single servers follow the caller's -ErrorAction, while the script itself stops on any error.
$callerErrorAction = $ErrorActionPreference
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$accepted = Confirm-Disclaimer -Accepted:$AcceptDisclaimer
Register-OutputFormat -TypeName 'ServerGuard.IisBindingCertificate'
# Computer name -> the sites piped in for it. An empty list means every site.
$targets = [ordered]@{}

#region Worker: runs on each target server (locally or through Invoke-Command) -------------------------------
$Worker = {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    $WarningDays = [int]$Options['WarningDays']

    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; Bindings = @(); Warnings = @(); Error = '' }
    if (-not $isAdmin) {
        $out.Error = "Session for '$($identity.Name)' is not running with administrator rights on this server."
        return $out
    }

    # ---- IIS: site folders, apps and app pool identities ----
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

    $iis = Get-IisConfig
    $apps = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $poolAccounts = @{}
    if ($iis) {
        $sitesNode = $iis.SelectSingleNode('/configuration/system.applicationHost/sites')
        $globalPool = 'DefaultAppPool'
        $gd = $iis.SelectSingleNode('/configuration/system.applicationHost/sites/applicationDefaults')
        if ($gd -and $gd.GetAttribute('applicationPool')) { $globalPool = $gd.GetAttribute('applicationPool') }
        foreach ($site in @($iis.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
            $sitePool = $globalPool
            $sd = $site.SelectSingleNode('applicationDefaults')
            if ($sd -and $sd.GetAttribute('applicationPool')) { $sitePool = $sd.GetAttribute('applicationPool') }
            foreach ($app in @($site.SelectNodes('application'))) {
                $pool = if ($app.GetAttribute('applicationPool')) { $app.GetAttribute('applicationPool') } else { $sitePool }
                foreach ($vd in @($app.SelectNodes('virtualDirectory'))) {
                    $phys = [Environment]::ExpandEnvironmentVariables($vd.GetAttribute('physicalPath'))
                    if ($phys) { $apps.Add([pscustomobject]@{ Path = $phys.TrimEnd('\'); Pool = $pool; Root = ($vd.GetAttribute('path') -eq '/') }) }
                }
            }
        }
        $defaults = $iis.SelectSingleNode('/configuration/system.applicationHost/applicationPools/applicationPoolDefaults/processModel')
        foreach ($p in @($iis.SelectNodes('/configuration/system.applicationHost/applicationPools/add'))) {
            $name = $p.GetAttribute('name')
            $pm = $p.SelectSingleNode('processModel')
            $idType = ''
            $user = ''
            if ($pm) { $idType = $pm.GetAttribute('identityType'); $user = $pm.GetAttribute('userName') }
            if (-not $idType -and $defaults) { $idType = $defaults.GetAttribute('identityType') }
            if (-not $user -and $defaults) { $user = $defaults.GetAttribute('userName') }
            if (-not $idType) { $idType = 'ApplicationPoolIdentity' }
            $account = switch ($idType) {
                'ApplicationPoolIdentity' { "IIS APPPOOL\$name" }
                'NetworkService'          { 'NT AUTHORITY\NETWORK SERVICE' }
                'LocalService'            { 'NT AUTHORITY\LOCAL SERVICE' }
                'LocalSystem'             { '' }    # SYSTEM has full control already
                'SpecificUser'            { $user }
                default                   { "IIS APPPOOL\$name" }
            }
            $poolAccounts[$name] = $account
        }
    }

    function Get-AccountsForFile([string]$File) {
        # machine.config and the root web.config apply to every app, so every app pool needs the key.
        # A web.config belongs to the app whose folder contains it (the deepest match wins).
        $frameworkRoot = Join-Path -Path $env:windir -ChildPath 'Microsoft.NET\'
        if ($File.StartsWith($frameworkRoot, [StringComparison]::OrdinalIgnoreCase)) { return @($poolAccounts.Values | Where-Object { $_ }) }
        $dir = Split-Path -Path $File -Parent
        $best = $null
        foreach ($a in $apps) {
            if ($dir.Equals($a.Path, [StringComparison]::OrdinalIgnoreCase) -or $dir.StartsWith($a.Path + '\', [StringComparison]::OrdinalIgnoreCase)) {
                if (-not $best -or $a.Path.Length -gt $best.Path.Length) { $best = $a }
            }
        }
        if (-not $best) {
            $warnings.Add("No IIS app was found for $File, so no app pool account was added for the key. Use -GrantAccount for the account that reads it.")
            return @()
        }
        if (-not $poolAccounts.ContainsKey($best.Pool)) {
            $warnings.Add("The app pool '$($best.Pool)' for $File is not defined in IIS. Use -GrantAccount for the account that reads it.")
            return @()
        }
        return @($poolAccounts[$best.Pool] | Where-Object { $_ })
    }

    # ---- HTTPS bindings and their certificates ----
    function Get-HttpsBindings {
        foreach ($site in @($iis.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
            foreach ($b in @($site.SelectNodes("bindings/binding[@protocol='https']"))) {
                $info = $b.GetAttribute('bindingInformation')
                $i = $info.LastIndexOf(':')
                $hostName = $info.Substring($i + 1)
                $ipPort = $info.Substring(0, $i)
                $j = $ipPort.LastIndexOf(':')
                $flags = 0
                [void][int]::TryParse($b.GetAttribute('sslFlags'), [ref]$flags)
                [pscustomobject]@{
                    Site = $site.GetAttribute('name'); Node = $b; BindingInformation = $info; HostName = $hostName
                    Ip = $ipPort.Substring(0, $j); Port = $ipPort.Substring($j + 1)
                    Sni = [bool]($flags -band 1); Ccs = [bool]($flags -band 2)
                    ConfigHash = $b.GetAttribute('certificateHash').ToUpperInvariant(); ConfigStore = $b.GetAttribute('certificateStoreName')
                }
            }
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

    # The HTTP.sys SSL settings, read once with "netsh http show sslcert" and kept by binding. Newer Windows
    # versions don't always keep these in the registry, so netsh is the reliable source.
    $httpSysTable = @{ Loaded = $false; Entries = @{} }

    function Reset-HttpSysTable {
        # Makes the next Get-HttpSysCertificate read HTTP.sys again, after a change.
        $httpSysTable.Loaded = $false
    }

    function Get-HttpSysCertificate([object]$Binding) {
        # The HTTP.sys SSL setting for an IIS binding: its key (ipport=, hostnameport= or ccs=), certificate hash,
        # store and application ID.
        if (-not $httpSysTable.Loaded) {
            $httpSysTable.Entries = @{}
            foreach ($e in @(ConvertFrom-NetshSslCert -Lines @(& netsh.exe http show sslcert 2>$null))) { $httpSysTable.Entries[$e.Binding] = $e }
            $httpSysTable.Loaded = $true
        }
        $candidates = @()
        if ($Binding.Ccs) { $candidates = @("ccs=$($Binding.Port)") }
        elseif ($Binding.Sni) { $candidates = @("hostnameport=$($Binding.HostName):$($Binding.Port)") }
        else {
            $ip = if (-not $Binding.Ip -or $Binding.Ip -eq '*') { '0.0.0.0' } else { $Binding.Ip }
            $candidates += "ipport=$($ip):$($Binding.Port)"
            if ($ip -ne '0.0.0.0' -and $ip -notlike '`[*') { $candidates += "ipport=0.0.0.0:$($Binding.Port)" }
        }
        foreach ($c in $candidates) {
            # The table is keyed by the part after "ipport=", "hostnameport=" or "ccs=".
            $e = $httpSysTable.Entries[$c.Substring($c.IndexOf('=') + 1)]
            if ($e) { return [pscustomobject]@{ Key = $c; Hash = $e.Hash; Store = $e.Store; AppId = $e.AppId } }
        }
        return [pscustomobject]@{ Key = $candidates[0]; Hash = ''; Store = ''; AppId = '' }
    }
    function Get-CertificateFromStore([string]$Thumbprint, [string]$Store) {
        $s = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Store -ArgumentList @($Store, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
        try {
            $s.Open([System.Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly, OpenExistingOnly')
            $found = $s.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, $Thumbprint, $false)
            if ($found.Count -gt 0) { return $found[0] }
            return $null
        }
        catch { return $null }
        finally { $s.Close() }
    }

    # Checks of a certificate that don't depend on the binding, kept by store and thumbprint, so a certificate
    # shared by many bindings is opened and its chain built once.
    $certCheckCache = @{}

    function Test-Certificate([string]$Thumbprint, [string]$Store, [string]$HostName, [int]$WarningDays, [object]$Certificate) {
        $key = if ($Certificate) { '' } else { "$Store\$Thumbprint\$WarningDays" }
        $check = if ($key) { $certCheckCache[$key] } else { $null }
        if (-not $check) {
            $check = Get-CertificateCheck -Thumbprint $Thumbprint -Store $Store -WarningDays $WarningDays -Certificate $Certificate
            if ($key) { $certCheckCache[$key] = $check }
        }
        $r = $check.Result.PSObject.Copy()
        if ($r.Found -and $HostName -and -not (Test-HostNameMatch -HostName $HostName -Names $r.DnsNames)) {
            $f = New-Object -TypeName 'System.Collections.Generic.List[object]' -ArgumentList @(, [object[]]$r.Findings)
            $f.Insert($check.HostIndex, @('Medium', "The host name $HostName is not in the certificate ($($r.DnsNames -join ', '))."))
            $r.Findings = $f.ToArray()
        }
        return $r
    }

    function Get-CertificateCheck([string]$Thumbprint, [string]$Store, [int]$WarningDays, [object]$Certificate) {
        # Returns the result and where a host name finding goes in its list of findings.
        $r = [pscustomobject]@{ Found = $false; Subject = ''; Issuer = ''; NotAfter = $null; DaysLeft = $null; KeyAlgorithm = ''; KeySize = 0; Signature = ''; DnsNames = @(); Findings = @() }
        $f = New-Object -TypeName 'System.Collections.Generic.List[object]'
        $cert = if ($Certificate) { $Certificate } else { Get-CertificateFromStore -Thumbprint $Thumbprint -Store $Store }
        if (-not $cert) {
            $f.Add(@('High', "The certificate $Thumbprint is not in the LocalMachine\$Store store."))
            $r.Findings = $f.ToArray()
            return @{ Result = $r; HostIndex = 0 }
        }
        $r.Found = $true
        $r.Subject = $cert.Subject
        $r.Issuer = $cert.Issuer
        $r.NotAfter = $cert.NotAfter
        $r.DaysLeft = [int][Math]::Floor(($cert.NotAfter - (Get-Date)).TotalDays)
        $r.Signature = $cert.SignatureAlgorithm.FriendlyName
        $r.DnsNames = [string[]](Get-DnsNames -Cert $cert)
        $key = Get-PublicKeyInfo -Cert $cert
        $r.KeyAlgorithm = $key.Algorithm
        $r.KeySize = $key.Size

        if ($cert.NotAfter -lt (Get-Date)) { $f.Add(@('High', "The certificate expired on $($cert.NotAfter.ToString('yyyy-MM-dd')).")) }
        elseif ($r.DaysLeft -le $WarningDays) { $f.Add(@('Medium', "The certificate expires in $($r.DaysLeft) days, on $($cert.NotAfter.ToString('yyyy-MM-dd')).")) }
        if ($cert.NotBefore -gt (Get-Date)) { $f.Add(@('High', "The certificate is not valid until $($cert.NotBefore.ToString('yyyy-MM-dd')).")) }
        if (-not $cert.HasPrivateKey) { $f.Add(@('High', 'The certificate has no private key on this server, so HTTPS fails.')) }
        $hostIndex = $f.Count
        if ($r.Signature -match '(?i)sha1|md5') { $f.Add(@('Medium', "The certificate is signed with $($r.Signature). Browsers reject SHA-1 certificates.")) }
        if ($r.KeyAlgorithm -eq 'RSA' -and $r.KeySize -lt 2048) { $f.Add(@('Medium', "The RSA key is only $($r.KeySize) bits.")) }
        if ($cert.Subject -eq $cert.Issuer) { $f.Add(@('Low', 'The certificate is self-signed, so browsers will not trust it unless it is installed on each client.')) }
        else {
            $chain = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Chain
            try {
                $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
                if (-not $chain.Build($cert)) {
                    $status = @($chain.ChainStatus | ForEach-Object { $_.Status.ToString() } | Where-Object { $_ -notin @('NotTimeValid', 'RevocationStatusUnknown', 'OfflineRevocation') } | Select-Object -Unique)
                    if ($status.Count -gt 0) { $f.Add(@('Medium', "The certificate chain is not trusted on this server ($($status -join ', ')). Install the intermediate certificates.")) }
                }
            }
            finally { $chain.Reset() }
        }
        $r.Findings = $f.ToArray()
        return @{ Result = $r; HostIndex = $hostIndex }
    }

    try {
        if (-not $iis) { throw 'IIS is not installed on this server, or applicationHost.config could not be read.' }
        $ccsPath = ''
        $ccs = 'HKLM:\SOFTWARE\Microsoft\IIS\CentralCertProvider'
        if (Test-Path -LiteralPath $ccs) {
            $c = Get-ItemProperty -LiteralPath $ccs -ErrorAction SilentlyContinue
            if ($c -and $c.PSObject.Properties['Enabled'] -and $c.Enabled -eq 1 -and $c.PSObject.Properties['CertStoreLocation']) { $ccsPath = [string]$c.CertStoreLocation }
        }

        $rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
        foreach ($b in @(Get-HttpsBindings)) {
            $row = [pscustomobject]@{
                Server = $env:COMPUTERNAME; Site = $b.Site; Binding = $b.BindingInformation; HostName = $b.HostName; Sni = $b.Sni; Ccs = $b.Ccs
                Thumbprint = ''; Subject = ''; Issuer = ''; NotAfter = $null; DaysLeft = $null; KeyAlgorithm = ''; KeySize = 0; Signature = ''
                Severity = ''; Findings = @()
            }
            $f = New-Object -TypeName 'System.Collections.Generic.List[object]'
            if ($b.Ccs) {
                $pfx = if ($ccsPath -and $b.HostName) { Join-Path -Path $ccsPath -ChildPath "$($b.HostName).pfx" } else { '' }
                $state = if (-not $ccsPath) { 'the Centralized Certificate Store is not set up' } elseif (-not $pfx) { 'the binding has no host name' } elseif (Test-Path -LiteralPath $pfx) { "$pfx exists" } else { "$pfx was not found" }
                $f.Add(@('Info', "Uses the Centralized Certificate Store, so the certificate was not checked ($state)."))
            }
            else {
                $httpSys = Get-HttpSysCertificate -Binding $b
                $thumb = if ($b.ConfigHash) { $b.ConfigHash } else { $httpSys.Hash }
                if (-not $httpSys.Hash) { $f.Add(@('High', "HTTP.sys has no certificate for $($httpSys.Key), so HTTPS requests to this binding fail.")) }
                elseif ($b.ConfigHash -and $httpSys.Hash -ne $b.ConfigHash) { $f.Add(@('Medium', "IIS names the certificate $($b.ConfigHash) but HTTP.sys uses $($httpSys.Hash). HTTP.sys is what clients get.")); $thumb = $httpSys.Hash }
                $store = if ($httpSys.Store) { $httpSys.Store } elseif ($b.ConfigStore) { $b.ConfigStore } else { 'My' }
                $row.Thumbprint = $thumb
                if ($thumb) {
                    $check = Test-Certificate -Thumbprint $thumb -Store $store -HostName $b.HostName -WarningDays $WarningDays
                    foreach ($p in @('Subject', 'Issuer', 'NotAfter', 'DaysLeft', 'KeyAlgorithm', 'KeySize', 'Signature')) { $row.$p = $check.$p }
                    foreach ($x in $check.Findings) { $f.Add($x) }
                }
            }
            $row.Findings = @($f | ForEach-Object { "$($_[0]): $($_[1])" })
            $top = @($f | ForEach-Object { $_[0] } | Sort-Object -Property @{ Expression = { @{ Info = 1; Low = 2; Medium = 3; High = 4 }[$_] } } -Descending)
            $row.Severity = if ($top.Count -gt 0) { $top[0] } else { '' }
            $rows.Add($row)
        }
        $out.Bindings = $rows.ToArray()
    }
    catch { $out.Error = $_.Exception.Message }
    $out.Warnings = @($warnings | Select-Object -Unique)
    return $out
}
#endregion

}

process {
    $names = if ($ComputerName) { @($ComputerName) } else { @('') }
    foreach ($c in $names) {
        if (-not $targets.Contains($c)) { $targets[$c] = New-Object -TypeName 'System.Collections.Generic.List[string]' }
        if ($Site) { foreach ($s in $Site) { $targets[$c].Add($s) } }
        elseif ($MyInvocation.ExpectingInput) { $targets[$c].Add('*') }
    }
}

end {
    if (-not $accepted) { return }
    $computers = @($targets.Keys | Where-Object { $_ })
    $run = Invoke-RemoteWorker -ComputerName $computers -Worker $Worker -Options @{ WarningDays = $WarningDays } -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
    foreach ($m in $run.Missing) { Write-Error -Message "$m did not answer." -ErrorAction $callerErrorAction }
    $rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
    foreach ($r in $run.Results) {
        if ($r.Error) { Write-Error -Message "$($r.ComputerName): $($r.Error)" -ErrorAction $callerErrorAction; continue }
        foreach ($w in $r.Warnings) { Write-Warning -Message "$($r.ComputerName): $w" }
        $key = if ($targets.Contains($r.ComputerName)) { $r.ComputerName } elseif ($targets.Contains('')) { '' } else { $r.ComputerName }
        $sites = @(if ($targets.Contains($key)) { $targets[$key] })
        if ($sites -contains '*') { $sites = @() }
        foreach ($b in @($r.Bindings | Sort-Object -Property Site, Binding)) {
            if ($sites.Count -gt 0 -and -not @($sites | Where-Object { $b.Site -like $_ }).Count) { continue }
            $row = [pscustomobject]@{
                PSTypeName = 'ServerGuard.IisBindingCertificate'
                ComputerName = $r.ComputerName; Site = $b.Site; Binding = $b.Binding; HostName = $b.HostName; Sni = $b.Sni; Ccs = $b.Ccs
                Severity = $b.Severity; Thumbprint = $b.Thumbprint; Subject = $b.Subject; Issuer = $b.Issuer; NotAfter = $b.NotAfter
                DaysLeft = $b.DaysLeft; KeyAlgorithm = $b.KeyAlgorithm; KeySize = $b.KeySize; Signature = $b.Signature; Findings = @($b.Findings)
            }
            $rows.Add($row)
            $row
        }
    }

}
