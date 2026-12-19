# This file is generated from Module/ServerGuard/Public/IIS/Test-IisTlsConfig.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Checks the TLS settings that IIS and .NET Framework apps use on one or more servers.

.DESCRIPTION
    IIS uses the Windows TLS stack (SCHANNEL), so the protocols and cipher suites a site accepts are set for the
    whole server in the registry, not in IIS. .NET Framework apps have their own registry switches that decide
    which TLS versions they use when they call other services. This script reads those settings and reports
    weak ones. Nothing is changed.

    What it checks:
      * Server protocols. SSL 2.0, SSL 3.0, TLS 1.0 and TLS 1.1 should be turned off and TLS 1.2 on. TLS 1.3 is
        reported when Windows supports it (Windows Server 2022 and later). A protocol with no registry value uses
        the Windows default, which depends on the Windows version, and is shown as "not set".
      * .NET Framework. SchUseStrongCrypto and SystemDefaultTlsVersions for .NET 4 and .NET 2, in both the
        64-bit and 32-bit registry. Without them, older apps can fall back to TLS 1.0 or weak ciphers.
      * Cipher suites. The enabled list (from Get-TlsCipherSuite, or the registry and Group Policy on older
        Windows) is checked for RC4, 3DES, DES, NULL, EXPORT and MD5 suites. Suites without forward secrecy
        (TLS_RSA_WITH_...) are reported as Low.
      * SCHANNEL ciphers and hashes turned on by hand in the registry, such as RC4 or MD5.
      * The smallest Diffie-Hellman key the server accepts.
      * HTTPS sites in IIS without HTTP Strict Transport Security (HSTS), on IIS 10 version 1709 and later.

    Changes to SCHANNEL settings need a restart to take effect. The script says when a value was changed in the
    registry after Windows last started.

    It returns one object per setting checked, with its severity. Filter with Where-Object, for example on
    Severity, and pipe to Export-Csv to keep a report. It writes no files of its own.

.PARAMETER ComputerName
    Servers to check through PowerShell remoting. Without it the local server is checked. Accepts pipeline
    input, including objects with a ComputerName property such as the output of Get-IisApplication.

.PARAMETER FailOnSeverity
    End with an error when a finding of this severity or higher is found: High, Medium or Low.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Test-IisTlsConfig.ps1
    Checks this server.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Test-IisTlsConfig.ps1 -ComputerName $farm -FailOnSeverity Medium -AcceptDisclaimer
    Checks both servers and ends with an error if either has a Medium or High finding.

.EXAMPLE
    Test-IisTlsConfig -ComputerName $farm | Where-Object { $_.Severity -in 'High', 'Medium' }
    Shows only the settings that need attention on every farm member.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.

.LINK
    https://learn.microsoft.com/windows-server/security/tls/tls-registry-settings

.LINK
    https://learn.microsoft.com/dotnet/framework/network-programming/tls
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('Server', 'PSComputerName', 'CN')]
    [string[]]$ComputerName,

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
    'ServerGuard.IisTlsSetting' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.IisTlsSetting</Name>
            <ViewSelectedBy><TypeName>ServerGuard.IisTlsSetting</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Area</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Item</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Setting</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Severity</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Note</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Area</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Item</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Setting</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Severity</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Note</PropertyName></TableColumnItem>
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
Register-OutputFormat -TypeName 'ServerGuard.IisTlsSetting'
# Computer name -> the paths piped in for it. An empty list means automatic discovery.
$targets = [ordered]@{}
$severityRank = @{ OK = 0; Info = 1; Low = 2; Medium = 3; High = 4 }

#region Worker: runs on each target server (locally or through Invoke-Command) -------------------------------
$Worker = {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; OS = ''; Rows = @(); Warnings = @(); Error = '' }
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

    $rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
    function Add-Row([string]$Area, [string]$Item, [string]$Setting, [string]$Severity, [string]$Note) {
        $rows.Add([pscustomobject]@{ Server = $env:COMPUTERNAME; Area = $Area; Item = $Item; Setting = $Setting; Severity = $Severity; Note = $Note })
    }
    # ---- Registry ----
    function Get-RegValue([string]$Path, [string]$Name) {
        # The value, or $null when the key or the value is missing. An array value comes back unrolled.
        try { return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name }
        catch { return $null }
    }

    # Registry key write times, to spot changes made since Windows started.
    if (-not ('RegTime' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class RegTime {
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int RegQueryInfoKey(SafeRegistryHandle hKey, IntPtr c, IntPtr cc, IntPtr r, IntPtr sk, IntPtr msk, IntPtr mc, IntPtr v, IntPtr mvn, IntPtr mvl, IntPtr sd, out long ft);
    public static DateTime Get(Microsoft.Win32.RegistryKey key) {
        long ft;
        if (RegQueryInfoKey(key.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out ft) != 0) { return DateTime.MinValue; }
        return DateTime.FromFileTime(ft);
    }
}
'@
    }
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $bootTime = $os.LastBootUpTime
    $changedKeys = New-Object -TypeName 'System.Collections.Generic.List[string]'
    function Test-ChangedSinceBoot([string]$Key) {
        $sub = $Key -replace '^HKLM:\\', ''
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($sub)
        if (-not $k) { return }
        try { if ([RegTime]::Get($k) -gt $bootTime) { $changedKeys.Add($Key) } } finally { $k.Close() }
    }

    try {
        $build = [int]$os.BuildNumber
        $out.OS = "$($os.Caption) (build $build)"
        $schannel = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'

        # ---- Protocols ----
        $protocols = @(
            @{ Name = 'SSL 2.0'; Want = $false; Bad = 'High' }
            @{ Name = 'SSL 3.0'; Want = $false; Bad = 'High' }
            @{ Name = 'TLS 1.0'; Want = $false; Bad = 'Medium' }
            @{ Name = 'TLS 1.1'; Want = $false; Bad = 'Medium' }
            @{ Name = 'TLS 1.2'; Want = $true;  Bad = 'High' }
            @{ Name = 'TLS 1.3'; Want = $true;  Bad = 'Low' }
        )
        foreach ($p in $protocols) {
            if ($p.Name -eq 'TLS 1.3' -and $build -lt 20348) { Add-Row -Area 'Protocol' -Item $p.Name -Setting 'Not supported' -Severity 'Info' -Note 'TLS 1.3 needs Windows Server 2022 or later.'; continue }
            $key = "$schannel\Protocols\$($p.Name)\Server"
            Test-ChangedSinceBoot -Key $key
            $enabled = Get-RegValue -Path $key -Name 'Enabled'
            $dbd = Get-RegValue -Path $key -Name 'DisabledByDefault'
            if ($null -eq $enabled -and $null -eq $dbd) {
                $sev = if ($p.Name -in @('TLS 1.0', 'TLS 1.1')) { 'Low' } else { 'OK' }
                $note = if ($p.Want) { 'Uses the Windows default, which turns it on.' } elseif ($p.Name -like 'SSL*') { 'Uses the Windows default, which turns it off on supported Windows versions.' } else { 'Uses the Windows default, which depends on the Windows version. Set Enabled=0 to be sure it is off.' }
                Add-Row -Area 'Protocol' -Item $p.Name -Setting 'Not set (Windows default)' -Severity $sev -Note $note
                continue
            }
            $isOn = ($null -eq $enabled -or [int64]$enabled -ne 0) -and ($null -eq $dbd -or [int64]$dbd -eq 0)
            $setting = "Enabled=$(if ($null -eq $enabled) { 'not set' } else { $enabled }), DisabledByDefault=$(if ($null -eq $dbd) { 'not set' } else { $dbd })"
            if ($isOn -eq $p.Want) { Add-Row -Area 'Protocol' -Item $p.Name -Setting $setting -Severity 'OK' -Note $(if ($p.Want) { 'On.' } else { 'Off.' }) }
            elseif ($p.Want) { Add-Row -Area 'Protocol' -Item $p.Name -Setting $setting -Severity $p.Bad -Note "$($p.Name) is turned off. Set Enabled=1 and DisabledByDefault=0." }
            else { Add-Row -Area 'Protocol' -Item $p.Name -Setting $setting -Severity $p.Bad -Note "$($p.Name) is turned on. Set Enabled=0 and DisabledByDefault=1." }
        }

        # ---- .NET Framework ----
        $netKeys = @(
            @{ Item = '.NET 4 (64-bit)'; Key = 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319' }
            @{ Item = '.NET 4 (32-bit)'; Key = 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v4.0.30319' }
            @{ Item = '.NET 2 (64-bit)'; Key = 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v2.0.50727' }
            @{ Item = '.NET 2 (32-bit)'; Key = 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v2.0.50727' }
        )
        foreach ($n in $netKeys) {
            if (-not (Test-Path -LiteralPath $n.Key)) { continue }
            $strong = Get-RegValue -Path $n.Key -Name 'SchUseStrongCrypto'
            $system = Get-RegValue -Path $n.Key -Name 'SystemDefaultTlsVersions'
            $setting = "SchUseStrongCrypto=$(if ($null -eq $strong) { 'not set' } else { $strong }), SystemDefaultTlsVersions=$(if ($null -eq $system) { 'not set' } else { $system })"
            $ok = ($null -ne $strong -and [int64]$strong -eq 1) -and ($null -ne $system -and [int64]$system -eq 1)
            if ($ok) { Add-Row -Area '.NET Framework' -Item $n.Item -Setting $setting -Severity 'OK' -Note 'Apps use the TLS versions Windows allows.' }
            else {
                $sev = if ($n.Item -like '.NET 4*') { 'Medium' } else { 'Low' }
                Add-Row -Area '.NET Framework' -Item $n.Item -Setting $setting -Severity $sev -Note 'Apps built for older .NET versions may use TLS 1.0 or weak ciphers for outgoing calls. Set both values to 1.'
            }
        }

        # ---- Cipher suites ----
        $weakPattern = '(RC4|3DES|_DES_|DES40|EXPORT|_MD5)'
        $suites = @()
        $suiteSource = ''
        $policy = Get-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002' -Name 'Functions'
        if ($policy) {
            $suites = @($policy -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            $suiteSource = 'Group Policy'
        }
        elseif (Get-Command -Name Get-TlsCipherSuite -ErrorAction SilentlyContinue) {
            $suites = @(Get-TlsCipherSuite | ForEach-Object { $_.Name })
            $suiteSource = 'Get-TlsCipherSuite'
        }
        else {
            $local = Get-RegValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002' -Name 'Functions'
            $suites = @($local | Where-Object { $_ })
            $suiteSource = 'registry'
        }
        if ($suites.Count -eq 0) { $warnings.Add('The list of enabled cipher suites could not be read.') }
        foreach ($s in $suites) {
            if ($s -match $weakPattern) { Add-Row -Area 'Cipher suite' -Item $s -Setting "Enabled ($suiteSource)" -Severity 'High' -Note 'Weak cipher suite. Remove it from the cipher suite order.' }
            elseif ($s -match '_NULL_') { Add-Row -Area 'Cipher suite' -Item $s -Setting "Enabled ($suiteSource)" -Severity 'Low' -Note 'No encryption. Windows only uses NULL suites when an app asks for them, but removing them from the list is safer.' }
            elseif ($s -match '^TLS_RSA_WITH_') { Add-Row -Area 'Cipher suite' -Item $s -Setting "Enabled ($suiteSource)" -Severity 'Low' -Note 'No forward secrecy. Remove it once every client supports ECDHE suites.' }
        }
        if ($suites.Count -gt 0 -and -not @($rows | Where-Object { $_.Area -eq 'Cipher suite' })) {
            Add-Row -Area 'Cipher suite' -Item "$($suites.Count) suites" -Setting "Enabled ($suiteSource)" -Severity 'OK' -Note 'No weak suites found.'
        }

        # ---- SCHANNEL ciphers and hashes turned on by hand ----
        foreach ($group in @('Ciphers', 'Hashes')) {
            $root = "$schannel\$group"
            if (-not (Test-Path -LiteralPath $root)) { continue }
            foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
                $name = $k.PSChildName
                if ($name -notmatch '^(RC4|RC2|DES|Triple DES|NULL|MD5)') { continue }
                $en = Get-RegValue -Path $k.PSPath -Name 'Enabled'
                if ($null -ne $en -and [int64]$en -ne 0) { Add-Row -Area "SCHANNEL $group" -Item $name -Setting "Enabled=$en" -Severity 'High' -Note "$name is turned on in the registry. Set Enabled=0." }
            }
        }

        # ---- Diffie-Hellman ----
        $dhKey = "$schannel\KeyExchangeAlgorithms\Diffie-Hellman"
        $dh = Get-RegValue -Path $dhKey -Name 'ServerMinKeyBitLength'
        if ($null -eq $dh) { Add-Row -Area 'Key exchange' -Item 'Diffie-Hellman minimum key' -Setting 'Not set (Windows default)' -Severity 'Info' -Note 'Older Windows versions accept 1024-bit keys by default. Set ServerMinKeyBitLength to 2048 (0x800) to be sure.' }
        elseif ([int64]$dh -lt 2048) { Add-Row -Area 'Key exchange' -Item 'Diffie-Hellman minimum key' -Setting "$dh bits" -Severity 'Medium' -Note 'Set ServerMinKeyBitLength to 2048 (0x800) or more.' }
        else { Add-Row -Area 'Key exchange' -Item 'Diffie-Hellman minimum key' -Setting "$dh bits" -Severity 'OK' -Note '' }

        # ---- HSTS on HTTPS sites ----
        if ($iis) {
            $iisVersion = Get-RegValue -Path 'HKLM:\SOFTWARE\Microsoft\InetStp' -Name 'VersionString'
            $hstsSupported = $build -ge 16299
            foreach ($site in @($iis.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
                $https = @($site.SelectNodes("bindings/binding[@protocol='https']"))
                if ($https.Count -eq 0) { continue }
                $hsts = $site.SelectSingleNode('hsts')
                $name = $site.GetAttribute('name')
                if ($hsts -and $hsts.GetAttribute('enabled') -eq 'true') {
                    $age = [int64]$(if ($hsts.GetAttribute('max-age')) { $hsts.GetAttribute('max-age') } else { 0 })
                    if ($age -lt 15552000) { Add-Row -Area 'HSTS' -Item $name -Setting "max-age=$age" -Severity 'Low' -Note 'Use a max-age of at least 15552000 (180 days).' }
                    else { Add-Row -Area 'HSTS' -Item $name -Setting "max-age=$age" -Severity 'OK' -Note '' }
                }
                elseif ($hstsSupported) { Add-Row -Area 'HSTS' -Item $name -Setting 'Off' -Severity 'Low' -Note 'The site accepts HTTPS but does not send Strict-Transport-Security. Turn on HSTS for the site, unless a custom header already sends it.' }
                else { Add-Row -Area 'HSTS' -Item $name -Setting 'Off' -Severity 'Info' -Note "IIS $iisVersion has no built-in HSTS setting. Send the header with a custom header or URL Rewrite." }
            }
        }
        if ($changedKeys.Count -gt 0) { $warnings.Add("Some SCHANNEL settings changed after Windows last started ($($bootTime.ToString('yyyy-MM-dd HH:mm'))). Restart the server for them to take effect: $(($changedKeys | ForEach-Object { ($_ -split '\\Protocols\\')[-1] }) -join ', ').") }
    }
    catch { $out.Error = $_.Exception.Message }
    $out.Rows = $rows.ToArray()
    $out.Warnings = @($warnings | Select-Object -Unique)
    return $out
}
#endregion

}

process {
    $names = if ($ComputerName) { @($ComputerName) } else { @('') }
    foreach ($c in $names) {
        if (-not $targets.Contains($c)) { $targets[$c] = New-Object -TypeName 'System.Collections.Generic.List[string]' }
        foreach ($p in @()) { if ($p -and -not $targets[$c].Contains($p)) { $targets[$c].Add($p) } }
    }
}

end {
    if (-not $accepted) { return }
    $output = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $failed = New-Object -TypeName 'System.Collections.Generic.List[string]'
    # One remoting call for every group of servers that have the same paths.
    foreach ($g in @($targets.Keys | Group-Object -Property { @($targets[$_] | Sort-Object) -join '|' })) {
        $run = Invoke-RemoteWorker -ComputerName @($g.Group | Where-Object { $_ }) -Worker $Worker -Options @{ Path = @($targets[$g.Group[0]]) } -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
        foreach ($m in $run.Missing) { $failed.Add($m); Write-Error -Message "$m did not answer." -ErrorAction $callerErrorAction }
        foreach ($r in $run.Results) {
            foreach ($w in @($r.Warnings)) { if ($w) { Write-Warning -Message "$($r.ComputerName): $w" } }
            if ($r.Error) { $failed.Add($r.ComputerName); Write-Error -Message "$($r.ComputerName): $($r.Error)" -ErrorAction $callerErrorAction; continue }
            foreach ($x in @($r.Rows)) {
                $output.Add([pscustomobject]@{
                    PSTypeName = 'ServerGuard.IisTlsSetting'
                    ComputerName = $r.ComputerName; Server = $x.Server; Area = $x.Area; Item = $x.Item; Setting = $x.Setting; Severity = $x.Severity; Note = $x.Note
                })
            }
        }
    }
    foreach ($x in $output) { $x }
    if ($FailOnSeverity) {
        if ($failed.Count -gt 0) { throw "The check did not finish on: $(@($failed | Select-Object -Unique) -join ', ')." }
        $bad = @($output | Where-Object { $severityRank[$_.Severity] -ge $severityRank[$FailOnSeverity] })
        if ($bad.Count -gt 0) { throw "$($bad.Count) findings of severity $FailOnSeverity or higher were found." }
    }
}