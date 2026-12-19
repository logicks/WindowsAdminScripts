# This file is generated from Module/ServerGuard/Public/IIS/Get-AppPoolIdentityReport.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Reports which account each IIS app pool runs as on one or more servers, and flags risky identities.

.DESCRIPTION
    Each IIS app pool runs its apps as one Windows account. If that account has too much power, a flaw in any app
    in the pool gives an attacker that power. This script lists every app pool with its account and its apps, and
    flags identities that give more access than an app needs. Nothing is changed.

    It reads IIS applicationHost.config (or the shared configuration, when that is turned on) and the members of
    the local Administrators group.

    What it flags:
      High    The pool runs as LocalSystem.
      High    The pool runs as an account that is a direct member of the local Administrators group.
      Medium  Several pools run as the same account, so their apps can read each other's files and keys.
      Low     The pool runs as NetworkService or LocalService, which other services on the server share.
      Low     loadUserProfile is off, so the pool uses the shared Windows temp folder.
      Info    The pool has no apps, or apps point to a pool that is not defined.

    Membership of Administrators is checked for direct members only. An account that is an administrator through a
    domain group, such as Domain Admins, is not found. The report says which groups are in Administrators so you
    can check them.

    It returns one object per app pool, with its findings. Filter with Where-Object, for example on Severity,
    and pipe to Export-Csv to keep a report. It writes no files of its own.

.PARAMETER ComputerName
    Servers to check through PowerShell remoting. Without it the local server is checked. Accepts pipeline
    input, including objects with a ComputerName property such as the output of Get-IisApplication.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Get-AppPoolIdentityReport.ps1
    Lists the app pools on this server and flags risky identities.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Get-AppPoolIdentityReport.ps1 -ComputerName $farm | Where-Object { $_.Severity -eq 'High' }
    Returns only the pools on either server that run as LocalSystem or as an administrator.

.EXAMPLE
    Get-AppPoolIdentityReport -ComputerName $farm | Where-Object { $_.IdentityType -eq 'SpecificUser' } | Select-Object -Property ComputerName, Pool, Account
    Lists the app pools that run as a named account.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('Server', 'PSComputerName', 'CN')]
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
    'ServerGuard.AppPoolIdentity' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.AppPoolIdentity</Name>
            <ViewSelectedBy><TypeName>ServerGuard.AppPoolIdentity</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Severity</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Pool</Label></TableColumnHeader>
                    <TableColumnHeader><Label>IdentityType</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Account</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Runtime</Label></TableColumnHeader>
                    <TableColumnHeader><Label>32-bit</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Apps</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Severity</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Pool</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>IdentityType</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Account</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Runtime</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Enable32Bit</PropertyName></TableColumnItem>
                            <TableColumnItem><ScriptBlock>$_.Apps -join &apos;, &apos;</ScriptBlock></TableColumnItem>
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
Register-OutputFormat -TypeName 'ServerGuard.AppPoolIdentity'
# Computer name -> the paths piped in for it. An empty list means automatic discovery.
$targets = [ordered]@{}
$severityRank = @{ '' = 0; Info = 1; Low = 2; Medium = 3; High = 4 }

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
    $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; Pools = @(); AdminGroups = @(); Warnings = @(); Error = '' }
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

    function Get-Sid([string]$Account) {
        if (-not $Account) { return '' }
        $name = $Account
        if ($name -like '.\*') { $name = "$env:COMPUTERNAME\$($name.Substring(2))" }
        elseif ($name -notmatch '[\\@]') { $name = "$env:COMPUTERNAME\$name" }
        try { return (New-Object -TypeName System.Security.Principal.NTAccount -ArgumentList $name).Translate([System.Security.Principal.SecurityIdentifier]).Value }
        catch { return '' }
    }

    try {
        if (-not $iis) { throw 'IIS is not installed on this server, or applicationHost.config could not be read.' }

        # Direct members of the local Administrators group, by SID.
        $adminSids = New-Object -TypeName 'System.Collections.Generic.HashSet[string]'
        $adminGroups = New-Object -TypeName 'System.Collections.Generic.List[string]'
        try {
            $groupName = (New-Object -TypeName System.Security.Principal.SecurityIdentifier -ArgumentList 'S-1-5-32-544').Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
            $group = [ADSI]"WinNT://$env:COMPUTERNAME/$groupName,group"
            foreach ($m in @($group.psbase.Invoke('Members'))) {
                $t = $m.GetType()
                $sidBytes = $t.InvokeMember('objectSid', 'GetProperty', $null, $m, $null)
                $class = $t.InvokeMember('Class', 'GetProperty', $null, $m, $null)
                $path = $t.InvokeMember('ADsPath', 'GetProperty', $null, $m, $null)
                if ($sidBytes) { [void]$adminSids.Add((New-Object -TypeName System.Security.Principal.SecurityIdentifier -ArgumentList @($sidBytes, 0)).Value) }
                if ($class -eq 'Group') { $adminGroups.Add((($path -replace '^WinNT://', '') -split '/')[-2..-1] -join '\') }
            }
        }
        catch { $warnings.Add("The members of the local Administrators group could not be read ($($_.Exception.GetBaseException().Message)), so administrator accounts were not checked.") }
        $out.AdminGroups = @($adminGroups)

        $defaults = $iis.SelectSingleNode('/configuration/system.applicationHost/applicationPools/applicationPoolDefaults')
        function Get-PoolSetting([System.Xml.XmlElement]$Pool, [string]$Child, [string]$Attribute, [string]$Default) {
            $n = if ($Child) { $Pool.SelectSingleNode($Child) } else { $Pool }
            if ($n -and $n.HasAttribute($Attribute)) { return $n.GetAttribute($Attribute) }
            $d = if ($defaults -and $Child) { $defaults.SelectSingleNode($Child) } else { $defaults }
            if ($d -and $d.HasAttribute($Attribute)) { return $d.GetAttribute($Attribute) }
            return $Default
        }

        # Apps per pool, by site and path.
        $appsByPool = @{}
        $globalPool = 'DefaultAppPool'
        $gd = $iis.SelectSingleNode('/configuration/system.applicationHost/sites/applicationDefaults')
        if ($gd -and $gd.GetAttribute('applicationPool')) { $globalPool = $gd.GetAttribute('applicationPool') }
        foreach ($site in @($iis.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
            $sitePool = $globalPool
            $sd = $site.SelectSingleNode('applicationDefaults')
            if ($sd -and $sd.GetAttribute('applicationPool')) { $sitePool = $sd.GetAttribute('applicationPool') }
            foreach ($app in @($site.SelectNodes('application'))) {
                $pool = if ($app.GetAttribute('applicationPool')) { $app.GetAttribute('applicationPool') } else { $sitePool }
                if (-not $appsByPool.ContainsKey($pool)) { $appsByPool[$pool] = New-Object -TypeName 'System.Collections.Generic.List[string]' }
                $appsByPool[$pool].Add("$($site.GetAttribute('name'))$($app.GetAttribute('path').TrimEnd('/'))")
            }
        }

        $pools = New-Object -TypeName 'System.Collections.Generic.List[object]'
        $poolNodes = @($iis.SelectNodes('/configuration/system.applicationHost/applicationPools/add'))
        foreach ($p in $poolNodes) {
            $name = $p.GetAttribute('name')
            $idType = Get-PoolSetting -Pool $p -Child 'processModel' -Attribute 'identityType' -Default 'ApplicationPoolIdentity'
            $account = if ($idType -eq 'LocalSystem') { 'NT AUTHORITY\SYSTEM' } else { $poolAccounts[$name] }
            $runtime = Get-PoolSetting -Pool $p -Child '' -Attribute 'managedRuntimeVersion' -Default 'v4.0'
            $apps = [string[]]@(if ($appsByPool.ContainsKey($name)) { $appsByPool[$name] })
            $pools.Add([pscustomobject]@{
                Server = $env:COMPUTERNAME; Pool = $name; IdentityType = $idType; Account = $account; Sid = (Get-Sid -Account $account)
                Runtime = $(if ($runtime) { $runtime } else { 'No managed code' })
                Pipeline = (Get-PoolSetting -Pool $p -Child '' -Attribute 'managedPipelineMode' -Default 'Integrated')
                Enable32Bit = ((Get-PoolSetting -Pool $p -Child '' -Attribute 'enable32BitAppOnWin64' -Default 'false') -eq 'true')
                LoadUserProfile = ((Get-PoolSetting -Pool $p -Child 'processModel' -Attribute 'loadUserProfile' -Default 'true') -eq 'true')
                Apps = $apps; Severity = ''; Findings = @()
            })
        }

        foreach ($pool in $pools) {
            $f = New-Object -TypeName 'System.Collections.Generic.List[object]'
            if ($pool.IdentityType -eq 'LocalSystem') { $f.Add(@('High', 'Runs as LocalSystem, which has full control of the server. Use ApplicationPoolIdentity.')) }
            elseif ($pool.Sid -and $adminSids.Contains($pool.Sid)) { $f.Add(@('High', "Runs as $($pool.Account), which is a member of the local Administrators group. Remove it from the group or use a less powerful account.")) }
            if ($pool.IdentityType -eq 'SpecificUser' -and -not $pool.Sid) { $f.Add(@('Info', "The account $($pool.Account) could not be found, so the pool may not start.")) }
            if ($pool.IdentityType -in @('NetworkService', 'LocalService')) { $f.Add(@('Low', "Runs as $($pool.IdentityType), which other services on the server also use. ApplicationPoolIdentity gives each pool its own account.")) }
            if ($pool.IdentityType -ne 'ApplicationPoolIdentity' -and $pool.IdentityType -ne 'LocalSystem') {
                $sharing = @($pools | Where-Object { $_.Pool -ne $pool.Pool -and (($pool.Sid -and $_.Sid -eq $pool.Sid) -or ($_.Account -and $_.Account -eq $pool.Account)) } | ForEach-Object { $_.Pool })
                if ($sharing.Count -gt 0) { $f.Add(@('Medium', "Shares the account $($pool.Account) with $($sharing -join ', '), so their apps can read each other's files.")) }
            }
            if (-not $pool.LoadUserProfile) { $f.Add(@('Low', 'loadUserProfile is off, so the pool writes temporary files to the shared Windows temp folder.')) }
            if (@($pool.Apps).Count -eq 0) { $f.Add(@('Info', 'No apps use this pool.')) }
            $pool.Findings = @($f | ForEach-Object { "$($_[0]): $($_[1])" })
            $top = @($f | ForEach-Object { $_[0] } | Sort-Object -Property @{ Expression = { @{ Info = 1; Low = 2; Medium = 3; High = 4 }[$_] } } -Descending)
            $pool.Severity = if ($top.Count -gt 0) { $top[0] } else { '' }
        }
        foreach ($name in $appsByPool.Keys) {
            if (-not ($pools | Where-Object { $_.Pool -eq $name })) { $warnings.Add("These apps use the app pool '$name', which is not defined: $($appsByPool[$name] -join ', ').") }
        }
        $out.Pools = $pools.ToArray()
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
            if (@($r.AdminGroups).Count -gt 0) { Write-Warning -Message "$($r.ComputerName): groups in the local Administrators group (their members were not checked): $($r.AdminGroups -join ', ')" }
            foreach ($x in @($r.Pools | Sort-Object -Property @{ Expression = { $severityRank[$_.Severity] }; Descending = $true }, Pool)) {
                $output.Add([pscustomobject]@{
                    PSTypeName = 'ServerGuard.AppPoolIdentity'
                    ComputerName = $r.ComputerName; Server = $x.Server; Pool = $x.Pool; Severity = $x.Severity; IdentityType = $x.IdentityType; Account = $x.Account
                    Runtime = $x.Runtime; Pipeline = $x.Pipeline; Enable32Bit = $x.Enable32Bit; LoadUserProfile = $x.LoadUserProfile; Apps = @($x.Apps); Findings = @($x.Findings)
                })
            }
        }
    }
    foreach ($x in $output) { $x }

}