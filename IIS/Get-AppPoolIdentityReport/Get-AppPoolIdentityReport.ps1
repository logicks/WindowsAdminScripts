# This file is generated from Module/WindowsAdminScripts/Public/IIS/Get-AppPoolIdentityReport.ps1 by Module/build.ps1.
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

.PARAMETER ComputerName
    Servers to check through PowerShell remoting. Without it the local server is checked.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER LogFolder
    Where the CSV log is written on the machine running the script.

.PARAMETER PassThru
    Also return one object per app pool.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Get-AppPoolIdentityReport.ps1
    Lists the app pools on this server and flags risky identities.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Get-AppPoolIdentityReport.ps1 -ComputerName $farm -PassThru | Where-Object Severity -eq 'High'
    Returns only the pools on either server that run as LocalSystem or as an administrator.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [string]$LogFolder = (Join-Path -Path (Get-Location).Path -ChildPath 'AppPoolIdentityLogs'),

    [switch]$PassThru,

    [switch]$AcceptDisclaimer
)

#region Shared helpers (from Module/WindowsAdminScripts/Private)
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
    Write-Host $disclaimer -ForegroundColor Yellow
    $response = Read-Host "Do you accept the disclaimer and wish to continue? (Y/N)"
    if ($response -notin @('Y', 'Yes')) {
        Write-Host "Script execution cancelled." -ForegroundColor Red
        return $false
    }
    $script:DisclaimerAccepted = $true
    return $true
}
#endregion

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)) {
    return
}

$remote = [bool]$ComputerName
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
                    else { $warnings.Add("IIS shared configuration is turned on, but $shared can't be read from this session. The site and app pool list came from the local applicationHost.config and may be incomplete.") }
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
        if ($File.StartsWith($frameworkRoot, [StringComparison]::OrdinalIgnoreCase)) { return @($poolAccounts.Values | Where-Object -FilterScript { $_ }) }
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
        return @($poolAccounts[$best.Pool] | Where-Object -FilterScript { $_ })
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
                $sharing = @($pools | Where-Object -FilterScript { $_.Pool -ne $pool.Pool -and (($pool.Sid -and $_.Sid -eq $pool.Sid) -or ($_.Account -and $_.Account -eq $pool.Account)) } | ForEach-Object -Process { $_.Pool })
                if ($sharing.Count -gt 0) { $f.Add(@('Medium', "Shares the account $($pool.Account) with $($sharing -join ', '), so their apps can read each other's files.")) }
            }
            if (-not $pool.LoadUserProfile) { $f.Add(@('Low', 'loadUserProfile is off, so the pool writes temporary files to the shared Windows temp folder.')) }
            if (@($pool.Apps).Count -eq 0) { $f.Add(@('Info', 'No apps use this pool.')) }
            $pool.Findings = @($f | ForEach-Object -Process { "$($_[0]): $($_[1])" })
            $top = @($f | ForEach-Object -Process { $_[0] } | Sort-Object -Property @{ Expression = { @{ Info = 1; Low = 2; Medium = 3; High = 4 }[$_] } } -Descending)
            $pool.Severity = if ($top.Count -gt 0) { $top[0] } else { '' }
        }
        foreach ($name in $appsByPool.Keys) {
            if (-not ($pools | Where-Object -FilterScript { $_.Pool -eq $name })) { $warnings.Add("These apps use the app pool '$name', which is not defined: $($appsByPool[$name] -join ', ').") }
        }
        $out.Pools = $pools.ToArray()
    }
    catch { $out.Error = $_.Exception.Message }
    $out.Warnings = @($warnings | Select-Object -Unique)
    return $out
}
#endregion

#region Main --------------------------------------------------------------------------------------------------
function Invoke-OnTargets([hashtable]$Options) {
    if (-not $remote) { return , @(& $Worker -Options $Options) }
    $icm = @{
        ComputerName  = $ComputerName
        ScriptBlock   = $Worker
        ArgumentList  = @(, $Options)
        ErrorAction   = 'SilentlyContinue'
        ErrorVariable = 'icmErrors'
    }
    if ($Credential) { $icm.Credential = $Credential }
    if ($UseSSL) { $icm.UseSSL = $true }
    if ($ConfigurationName) { $icm.ConfigurationName = $ConfigurationName }
    $results = @(Invoke-Command @icm)
    foreach ($e in $icmErrors) { Write-Warning -Message "Remoting error: $($e.Exception.Message)" }
    return , $results
}

function Get-MissingTargets([object[]]$Results) {
    if (-not $remote) { return @() }
    $answered = @($Results | ForEach-Object -Process { $_.PSComputerName })
    @($ComputerName | Where-Object -FilterScript { $answered -notcontains $_ })
}

$targetsText = if ($remote) { $ComputerName -join ', ' } else { "$env:COMPUTERNAME (local)" }
Write-Host -Object "Checking $targetsText ..." -ForegroundColor Cyan
$results = Invoke-OnTargets -Options @{}

$rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
foreach ($r in $results) {
    Write-Host -Object ''
    Write-Host -Object "=== $($r.Server) ===" -ForegroundColor Cyan
    if ($r.Error) { Write-Host -Object "Error: $($r.Error)" -ForegroundColor Red; continue }
    $r.Pools | Sort-Object -Property @{ Expression = { $severityRank[$_.Severity] }; Descending = $true }, Pool |
        Format-Table -AutoSize -Wrap -Property Severity, Pool, IdentityType, Account, Runtime, @{ Name = '32-bit'; Expression = { $_.Enable32Bit } }, @{ Name = 'Apps'; Expression = { $_.Apps -join ', ' } } |
        Out-String -Width 240 | Write-Host
    foreach ($p in @($r.Pools | Where-Object -FilterScript { $_.Findings.Count -gt 0 } | Sort-Object -Property Pool)) {
        foreach ($x in $p.Findings) {
            $color = if ($x -like 'High:*') { 'Red' } elseif ($x -like 'Medium:*') { 'Yellow' } else { 'Gray' }
            Write-Host -Object "  $($p.Pool) $x" -ForegroundColor $color
        }
    }
    if (@($r.AdminGroups).Count -gt 0) { Write-Host -Object "  Groups in the local Administrators group (their members were not checked): $($r.AdminGroups -join ', ')" -ForegroundColor DarkYellow }
    foreach ($w in $r.Warnings) { Write-Host -Object "  $w" -ForegroundColor DarkYellow }
    foreach ($p in $r.Pools) { $rows.Add($p) }
}
$missing = @(Get-MissingTargets -Results $results)
foreach ($m in $missing) { Write-Warning -Message "$m did not answer." }

if (-not (Test-Path -LiteralPath $LogFolder)) { New-Item -ItemType Directory -Path $LogFolder -Force | Out-Null }
$logFile = Join-Path -Path $LogFolder -ChildPath "AppPoolIdentity-$(Get-Date -Format 'yyyyMMdd-HHmmss').csv"
$rows | Select-Object -Property Server, Pool, Severity, IdentityType, Account, Runtime, Pipeline, Enable32Bit, LoadUserProfile,
    @{ Name = 'Apps'; Expression = { $_.Apps -join '; ' } }, @{ Name = 'Findings'; Expression = { $_.Findings -join ' | ' } } |
    Export-Csv -LiteralPath $logFile -NoTypeInformation
Write-Host -Object ''
Write-Host -Object "$($rows.Count) app pools, $(@($rows | Where-Object -FilterScript { $_.Severity -eq 'High' }).Count) with High findings. Log: $logFile" -ForegroundColor Cyan
if ($PassThru) { $rows | Select-Object -Property Server, Pool, Severity, IdentityType, Account, Runtime, Pipeline, Enable32Bit, LoadUserProfile, Apps, Findings }

$failedServers = @($missing) + @($results | Where-Object -FilterScript { $_.Error } | ForEach-Object -Process { $_.Server })
if ($failedServers.Count -gt 0) { throw "The check did not finish on: $($failedServers -join ', ')." }
#endregion
