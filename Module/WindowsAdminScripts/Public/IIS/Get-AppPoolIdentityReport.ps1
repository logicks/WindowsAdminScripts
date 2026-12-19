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
# Errors for single servers follow the caller's -ErrorAction, while the script itself stops on any error.
$callerErrorAction = $ErrorActionPreference
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$accepted = Confirm-Disclaimer -Accepted:$AcceptDisclaimer
Register-OutputFormat -TypeName 'WindowsAdminScripts.AppPoolIdentity'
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

#@include iis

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
        $run = Invoke-RemoteWorker -ComputerName @($g.Group | Where-Object -FilterScript { $_ }) -Worker $Worker -Options @{ Path = @($targets[$g.Group[0]]) } -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
        foreach ($m in $run.Missing) { $failed.Add($m); Write-Error -Message "$m did not answer." -ErrorAction $callerErrorAction }
        foreach ($r in $run.Results) {
            foreach ($w in @($r.Warnings)) { if ($w) { Write-Warning -Message "$($r.ComputerName): $w" } }
            if ($r.Error) { $failed.Add($r.ComputerName); Write-Error -Message "$($r.ComputerName): $($r.Error)" -ErrorAction $callerErrorAction; continue }
            if (@($r.AdminGroups).Count -gt 0) { Write-Warning -Message "$($r.ComputerName): groups in the local Administrators group (their members were not checked): $($r.AdminGroups -join ', ')" }
            foreach ($x in @($r.Pools | Sort-Object -Property @{ Expression = { $severityRank[$_.Severity] }; Descending = $true }, Pool)) {
                $output.Add([pscustomobject]@{
                    PSTypeName = 'WindowsAdminScripts.AppPoolIdentity'
                    ComputerName = $r.ComputerName; Server = $x.Server; Pool = $x.Pool; Severity = $x.Severity; IdentityType = $x.IdentityType; Account = $x.Account
                    Runtime = $x.Runtime; Pipeline = $x.Pipeline; Enable32Bit = $x.Enable32Bit; LoadUserProfile = $x.LoadUserProfile; Apps = @($x.Apps); Findings = @($x.Findings)
                })
            }
        }
    }
    foreach ($x in $output) { $x }

}