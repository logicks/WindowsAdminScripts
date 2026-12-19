# This file is generated from Module/WindowsAdminScripts/Public/IIS/Get-IisApplication.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Lists the IIS sites and applications on one or more servers, with their folders, app pools and web.config files.

.DESCRIPTION
    Returns one object for each application in IIS: the root of each site and every application under it. Each
    object has the server, site, application path, physical folder, app pool, the account the pool runs as, and
    the web.config file of the application when it has one. Nothing is changed.

    The objects can be piped to the other IIS commands, which then work only on those applications, for example
    Find-PlaintextConfigSecret, Test-AspNetHardening, Get-MachineKey, Protect-ConfigSection and
    Get-IisBindingCertificate.

    It reads IIS applicationHost.config directly, or the shared configuration when that is turned on, so the
    WebAdministration module is not needed.

.PARAMETER ComputerName
    Servers to read through PowerShell remoting. Without it the local server is read. Accepts pipeline input,
    including objects with a ComputerName property.

.PARAMETER Site
    Only return applications of these sites. Wildcards are allowed.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Get-IisApplication.ps1
    Lists the applications on this server.

.EXAMPLE
    'WEB01.contoso.com', 'WEB02.contoso.com' | .\Get-IisApplication.ps1 -Site 'Shop*'
    Lists the applications of the Shop sites on two servers.

.EXAMPLE
    Get-IisApplication -ComputerName $farm | Where-Object { $_.AppPoolAccount -notlike 'IIS APPPOOL\*' } | Test-AspNetHardening
    Checks the configuration of every application whose pool does not run as its own pool identity.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('Server', 'PSComputerName', 'CN')]
    [string[]]$ComputerName,

    [SupportsWildcards()]
    [string[]]$Site,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [switch]$AcceptDisclaimer
)

begin {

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

function Invoke-RemoteWorker {
    # Runs a worker script block on each computer: locally for this computer, through Invoke-Command for the rest.
    # Every result gets a ComputerName property with the name the caller used, so it can be piped to the next
    # command. Returns the results and the computers that did not answer.
    param(
        [string[]]$ComputerName,

        [Parameter(Mandatory = $true)]
        [scriptblock]$Worker,

        [hashtable]$Options = @{},

        [System.Management.Automation.PSCredential]$Credential,

        [switch]$UseSSL,

        [string]$ConfigurationName
    )
    $localNames = @('.', 'localhost', $env:COMPUTERNAME, "$env:COMPUTERNAME.$env:USERDNSDOMAIN")
    $targets = @($ComputerName | Where-Object -FilterScript { $_ } | Select-Object -Unique)
    $results = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $missing = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $remoteTargets = @($targets | Where-Object -FilterScript { $localNames -notcontains $_ })
    if ($targets.Count -eq 0 -or $remoteTargets.Count -lt $targets.Count) {
        $name = @($targets | Where-Object -FilterScript { $localNames -contains $_ } | Select-Object -First 1)
        $name = if ($name.Count -gt 0 -and $name[0] -ne '.') { $name[0] } else { $env:COMPUTERNAME }
        foreach ($r in @(& $Worker -Options $Options)) {
            $r | Add-Member -NotePropertyName ComputerName -NotePropertyValue $name -Force
            $results.Add($r)
        }
    }
    if ($remoteTargets.Count -gt 0) {
        $icm = @{ ComputerName = $remoteTargets; ScriptBlock = $Worker; ArgumentList = @(, $Options); ErrorAction = 'SilentlyContinue'; ErrorVariable = 'icmErrors' }
        if ($Credential) { $icm.Credential = $Credential }
        if ($UseSSL) { $icm.UseSSL = $true }
        if ($ConfigurationName) { $icm.ConfigurationName = $ConfigurationName }
        $remoteResults = @(Invoke-Command @icm)
        foreach ($e in $icmErrors) { Write-Warning -Message "Remoting error: $($e.Exception.Message)" }
        foreach ($r in $remoteResults) {
            $r | Add-Member -NotePropertyName ComputerName -NotePropertyValue $r.PSComputerName -Force
            $results.Add($r)
        }
        $answered = @($remoteResults | ForEach-Object -Process { $_.PSComputerName })
        foreach ($t in $remoteTargets) { if ($answered -notcontains $t) { $missing.Add($t) } }
    }
    return [pscustomobject]@{ Results = $results.ToArray(); Missing = $missing.ToArray() }
}

function Register-OutputFormat {
    # Makes sure PowerShell knows the table view for an output type. The module loads its views from the Formats
    # folder when it is imported, so this does nothing there. A standalone script carries the views it needs in
    # $OutputFormats (added by Module/build.ps1) and loads them for the current session.
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$TypeName
    )
    $formats = Get-Variable -Name OutputFormats -ValueOnly -ErrorAction SilentlyContinue
    foreach ($t in $TypeName) {
        if (Get-FormatData -TypeName $t -ErrorAction SilentlyContinue) { continue }
        if (-not $formats -or -not $formats.Contains($t)) { continue }
        # PowerShell reads every loaded view file again whenever another one is added, so the file has to stay.
        # Its name has a hash of the content, so the same view is written once and a changed view gets a new file.
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $hash = -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($formats[$t]))[0..7] | ForEach-Object -Process { $_.ToString('x2') }) }
        finally { $sha.Dispose() }
        $folder = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath 'WindowsAdminScripts'
        if (-not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder -Force -WhatIf:$false -Confirm:$false | Out-Null }
        $file = Join-Path -Path $folder -ChildPath "$t.$hash.Format.ps1xml"
        if (-not (Test-Path -LiteralPath $file)) { [IO.File]::WriteAllText($file, $formats[$t]) }
        Update-FormatData -PrependPath $file
    }
}

$OutputFormats = @{
    'WindowsAdminScripts.IisApplication' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>WindowsAdminScripts.IisApplication</Name>
            <ViewSelectedBy><TypeName>WindowsAdminScripts.IisApplication</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Site</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Application</Label></TableColumnHeader>
                    <TableColumnHeader><Label>AppPool</Label></TableColumnHeader>
                    <TableColumnHeader><Label>AppPoolAccount</Label></TableColumnHeader>
                    <TableColumnHeader><Label>PhysicalPath</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Site</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Application</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>AppPool</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>AppPoolAccount</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>PhysicalPath</PropertyName></TableColumnItem>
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
    Register-OutputFormat -TypeName 'WindowsAdminScripts.IisApplication'
    $computers = New-Object -TypeName 'System.Collections.Generic.List[string]'

    #region Worker: runs on each target server (locally or through Invoke-Command) ---------------------------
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
        $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; Applications = @(); Warnings = @(); Error = '' }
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

        try {
            if (-not $iis) { throw 'IIS is not installed on this server, or applicationHost.config could not be read.' }
            $list = New-Object -TypeName 'System.Collections.Generic.List[object]'
            $globalPool = 'DefaultAppPool'
            $gd = $iis.SelectSingleNode('/configuration/system.applicationHost/sites/applicationDefaults')
            if ($gd -and $gd.GetAttribute('applicationPool')) { $globalPool = $gd.GetAttribute('applicationPool') }
            foreach ($s in @($iis.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
                $sitePool = $globalPool
                $sd = $s.SelectSingleNode('applicationDefaults')
                if ($sd -and $sd.GetAttribute('applicationPool')) { $sitePool = $sd.GetAttribute('applicationPool') }
                $bindings = @($s.SelectNodes('bindings/binding') | ForEach-Object -Process { "$($_.GetAttribute('protocol')) $($_.GetAttribute('bindingInformation'))" })
                foreach ($app in @($s.SelectNodes('application'))) {
                    $pool = if ($app.GetAttribute('applicationPool')) { $app.GetAttribute('applicationPool') } else { $sitePool }
                    $root = $app.SelectSingleNode("virtualDirectory[@path='/']")
                    $physical = if ($root) { [Environment]::ExpandEnvironmentVariables($root.GetAttribute('physicalPath')).TrimEnd('\') } else { '' }
                    $webConfig = if ($physical) { Join-Path -Path $physical -ChildPath 'web.config' } else { '' }
                    if ($webConfig -and -not (Test-Path -LiteralPath $webConfig -PathType Leaf)) { $webConfig = '' }
                    $list.Add([pscustomobject]@{
                        Site = $s.GetAttribute('name'); SiteId = [int]$s.GetAttribute('id'); Application = $app.GetAttribute('path')
                        PhysicalPath = $physical; WebConfig = $webConfig; AppPool = $pool
                        AppPoolAccount = $(if ($poolAccounts.ContainsKey($pool)) { $poolAccounts[$pool] } else { '' })
                        Bindings = $bindings
                    })
                }
            }
            $out.Applications = $list.ToArray()
        }
        catch { $out.Error = $_.Exception.Message }
        $out.Warnings = @($warnings | Select-Object -Unique)
        return $out
    }
    #endregion
}

process {
    foreach ($c in @($ComputerName)) { if ($c) { $computers.Add($c) } }
}

end {
    if (-not $accepted) { return }
    $run = Invoke-RemoteWorker -ComputerName $computers -Worker $Worker -Options @{} -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
    foreach ($m in $run.Missing) { Write-Error -Message "$m did not answer." -ErrorAction $callerErrorAction }
    foreach ($r in $run.Results) {
        if ($r.Error) { Write-Error -Message "$($r.ComputerName): $($r.Error)" -ErrorAction $callerErrorAction; continue }
        foreach ($w in $r.Warnings) { Write-Warning -Message "$($r.ComputerName): $w" }
        foreach ($a in @($r.Applications)) {
            if ($Site -and -not @($Site | Where-Object -FilterScript { $a.Site -like $_ }).Count) { continue }
            [pscustomobject]@{
                PSTypeName = 'WindowsAdminScripts.IisApplication'
                ComputerName = $r.ComputerName; Site = $a.Site; SiteId = $a.SiteId; Application = $a.Application
                PhysicalPath = $a.PhysicalPath; WebConfig = $a.WebConfig; AppPool = $a.AppPool; AppPoolAccount = $a.AppPoolAccount
                Bindings = @($a.Bindings)
            }
        }
    }
}
