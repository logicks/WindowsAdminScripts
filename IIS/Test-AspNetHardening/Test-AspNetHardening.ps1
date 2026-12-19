# This file is generated from Module/ServerGuard/Public/IIS/Test-AspNetHardening.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Checks ASP.NET and IIS configuration on one or more servers for settings that weaken security.

.DESCRIPTION
    Reads the configuration that ASP.NET and IIS use and reports settings that make an app easier to attack or
    leak more than it should. Nothing is changed.

    It reads the .NET Framework machine.config and root web.config files, IIS applicationHost.config, and every
    web.config under the IIS sites (or under -Path). Each finding names the file and section where the setting is.

    What it checks:
      High
        * ViewState MAC turned off (pages enableViewStateMac="false")
        * aspnet:AllowInsecureDeserialization turned on
        * trace enabled and readable from other machines (trace localOnly="false")
      Medium
        * debug compilation (compilation debug="true")
        * tracing turned on
        * custom errors off (customErrors mode="Off"), or IIS detailed errors (httpErrors errorMode="Detailed")
        * weak machineKey algorithms (validation SHA1, MD5 or 3DES, decryption DES or 3DES) or a legacy
          compatibilityMode
        * request validation turned off (pages validateRequest="false")
        * session IDs or forms tickets in the URL (cookieless)
        * forms authentication without requireSSL, or with protection other than All
        * directory browsing turned on
        * legacy encryption switches (aspnet:UseLegacyEncryption, aspnet:UseLegacyMachineKeyEncryption)
      Low
        * cookies without HttpOnly or Secure (httpCookies)
        * the X-AspNet-Version header (httpRuntime enableVersionHeader), the X-Powered-By header and the IIS
          Server header (requestFiltering removeServerHeader)
        * ViewState encryption turned off (viewStateEncryptionMode="Never")
        * request validation in 2.0 mode
        * Basic authentication turned on

    Some settings are unsafe by default when nobody sets them, for example HttpOnly cookies and the version
    headers. Those are reported once per server with "(not set)" when no file sets the safer value.

    When machine.config has <deployment retail="true">, ASP.NET ignores debug, trace and customErrors settings in
    the apps. Findings for those are then reported as Info.

    Sections encrypted with protected configuration can't be read here and are listed as skipped.

    It returns one object per finding, with a Fix property that says what to change. Pipe it to Export-Csv to
    keep a report. It writes no files of its own.

.PARAMETER ComputerName
    Servers to check through PowerShell remoting. Without it the local server is checked. Accepts pipeline
    input, including objects with a ComputerName property such as the output of Get-IisApplication.

.PARAMETER Path
    Optional. Files or folders to check instead of automatic discovery. The server-wide files are still read for
    the default checks.
    Accepts the PhysicalPath property of piped objects, so only the apps piped in are checked.

.PARAMETER MinimumSeverity
    Only report findings of this severity or higher: Low (default), Medium or High.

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
    .\Test-AspNetHardening.ps1
    Checks this server.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Test-AspNetHardening.ps1 -ComputerName $farm -MinimumSeverity Medium | Export-Csv .\hardening.csv -NoTypeInformation
    Checks both servers and saves the Medium and High findings to a CSV file.

.EXAMPLE
    .\Test-AspNetHardening.ps1 -Path 'D:\Sites\Billing' -FailOnSeverity High -AcceptDisclaimer
    Checks one app and ends with an error if there is a High finding, for example in a release pipeline.

.EXAMPLE
    Get-IisApplication -ComputerName $farm -Site Billing | Test-AspNetHardening
    Checks only the Billing site on every farm member.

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
    [Alias('PhysicalPath')]
    [string[]]$Path,

    [ValidateSet('Low', 'Medium', 'High')]
    [string]$MinimumSeverity = 'Low',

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
    'ServerGuard.AspNetHardeningFinding' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.AspNetHardeningFinding</Name>
            <ViewSelectedBy><TypeName>ServerGuard.AspNetHardeningFinding</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Severity</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Finding</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Value</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Where</Label></TableColumnHeader>
                    <TableColumnHeader><Label>File</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Severity</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Finding</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Value</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Where</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>File</PropertyName></TableColumnItem>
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
Register-OutputFormat -TypeName 'ServerGuard.AspNetHardeningFinding'
# Computer name -> the paths piped in for it. An empty list means automatic discovery.
$targets = [ordered]@{}
$severityRank = @{ Info = 0; Low = 1; Medium = 2; High = 3 }

#region Worker: runs on each target server (locally or through Invoke-Command) -------------------------------
$Worker = {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    $Path = [string[]]@($Options['Path'] | Where-Object { $_ })

    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $missingPaths = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; Findings = @(); FilesChecked = 0; Warnings = @(); Error = '' }
    if (-not $isAdmin) {
        $out.Error = "Session for '$($identity.Name)' is not running with administrator rights on this server."
        return $out
    }

    function Get-FrameworkConfigFiles([string[]]$Names) {
        foreach ($fw in @('Framework64', 'Framework')) {
            foreach ($ver in @('v4.0.30319', 'v2.0.50727')) {
                foreach ($name in $Names) {
                    $f = Join-Path -Path $env:windir -ChildPath "Microsoft.NET\$fw\$ver\Config\$name"
                    if (Test-Path -LiteralPath $f -PathType Leaf) { $f }
                }
            }
        }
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

    function Read-Folder([string]$Path, [string[]]$Exclude = @()) {
        # Lists one folder: its files, and the subfolders to walk next. Subfolders named in $Exclude and reparse
        # points (junctions, symbolic links) are left out. [IO.DirectoryInfo] is many times faster than
        # Get-ChildItem on big trees. Returns $null when the folder can't be read.
        # .NET resolves a relative path from the process folder, not the PowerShell location, so resolve it here.
        if (-not [IO.Path]::IsPathRooted($Path)) { $Path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path) }
        try { $entries = (New-Object -TypeName System.IO.DirectoryInfo -ArgumentList $Path).GetFileSystemInfos() }
        catch { Write-Verbose -Message "Skipped $Path ($($_.Exception.Message))"; return $null }
        $files = New-Object -TypeName 'System.Collections.Generic.List[System.IO.FileInfo]'
        $folders = New-Object -TypeName 'System.Collections.Generic.List[string]'
        foreach ($e in $entries) {
            if ($e -is [System.IO.FileInfo]) { $files.Add($e); continue }
            if ($Exclude -contains $e.Name) { continue }
            if ($e.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
            $folders.Add($e.FullName)
        }
        return [pscustomobject]@{ Path = $Path; Files = $files.ToArray(); Folders = $folders.ToArray() }
    }

    function Get-FolderTree([string[]]$Root, [string[]]$Exclude = @()) {
        # Every folder under the roots, one Read-Folder result at a time, for scans that look at a folder's files
        # together. A folder is read once, also when the roots overlap.
        $stack = New-Object -TypeName 'System.Collections.Generic.Stack[string]'
        # Folder names ignore case on Windows only.
        $comparer = if ([IO.Path]::DirectorySeparatorChar -eq '\') { [StringComparer]::OrdinalIgnoreCase } else { [StringComparer]::Ordinal }
        $seen = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, $comparer)
        foreach ($r in $Root) { $stack.Push($r) }
        while ($stack.Count -gt 0) {
            $path = $stack.Pop()
            if (-not $seen.Add($path.TrimEnd('\', '/'))) { continue }
            $folder = Read-Folder -Path $path -Exclude $Exclude
            if (-not $folder) { continue }
            foreach ($d in $folder.Folders) { $stack.Push($d) }
            $folder
        }
    }

    function Get-FolderFile([string[]]$Root, [string[]]$Exclude = @()) {
        # Every file under the roots.
        Get-FolderTree -Root $Root -Exclude $Exclude | ForEach-Object { $_.Files }
    }

    function Get-TopLevelFolders([string[]]$Folders) {
        # Drops folders that sit inside another folder in the list, so each tree is searched once. Applications usually
        # live under their site's folder, and a search of the site already covers them.
        $kept = New-Object -TypeName 'System.Collections.Generic.List[string]'
        foreach ($f in ($Folders | ForEach-Object { $_.TrimEnd('\') } | Sort-Object -Property Length, { $_ } -Unique)) {
            $covered = $false
            foreach ($k in $kept) {
                if ($f.Equals($k, [StringComparison]::OrdinalIgnoreCase) -or $f.StartsWith($k + '\', [StringComparison]::OrdinalIgnoreCase)) { $covered = $true; break }
            }
            if (-not $covered) { $kept.Add($f) }
        }
        return $kept.ToArray()
    }

    function Get-ConfigFiles {
        $files = New-Object -TypeName 'System.Collections.Generic.List[string]'
        $folders = New-Object -TypeName 'System.Collections.Generic.List[string]'
        if ($Path) {
            foreach ($p in $Path) {
                if (Test-Path -LiteralPath $p -PathType Leaf) { $files.Add((Resolve-Path -LiteralPath $p).ProviderPath) }
                elseif (Test-Path -LiteralPath $p -PathType Container) { $folders.Add((Resolve-Path -LiteralPath $p).ProviderPath) }
                else { $missingPaths.Add($p) }
            }
        }
        else {
            foreach ($f in @(Get-FrameworkConfigFiles -Names @('machine.config', 'web.config'))) { $files.Add($f) }
            $roots = @($apps | ForEach-Object { $_.Path } | Sort-Object -Unique)
            if (-not $iis) {
                $roots = @("$env:SystemDrive\inetpub")
                $warnings.Add("The IIS site list could not be read. Only $($roots -join ', ') was searched. Use -Path if sites live elsewhere.")
            }
            foreach ($p in $roots) {
                if (Test-Path -LiteralPath $p -PathType Container) { $folders.Add($p) }
                else { $warnings.Add("The IIS folder $p can't be reached from this session, so it was not searched. Content on a file share is not reachable through PowerShell remoting.") }
            }
        }
        foreach ($folder in (Get-TopLevelFolders -Folders $folders.ToArray())) {
            $searchErrors = @()
            Get-ChildItem -LiteralPath $folder -Filter 'web.config' -Recurse -File -Force -ErrorAction SilentlyContinue -ErrorVariable searchErrors |
                ForEach-Object { $files.Add($_.FullName) }
            $shown = 0
            foreach ($e in $searchErrors) {
                $shown++
                if ($shown -gt 10) { $warnings.Add("$($searchErrors.Count - 10) more folders under $folder could not be searched."); break }
                $warnings.Add("Part of $folder could not be searched: $($e.Exception.Message)")
            }
        }
        $seen = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, [StringComparer]::OrdinalIgnoreCase)
        foreach ($f in $files) { if ($seen.Add($f)) { $f } }
    }

    function Get-SectionName([System.Xml.XmlElement]$Node) {
        $parts = New-Object -TypeName 'System.Collections.Generic.List[string]'
        $location = ''
        $n = $Node
        while ($n -and $n -is [System.Xml.XmlElement] -and $n.LocalName -ne 'configuration') {
            if ($n.LocalName -eq 'location') { if (-not $location -and $n.GetAttribute('path')) { $location = " (location '$($n.GetAttribute('path'))')" } }
            else { $parts.Insert(0, $n.LocalName) }
            $n = $n.ParentNode
        }
        return ($parts -join '/') + $location
    }

    function Get-FileEncoding([string]$File, [System.Xml.XmlDocument]$Doc) {
        # The byte order mark decides. Without one, the encoding named in the XML declaration is used, so a file
        # declared as (for example) windows-1252 is written back in that encoding and not as UTF-8.
        $b = New-Object -TypeName 'byte[]' -ArgumentList 3
        $fs = [IO.File]::OpenRead($File)
        try { $n = $fs.Read($b, 0, 3) } finally { $fs.Dispose() }
        if ($n -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { return New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $true }
        if ($n -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE) { return New-Object -TypeName System.Text.UnicodeEncoding -ArgumentList @($false, $true) }
        if ($n -ge 2 -and $b[0] -eq 0xFE -and $b[1] -eq 0xFF) { return New-Object -TypeName System.Text.UnicodeEncoding -ArgumentList @($true, $true) }
        $declared = ''
        if ($Doc -and ($Doc.FirstChild -is [System.Xml.XmlDeclaration])) { $declared = [string]$Doc.FirstChild.Encoding }
        if ($declared -and $declared -notmatch '^(?i)utf-?8$') {
            try {
                # PowerShell 7 needs the code pages provider for encodings such as windows-1252.
                if ('System.Text.CodePagesEncodingProvider' -as [type]) { [Text.Encoding]::RegisterProvider([Text.CodePagesEncodingProvider]::Instance) }
                return [Text.Encoding]::GetEncoding($declared)
            }
            catch { throw "the file declares the encoding '$declared', which is not available in this PowerShell version" }
        }
        return New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
    }

    function Save-XmlPreservingFormat([System.Xml.XmlDocument]$Doc, [string]$File, [Text.Encoding]$Encoding) {
        # Writes to a temporary file in the same folder, reads it back to check it, then swaps it in. If anything
        # fails, or the run is interrupted, the original file is still complete. The swap keeps the permissions of
        # the original file. Without -Encoding the file's own encoding is kept.
        $settings = New-Object -TypeName System.Xml.XmlWriterSettings
        $settings.Encoding = if ($Encoding) { $Encoding } else { Get-FileEncoding -File $File -Doc $Doc }
        $settings.Indent = $false
        # Keep the file's own line endings (the writer would otherwise turn LF into CRLF on Windows).
        $settings.NewLineChars = if ($Doc.OuterXml.Contains("`r`n")) { "`r`n" } else { "`n" }
        # The writer would replace the XML declaration with its own, so it writes none and the file's own
        # declaration is written as it is.
        $settings.OmitXmlDeclaration = $true
        $temp = "$File.serverguard.tmp"
        try {
            $writer = [System.Xml.XmlWriter]::Create($temp, $settings)
            try {
                foreach ($child in $Doc.ChildNodes) {
                    if ($child -is [System.Xml.XmlDeclaration]) { $writer.WriteRaw($child.OuterXml) } else { $child.WriteTo($writer) }
                }
            }
            finally { $writer.Dispose() }
            $check = New-Object -TypeName System.Xml.XmlDocument
            $check.PreserveWhitespace = $true
            $check.Load($temp)
            if ($check.OuterXml.Replace("`r`n", "`n") -cne $Doc.OuterXml.Replace("`r`n", "`n")) { throw 'the new file did not read back the same as it was written, so the original was kept' }
            [IO.File]::Replace($temp, $File, [NullString]::Value)
        }
        finally {
            if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force -WhatIf:$false -Confirm:$false -ErrorAction SilentlyContinue }
        }
    }

    # Each rule: the element (path under configuration), the attribute, a test for a bad value, severity, title and fix.
    # Retail marks the settings that <deployment retail="true"> overrides.
    $rules = @(
        @{ Element = 'system.web/pages'; Attribute = 'enableViewStateMac'; Bad = { param($v) $v -ieq 'false' }; Severity = 'High'; Title = 'ViewState MAC is turned off'; Fix = 'Remove enableViewStateMac="false". Without the MAC, a forged ViewState can run code on the server.' }
        @{ Element = 'system.web/trace'; Attribute = 'localOnly'; Bad = { param($v) $v -ieq 'false' }; Severity = 'High'; Retail = $true; Title = 'Trace output is readable from other machines'; Fix = 'Set trace enabled="false", or at least localOnly="true".'; Also = { param($n) $n.GetAttribute('enabled') -ieq 'true' } }
        @{ Element = 'system.web/compilation'; Attribute = 'debug'; Bad = { param($v) $v -ieq 'true' }; Severity = 'Medium'; Retail = $true; Title = 'Debug compilation is on'; Fix = 'Set compilation debug="false" in production.' }
        @{ Element = 'system.web/trace'; Attribute = 'enabled'; Bad = { param($v) $v -ieq 'true' }; Severity = 'Medium'; Retail = $true; Title = 'Tracing is on'; Fix = 'Set trace enabled="false" in production.' }
        @{ Element = 'system.web/customErrors'; Attribute = 'mode'; Bad = { param($v) $v -ieq 'Off' }; Severity = 'Medium'; Retail = $true; Title = 'Custom errors are off, so remote users see error details'; Fix = 'Set customErrors mode="RemoteOnly" or "On".' }
        @{ Element = 'system.webServer/httpErrors'; Attribute = 'errorMode'; Bad = { param($v) $v -ieq 'Detailed' }; Severity = 'Medium'; Title = 'IIS shows detailed errors to remote users'; Fix = 'Set httpErrors errorMode="DetailedLocalOnly" or "Custom".' }
        @{ Element = 'system.web/machineKey'; Attribute = 'validation'; Bad = { param($v) $v -match '^(?i)(SHA1|MD5|3DES|AES)$' }; Severity = 'Medium'; Title = 'Weak machineKey validation algorithm'; Fix = 'Use validation="HMACSHA256" or stronger, then rotate the keys.' }
        @{ Element = 'system.web/machineKey'; Attribute = 'decryption'; Bad = { param($v) $v -match '^(?i)(DES|3DES)$' }; Severity = 'Medium'; Title = 'Weak machineKey decryption algorithm'; Fix = 'Use decryption="AES".' }
        @{ Element = 'system.web/machineKey'; Attribute = 'compatibilityMode'; Bad = { param($v) $v -match '^(?i)Framework20' }; Severity = 'Medium'; Title = 'machineKey uses legacy .NET 2.0 cryptography'; Fix = 'Set compatibilityMode="Framework45" once every app that shares the key runs .NET 4.5 or later.' }
        @{ Element = 'system.web/pages'; Attribute = 'validateRequest'; Bad = { param($v) $v -ieq 'false' }; Severity = 'Medium'; Title = 'Request validation is off'; Fix = 'Remove validateRequest="false" unless the app encodes all output itself.' }
        @{ Element = 'system.web/sessionState'; Attribute = 'cookieless'; Bad = { param($v) $v -match '^(?i)(true|UseUri|AutoDetect|UseDeviceProfile)$' }; Severity = 'Medium'; Title = 'Session IDs can be put in the URL'; Fix = 'Set sessionState cookieless="UseCookies".' }
        @{ Element = 'system.web/authentication/forms'; Attribute = 'cookieless'; Bad = { param($v) $v -match '^(?i)(UseUri|AutoDetect|UseDeviceProfile)$' }; Severity = 'Medium'; Title = 'Forms authentication tickets can be put in the URL'; Fix = 'Set forms cookieless="UseCookies".' }
        @{ Element = 'system.web/authentication/forms'; Attribute = 'requireSSL'; Bad = { param($v) $v -ine 'true' }; Severity = 'Medium'; Title = 'Forms authentication cookie can be sent over HTTP'; Fix = 'Set forms requireSSL="true".'; Missing = $true }
        @{ Element = 'system.web/authentication/forms'; Attribute = 'protection'; Bad = { param($v) $v -and $v -ine 'All' }; Severity = 'Medium'; Title = 'Forms authentication ticket is not both encrypted and validated'; Fix = 'Set forms protection="All".' }
        @{ Element = 'system.webServer/directoryBrowse'; Attribute = 'enabled'; Bad = { param($v) $v -ieq 'true' }; Severity = 'Medium'; Title = 'Directory browsing is on'; Fix = 'Set directoryBrowse enabled="false".' }
        @{ Element = 'system.web/httpCookies'; Attribute = 'httpOnlyCookies'; Bad = { param($v) $v -ine 'true' }; Severity = 'Low'; Title = 'Cookies are readable from script'; Fix = 'Set httpCookies httpOnlyCookies="true".'; Default = 'false' }
        @{ Element = 'system.web/httpCookies'; Attribute = 'requireSSL'; Bad = { param($v) $v -ine 'true' }; Severity = 'Low'; Title = 'Cookies can be sent over HTTP'; Fix = 'Set httpCookies requireSSL="true" for sites that only use HTTPS.'; Default = 'false' }
        @{ Element = 'system.web/httpRuntime'; Attribute = 'enableVersionHeader'; Bad = { param($v) $v -ine 'false' }; Severity = 'Low'; Title = 'The X-AspNet-Version header is sent'; Fix = 'Set httpRuntime enableVersionHeader="false".'; Default = 'true' }
        @{ Element = 'system.webServer/security/requestFiltering'; Attribute = 'removeServerHeader'; Bad = { param($v) $v -ine 'true' }; Severity = 'Low'; Title = 'The IIS Server header is sent'; Fix = 'Set requestFiltering removeServerHeader="true" (IIS 10 and later).'; Default = 'false' }
        @{ Element = 'system.web/pages'; Attribute = 'viewStateEncryptionMode'; Bad = { param($v) $v -ieq 'Never' }; Severity = 'Low'; Title = 'ViewState is never encrypted'; Fix = 'Remove viewStateEncryptionMode="Never", or use "Always" if ViewState holds anything sensitive.' }
        @{ Element = 'system.web/httpRuntime'; Attribute = 'requestValidationMode'; Bad = { param($v) $v -eq '2.0' }; Severity = 'Low'; Title = 'Request validation runs in .NET 2.0 mode'; Fix = 'Remove requestValidationMode="2.0" unless the app needs it.' }
        @{ Element = 'system.webServer/security/authentication/basicAuthentication'; Attribute = 'enabled'; Bad = { param($v) $v -ieq 'true' }; Severity = 'Low'; Title = 'Basic authentication is on'; Fix = 'Make sure the site only accepts HTTPS, or use Windows authentication.' }
    )
    $settingRules = @(
        @{ Key = 'aspnet:AllowInsecureDeserialization'; Bad = { param($v) $v -ieq 'true' }; Severity = 'High'; Title = 'Insecure ViewState deserialization is allowed'; Fix = 'Remove aspnet:AllowInsecureDeserialization.' }
        @{ Key = 'aspnet:UseLegacyEncryption'; Bad = { param($v) $v -ieq 'true' }; Severity = 'Medium'; Title = 'Legacy encryption is turned on'; Fix = 'Remove aspnet:UseLegacyEncryption.' }
        @{ Key = 'aspnet:UseLegacyMachineKeyEncryption'; Bad = { param($v) $v -ieq 'true' }; Severity = 'Medium'; Title = 'Legacy machine key encryption is turned on'; Fix = 'Remove aspnet:UseLegacyMachineKeyEncryption.' }
    )

    $findings = New-Object -TypeName 'System.Collections.Generic.List[object]'
    function Add-Finding([string]$Severity, [string]$Title, [string]$File, [string]$Where, [string]$Value, [string]$Fix) {
        $findings.Add([pscustomobject]@{ Server = $env:COMPUTERNAME; Severity = $Severity; Finding = $Title; File = $File; Where = $Where; Value = $Value; Fix = $Fix })
    }
    function Get-XPath([string]$Element) {
        '//' + ((($Element -split '/') | ForEach-Object { "*[local-name()='$_']" }) -join '/')
    }

    try {
        $files = New-Object -TypeName 'System.Collections.Generic.List[string]'
        $serverFiles = @(Get-FrameworkConfigFiles -Names @('machine.config', 'web.config'))
        $appHost = Join-Path -Path $env:windir -ChildPath 'System32\inetsrv\config\applicationHost.config'
        if (Test-Path -LiteralPath $appHost -PathType Leaf) { $serverFiles += $appHost }
        foreach ($f in $serverFiles) { $files.Add($f) }
        foreach ($f in @(Get-ConfigFiles)) { if (-not $files.Contains($f)) { $files.Add($f) } }
        if ($missingPaths.Count -gt 0) { throw "These -Path entries were not found on this server: $($missingPaths -join ', ')." }

        # deployment retail="true" in machine.config overrides debug, trace and customErrors for every app.
        $retail = $false
        foreach ($m in @(Get-FrameworkConfigFiles -Names @('machine.config') | Where-Object { $_ -like '*\v4.0.30319\*' })) {
            $x = New-Object -TypeName System.Xml.XmlDocument
            $x.Load($m)
            $d = $x.SelectSingleNode("/configuration/*[local-name()='system.web']/*[local-name()='deployment']")
            if ($d -and $d.GetAttribute('retail') -ieq 'true') { $retail = $true }
        }

        $explicit = @{}    # rule key -> list of values set anywhere, for the default checks
        foreach ($file in $files) {
            $doc = New-Object -TypeName System.Xml.XmlDocument
            try { $doc.Load($file) }
            catch { $warnings.Add("$file is not valid XML and was skipped ($($_.Exception.GetBaseException().Message))."); continue }
            $out.FilesChecked++
            foreach ($enc in @($doc.SelectNodes("//*[@configProtectionProvider]"))) {
                $name = Get-SectionName -Node $enc
                if ($name -match '^system\.(web|webServer)/') { $warnings.Add("$file $name is encrypted, so it was not checked.") }
            }
            foreach ($rule in $rules) {
                $key = "$($rule.Element)|$($rule.Attribute)"
                if (-not $explicit.ContainsKey($key)) { $explicit[$key] = New-Object -TypeName 'System.Collections.Generic.List[string]' }
                foreach ($n in @($doc.SelectNodes((Get-XPath -Element $rule.Element)))) {
                    if (-not $n.HasAttribute($rule.Attribute)) {
                        if ($rule.ContainsKey('Missing')) { Add-Finding -Severity $rule.Severity -Title $rule.Title -File $file -Where (Get-SectionName -Node $n) -Value '(not set)' -Fix $rule.Fix }
                        continue
                    }
                    $v = $n.GetAttribute($rule.Attribute)
                    $explicit[$key].Add($v)
                    if (-not (& $rule.Bad $v)) { continue }
                    if ($rule.ContainsKey('Also') -and -not (& $rule.Also $n)) { continue }
                    $severity = if ($retail -and $rule.ContainsKey('Retail') -and $file -notlike '*\inetsrv\config\*') { 'Info' } else { $rule.Severity }
                    $title = if ($severity -eq 'Info') { "$($rule.Title) (ignored: deployment retail=""true"")" } else { $rule.Title }
                    Add-Finding -Severity $severity -Title $title -File $file -Where "$(Get-SectionName -Node $n) $($rule.Attribute)" -Value $v -Fix $rule.Fix
                }
            }
            foreach ($rule in $settingRules) {
                foreach ($n in @($doc.SelectNodes("//*[local-name()='appSettings']/*[local-name()='add']"))) {
                    if ($n.GetAttribute('key') -ieq $rule.Key -and (& $rule.Bad $n.GetAttribute('value'))) {
                        Add-Finding -Severity $rule.Severity -Title $rule.Title -File $file -Where "appSettings key='$($rule.Key)'" -Value $n.GetAttribute('value') -Fix $rule.Fix
                    }
                }
            }
            # X-Powered-By is added in applicationHost.config by default and can be removed per site.
            foreach ($n in @($doc.SelectNodes("//*[local-name()='httpProtocol']/*[local-name()='customHeaders']/*[local-name()='add']"))) {
                if ($n.GetAttribute('name') -ieq 'X-Powered-By') {
                    Add-Finding -Severity 'Low' -Title 'The X-Powered-By header is sent' -File $file -Where (Get-SectionName -Node $n.ParentNode) -Value $n.GetAttribute('value') -Fix 'Remove the X-Powered-By custom header in IIS.'
                }
            }
        }

        # Settings that are unsafe when nobody sets them.
        foreach ($rule in @($rules | Where-Object { $_.ContainsKey('Default') })) {
            $key = "$($rule.Element)|$($rule.Attribute)"
            # When some file sets a bad value it is already reported above. Report the default only when nobody sets it.
            if ($explicit[$key].Count -eq 0) { Add-Finding -Severity $rule.Severity -Title $rule.Title -File '(not set)' -Where "$($rule.Element) $($rule.Attribute)" -Value "default: $($rule.Default)" -Fix $rule.Fix }
        }
        $out.Warnings = @($warnings | Select-Object -Unique)
    }
    catch { $out.Error = $_.Exception.Message }
    $out.Findings = $findings.ToArray()
    $out.Warnings = @($warnings | Select-Object -Unique)
    return $out
}
#endregion

}

process {
    $names = if ($ComputerName) { @($ComputerName) } else { @('') }
    foreach ($c in $names) {
        if (-not $targets.Contains($c)) { $targets[$c] = New-Object -TypeName 'System.Collections.Generic.List[string]' }
        foreach ($p in @($Path)) { if ($p -and -not $targets[$c].Contains($p)) { $targets[$c].Add($p) } }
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
            foreach ($x in @($r.Findings | Where-Object { $severityRank[$_.Severity] -ge $severityRank[$MinimumSeverity] -or ($_.Severity -eq 'Info' -and $MinimumSeverity -eq 'Low') } |
                    Sort-Object -Property @{ Expression = { -$severityRank[$_.Severity] } }, Finding, File)) {
                $output.Add([pscustomobject]@{
                    PSTypeName = 'ServerGuard.AspNetHardeningFinding'
                    ComputerName = $r.ComputerName; Server = $x.Server; Severity = $x.Severity; Finding = $x.Finding; File = $x.File; Where = $x.Where; Value = $x.Value; Fix = $x.Fix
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