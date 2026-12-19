# This file is generated from Module/ServerGuard/Public/IIS/Find-PlaintextConfigSecret.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Finds passwords, keys and other secrets stored in plain text in ASP.NET configuration on one or more IIS servers.

.DESCRIPTION
    Searches the configuration that IIS apps read for secrets that are not encrypted, and reports where each one is.
    It never shows the secret itself, only where it is and how long it is. Nothing is changed.

    What it looks at on each server:
      * the .NET Framework machine.config and root web.config files
      * every web.config under the IIS sites (or under -Path)
      * files that a section points to with configSource, and appSettings file="..."
      * appsettings*.json files of ASP.NET Core apps under the same folders

    What it reports:
      * connection strings with a password, account key, shared access key or client secret
      * appSettings, applicationSettings and JSON settings whose name looks like a secret (password, secret, token,
        API key, client secret, credential and so on) and that have a value
      * <machineKey> elements with explicit keys
      * <identity impersonate="true"> with a user name and password
      * sessionState connection strings with a password
      * any other attribute named password, pwd or clientSecret, for example SMTP or membership settings

    Sections encrypted with protected configuration are skipped, because they are not plain text. Values that look
    like a placeholder for a deployment tool, such as #{Password}, $(Password), __Password__ or {{Password}}, are
    skipped too.

    It returns one object per finding, with the server, the file, the configuration section that holds it and
    whether Protect-ConfigSection can encrypt that section. Pipe the findings to Protect-ConfigSection to encrypt
    exactly those sections. Secrets in JSON files and in sections that IIS reads itself can't be encrypted that
    way: move them to a secret store, environment variables or user secrets.

.PARAMETER ComputerName
    Servers to search through PowerShell remoting. Without it the local server is searched. Accepts pipeline
    input, including objects with a ComputerName property such as the output of Get-IisApplication.

.PARAMETER Path
    Optional. Files or folders to search instead of automatic discovery. Folders are searched recursively.
    Accepts the PhysicalPath property of piped objects, so only the apps piped in are searched.

.PARAMETER ExcludeJson
    Don't search appsettings*.json files.

.PARAMETER FailOnFinding
    End with an error when anything is found, so a scheduled task or pipeline can flag it.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.


.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Find-PlaintextConfigSecret.ps1
    Searches this server and shows what it finds.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Find-PlaintextConfigSecret.ps1 -ComputerName $farm | Export-Csv .\plaintext-secrets.csv -NoTypeInformation
    Searches both servers and saves the findings to a CSV file. The file holds no secret values.

.EXAMPLE
    Find-PlaintextConfigSecret -ComputerName $farm | Where-Object { $_.CanProtect } | Protect-ConfigSection -GrantAppPoolAccess -WhatIf
    Shows which sections would be encrypted to cover every secret that can be protected that way.

.EXAMPLE
    Get-IisApplication -ComputerName $farm -Site Billing | Find-PlaintextConfigSecret
    Searches only the Billing site on both servers.

.EXAMPLE
    .\Find-PlaintextConfigSecret.ps1 -Path 'D:\Sites\Billing' -ExcludeJson
    Searches only the web.config files under one app folder.

.EXAMPLE
    .\Find-PlaintextConfigSecret.ps1 -ComputerName $farm -AcceptDisclaimer -FailOnFinding
    Unattended check that ends with an error when any server has a plain text secret.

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

    [switch]$ExcludeJson,

    [switch]$FailOnFinding,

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
    'ServerGuard.ConfigSecret' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.ConfigSecret</Name>
            <ViewSelectedBy><TypeName>ServerGuard.ConfigSecret</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Severity</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Kind</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Section</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Where</Label></TableColumnHeader>
                    <TableColumnHeader><Label>File</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Severity</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Kind</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Section</PropertyName></TableColumnItem>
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
Register-OutputFormat -TypeName 'ServerGuard.ConfigSecret'
# Computer name -> the paths piped in for it. An empty list means automatic discovery.
$targets = [ordered]@{}
#region Worker: runs on each target server (locally or through Invoke-Command) -------------------------------
$Worker = {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    $Path        = [string[]]@($Options['Path'] | Where-Object { $_ })
    $ExcludeJson = [bool]$Options['ExcludeJson']

    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $missingPaths = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; Findings = @(); FilesSearched = 0; Warnings = @(); Error = '' }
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

    function Get-ConfigSection([System.Xml.XmlElement]$Node) {
        # The configuration section that holds the node, as Protect-ConfigSection names it: system.web/identity,
        # system.net/mailSettings/smtp, connectionStrings and so on. Section groups are walked through.
        $parts = @(((Get-SectionName -Node $Node) -replace ' \(location .*\)$', '') -split '/' | Where-Object { $_ })
        if ($parts.Count -eq 0) { return '' }
        $groups = @('system.web', 'system.net', 'system.net/mailSettings', 'applicationSettings', 'userSettings', 'system.serviceModel', 'system.webServer', 'system.webServer/security')
        $i = 0
        while ($i -lt $parts.Count - 1 -and $groups -contains ($parts[0..$i] -join '/')) { $i++ }
        return ($parts[0..$i] -join '/')
    }

    function Test-CanProtect([string]$Section) {
        if (-not $Section) { return $false }
        foreach ($b in @('system.webServer', 'configProtectedData', 'configSections', 'system.web/processModel', 'system.web/runtime', 'startup', 'runtime')) {
            if ($Section -ieq $b -or $Section.StartsWith("$b/", [StringComparison]::OrdinalIgnoreCase)) { return $false }
        }
        return $true
    }

    # Names that usually hold a secret. Plain "key" is left out because it matches too many harmless settings.
    $secretName = '(?i)(passw(or)?d|pwd|secret|api[_.-]?key|access[_.-]?key|private[_.-]?key|account[_.-]?key|auth[_.-]?key|signing[_.-]?key|encryption[_.-]?key|token|credential|connection[_.-]?string|sas[_.-]?key)'
    $secretInConnection = '(?i)(^|;)\s*(password|pwd|accountkey|sharedaccesskey|sharedaccesssignature|clientsecret)\s*=\s*([^;]*)'
    $findings = New-Object -TypeName 'System.Collections.Generic.List[object]'

    function Test-Placeholder([string]$Value) {
        $v = $Value.Trim()
        if (-not $v) { return $true }
        if ($v -match '^(#\{.*\}|\$\(.*\)|__.*__|\{\{.*\}\}|%.*%|<.*>|\*+|\[enc:.*\])$') { return $true }
        if ($v -match '^(?i)(true|false|null|none|\d+)$') { return $true }
        return $false
    }

    function Add-Finding([string]$File, [string]$Where, [string]$Kind, [string]$Severity, [string]$Value, [System.Xml.XmlElement]$Node) {
        # JSON findings have no node: they can't be encrypted with protected configuration.
        $section = if ($Node) { Get-ConfigSection -Node $Node } else { '' }
        $findings.Add([pscustomobject]@{
            Server     = $env:COMPUTERNAME
            File       = $File
            Section    = $section
            CanProtect = (Test-CanProtect -Section $section)
            Where      = $Where
            Kind     = $Kind
            Severity = $Severity
            Length   = $Value.Length
        })
    }

    function Test-ConnectionString([string]$File, [string]$Where, [string]$Value, [System.Xml.XmlElement]$Node) {
        foreach ($m in [regex]::Matches($Value, $secretInConnection)) {
            $secret = $m.Groups[3].Value
            if (-not (Test-Placeholder -Value $secret)) {
                Add-Finding -File $File -Where $Where -Kind "Connection string with $($m.Groups[2].Value)" -Severity 'High' -Value $secret -Node $Node
                return $true
            }
        }
        return $false
    }

    function Test-Encrypted([System.Xml.XmlNode]$Node) {
        # True when the node or one of its parents is encrypted with protected configuration.
        $n = $Node
        while ($n -and $n -is [System.Xml.XmlElement]) {
            if ($n.HasAttribute('configProtectionProvider')) { return $true }
            $n = $n.ParentNode
        }
        return $false
    }

    function Search-XmlFile([string]$File, [string]$SectionHint) {
        $doc = New-Object -TypeName System.Xml.XmlDocument
        try { $doc.Load($File) }
        catch { $warnings.Add("$File is not valid XML and was skipped ($($_.Exception.GetBaseException().Message))."); return }
        $out.FilesSearched++
        $folder = Split-Path -Path $File -Parent
        $handled = New-Object -TypeName 'System.Collections.Generic.HashSet[object]'

        # Sections kept in another file (configSource, or appSettings file="...").
        foreach ($n in @($doc.SelectNodes('//*[@configSource or (local-name()=''appSettings'' and @file)]'))) {
            $ref = if ($n.HasAttribute('configSource')) { $n.GetAttribute('configSource') } else { $n.GetAttribute('file') }
            $target = Join-Path -Path $folder -ChildPath $ref
            if (Test-Path -LiteralPath $target -PathType Leaf) { $extraFiles.Add([pscustomobject]@{ File = (Resolve-Path -LiteralPath $target).ProviderPath; Section = (Get-SectionName -Node $n) }) }
            elseif ($n.HasAttribute('configSource')) { $warnings.Add("$File points to $ref with configSource, but that file was not found.") }
        }

        foreach ($n in @($doc.SelectNodes("//*[local-name()='connectionStrings']/*[local-name()='add']"))) {
            if (Test-Encrypted -Node $n) { continue }
            [void]$handled.Add($n)
            $where = "$(Get-SectionName -Node $n.ParentNode) name='$($n.GetAttribute('name'))'"
            [void](Test-ConnectionString -File $File -Where $where -Value $n.GetAttribute('connectionString') -Node $n)
        }
        foreach ($n in @($doc.SelectNodes("//*[local-name()='appSettings']/*[local-name()='add']"))) {
            if (Test-Encrypted -Node $n) { continue }
            [void]$handled.Add($n)
            $key = $n.GetAttribute('key')
            $value = $n.GetAttribute('value')
            $where = "$(Get-SectionName -Node $n.ParentNode) key='$key'"
            if (Test-ConnectionString -File $File -Where $where -Value $value -Node $n) { continue }
            if ($key -match $secretName -and -not (Test-Placeholder -Value $value)) { Add-Finding -File $File -Where $where -Kind 'Setting that looks like a secret' -Severity 'Medium' -Value $value -Node $n }
        }
        foreach ($n in @($doc.SelectNodes("//*[local-name()='applicationSettings']//*[local-name()='setting']"))) {
            if (Test-Encrypted -Node $n) { continue }
            $value = [string]$n.InnerText
            $where = "$(Get-SectionName -Node $n.ParentNode) name='$($n.GetAttribute('name'))'"
            if (Test-ConnectionString -File $File -Where $where -Value $value -Node $n) { continue }
            if ($n.GetAttribute('name') -match $secretName -and -not (Test-Placeholder -Value $value)) { Add-Finding -File $File -Where $where -Kind 'Setting that looks like a secret' -Severity 'Medium' -Value $value -Node $n }
        }
        foreach ($n in @($doc.SelectNodes("//*[local-name()='machineKey']"))) {
            if (Test-Encrypted -Node $n) { continue }
            [void]$handled.Add($n)
            foreach ($attr in @('validationKey', 'decryptionKey')) {
                $v = ($n.GetAttribute($attr) -split ',')[0].Trim()
                if ($v -match '^[0-9A-Fa-f]{16,}$') { Add-Finding -File $File -Where "$(Get-SectionName -Node $n) $attr" -Kind 'Explicit machine key' -Severity 'High' -Value $v -Node $n }
            }
        }
        foreach ($n in @($doc.SelectNodes("//*[local-name()='sessionState']"))) {
            if (Test-Encrypted -Node $n) { continue }
            [void]$handled.Add($n)
            foreach ($attr in @('sqlConnectionString', 'stateConnectionString')) {
                if ($n.HasAttribute($attr)) { [void](Test-ConnectionString -File $File -Where "$(Get-SectionName -Node $n) $attr" -Value $n.GetAttribute($attr) -Node $n) }
            }
        }
        # Any other attribute that holds a password or client secret (identity, SMTP, membership providers and so on).
        foreach ($attr in @($doc.SelectNodes('//@*'))) {
            $owner = $attr.OwnerElement
            if ($handled.Contains($owner) -or (Test-Encrypted -Node $owner)) { continue }
            if ($attr.LocalName -match '^(?i)(password|pwd|clientSecret|secret|apiKey)$' -and -not (Test-Placeholder -Value $attr.Value)) {
                $kind = if ($owner.LocalName -eq 'identity') { 'Impersonation password' } else { 'Password attribute' }
                Add-Finding -File $File -Where "$(Get-SectionName -Node $owner) $($attr.LocalName)" -Kind $kind -Severity 'High' -Value $attr.Value -Node $owner
            }
            elseif ($attr.LocalName -match '(?i)connectionString$') {
                [void](Test-ConnectionString -File $File -Where "$(Get-SectionName -Node $owner) $($attr.LocalName)" -Value $attr.Value -Node $owner)
            }
        }
    }

    function Search-Json($Node, [string]$Prefix, [string]$File) {
        if ($null -eq $Node) { return }
        if ($Node -is [System.Management.Automation.PSCustomObject]) {
            foreach ($p in $Node.PSObject.Properties) {
                $name = if ($Prefix) { "$Prefix`:$($p.Name)" } else { $p.Name }
                if ($p.Value -is [string]) {
                    if (Test-ConnectionString -File $File -Where $name -Value $p.Value) { continue }
                    if ($p.Name -match $secretName -and -not (Test-Placeholder -Value $p.Value)) { Add-Finding -File $File -Where $name -Kind 'JSON setting that looks like a secret' -Severity 'Medium' -Value $p.Value }
                }
                else { Search-Json -Node $p.Value -Prefix $name -File $File }
            }
        }
        elseif ($Node -is [array]) {
            $i = 0
            foreach ($item in $Node) { Search-Json -Node $item -Prefix "$Prefix`:$i" -File $File; $i++ }
        }
    }

    try {
        $extraFiles = New-Object -TypeName 'System.Collections.Generic.List[object]'
        $files = @(Get-ConfigFiles)
        if ($missingPaths.Count -gt 0) { throw "These -Path entries were not found on this server: $($missingPaths -join ', ')." }
        $seen = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, [StringComparer]::OrdinalIgnoreCase)
        foreach ($f in $files) { if ($seen.Add($f)) { Search-XmlFile -File $f -SectionHint '' } }
        for ($i = 0; $i -lt $extraFiles.Count; $i++) {
            $x = $extraFiles[$i]
            if ($seen.Add($x.File)) { Search-XmlFile -File $x.File -SectionHint $x.Section }
        }

        if (-not $ExcludeJson) {
            $roots = if ($Path) { @($Path | Where-Object { Test-Path -LiteralPath $_ -PathType Container }) } else { @($apps | ForEach-Object { $_.Path } | Where-Object { Test-Path -LiteralPath $_ -PathType Container }) }
            foreach ($folder in (Get-TopLevelFolders -Folders $roots)) {
                foreach ($j in @(Get-ChildItem -LiteralPath $folder -Filter 'appsettings*.json' -Recurse -File -Force -ErrorAction SilentlyContinue)) {
                    if (-not $seen.Add($j.FullName)) { continue }
                    try {
                        # appsettings files may have // comments, which ConvertFrom-Json in Windows PowerShell does not accept.
                        $text = [IO.File]::ReadAllText($j.FullName)
                        $text = [regex]::Replace($text, '(?m)^\s*//.*$', '')
                        $text = [regex]::Replace($text, '/\*.*?\*/', '', [Text.RegularExpressions.RegexOptions]::Singleline)
                        $json = ConvertFrom-Json -InputObject $text
                        $out.FilesSearched++
                        Search-Json -Node $json -Prefix '' -File $j.FullName
                    }
                    catch { $warnings.Add("$($j.FullName) could not be read as JSON ($($_.Exception.GetBaseException().Message)).") }
                }
            }
        }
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
    $found = 0
    $failed = New-Object -TypeName 'System.Collections.Generic.List[string]'
    # One remoting call for every group of servers that have the same paths.
    $groups = @($targets.Keys | Group-Object -Property { @($targets[$_] | Sort-Object) -join '|' })
    foreach ($g in $groups) {
        $computers = @($g.Group | Where-Object { $_ })
        $options = @{ Path = @($targets[$g.Group[0]]); ExcludeJson = [bool]$ExcludeJson }
        $run = Invoke-RemoteWorker -ComputerName $computers -Worker $Worker -Options $options -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
        foreach ($m in $run.Missing) { $failed.Add($m); Write-Error -Message "$m did not answer." -ErrorAction $callerErrorAction }
        foreach ($r in $run.Results) {
            foreach ($w in @($r.Warnings)) { if ($w) { Write-Warning -Message "$($r.ComputerName): $w" } }
            if ($r.Error) { $failed.Add($r.ComputerName); Write-Error -Message "$($r.ComputerName): $($r.Error)" -ErrorAction $callerErrorAction; continue }
            Write-Verbose -Message "$($r.ComputerName): $($r.FilesSearched) files searched."
            foreach ($x in @($r.Findings | Sort-Object -Property @{ Expression = { if ($_.Severity -eq 'High') { 0 } else { 1 } } }, File, Where)) {
                $found++
                [pscustomobject]@{
                    PSTypeName = 'ServerGuard.ConfigSecret'
                    ComputerName = $r.ComputerName; Server = $x.Server; File = $x.File; Section = $x.Section; CanProtect = $x.CanProtect
                    Where = $x.Where; Kind = $x.Kind; Severity = $x.Severity; Length = $x.Length
                }
            }
        }
    }
    if ($FailOnFinding -and $failed.Count -gt 0) { throw "The search did not finish on: $(@($failed | Select-Object -Unique) -join ', ')." }
    if ($FailOnFinding -and $found -gt 0) { throw "$found plain text secrets were found." }
}
