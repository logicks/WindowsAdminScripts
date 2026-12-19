# This file is generated from Module/ServerGuard/Public/DotNet/Find-VulnerableNuGetPackage.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Finds NuGet packages with known security advisories in deployed .NET apps and in source trees.

.DESCRIPTION
    Reads the package list of every .NET app under the folders you give, then checks each package version against
    the vulnerability data that nuget.org publishes from the GitHub Advisory Database. This is the same data that
    "dotnet list package --vulnerable" uses, but the script works on deployed apps with no SDK and no source code.
    Nothing is changed.

    Where it reads package versions:
      *.deps.json                Deployed .NET Core and .NET 5+ apps. Includes indirect (transitive) packages.
      packages.config            .NET Framework projects and many deployed .NET Framework web apps.
      packages.lock.json         Projects with lock files. Includes indirect packages.
      *.csproj, *.vbproj, *.fsproj, Directory.Packages.props
                                 PackageReference and PackageVersion items with a fixed version.
      bin folder DLLs            .NET Framework apps with no package list. The file's product version is used,
                                 so these results have Confidence Low.

    The vulnerability data is read on the machine that runs the script, so the targets need no internet access.

.PARAMETER Path
    Folders to search on each target. Accepts pipeline input. Default on Windows: C:\inetpub, Program Files and
    Program Files (x86). Default on Linux: /opt, /srv, /var/www and /usr/local.

.PARAMETER Exclude
    Folder names to skip anywhere in the tree. Default: .git, node_modules, obj.

.PARAMETER MinimumSeverity
    Low, Moderate, High or Critical. Advisories below this are left out. Default: Low.

.PARAMETER IncludeClean
    Also return packages with no known advisory, with Vulnerable set to False. Useful for a full package inventory.

.PARAMETER ServiceIndex
    NuGet V3 service index that publishes VulnerabilityInfo. Default: https://api.nuget.org/v3/index.json.

.PARAMETER ComputerName
    Windows machines to search through PowerShell remoting (WinRM). The paths are paths on those machines.

.PARAMETER HostName
    Linux, macOS or Windows machines to search through PowerShell remoting over SSH. Needs PowerShell 7.

.PARAMETER UserName
    User name for -HostName connections.

.PARAMETER KeyFilePath
    SSH private key for -HostName connections.

.PARAMETER Credential
    Account for -ComputerName connections.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional WinRM endpoint (session configuration).

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Find-VulnerableNuGetPackage.ps1 -Path D:\Sites
    Lists every vulnerable package in the apps under D:\Sites.

.EXAMPLE
    .\Find-VulnerableNuGetPackage.ps1 -HostName app01 -UserName admin -MinimumSeverity High
    Lists High and Critical advisories in the apps under the default folders of a Linux server.

.EXAMPLE
    Get-ChildItem -Path D:\Repos -Directory | .\Find-VulnerableNuGetPackage.ps1 | Export-Csv -Path vulnerable.csv -NoTypeInformation
    Checks every repository under D:\Repos and saves the results.

.EXAMPLE
    .\Get-IisApplication.ps1 -ComputerName WEB01, WEB02 | .\Find-VulnerableNuGetPackage.ps1 -MinimumSeverity High
    Checks the packages of every IIS app on two servers and shows High and Critical advisories.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('FullName', 'PhysicalPath', 'Folder')]
    [string[]]$Path,

    [string[]]$Exclude = @('.git', 'node_modules', 'obj'),

    [ValidateSet('Low', 'Moderate', 'High', 'Critical')]
    [string]$MinimumSeverity = 'Low',

    [switch]$IncludeClean,

    [string]$ServiceIndex = 'https://api.nuget.org/v3/index.json',

    [Parameter(ValueFromPipelineByPropertyName = $true)]
    [string[]]$ComputerName,

    [string[]]$HostName,

    [string]$UserName,

    [string]$KeyFilePath,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [switch]$AcceptDisclaimer
)

begin {

#region Shared helpers (from Module/ServerGuard/Private)
function Add-PathGroup {
    # Keeps piped paths per set of servers ("WEB01,WEB02", or "" for this computer), so piped apps and services
    # are scanned on the server they came from. Used in a process block, with Invoke-PathGroup in the end block.
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Groups,

        [string[]]$ComputerName,

        [string[]]$Path
    )
    $key = @($ComputerName | Where-Object { $_ }) -join ','
    if (-not $Groups.Contains($key)) { $Groups[$key] = New-Object -TypeName 'System.Collections.Generic.List[string]' }
    foreach ($p in @($Path)) { if ($p) { $Groups[$key].Add($p) } }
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

function Invoke-PathGroup {
    # Runs the worker for the groups Add-PathGroup made, with -Stream. Servers that have the same paths share
    # one Invoke-Command call, so they are scanned at the same time. The worker gets $Options with Path set.
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Groups,

        [Parameter(Mandatory = $true)]
        [scriptblock]$Worker,

        [hashtable]$Options = @{},

        [hashtable]$Remoting = @{}
    )
    $byPaths = [ordered]@{}
    foreach ($key in $Groups.Keys) {
        $paths = @($Groups[$key] | Select-Object -Unique)
        $pathKey = $paths -join '|'
        if (-not $byPaths.Contains($pathKey)) {
            $byPaths[$pathKey] = @{ Paths = $paths; Computers = (New-Object -TypeName 'System.Collections.Generic.List[string]') }
        }
        # No server means this computer.
        $computers = @($key -split ',' | Where-Object { $_ })
        if ($computers.Count -eq 0) { $computers = @('.') }
        foreach ($c in $computers) { if (-not $byPaths[$pathKey].Computers.Contains($c)) { $byPaths[$pathKey].Computers.Add($c) } }
    }
    foreach ($group in $byPaths.Values) {
        $groupOptions = $Options.Clone()
        $groupOptions.Path = $group.Paths
        Invoke-RemoteWorker -Worker $Worker -Options $groupOptions -ComputerName $group.Computers.ToArray() -Stream @Remoting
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
    'ServerGuard.DotNetVulnerablePackage' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.DotNetVulnerablePackage</Name>
            <ViewSelectedBy><TypeName>ServerGuard.DotNetVulnerablePackage</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Severity</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Package</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Version</Label></TableColumnHeader>
                    <TableColumnHeader><Label>AffectedVersions</Label></TableColumnHeader>
                    <TableColumnHeader><Label>File</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Severity</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Package</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Version</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>AffectedVersions</PropertyName></TableColumnItem>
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
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $cancelled = -not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)
    Register-OutputFormat -TypeName 'ServerGuard.DotNetVulnerablePackage'
    $remoting = Get-RemotingParameter -BoundParameters $PSBoundParameters

    $groups = [ordered]@{}

    function Read-Json([string]$Uri) {
        if ($PSVersionTable.PSVersion.Major -lt 6) {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        }
        return Invoke-RestMethod -Uri $Uri -UseBasicParsing
    }

    # NuGet versions: up to four numbers, then an optional -prerelease part. Build metadata (+abc) is ignored.
    function ConvertTo-NuGetVersion([string]$Text) {
        $t = ($Text -split '\+')[0].Trim()
        if ($t -notmatch '^(\d+)(\.(\d+))?(\.(\d+))?(\.(\d+))?(-(.+))?$') { return $null }
        $nums = @([int64]$Matches[1], 0, 0, 0)
        if ($Matches[3]) { $nums[1] = [int64]$Matches[3] }
        if ($Matches[5]) { $nums[2] = [int64]$Matches[5] }
        if ($Matches[7]) { $nums[3] = [int64]$Matches[7] }
        $pre = if ($Matches[9]) { $Matches[9] } else { '' }
        return [pscustomobject]@{ Numbers = $nums; Pre = $pre }
    }

    function Compare-NuGetVersion($Left, $Right) {
        for ($i = 0; $i -lt 4; $i++) { if ($Left.Numbers[$i] -ne $Right.Numbers[$i]) { return [math]::Sign($Left.Numbers[$i] - $Right.Numbers[$i]) } }
        if ($Left.Pre -eq $Right.Pre) { return 0 }
        if (-not $Left.Pre) { return 1 }
        if (-not $Right.Pre) { return -1 }
        $sa = $Left.Pre.Split('.')
        $sb = $Right.Pre.Split('.')
        for ($i = 0; $i -lt [math]::Max($sa.Count, $sb.Count); $i++) {
            if ($i -ge $sa.Count) { return -1 }
            if ($i -ge $sb.Count) { return 1 }
            $na = 0L
            $nb = 0L
            $ia = [int64]::TryParse($sa[$i], [ref]$na)
            $ib = [int64]::TryParse($sb[$i], [ref]$nb)
            if ($ia -and $ib) { if ($na -ne $nb) { return [math]::Sign($na - $nb) } ; continue }
            if ($ia) { return -1 }
            if ($ib) { return 1 }
            $s = [string]::Compare($sa[$i], $sb[$i], [StringComparison]::OrdinalIgnoreCase)
            if ($s -ne 0) { return [math]::Sign($s) }
        }
        return 0
    }

    # NuGet version ranges: "1.0" (1.0 or later), "[1.0]", "[1.0, 2.0)", "(, 2.0)" and so on.
    function Test-InRange($Version, [string]$Range) {
        $r = $Range.Trim()
        if ($r -notmatch '^[\[\(]') {
            $min = ConvertTo-NuGetVersion -Text $r
            return ($min -and (Compare-NuGetVersion -Left $Version -Right $min) -ge 0)
        }
        $minInc = $r.StartsWith('[')
        $maxInc = $r.EndsWith(']')
        $inner = $r.Substring(1, $r.Length - 2)
        if ($inner -notmatch ',') {
            $exact = ConvertTo-NuGetVersion -Text $inner
            return ($exact -and (Compare-NuGetVersion -Left $Version -Right $exact) -eq 0)
        }
        $bits = $inner.Split(',')
        $lo = $bits[0].Trim()
        $hi = $bits[1].Trim()
        if ($lo) {
            $l = ConvertTo-NuGetVersion -Text $lo
            if (-not $l) { return $false }
            $c = Compare-NuGetVersion -Left $Version -Right $l
            if ($c -lt 0 -or ($c -eq 0 -and -not $minInc)) { return $false }
        }
        if ($hi) {
            $h = ConvertTo-NuGetVersion -Text $hi
            if (-not $h) { return $false }
            $c = Compare-NuGetVersion -Left $Version -Right $h
            if ($c -gt 0 -or ($c -eq 0 -and -not $maxInc)) { return $false }
        }
        return $true
    }

    #region Worker: runs on each target (locally or through Invoke-Command) ----------------------------------------
    $Worker = {
        param([hashtable]$Options)
        Set-StrictMode -Version 2.0
        $ErrorActionPreference = 'Stop'

        $computer = [Environment]::MachineName
        $onWindows = [Environment]::OSVersion.Platform -eq 'Win32NT'
        $roots = @($Options.Path)
        if ($roots.Count -eq 0) {
            if ($onWindows) { $roots = @((Join-Path -Path $env:SystemDrive -ChildPath 'inetpub'), $env:ProgramFiles, ${env:ProgramFiles(x86)}) }
            else { $roots = @('/opt', '/srv', '/var/www', '/usr/local') }
        }
        $roots = @($roots | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) })
        $exclude = @($Options.Exclude)
        $watch = @{}
        foreach ($n in @($Options.DllNames)) { $watch[$n] = $true }

        function Out-Package([string]$File, [string]$Source, [string]$Id, [string]$Version, [string]$Confidence) {
            if (-not $Id -or -not $Version) { return }
            [pscustomobject]@{ ComputerName = $computer; File = $File; Source = $Source; Package = $Id; Version = $Version; Confidence = $Confidence }
        }

        function Read-JsonFile([string]$File) {
            $text = [IO.File]::ReadAllText($File)
            $text = [regex]::Replace($text, '(?m)^\s*//.*$', '')
            return ($text | ConvertFrom-Json)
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

        foreach ($folder in @(Get-FolderTree -Root $roots -Exclude $exclude)) {
            $dir = $folder.Path
            $files = $folder.Files

            $hasList = $false
            foreach ($f in $files) {
                try {
                    if ($f.Name -like '*.deps.json') {
                        $hasList = $true
                        $j = Read-JsonFile -File $f.FullName
                        if ($j.PSObject.Properties.Name -contains 'libraries') {
                            foreach ($lib in $j.libraries.PSObject.Properties) {
                                if ($lib.Value.type -ne 'package') { continue }
                                $idv = $lib.Name.Split('/')
                                Out-Package -File $f.FullName -Source 'deps.json' -Id $idv[0] -Version $idv[1] -Confidence 'High'
                            }
                        }
                    }
                    elseif ($f.Name -eq 'packages.config') {
                        $hasList = $true
                        $x = New-Object -TypeName System.Xml.XmlDocument
                        $x.Load($f.FullName)
                        foreach ($p in @($x.SelectNodes('/packages/package'))) { Out-Package -File $f.FullName -Source 'packages.config' -Id $p.GetAttribute('id') -Version $p.GetAttribute('version') -Confidence 'High' }
                    }
                    elseif ($f.Name -eq 'packages.lock.json') {
                        $hasList = $true
                        $j = Read-JsonFile -File $f.FullName
                        if ($j.PSObject.Properties.Name -contains 'dependencies') {
                            foreach ($tfm in $j.dependencies.PSObject.Properties) {
                                foreach ($dep in $tfm.Value.PSObject.Properties) {
                                    if ($dep.Value.PSObject.Properties.Name -contains 'type' -and $dep.Value.type -eq 'Project') { continue }
                                    if ($dep.Value.PSObject.Properties.Name -contains 'resolved') { Out-Package -File $f.FullName -Source 'packages.lock.json' -Id $dep.Name -Version ([string]$dep.Value.resolved) -Confidence 'High' }
                                }
                            }
                        }
                    }
                    elseif ($f.Extension -in @('.csproj', '.vbproj', '.fsproj') -or $f.Name -eq 'Directory.Packages.props') {
                        $hasList = $true
                        $x = New-Object -TypeName System.Xml.XmlDocument
                        $x.Load($f.FullName)
                        foreach ($p in @($x.SelectNodes("//*[local-name()='PackageReference' or local-name()='PackageVersion']"))) {
                            $id = $p.GetAttribute('Include')
                            if (-not $id) { $id = $p.GetAttribute('Update') }
                            $ver = $p.GetAttribute('Version')
                            if (-not $ver) { $vn = $p.SelectSingleNode("*[local-name()='Version']"); if ($vn) { $ver = $vn.InnerText } }
                            # Skip floating versions and MSBuild properties. They can't be checked without a restore.
                            if ($ver -match '[\$\*]') { continue }
                            $ver = $ver.Trim('[', ']', ' ')
                            Out-Package -File $f.FullName -Source ($f.Name) -Id $id -Version $ver -Confidence 'Medium'
                        }
                    }
                }
                catch { Write-Warning -Message "${computer}: could not read $($f.FullName) ($($_.Exception.GetBaseException().Message))" }
            }

            # A bin folder of a .NET Framework app with no package list: use the DLL product version.
            if (-not $hasList -and $watch.Count -gt 0) {
                $parentList = $false
                $parent = Split-Path -Path $dir -Parent
                if ($parent -and (Split-Path -Path $dir -Leaf) -eq 'bin') {
                    $parentList = [bool](Get-ChildItem -LiteralPath $parent -Filter 'packages.config' -File -ErrorAction SilentlyContinue)
                }
                if (-not $parentList) {
                    foreach ($f in $files) {
                        if ($f.Extension -ne '.dll') { continue }
                        $base = $f.BaseName.ToLowerInvariant()
                        if (-not $watch.ContainsKey($base)) { continue }
                        $pv = ''
                        try { $pv = [Diagnostics.FileVersionInfo]::GetVersionInfo($f.FullName).ProductVersion } catch { }
                        if ($pv) { Out-Package -File $f.FullName -Source 'dll' -Id $f.BaseName -Version (($pv -split '\+')[0].Trim()) -Confidence 'Low' }
                    }
                }
            }
        }
    }
    #endregion
}

process {
    if ($cancelled) { return }
    # Paths are kept per server, so piped apps and services are scanned where they are.
    Add-PathGroup -Groups $groups -ComputerName $ComputerName -Path $Path
}

end {
    if ($cancelled) { return }

    # ---- Vulnerability data from the NuGet feed ----
    $advisories = @{}
    $index = Read-Json -Uri $ServiceIndex
    $resource = @($index.resources | Where-Object { $_.'@type' -like 'VulnerabilityInfo/*' }) | Select-Object -First 1
    if (-not $resource) { throw "$ServiceIndex does not publish vulnerability data (no VulnerabilityInfo resource)." }
    $pages = Read-Json -Uri $resource.'@id'
    foreach ($page in $pages) {
        $data = Read-Json -Uri $page.'@id'
        foreach ($prop in $data.PSObject.Properties) {
            $id = $prop.Name.ToLowerInvariant()
            if (-not $advisories.ContainsKey($id)) { $advisories[$id] = New-Object -TypeName 'System.Collections.Generic.List[object]' }
            foreach ($a in @($prop.Value)) {
                $dupe = $false
                foreach ($e in $advisories[$id]) { if ($e.url -eq $a.url -and $e.versions -eq $a.versions) { $dupe = $true; break } }
                if (-not $dupe) { $advisories[$id].Add($a) }
            }
        }
    }
    $severityNames = @('Low', 'Moderate', 'High', 'Critical')
    $minRank = [array]::IndexOf($severityNames, $MinimumSeverity)

    $options = @{ Exclude = $Exclude; DllNames = @($advisories.Keys) }
    foreach ($pkg in @(Invoke-PathGroup -Groups $groups -Worker $Worker -Remoting $remoting -Options $options)) {
        $id = $pkg.Package.ToLowerInvariant()
        $ver = ConvertTo-NuGetVersion -Text $pkg.Version
        $hits = @()
        if ($ver -and $advisories.ContainsKey($id)) {
            $hits = @($advisories[$id] | Where-Object { [int]$_.severity -ge $minRank -and (Test-InRange -Version $ver -Range ([string]$_.versions)) })
        }
        if ($hits.Count -eq 0) {
            if ($IncludeClean) {
                [pscustomobject]@{
                    PSTypeName = 'ServerGuard.DotNetVulnerablePackage'
                    ComputerName = $pkg.ComputerName
                    Package = $pkg.Package
                    Version = $pkg.Version
                    Vulnerable = $false
                    Severity = ''
                    Advisory = ''
                    AffectedVersions = ''
                    File = $pkg.File
                    Source = $pkg.Source
                    Confidence = $pkg.Confidence
                }
            }
            continue
        }
        foreach ($h in $hits) {
            $rank = [int]$h.severity
            [pscustomobject]@{
                PSTypeName = 'ServerGuard.DotNetVulnerablePackage'
                ComputerName     = $pkg.ComputerName
                Package          = $pkg.Package
                Version          = $pkg.Version
                Vulnerable       = $true
                Severity         = if ($rank -ge 0 -and $rank -lt 4) { $severityNames[$rank] } else { [string]$rank }
                Advisory         = [string]$h.url
                AffectedVersions = [string]$h.versions
                File             = $pkg.File
                Source           = $pkg.Source
                Confidence       = $pkg.Confidence
            }
        }
    }
}
