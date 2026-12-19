# This file is generated from Module/ServerGuard/Public/DotNet/Find-SelfContainedApp.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Finds .NET apps that ship their own copy of the runtime, so installing .NET updates on the server does not patch
    them.

.DESCRIPTION
    A self-contained .NET app carries the runtime inside its own folder, or inside its own exe when it is published
    as a single file. Windows Update, apt, dnf and the .NET installers never touch that copy. The only way to patch
    it is to rebuild and redeploy the app. This script finds those apps and returns the runtime version each one
    carries. Nothing is changed.

    What it looks for:
      SelfContained             A folder with a *.runtimeconfig.json that lists includedFrameworks.
      SingleFileSelfContained   A single-file bundle (exe on Windows, executable on Linux) that holds the runtime.
      SingleFileFrameworkDependent
                                A single-file bundle that uses the shared runtime. It is only returned with
                                -IncludeFrameworkDependent, because the shared runtime gets patched normally.

    The script returns one object for each framework an app carries, with Product and Version properties. Pipe it
    to Test-DotNetPatchLevel.ps1 to see which security fixes each app is missing.

    Bundles are read in place. The script reads only the bundle header and the runtimeconfig.json inside it, and
    never runs or loads the app.

.PARAMETER Path
    Folders to search on each target. Accepts pipeline input. Default on Windows: Program Files, Program Files (x86)
    and C:\inetpub. Default on Linux: /opt, /srv, /var/www, /usr/local and /home.

.PARAMETER Exclude
    Folder names to skip anywhere in the tree. Default: .git, node_modules, obj.

.PARAMETER IncludeFrameworkDependent
    Also return single-file apps that use the shared runtime.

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
    .\Find-SelfContainedApp.ps1 -Path D:\Apps
    Lists the self-contained apps under D:\Apps and the runtime version each one carries.

.EXAMPLE
    .\Find-SelfContainedApp.ps1 -HostName app01 -UserName admin | .\Test-DotNetPatchLevel.ps1 | Where-Object { $_.Status -ne 'Current' }
    Finds self-contained apps on a Linux server that carry an unpatched runtime.

.EXAMPLE
    .\Get-IisApplication.ps1 -ComputerName WEB01, WEB02 | .\Find-SelfContainedApp.ps1 | .\Test-DotNetPatchLevel.ps1 | Where-Object { $_.Status -eq 'SecurityMissing' }
    Finds the self-contained apps of every IIS site on two servers and shows the ones whose bundled runtime is missing security patches.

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

    [switch]$IncludeFrameworkDependent,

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
function Add-OutputType {
    # Gives each object a type name, so PowerShell shows it with the table view for that type.
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [object]$InputObject,

        [Parameter(Mandatory = $true)]
        [string]$TypeName
    )
    process {
        $InputObject.PSObject.TypeNames.Insert(0, $TypeName)
        $InputObject
    }
}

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
    'ServerGuard.DotNetSelfContainedApp' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.DotNetSelfContainedApp</Name>
            <ViewSelectedBy><TypeName>ServerGuard.DotNetSelfContainedApp</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Kind</Label></TableColumnHeader>
                    <TableColumnHeader><Label>AppName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Product</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Version</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Path</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Kind</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>AppName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Product</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Version</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Path</PropertyName></TableColumnItem>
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
    Register-OutputFormat -TypeName 'ServerGuard.DotNetSelfContainedApp'
    $remoting = Get-RemotingParameter -BoundParameters $PSBoundParameters

    $groups = [ordered]@{}

    #region Worker: runs on each target (locally or through Invoke-Command) ----------------------------------------
    $Worker = {
        param([hashtable]$Options)
        Set-StrictMode -Version 2.0
        $ErrorActionPreference = 'Stop'

        $computer = [Environment]::MachineName
        $onWindows = [Environment]::OSVersion.Platform -eq 'Win32NT'
        $roots = @($Options.Path)
        if ($roots.Count -eq 0) {
            if ($onWindows) {
                $roots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, (Join-Path -Path $env:SystemDrive -ChildPath 'inetpub'))
            }
            else { $roots = @('/opt', '/srv', '/var/www', '/usr/local', '/home') }
        }
        $roots = @($roots | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) })
        $exclude = @($Options.Exclude)

        # The .NET host looks for this 32-byte marker in the app host. The 8 bytes in front of it hold the offset
        # of the bundle header, which is zero when the file is not a bundle.
        $signature = [byte[]](0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
            0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae)
        $latin1 = [Text.Encoding]::GetEncoding(28591)
        $sigText = $latin1.GetString($signature)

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

        function Read-RuntimeConfig([string]$Json) {
            $Json = [regex]::Replace($Json, '(?m)^\s*//.*$', '')
            $cfg = $Json | ConvertFrom-Json
            $ro = $null
            if ($cfg.PSObject.Properties.Name -contains 'runtimeOptions') { $ro = $cfg.runtimeOptions }
            if (-not $ro) { return $null }
            $included = New-Object -TypeName 'System.Collections.Generic.List[object]'
            $shared = New-Object -TypeName 'System.Collections.Generic.List[object]'
            if ($ro.PSObject.Properties.Name -contains 'includedFrameworks') { foreach ($f in @($ro.includedFrameworks)) { $included.Add($f) } }
            if ($ro.PSObject.Properties.Name -contains 'framework') { $shared.Add($ro.framework) }
            if ($ro.PSObject.Properties.Name -contains 'frameworks') { foreach ($f in @($ro.frameworks)) { $shared.Add($f) } }
            $tfm = if ($ro.PSObject.Properties.Name -contains 'tfm') { [string]$ro.tfm } else { '' }
            return [pscustomobject]@{ Included = $included.ToArray(); Shared = $shared.ToArray(); Tfm = $tfm }
        }

        function Read-Bundle([IO.FileInfo]$File) {
            $fs = $null
            try {
                $fs = [IO.File]::Open($File.FullName, 'Open', 'Read', 'ReadWrite')
                # The marker sits in the app host part, which is well inside the first 16 MB.
                $limit = [int][math]::Min($fs.Length, 16MB)
                $buffer = New-Object -TypeName byte[] -ArgumentList $limit
                $read = 0
                while ($read -lt $limit) {
                    $n = $fs.Read($buffer, $read, $limit - $read)
                    if ($n -le 0) { break }
                    $read += $n
                }
                $pos = $latin1.GetString($buffer, 0, $read).IndexOf($sigText, [StringComparison]::Ordinal)
                if ($pos -lt 8) { return $null }
                $headerOffset = [BitConverter]::ToInt64($buffer, $pos - 8)
                if ($headerOffset -le 0 -or $headerOffset -ge $fs.Length) { return $null }

                $br = New-Object -TypeName IO.BinaryReader -ArgumentList $fs, ([Text.Encoding]::UTF8), $true
                $fs.Position = $headerOffset
                $major = $br.ReadUInt32()
                $minor = $br.ReadUInt32()
                $count = $br.ReadInt32()
                $null = $br.ReadString()
                if ($major -ge 2) { $null = $br.ReadBytes(40) }
                $entries = New-Object -TypeName 'System.Collections.Generic.List[object]'
                for ($i = 0; $i -lt $count; $i++) {
                    $offset = $br.ReadInt64()
                    $size = $br.ReadInt64()
                    $compressed = 0
                    if ($major -ge 6) { $compressed = $br.ReadInt64() }
                    $type = $br.ReadByte()
                    $rel = $br.ReadString()
                    $entries.Add([pscustomobject]@{ Offset = $offset; Size = $size; Compressed = $compressed; Type = $type; Path = $rel })
                }
                $config = $null
                $rc = $entries | Where-Object { $_.Path -like '*.runtimeconfig.json' -and $_.Compressed -eq 0 } | Select-Object -First 1
                if ($rc -and $rc.Size -gt 0 -and $rc.Size -lt 1MB) {
                    $fs.Position = $rc.Offset
                    $config = Read-RuntimeConfig -Json ([Text.Encoding]::UTF8.GetString($br.ReadBytes([int]$rc.Size)))
                }
                $hasRuntime = [bool]($entries | Where-Object { $_.Path -match '(^|/)(System\.Private\.CoreLib\.dll|coreclr\.dll|libcoreclr\.so|libcoreclr\.dylib)$' })
                return [pscustomobject]@{ Version = "$major.$minor"; Config = $config; HasRuntime = $hasRuntime }
            }
            catch {
                Write-Verbose -Message "Could not read $($File.FullName) ($($_.Exception.Message))"
                return $null
            }
            finally { if ($fs) { $fs.Dispose() } }
        }

        function New-Result($App, [string]$Kind, $Framework, [string]$Tfm, [string]$BundleVersion) {
            $name = ''
            $ver = ''
            if ($Framework) { $name = [string]$Framework.name; $ver = [string]$Framework.version }
            [pscustomobject]@{
                ComputerName  = $computer
                Path          = $App.FullName
                AppName       = $App.Name -replace '\.runtimeconfig\.json$', ''
                Kind          = $Kind
                Product       = $name
                Version       = $ver
                TargetFramework = $Tfm
                BundleVersion = $BundleVersion
                LastWriteTime = $App.LastWriteTime
            }
        }

        $seen = @{}
        foreach ($root in $roots) {
            foreach ($file in @(Get-FolderFile -Root $root -Exclude $exclude)) {
                if ($seen.ContainsKey($file.FullName)) { continue }
                $seen[$file.FullName] = $true

                if ($file.Name -like '*.runtimeconfig.json') {
                    try { $cfg = Read-RuntimeConfig -Json ([IO.File]::ReadAllText($file.FullName)) }
                    catch { Write-Verbose -Message "Could not read $($file.FullName) ($($_.Exception.Message))"; continue }
                    if ($cfg -and $cfg.Included.Count -gt 0) {
                        foreach ($f in $cfg.Included) { New-Result -App $file -Kind 'SelfContained' -Framework $f -Tfm $cfg.Tfm -BundleVersion '' }
                    }
                    continue
                }

                # Candidate single-file bundles: .exe files (Windows) and files with no extension (Linux and macOS).
                if ($file.Length -lt 65536) { continue }
                if ($file.Extension -and $file.Extension -ne '.exe') { continue }

                $b = Read-Bundle -File $file
                if (-not $b) { continue }
                if ($b.Config -and $b.Config.Included.Count -gt 0) {
                    foreach ($f in $b.Config.Included) { New-Result -App $file -Kind 'SingleFileSelfContained' -Framework $f -Tfm $b.Config.Tfm -BundleVersion $b.Version }
                }
                elseif ($b.HasRuntime) {
                    New-Result -App $file -Kind 'SingleFileSelfContained' -Framework $null -Tfm '' -BundleVersion $b.Version
                }
                elseif ($Options.IncludeFrameworkDependent) {
                    if ($b.Config -and $b.Config.Shared.Count -gt 0) {
                        foreach ($f in $b.Config.Shared) { New-Result -App $file -Kind 'SingleFileFrameworkDependent' -Framework $f -Tfm $b.Config.Tfm -BundleVersion $b.Version }
                    }
                    else { New-Result -App $file -Kind 'SingleFileFrameworkDependent' -Framework $null -Tfm '' -BundleVersion $b.Version }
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
    Invoke-PathGroup -Groups $groups -Worker $Worker -Remoting $remoting -Options @{ Exclude = $Exclude; IncludeFrameworkDependent = [bool]$IncludeFrameworkDependent } | Add-OutputType -TypeName 'ServerGuard.DotNetSelfContainedApp'
}
