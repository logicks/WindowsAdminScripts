# This file is generated from Module/ServerGuard/Public/DotNet/Get-DotNetMigrationReadiness.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Rates how hard it would be to move each .NET Framework app or project to modern .NET, and lists what stands in
    the way.

.DESCRIPTION
    Finds .NET Framework projects, deployed web apps and deployed desktop or service apps under the folders you give,
    and looks for the technologies that modern .NET does not have or that need a rewrite. Use it to size a migration
    or to find the apps that will be stuck on .NET Framework. Nothing is changed.

    What it finds:
      Project   A .csproj or .vbproj file. Its source files are searched as well.
      WebApp    A folder with a web.config and ASP.NET content or a bin folder.
      App       An .exe with an .exe.config next to it.
    Apps that already run on .NET Core or .NET 5 and later are returned with Readiness AlreadyModern.

    Blockers (Readiness Hard). Modern .NET has no direct replacement:
      ASP.NET Web Forms, WCF services (server side), .NET Remoting, Windows Workflow Foundation, COM+ through
      System.EnterpriseServices, extra AppDomains, Code Access Security.

    Work items (Readiness Moderate). A replacement exists but code has to change:
      ASP.NET MVC and Web API (move to ASP.NET Core), ASMX web services, OWIN, ASP.NET Membership and Role
      providers, System.Web references, legacy project files, packages.config.

    Notes (no effect on the rating):
      Entity Framework 6, WCF clients, Windows Forms and WPF (Windows only), System.Drawing (Windows only),
      the registry (Windows only), ConfigurationManager.

    For deployed apps the script checks the content files, web.config and the names in the assembly metadata of
    the bin folder. It finds most uses but not all of them. A source tree gives better results than a deployed app.

.PARAMETER Path
    Folders to search on each target. Accepts pipeline input. Default on Windows: C:\inetpub, Program Files and
    Program Files (x86). Default on Linux: /opt, /srv and /var/www.

.PARAMETER Exclude
    Folder names to skip anywhere in the tree. Default: .git, node_modules, obj, packages.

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
    .\Get-DotNetMigrationReadiness.ps1 -Path D:\Repos
    Rates every project under D:\Repos.

.EXAMPLE
    .\Get-DotNetMigrationReadiness.ps1 -ComputerName WEB01 | Group-Object -Property Readiness
    Counts the IIS apps on WEB01 by how hard they are to move.

.EXAMPLE
    .\Get-IisApplication.ps1 -ComputerName WEB01 | .\Get-DotNetMigrationReadiness.ps1 | Sort-Object -Property Readiness
    Rates every IIS app on WEB01.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('FullName', 'PhysicalPath', 'Folder')]
    [string[]]$Path,

    [string[]]$Exclude = @('.git', 'node_modules', 'obj', 'packages'),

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
    'ServerGuard.DotNetMigrationReadiness' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.DotNetMigrationReadiness</Name>
            <ViewSelectedBy><TypeName>ServerGuard.DotNetMigrationReadiness</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Readiness</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Name</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Kind</Label></TableColumnHeader>
                    <TableColumnHeader><Label>TargetFramework</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Path</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Readiness</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Name</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Kind</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>TargetFramework</PropertyName></TableColumnItem>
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
    Register-OutputFormat -TypeName 'ServerGuard.DotNetMigrationReadiness'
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
            if ($onWindows) { $roots = @((Join-Path -Path $env:SystemDrive -ChildPath 'inetpub'), $env:ProgramFiles, ${env:ProgramFiles(x86)}) }
            else { $roots = @('/opt', '/srv', '/var/www') }
        }
        $roots = @($roots | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) })
        $exclude = @($Options.Exclude)
        $latin1 = [Text.Encoding]::GetEncoding(28591)

        # Each check: level (Blocker, Work, Note), label, regex for source code, names for assembly metadata.
        $checks = @(
            @('Blocker', 'ASP.NET Web Forms', 'System\.Web\.UI\.(Page|UserControl|WebControls)\b', @()),
            @('Blocker', 'WCF service (server side)', '\bServiceHost\b|\[ServiceContract\]|ServiceHostFactory', @()),
            @('Blocker', '.NET Remoting', 'System\.Runtime\.Remoting|MarshalByRefObject', @('System.Runtime.Remoting')),
            @('Blocker', 'Windows Workflow Foundation', 'System\.Activities|System\.Workflow', @('System.Activities', 'System.Workflow.Runtime', 'System.Workflow.Activities')),
            @('Blocker', 'COM+ (System.EnterpriseServices)', 'System\.EnterpriseServices|ServicedComponent', @('System.EnterpriseServices')),
            @('Blocker', 'Extra AppDomains', 'AppDomain\.CreateDomain|AppDomainSetup', @('CreateDomain')),
            @('Blocker', 'Code Access Security', 'AllowPartiallyTrustedCallers|SecurityPermission\(|CodeAccessPermission|PermissionSet\b', @()),
            @('Work', 'ASP.NET MVC (move to ASP.NET Core MVC)', 'System\.Web\.Mvc', @('System.Web.Mvc')),
            @('Work', 'ASP.NET Web API (move to ASP.NET Core)', 'System\.Web\.Http', @('System.Web.Http')),
            @('Work', 'OWIN / Katana', 'Microsoft\.Owin|IAppBuilder', @('Microsoft.Owin')),
            @('Work', 'ASP.NET Membership or Role providers', 'System\.Web\.Security\.(Membership|Roles)\b', @()),
            @('Work', 'System.Web (HttpContext.Current and similar)', 'HttpContext\.Current|System\.Web\.HttpContext', @()),
            @('Note', 'Entity Framework 6 (runs on modern .NET, or move to EF Core)', 'System\.Data\.Entity\b', @('EntityFramework')),
            @('Note', 'WCF client (use the System.ServiceModel client packages)', 'ClientBase<|ChannelFactory<', @()),
            @('Note', 'Windows Forms (Windows only)', 'System\.Windows\.Forms', @('System.Windows.Forms')),
            @('Note', 'WPF (Windows only)', 'System\.Windows\.Markup|PresentationFramework', @('PresentationFramework')),
            @('Note', 'System.Drawing (Windows only on modern .NET)', 'System\.Drawing\b', @('System.Drawing')),
            @('Note', 'Windows registry (Windows only)', 'Microsoft\.Win32\.Registry', @()),
            @('Note', 'ConfigurationManager (needs the System.Configuration.ConfigurationManager package)', 'ConfigurationManager\.', @())
        )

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

        function Get-Tree([string]$Root, [int]$Max) {
            # The files under a project or app folder, without its bin folders, up to about $Max files.
            $list = New-Object -TypeName 'System.Collections.Generic.List[object]'
            $treeExclude = @($exclude) + 'bin'
            $stack = New-Object -TypeName 'System.Collections.Generic.Stack[string]'
            $stack.Push($Root)
            while ($stack.Count -gt 0 -and $list.Count -lt $Max) {
                $folder = Read-Folder -Path $stack.Pop() -Exclude $treeExclude
                if (-not $folder) { continue }
                foreach ($d in $folder.Folders) { $stack.Push($d) }
                foreach ($file in $folder.Files) { $list.Add($file) }
            }
            return $list.ToArray()
        }

        function Read-Xml([string]$File) {
            $x = New-Object -TypeName System.Xml.XmlDocument
            $x.XmlResolver = $null
            $x.Load($File)
            return $x
        }

        function New-Finding {
            return @{ Blocker = (New-Object -TypeName 'System.Collections.Generic.List[string]'); Work = (New-Object -TypeName 'System.Collections.Generic.List[string]'); Note = (New-Object -TypeName 'System.Collections.Generic.List[string]') }
        }
        function Add-Finding([hashtable]$Findings, [string]$Level, [string]$Text) { if (-not $Findings[$Level].Contains($Text)) { $Findings[$Level].Add($Text) } }

        function Test-Binaries([hashtable]$Findings, [string]$Bin) {
            if (-not (Test-Path -LiteralPath $Bin -PathType Container)) { return }
            $dlls = @(Get-ChildItem -LiteralPath $Bin -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in @('.dll', '.exe') })
            foreach ($c in $checks) {
                foreach ($n in $c[3]) { if ($dlls | Where-Object { $_.BaseName -eq $n }) { Add-Finding -Findings $Findings -Level $c[0] -Text $c[1] } }
            }
            foreach ($d in $dlls) {
                if ($d.Length -gt 50MB) { continue }
                if ($d.BaseName -match '^(System|Microsoft|EntityFramework|Newtonsoft)\.') { continue }
                $text = ''
                try { $text = $latin1.GetString([IO.File]::ReadAllBytes($d.FullName)) } catch { continue }
                foreach ($c in $checks) {
                    foreach ($n in $c[3]) { if ($text.IndexOf("`0$n`0", [StringComparison]::Ordinal) -ge 0) { Add-Finding -Findings $Findings -Level $c[0] -Text $c[1] } }
                }
            }
        }

        function Get-Readiness([hashtable]$Findings, [string]$Tfm) {
            if ($Tfm -match '^(net\d+\.\d+|netcoreapp|netstandard)' -and $Tfm -notmatch '^net\d{2,3}$') { return 'AlreadyModern' }
            if ($Findings.Blocker.Count -gt 0) { return 'Hard' }
            if ($Findings.Work.Count -gt 0) { return 'Moderate' }
            return 'Straightforward'
        }

        function Out-Result([string]$Kind, [string]$Item, [string]$Name, [string]$Tfm, [string]$Style, [hashtable]$Findings) {
            [pscustomobject]@{
                ComputerName    = $computer
                Kind            = $Kind
                Name            = $Name
                Path            = $Item
                TargetFramework = $Tfm
                ProjectStyle    = $Style
                Readiness       = Get-Readiness -Findings $Findings -Tfm $Tfm
                Blockers        = $Findings.Blocker.ToArray()
                Work            = $Findings.Work.ToArray()
                Notes           = $Findings.Note.ToArray()
            }
        }

        $done = @{}
        $stack = New-Object -TypeName 'System.Collections.Generic.Stack[string]'
        foreach ($r in $roots) { $stack.Push($r) }
        while ($stack.Count -gt 0) {
            $dir = $stack.Pop()
            $folder = Read-Folder -Path $dir -Exclude $exclude
            if (-not $folder) { continue }
            $files = $folder.Files

            # ---- Projects ----
            $projects = @($files | Where-Object { $_.Extension -in @('.csproj', '.vbproj') })
            foreach ($proj in $projects) {
                try {
                    $f = New-Finding
                    $x = Read-Xml -File $proj.FullName
                    $root = $x.DocumentElement
                    $style = if ($root.GetAttribute('Sdk')) { 'Sdk' } else { 'Legacy' }
                    $tfmNode = $x.SelectSingleNode("//*[local-name()='TargetFramework' or local-name()='TargetFrameworks' or local-name()='TargetFrameworkVersion']")
                    $tfm = if ($tfmNode) { $tfmNode.InnerText.Trim() } else { '' }
                    if ($tfm -match '^v(\d)\.(\d)(\.(\d))?$') { $tfm = "net$($Matches[1])$($Matches[2])$($Matches[4])" }
                    if ($tfm -match ';') {
                        # Multi-targeted: rate the oldest .NET Framework target, if any.
                        $fx = @($tfm.Split(';') | Where-Object { $_ -match '^net\d{2,3}$' })
                        $tfm = if ($fx.Count) { $fx[0] } else { $tfm.Split(';')[0] }
                    }
                    if ($style -eq 'Legacy') { Add-Finding -Findings $f -Level 'Work' -Text 'Legacy project file (convert to SDK style)' }
                    if (Test-Path -LiteralPath (Join-Path -Path $proj.DirectoryName -ChildPath 'packages.config')) { Add-Finding -Findings $f -Level 'Work' -Text 'packages.config (move to PackageReference)' }
                    foreach ($ref in @($x.SelectNodes("//*[local-name()='Reference']"))) {
                        $inc = ($ref.GetAttribute('Include') -split ',')[0]
                        if ($inc -eq 'System.Web') { Add-Finding -Findings $f -Level 'Work' -Text 'System.Web (HttpContext.Current and similar)' }
                        foreach ($c in $checks) { if ($c[3] -contains $inc) { Add-Finding -Findings $f -Level $c[0] -Text $c[1] } }
                    }
                    foreach ($src in @(Get-Tree -Root $proj.DirectoryName -Max 5000)) {
                        switch -Regex ($src.Extension) {
                            '^\.(aspx|ascx|master)$' { Add-Finding -Findings $f -Level 'Blocker' -Text 'ASP.NET Web Forms'; break }
                            '^\.svc$' { Add-Finding -Findings $f -Level 'Blocker' -Text 'WCF service (server side)'; break }
                            '^\.asmx$' { Add-Finding -Findings $f -Level 'Work' -Text 'ASMX web services (move to ASP.NET Core or gRPC)'; break }
                            '^\.(xoml|xamlx)$' { Add-Finding -Findings $f -Level 'Blocker' -Text 'Windows Workflow Foundation'; break }
                            '^\.(cs|vb)$' {
                                if ($src.Length -gt 2MB) { break }
                                $code = [IO.File]::ReadAllText($src.FullName)
                                foreach ($c in $checks) { if ($code -match $c[2]) { Add-Finding -Findings $f -Level $c[0] -Text $c[1] } }
                            }
                        }
                    }
                    $done[$proj.DirectoryName] = $true
                    Out-Result -Kind 'Project' -Item $proj.FullName -Name $proj.BaseName -Tfm $tfm -Style $style -Findings $f
                }
                catch { Write-Warning -Message "${computer}: could not read $($proj.FullName) ($($_.Exception.GetBaseException().Message))" }
            }
            if ($projects.Count -gt 0) { continue }

            # ---- Deployed web apps ----
            $webConfig = $files | Where-Object { $_.Name -eq 'web.config' } | Select-Object -First 1
            $hasBin = Test-Path -LiteralPath (Join-Path -Path $dir -ChildPath 'bin') -PathType Container
            $content = @($files | Where-Object { $_.Extension -in @('.aspx', '.ascx', '.master', '.svc', '.asmx', '.asax', '.cshtml', '.vbhtml', '.xamlx') })
            if ($webConfig -and ($hasBin -or $content.Count -gt 0) -and -not $done.ContainsKey($dir)) {
                try {
                    $f = New-Finding
                    $x = Read-Xml -File $webConfig.FullName
                    $tfm = ''
                    $comp = $x.SelectSingleNode('/configuration/system.web/compilation')
                    $rt = $x.SelectSingleNode('/configuration/system.web/httpRuntime')
                    if ($rt -and $rt.GetAttribute('targetFramework')) { $tfm = $rt.GetAttribute('targetFramework') }
                    elseif ($comp -and $comp.GetAttribute('targetFramework')) { $tfm = $comp.GetAttribute('targetFramework') }
                    if ($tfm -match '^(\d)\.(\d)(\.(\d))?$') { $tfm = "net$($Matches[1])$($Matches[2])$($Matches[4])" }
                    if ($x.SelectSingleNode("/configuration/system.webServer/handlers/add[starts-with(@modules,'AspNetCoreModule')] | /configuration/location/system.webServer/handlers/add[starts-with(@modules,'AspNetCoreModule')]")) {
                        $rc = @($files | Where-Object { $_.Name -like '*.runtimeconfig.json' }) | Select-Object -First 1
                        $tfm = 'netcoreapp'
                        if ($rc) {
                            try { $j = Get-Content -LiteralPath $rc.FullName -Raw | ConvertFrom-Json; if ($j.runtimeOptions.PSObject.Properties.Name -contains 'tfm') { $tfm = [string]$j.runtimeOptions.tfm } } catch { }
                        }
                    }
                    else {
                        $tree = @(Get-Tree -Root $dir -Max 20000)
                        if ($tree | Where-Object { $_.Extension -in @('.aspx', '.ascx', '.master') }) { Add-Finding -Findings $f -Level 'Blocker' -Text 'ASP.NET Web Forms' }
                        if ($tree | Where-Object { $_.Extension -eq '.svc' }) { Add-Finding -Findings $f -Level 'Blocker' -Text 'WCF service (server side)' }
                        if ($tree | Where-Object { $_.Extension -eq '.asmx' }) { Add-Finding -Findings $f -Level 'Work' -Text 'ASMX web services (move to ASP.NET Core or gRPC)' }
                        if ($tree | Where-Object { $_.Extension -in @('.xamlx', '.xoml') }) { Add-Finding -Findings $f -Level 'Blocker' -Text 'Windows Workflow Foundation' }
                        if ($x.SelectSingleNode('/configuration/system.serviceModel/services/service')) { Add-Finding -Findings $f -Level 'Blocker' -Text 'WCF service (server side)' }
                        if ($x.SelectSingleNode('/configuration/system.serviceModel/client/endpoint')) { Add-Finding -Findings $f -Level 'Note' -Text 'WCF client (use the System.ServiceModel client packages)' }
                        if ($x.SelectSingleNode("/configuration/system.web/membership[@defaultProvider] | /configuration/system.web/roleManager[@enabled='true']")) { Add-Finding -Findings $f -Level 'Work' -Text 'ASP.NET Membership or Role providers' }
                        if ($x.SelectSingleNode('/configuration/system.web/trust[@level]') -and $x.SelectSingleNode('/configuration/system.web/trust').GetAttribute('level') -ne 'Full') { Add-Finding -Findings $f -Level 'Blocker' -Text 'Code Access Security' }
                        if ($x.SelectSingleNode('/configuration/system.runtime.remoting')) { Add-Finding -Findings $f -Level 'Blocker' -Text '.NET Remoting' }
                        Add-Finding -Findings $f -Level 'Work' -Text 'System.Web (HttpContext.Current and similar)'
                        Test-Binaries -Findings $f -Bin (Join-Path -Path $dir -ChildPath 'bin')
                    }
                    $done[$dir] = $true
                    Out-Result -Kind 'WebApp' -Item $dir -Name (Split-Path -Path $dir -Leaf) -Tfm $tfm -Style '' -Findings $f
                }
                catch { Write-Warning -Message "${computer}: could not read $($webConfig.FullName) ($($_.Exception.GetBaseException().Message))" }
                continue
            }

            # ---- Deployed exe apps (.NET Framework apps have an .exe.config) ----
            foreach ($cfg in @($files | Where-Object { $_.Name -like '*.exe.config' })) {
                $exe = Join-Path -Path $dir -ChildPath ($cfg.Name -replace '\.config$', '')
                if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { continue }
                $rcPath = Join-Path -Path $dir -ChildPath (($cfg.Name -replace '\.exe\.config$', '') + '.runtimeconfig.json')
                try {
                    $f = New-Finding
                    $tfm = ''
                    if (Test-Path -LiteralPath $rcPath -PathType Leaf) {
                        $tfm = 'netcoreapp'
                        try { $j = Get-Content -LiteralPath $rcPath -Raw | ConvertFrom-Json; if ($j.runtimeOptions.PSObject.Properties.Name -contains 'tfm') { $tfm = [string]$j.runtimeOptions.tfm } } catch { }
                    }
                    else {
                        $x = Read-Xml -File $cfg.FullName
                        $sr = $x.SelectSingleNode('/configuration/startup/supportedRuntime[@sku]')
                        if ($sr -and $sr.GetAttribute('sku') -match 'Version=v(\d)\.(\d)(\.(\d))?') { $tfm = "net$($Matches[1])$($Matches[2])$($Matches[4])" }
                        elseif ($x.SelectSingleNode("/configuration/startup/supportedRuntime[@version='v2.0.50727']")) { $tfm = 'net35' }
                        else { $tfm = 'net4x' }
                        if ($x.SelectSingleNode('/configuration/system.serviceModel/services/service')) { Add-Finding -Findings $f -Level 'Blocker' -Text 'WCF service (server side)' }
                        if ($x.SelectSingleNode('/configuration/system.serviceModel/client/endpoint')) { Add-Finding -Findings $f -Level 'Note' -Text 'WCF client (use the System.ServiceModel client packages)' }
                        if ($x.SelectSingleNode('/configuration/system.runtime.remoting')) { Add-Finding -Findings $f -Level 'Blocker' -Text '.NET Remoting' }
                        Test-Binaries -Findings $f -Bin $dir
                    }
                    Out-Result -Kind 'App' -Item $exe -Name ([IO.Path]::GetFileNameWithoutExtension($exe)) -Tfm $tfm -Style '' -Findings $f
                }
                catch { Write-Warning -Message "${computer}: could not read $($cfg.FullName) ($($_.Exception.GetBaseException().Message))" }
            }
            # A project or web app was handled above with its whole tree. Anything else: keep looking further down.
            foreach ($d in $folder.Folders) { $stack.Push($d) }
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
    Invoke-PathGroup -Groups $groups -Worker $Worker -Remoting $remoting -Options @{ Exclude = $Exclude } | Add-OutputType -TypeName 'ServerGuard.DotNetMigrationReadiness'
}
