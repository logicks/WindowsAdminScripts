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

function Invoke-TargetScript {
    # Runs a script block on this machine, or on other machines through WinRM (-ComputerName) or SSH (-HostName).
    # The script block gets $Options as its only argument. Remote results lose the properties that remoting adds,
    # so they look the same as local results. Without -ComputerName and -HostName the script block runs here.
    param(
        [Parameter(Mandatory = $true)]
        [scriptblock]$ScriptBlock,

        [hashtable]$Options = @{},

        [string[]]$ComputerName,

        [System.Management.Automation.PSCredential]$Credential,

        [switch]$UseSSL,

        [string]$ConfigurationName,

        [string[]]$HostName,

        [string]$UserName,

        [string]$KeyFilePath
    )
    $remoteProperties = 'PSComputerName', 'RunspaceId', 'PSShowComputerName'
    # This machine runs the script block itself, without remoting, also when it was named, for example by objects
    # that a local Get-IisApplication run returned.
    $thisMachine = [Environment]::MachineName
    $isLocal = { param($Name) $Name -in '.', 'localhost', $thisMachine -or $Name -like "$thisMachine.*" }
    $named = @($ComputerName | Where-Object { $_ } | Select-Object -Unique)
    $ComputerName = @($named | Where-Object { -not (& $isLocal $_) })
    $runHere = $named.Count -gt $ComputerName.Count
    $HostName = @($HostName | Where-Object { $_ } | Select-Object -Unique)
    if ($ComputerName.Count -gt 0) {
        $p = @{ ComputerName = $ComputerName; ScriptBlock = $ScriptBlock; ArgumentList = @($Options); ErrorAction = 'Continue' }
        if ($Credential) { $p.Credential = $Credential }
        if ($UseSSL) { $p.UseSSL = $true }
        if ($ConfigurationName) { $p.ConfigurationName = $ConfigurationName }
        Invoke-Command @p | Select-Object -Property * -ExcludeProperty $remoteProperties
    }
    if ($HostName.Count -gt 0) {
        if ($PSVersionTable.PSVersion.Major -lt 7) { throw '-HostName needs PowerShell 7 or later.' }
        $p = @{ HostName = $HostName; ScriptBlock = $ScriptBlock; ArgumentList = @($Options); ErrorAction = 'Continue' }
        if ($UserName) { $p.UserName = $UserName }
        if ($KeyFilePath) { $p.KeyFilePath = $KeyFilePath }
        Invoke-Command @p | Select-Object -Property * -ExcludeProperty $remoteProperties
    }
    if ($runHere -or ($ComputerName.Count -eq 0 -and $HostName.Count -eq 0)) { & $ScriptBlock $Options }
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
        try { $hash = -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($formats[$t]))[0..7] | ForEach-Object { $_.ToString('x2') }) }
        finally { $sha.Dispose() }
        $folder = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath 'ServerGuard'
        New-Item -ItemType Directory -Path $folder -Force -WhatIf:$false -Confirm:$false | Out-Null
        $file = Join-Path -Path $folder -ChildPath "$t.$hash.Format.ps1xml"
        if (-not (Test-Path -LiteralPath $file)) { [IO.File]::WriteAllText($file, $formats[$t]) }
        Update-FormatData -PrependPath $file
    }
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

    $groups = [ordered]@{}

    # Runs the worker once for each set of servers, with the paths that were piped in for those servers.
    # Apps from Get-IisApplication and services from Get-DotNetServiceIdentity are scanned on the server they came from.
    function Invoke-Worker([scriptblock]$Block, [hashtable]$Options) {
        foreach ($key in $groups.Keys) {
            $groupOptions = $Options.Clone()
            $groupOptions.Path = @($groups[$key] | Select-Object -Unique)
            $remoting = @{
                ComputerName = @($key -split ',' | Where-Object { $_ }); Credential = $Credential; UseSSL = $UseSSL
                ConfigurationName = $ConfigurationName; HostName = $HostName; UserName = $UserName; KeyFilePath = $KeyFilePath
            }
            Invoke-TargetScript -ScriptBlock $Block -Options $groupOptions @remoting
        }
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
    $key = @($ComputerName | Where-Object { $_ }) -join ','
    if (-not $groups.Contains($key)) { $groups[$key] = New-Object -TypeName 'System.Collections.Generic.List[string]' }
    foreach ($p in @($Path)) { if ($p) { $groups[$key].Add($p) } }
}

end {
    if ($cancelled) { return }
    Invoke-Worker -Block $Worker -Options @{ Exclude = $Exclude } | Add-OutputType -TypeName 'ServerGuard.DotNetMigrationReadiness'
}
