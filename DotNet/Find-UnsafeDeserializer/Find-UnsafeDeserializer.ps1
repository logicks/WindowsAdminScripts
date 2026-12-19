# This file is generated from Module/ServerGuard/Public/DotNet/Find-UnsafeDeserializer.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Finds .NET assemblies that use serializers known to allow remote code execution, such as BinaryFormatter.

.DESCRIPTION
    Some .NET serializers create any type named in the data they read. If an attacker can send that data, they can
    often run code on the server. Microsoft marks these serializers as dangerous and has removed BinaryFormatter from
    .NET 9. This script reads the metadata of every assembly under the folders you give and reports the ones that
    reference these types. It never loads or runs the assemblies. Nothing is changed.

    What it looks for:
      Critical  BinaryFormatter, SoapFormatter, NetDataContractSerializer, LosFormatter, ObjectStateFormatter,
                BinaryMessageFormatter. The assembly calls Deserialize on it.
      High      The same types, referenced without a Deserialize call that can be seen in metadata.
      High      JavaScriptSerializer with SimpleTypeResolver.
      Medium    Json.NET TypeNameHandling, XamlReader, ActivitySurrogateSelector and DataSet or DataTable
                ReadXml. These are only unsafe with some settings or with untrusted input, so check how they are
                used.

    On PowerShell 7 the script reads the metadata tables with System.Reflection.Metadata, so it sees each type
    reference and each Deserialize call exactly. Windows PowerShell 5.1 has no metadata reader, so there the script
    searches the metadata for the type names instead. Those results have Method TextScan and do not show whether
    Deserialize is called.

    A finding means the assembly can use the type. It does not prove that untrusted data reaches it. Use the
    results to decide which code to review.

.PARAMETER Path
    Folders or files to search on each target. Accepts pipeline input. Default on Windows: C:\inetpub, Program
    Files and Program Files (x86). Default on Linux: /opt, /srv, /var/www and /usr/local.

.PARAMETER Exclude
    Folder names to skip anywhere in the tree. Default: .git, node_modules, obj, ref.

.PARAMETER IncludeFrameworkAssemblies
    Also scan assemblies whose name starts with System. or Microsoft. Off by default, because the .NET libraries
    themselves reference these types.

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
    .\Find-UnsafeDeserializer.ps1 -Path D:\Sites
    Lists the assemblies under D:\Sites that use a dangerous serializer.

.EXAMPLE
    .\Find-UnsafeDeserializer.ps1 -ComputerName WEB01, WEB02 | Where-Object { $_.Severity -eq 'Critical' }
    Shows only the assemblies that call Deserialize on a dangerous serializer, on two IIS servers.

.EXAMPLE
    .\Get-DotNetServiceIdentity.ps1 -ComputerName APP01 | Where-Object { $_.Folder } | .\Find-UnsafeDeserializer.ps1
    Checks the folder of every .NET service on APP01.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('FullName', 'PhysicalPath', 'Folder')]
    [string[]]$Path,

    [string[]]$Exclude = @('.git', 'node_modules', 'obj', 'ref'),

    [switch]$IncludeFrameworkAssemblies,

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
    'ServerGuard.DotNetUnsafeDeserializer' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.DotNetUnsafeDeserializer</Name>
            <ViewSelectedBy><TypeName>ServerGuard.DotNetUnsafeDeserializer</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Severity</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Type</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Method</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Assembly</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Path</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Severity</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Type</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Method</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Assembly</PropertyName></TableColumnItem>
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
    Register-OutputFormat -TypeName 'ServerGuard.DotNetUnsafeDeserializer'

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
            else { $roots = @('/opt', '/srv', '/var/www', '/usr/local') }
        }
        $roots = @($roots | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
        $exclude = @($Options.Exclude)

        # Namespace, type, severity, member that makes it worse, and why it matters.
        $rules = @(
            @('System.Runtime.Serialization.Formatters.Binary', 'BinaryFormatter', 'High', 'Deserialize|UnsafeDeserialize|UnsafeDeserializeMethodResponse', 'BinaryFormatter can run code from the data it reads. Replace it with System.Text.Json or another safe serializer.'),
            @('System.Runtime.Serialization.Formatters.Soap', 'SoapFormatter', 'High', 'Deserialize', 'SoapFormatter can run code from the data it reads. Replace it.'),
            @('System.Runtime.Serialization', 'NetDataContractSerializer', 'High', 'Deserialize|ReadObject', 'NetDataContractSerializer trusts type names in the data. Use DataContractSerializer with known types.'),
            @('System.Web.UI', 'LosFormatter', 'High', 'Deserialize', 'LosFormatter can run code from the data it reads. Never use it on data from users.'),
            @('System.Web.UI', 'ObjectStateFormatter', 'High', 'Deserialize', 'ObjectStateFormatter can run code from the data it reads. Never use it on data from users.'),
            @('System.Messaging', 'BinaryMessageFormatter', 'High', 'Read', 'BinaryMessageFormatter uses BinaryFormatter. Use XmlMessageFormatter with known types.'),
            @('System.Web.Script.Serialization', 'SimpleTypeResolver', 'High', '', 'JavaScriptSerializer with SimpleTypeResolver trusts type names in the data. Remove the type resolver.'),
            @('Newtonsoft.Json', 'TypeNameHandling', 'Medium', '', 'Json.NET is unsafe when TypeNameHandling is not None and the data is untrusted. Check the setting, or use a SerializationBinder that allows only known types.'),
            @('System.Windows.Markup', 'XamlReader', 'Medium', 'Load|Parse', 'XamlReader can create any type. Never load XAML from untrusted input.'),
            @('System.Workflow.ComponentModel.Serialization', 'ActivitySurrogateSelector', 'Medium', '', 'ActivitySurrogateSelector is a known gadget for BinaryFormatter exploits.'),
            @('System.Data', 'DataSet', 'Medium', 'ReadXml|ReadXmlSchema', 'DataSet.ReadXml on untrusted data can create unexpected types. See the DataSet and DataTable security guidance.'),
            @('System.Data', 'DataTable', 'Medium', 'ReadXml|ReadXmlSchema', 'DataTable.ReadXml on untrusted data can create unexpected types. See the DataSet and DataTable security guidance.')
        )

        $useSrm = $false
        try { $null = [System.Reflection.Metadata.MetadataReader]; $null = [System.Reflection.PortableExecutable.PEReader]; $useSrm = $true } catch { }
        $latin1 = [Text.Encoding]::GetEncoding(28591)

        function Test-Metadata([IO.FileInfo]$File) {
            $fs = [IO.File]::Open($File.FullName, 'Open', 'Read', 'ReadWrite')
            try {
                $pe = New-Object -TypeName System.Reflection.PortableExecutable.PEReader -ArgumentList $fs
                try {
                    if (-not $pe.HasMetadata) { return }
                    $md = [System.Reflection.Metadata.PEReaderExtensions]::GetMetadataReader($pe)
                    if ($md.IsAssembly) { $asm = $md.GetString($md.GetAssemblyDefinition().Name) } else { $asm = $File.BaseName }
                    $refs = @{}
                    foreach ($h in $md.TypeReferences) {
                        $tr = $md.GetTypeReference($h)
                        $key = $md.GetString($tr.Namespace) + '.' + $md.GetString($tr.Name)
                        $refs[[System.Reflection.Metadata.Ecma335.MetadataTokens]::GetToken([System.Reflection.Metadata.EntityHandle]$h)] = $key
                    }
                    $calls = @{}
                    foreach ($h in $md.MemberReferences) {
                        $mr = $md.GetMemberReference($h)
                        if ($mr.Parent.Kind -ne [System.Reflection.Metadata.HandleKind]::TypeReference) { continue }
                        $tok = [System.Reflection.Metadata.Ecma335.MetadataTokens]::GetToken($mr.Parent)
                        if (-not $refs.ContainsKey($tok)) { continue }
                        $t = $refs[$tok]
                        if (-not $calls.ContainsKey($t)) { $calls[$t] = New-Object -TypeName 'System.Collections.Generic.List[string]' }
                        $calls[$t].Add($md.GetString($mr.Name))
                    }
                    $names = @($refs.Values)
                    foreach ($r in $rules) {
                        $full = "$($r[0]).$($r[1])"
                        if ($names -notcontains $full) { continue }
                        $members = @()
                        if ($calls.ContainsKey($full)) { $members = @($calls[$full] | Select-Object -Unique) }
                        $severity = $r[2]
                        $called = $null
                        if ($r[3]) {
                            $called = [bool]($members | Where-Object { $_ -match "^($($r[3]))$" })
                            # DataSet and DataTable are everywhere. Only ReadXml on them is worth a look.
                            if (-not $called -and $r[1] -in @('DataSet', 'DataTable')) { continue }
                            if ($called -and $severity -eq 'High') { $severity = 'Critical' }
                        }
                        [pscustomobject]@{
                            ComputerName = $computer
                            Path = $File.FullName
                            Assembly = $asm
                            Type = $full
                            Severity = $severity
                            CallsDeserialize = $called
                            MembersUsed = ($members -join ', ')
                            Method = 'Metadata'
                            Detail = $r[4]
                        }
                    }
                }
                finally { $pe.Dispose() }
            }
            finally { $fs.Dispose() }
        }

        function Test-Text([IO.FileInfo]$File) {
            if ($File.Length -gt 200MB) { return }
            $bytes = [IO.File]::ReadAllBytes($File.FullName)
            if ($bytes.Length -lt 64 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) { return }
            $text = $latin1.GetString($bytes)
            if ($text.IndexOf('BSJB', [StringComparison]::Ordinal) -lt 0) { return }    # no CLI metadata
            foreach ($r in $rules) {
                if ($r[1] -in @('DataSet', 'DataTable')) { continue }
                # Names in the #Strings heap end with a zero byte. Compilers may share the end of one string with another, so
                # the type name may follow a zero byte or the "_" of a set_ or get_ name.
                if ($text.IndexOf("`0$($r[1])`0", [StringComparison]::Ordinal) -lt 0 -and $text.IndexOf("_$($r[1])`0", [StringComparison]::Ordinal) -lt 0) { continue }
                if ($text.IndexOf("$($r[0])`0", [StringComparison]::Ordinal) -lt 0) { continue }
                [pscustomobject]@{
                    ComputerName = $computer
                    Path = $File.FullName
                    Assembly = $File.BaseName
                    Type = "$($r[0]).$($r[1])"
                    Severity = $r[2]
                    CallsDeserialize = $null
                    MembersUsed = ''
                    Method = 'TextScan'
                    Detail = $r[4]
                }
            }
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

        # A root can also be a single file.
        $rootFiles = @($roots | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | ForEach-Object { Get-Item -LiteralPath $_ -Force })
        $rootFolders = @($roots | Where-Object { Test-Path -LiteralPath $_ -PathType Container })
        foreach ($e in @($rootFiles) + @(Get-FolderFile -Root $rootFolders -Exclude $exclude)) {
            if ($e.Extension -notin @('.dll', '.exe')) { continue }
            if (-not $Options.IncludeFrameworkAssemblies -and $e.Name -match '^(System|Microsoft|mscorlib|netstandard)\.') { continue }
            try {
                if ($useSrm) { Test-Metadata -File $e } else { Test-Text -File $e }
            }
            catch { Write-Verbose -Message "Could not read $($e.FullName) ($($_.Exception.GetBaseException().Message))" }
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
    if (-not $ComputerName -and -not $HostName -and $PSVersionTable.PSVersion.Major -lt 6) {
        Write-Warning -Message 'Windows PowerShell has no metadata reader, so the scan searches for type names only. Run it in PowerShell 7 for exact results.'
    }
    Invoke-Worker -Block $Worker -Options @{ Exclude = $Exclude; IncludeFrameworkAssemblies = [bool]$IncludeFrameworkAssemblies } | Add-OutputType -TypeName 'ServerGuard.DotNetUnsafeDeserializer'
}
