# This file is generated from Module/ServerGuard/Public/IIS/Test-MachineKeyExposure.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Checks the ASP.NET machine keys on one or more IIS servers against Microsoft's list of publicly disclosed keys.

.DESCRIPTION
    Microsoft found more than 3,000 ASP.NET machine keys published in code samples, documentation and public
    repositories, and saw attackers use them for ViewState code injection. Microsoft published SHA-256 hashes of
    those keys. This script compares the keys on your servers with that list. Nothing is changed.

    1. The hash list is downloaded once, on the machine running the script, from Microsoft's GitHub repository
       (microsoft/mstic, RapidReleaseTI/MachineKeys.csv). Use -HashListPath for a copy you downloaded yourself,
       for example on a server with no internet access. The target servers don't need internet access.
    2. On each server it finds every <machineKey> element in the .NET Framework machine.config and root web.config
       files and in every web.config under the IIS sites (or under -Path), including <location> tags and files
       that a configSource attribute points to. Encrypted sections are decrypted in memory to check them.
    3. Each explicit validationKey and decryptionKey is hashed the same way Microsoft's list is (SHA-256 of the
       key in upper case) and looked up. The keys themselves are never shown or logged.

    Keys set to AutoGenerate are made by Windows for each server and can't be on the list.

    It returns one object per <machineKey> element, with Disclosed set when either key is on the list. Elements
    from Get-MachineKey can be piped in instead of server names. They are then checked on the machine running
    the script, without reading the servers again. The objects can be piped on to Rotate-MachineKey.

    If a key is on the list, treat the server as possibly compromised. Check it for signs of compromise first, then
    replace the key with Rotate-MachineKey.ps1. Rotating the key alone does not remove a backdoor an attacker may
    already have left. See "Code injection attacks using publicly disclosed ASP.NET machine keys" on the Microsoft
    Security Blog.

.PARAMETER InputObject
    Elements from Get-MachineKey, or server names. Takes pipeline input.

.PARAMETER ComputerName
    Servers to check through PowerShell remoting. Without it the local server is checked.

.PARAMETER Path
    Optional. Files or folders to check instead of automatic discovery. Folders are searched recursively for
    web.config files.

.PARAMETER HashListPath
    A local copy of MachineKeys.csv to use instead of downloading it.

.PARAMETER HashListUri
    Where to download the hash list from. Default: Microsoft's file on GitHub.

.PARAMETER FailOnExposure
    End with an error when any disclosed key is found, so a scheduled task or pipeline can flag it.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Test-MachineKeyExposure.ps1
    Checks every machine key on this server.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Test-MachineKeyExposure.ps1 -ComputerName $farm -FailOnExposure -AcceptDisclaimer
    Checks both servers and ends with an error if either uses a disclosed key.

.EXAMPLE
    .\Test-MachineKeyExposure.ps1 -HashListPath 'D:\Tools\MachineKeys.csv' -Path 'D:\Sites'
    Checks the web.config files under D:\Sites with a hash list that was copied to the server by hand.

.EXAMPLE
    Get-MachineKey -ComputerName $farm | Test-MachineKeyExposure | Where-Object { $_.Disclosed } | Rotate-MachineKey -WebFarm
    Replaces every disclosed key on the farm, with the same new key on every member.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.

.LINK
    https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/

.LINK
    https://github.com/microsoft/mstic/tree/master/RapidReleaseTI
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true)]
    [object]$InputObject,

    [string[]]$ComputerName,

    [string[]]$Path,

    [string]$HashListPath,

    [string]$HashListUri = 'https://raw.githubusercontent.com/microsoft/mstic/master/RapidReleaseTI/MachineKeys.csv',

    [switch]$FailOnExposure,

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
    'ServerGuard.MachineKeyExposure' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.MachineKeyExposure</Name>
            <ViewSelectedBy><TypeName>ServerGuard.MachineKeyExposure</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>Result</Label></TableColumnHeader>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>KeyType</Label></TableColumnHeader>
                    <TableColumnHeader><Label>KeyId</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Location</Label></TableColumnHeader>
                    <TableColumnHeader><Label>File</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>Result</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>KeyType</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>KeyId</PropertyName></TableColumnItem>
                            <TableColumnItem><ScriptBlock>$l = $_.Location; if ($l -eq &apos;(file root)&apos;) { $l = &apos;&apos; }; if ($_.Encrypted) { ($l + &apos; (encrypted)&apos;).Trim() } else { $l }</ScriptBlock></TableColumnItem>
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
    Register-OutputFormat -TypeName 'ServerGuard.MachineKeyExposure'
    $elements = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $computers = New-Object -TypeName 'System.Collections.Generic.List[string]'
    foreach ($c in @($ComputerName)) { if ($c) { $computers.Add($c) } }
    $failedServers = New-Object -TypeName 'System.Collections.Generic.List[string]'

#region Worker: runs on each target server (locally or through Invoke-Command) -------------------------------
$Worker = {
    param(
        # Mode                'Discover' (read-only) or 'Apply'
        # KeyMap              Id -> @{ ValidationKey; DecryptionKey }  (web farm: generated centrally)
        # GenerateMissing     standalone: generate keys for ids not in KeyMap
        # Path, IncludeAutoGenerate, Stamp, RestartIIS
        # Only                elements to work on, as "SERVER|file|KeyId" (piped in). Other elements are left alone.
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    $Mode                = [string]$Options['Mode']
    $KeyMap              = $Options['KeyMap']
    $GenerateMissing     = [bool]$Options['GenerateMissing']
    $Path                = [string[]]$Options['Path']
    $IncludeAutoGenerate = [bool]$Options['IncludeAutoGenerate']
    $Stamp               = [string]$Options['Stamp']
    $RestartIIS          = [bool]$Options['RestartIIS']
    $SkipIds             = @($Options['SkipIds'] | Where-Object { $_ })    # current keys that are already the new keys (key file mode)
    $Only                = @($Options['Only'] | Where-Object { $_ })

    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    # Things the operator should know about but that do not stop the run (for example a folder that could not be searched).
    $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
    # -Path entries that do not exist on this server. These stop the run in phase 1.
    $missingPaths = New-Object -TypeName 'System.Collections.Generic.List[string]'

    function New-HexKey([int]$ByteCount) {
        $bytes = New-Object -TypeName 'byte[]' -ArgumentList $ByteCount
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
        -join ($bytes | ForEach-Object { $_.ToString('X2') })
    }

    function Split-KeyValue([string]$Value) {
        # ASP.NET accepts ",IsolateApps" and ",IsolateByAppId" after a key value, for explicit keys as well as
        # AutoGenerate. The modifiers are kept as they are and only the key in front of them is replaced.
        $suffix = ''
        $m = [regex]::Match($Value, '(?i)(\s*,\s*(IsolateApps|IsolateByAppId))+\s*$')
        if ($m.Success) { $suffix = $m.Value; $Value = $Value.Substring(0, $m.Index) }
        return @{ Key = $Value; Suffix = $suffix }
    }

    function Get-Sha256Hex([string]$Text) {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)) } finally { $sha.Dispose() }
        -join ($h | ForEach-Object { $_.ToString('x2') })
    }

    function Test-ExplicitKey([string]$Value) {
        return ($Value -match '^[0-9A-Fa-f]+$') -and ($Value.Length % 2 -eq 0)
    }

    function Get-DefaultByteCount([string]$Kind, [string]$Algorithm) {
        if ($Kind -eq 'decryption') {
            switch -Regex ($Algorithm) { '^DES$' { return 8 } '^3DES$' { return 24 } default { return 32 } }
        }
        switch -Regex ($Algorithm) { '^HMACSHA(384|512)$' { return 128 } default { return 64 } }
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

    function Get-IisPhysicalPaths {
        # Reads applicationHost.config directly. This works the same in Windows PowerShell 5.1 and PowerShell 7,
        # where loading Microsoft.Web.Administration.dll is not reliable. Sysnative covers a 32-bit host process.
        $fallback = @("$env:SystemDrive\inetpub")
        $doc = Get-IisConfig
        if (-not $doc) {
            $warnings.Add("The IIS site list could not be read. Only $($fallback -join ', ') was searched. Use -Path if sites live elsewhere.")
            return $fallback
        }
        $paths = @($doc.SelectNodes('/configuration/system.applicationHost/sites/site/application/virtualDirectory/@physicalPath') |
            ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Value) } |
            Where-Object { $_ })
        if ($paths.Count -eq 0) {
            $warnings.Add("No sites were found in applicationHost.config. Only $($fallback -join ', ') was searched.")
            return $fallback
        }
        return $paths
    }

    function Get-ConfigFiles {
        $files = New-Object -TypeName 'System.Collections.Generic.List[string]'
        $folders = New-Object -TypeName 'System.Collections.Generic.List[string]'
        if ($Only.Count -gt 0) {
            # Only the files of the elements piped in for this server.
            foreach ($o in $Only) {
                $parts = $o.Split('|')
                if ($parts[0] -ne $env:COMPUTERNAME) { continue }
                if (Test-Path -LiteralPath $parts[1] -PathType Leaf) { $files.Add($parts[1]) } else { $missingPaths.Add($parts[1]) }
            }
        }
        elseif ($Path) {
            foreach ($p in $Path) {
                if (Test-Path -LiteralPath $p -PathType Leaf) { $files.Add((Resolve-Path -LiteralPath $p).ProviderPath) }
                elseif (Test-Path -LiteralPath $p -PathType Container) { $folders.Add((Resolve-Path -LiteralPath $p).ProviderPath) }
                else { $missingPaths.Add($p) }
            }
        }
        else {
            foreach ($f in @(Get-FrameworkConfigFiles -Names @('machine.config', 'web.config'))) { $files.Add($f) }
            foreach ($p in (Get-IisPhysicalPaths | Sort-Object -Unique)) {
                if (Test-Path -LiteralPath $p -PathType Container) { $folders.Add($p) }
                else { $warnings.Add("The IIS folder $p can't be reached from this session, so it was not searched. (Content on a file share is not reachable through PowerShell remoting. Run the script on the server itself for that content.)") }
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

    function Get-ElementLocation([System.Xml.XmlElement]$Node) {
        $loc = $Node.SelectSingleNode("ancestor::*[local-name()='location'][1]")
        if ($loc -and $loc.Attributes['path']) { return "location path='" + $loc.Attributes['path'].Value + "'" }
        return '(file root)'
    }

    $providerCache = @{}
    function Get-ProtectionProvider([string]$Name, [System.Xml.XmlDocument]$Doc) {
        # Finds the protected configuration provider by name (in the file itself, the root web.config or
        # machine.config) and returns an initialized provider. Decryption and encryption happen in memory.
        if ($providerCache.ContainsKey($Name)) { return $providerCache[$Name] }
        $settings = $null
        $fromMachine = $false
        $xpath = "/configuration/configProtectedData/providers/add"
        foreach ($n in @($Doc.SelectNodes($xpath))) { if ($n.GetAttribute('name') -eq $Name) { $settings = $n; break } }
        if (-not $settings) {
            foreach ($fw in @('Framework64', 'Framework')) {
                foreach ($cfg in @('web.config', 'machine.config')) {
                    $f = Join-Path -Path $env:windir -ChildPath "Microsoft.NET\$fw\v4.0.30319\Config\$cfg"
                    if (-not $settings -and (Test-Path -LiteralPath $f -PathType Leaf)) {
                        $x = New-Object -TypeName System.Xml.XmlDocument
                        $x.Load($f)
                        foreach ($n in @($x.SelectNodes($xpath))) { if ($n.GetAttribute('name') -eq $Name) { $settings = $n; $fromMachine = $true; break } }
                    }
                }
            }
        }
        if (-not $settings) { throw "the protection provider '$Name' is not defined on this server" }

        $type = $settings.GetAttribute('type')
        $typeName = if ($type -like '*RsaProtectedConfigurationProvider*') { 'System.Configuration.RsaProtectedConfigurationProvider' }
                    elseif ($type -like '*DpapiProtectedConfigurationProvider*') { 'System.Configuration.DpapiProtectedConfigurationProvider' }
                    else { throw "the protection provider type '$type' is not supported" }
        if (-not ($typeName -as [type])) {
            foreach ($asm in @('System.Configuration', 'System.Configuration.ConfigurationManager')) {
                try { Add-Type -AssemblyName $asm -ErrorAction Stop } catch { }
                if ($typeName -as [type]) { break }
            }
        }
        if (-not ($typeName -as [type])) { throw "the type $typeName could not be loaded in this PowerShell version" }

        $provider = New-Object -TypeName $typeName
        $nvc = New-Object -TypeName System.Collections.Specialized.NameValueCollection
        foreach ($attr in @($settings.Attributes)) { if (@('name', 'type') -notcontains $attr.Name) { $nvc.Add($attr.Name, $attr.Value) } }
        $provider.Initialize($Name, $nvc)
        if ($fromMachine) { $providerCache[$Name] = $provider }
        return $provider
    }

    # ---- Permission check (runs before anything else) ----
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out = [pscustomobject]@{
        Server       = $env:COMPUTERNAME
        User         = $identity.Name
        IsAdmin      = $isAdmin
        PSVersion    = $PSVersionTable.PSVersion.ToString()
        Elements     = @()
        FilesChanged = 0
        BackupFolder = ''
        Warnings     = @()
        Error        = ''
    }
    if (-not $isAdmin) {
        $out.Error = "Session for '$($identity.Name)' is not running with administrator rights on this server."
        return $out
    }
    if (-not $KeyMap) { $KeyMap = @{} }

    # ---- Backups: -ListBackups and -Revert ----
    # Every rotation run writes manifest.json next to its backups. For each changed file it records the original
    # path, the backup file name, a hash of the backup (the file before rotation) and a hash of the file the
    # script wrote. A revert uses those hashes to check that the backup is intact and that the file on disk is
    # still the one the rotation wrote.
    function Get-FileSha256([string]$File) {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $fs = [IO.File]::OpenRead($File)
        try { $h = $sha.ComputeHash($fs) } finally { $fs.Dispose(); $sha.Dispose() }
        -join ($h | ForEach-Object { $_.ToString('x2') })
    }

    function Read-BackupManifest([string]$Folder) {
        $m = Join-Path -Path $Folder -ChildPath 'manifest.json'
        if (-not (Test-Path -LiteralPath $m -PathType Leaf)) { return $null }
        $json = Get-Content -LiteralPath $m -Raw | ConvertFrom-Json
        # The comma keeps a list of one file as a list, so .Count works on it.
        return , @($json.Files)
    }

    function Test-InScope([string]$File) {
        # With -Path, a revert only restores files that match a -Path entry or sit under a -Path folder.
        if (-not $Path) { return $true }
        foreach ($p in $Path) {
            $full = [IO.Path]::GetFullPath($p).TrimEnd('\', '/')
            if ($File.Equals($full, [StringComparison]::OrdinalIgnoreCase)) { return $true }
            if ($File.StartsWith($full + '\', [StringComparison]::OrdinalIgnoreCase) -or $File.StartsWith($full + '/', [StringComparison]::OrdinalIgnoreCase)) { return $true }
        }
        return $false
    }

    function Get-BackupFileState($Entry, [string]$Folder) {
        # Compares the backup and the file on disk with the hashes in the manifest.
        $bak = Join-Path -Path $Folder -ChildPath ([string]$Entry.Backup)
        if (-not (Test-Path -LiteralPath $bak -PathType Leaf)) { return 'Backup missing' }
        if ((Get-FileSha256 -File $bak) -ne [string]$Entry.BackupHash) { return 'Backup damaged' }
        if (-not (Test-Path -LiteralPath ([string]$Entry.File) -PathType Leaf)) { return 'File missing' }
        $current = Get-FileSha256 -File ([string]$Entry.File)
        if ($current -eq [string]$Entry.BackupHash) { return 'Already restored' }
        if ($current -eq [string]$Entry.RotatedHash) { return 'Will restore' }
        return 'Changed since rotation'
    }

    $backupRoot = Join-Path -Path $env:ProgramData -ChildPath 'MachineKeyRotation'
    $RevertStamp = [string]$Options['RevertStamp']
    $Force = [bool]$Options['Force']

    if ($Mode -eq 'ListBackups') {
        $runs = New-Object -TypeName 'System.Collections.Generic.List[object]'
        try {
            if (Test-Path -LiteralPath $backupRoot -PathType Container) {
                foreach ($dir in @(Get-ChildItem -LiteralPath $backupRoot -Directory | Where-Object { $_.Name -match '^\d{8}-\d{6}$' } | Sort-Object -Property Name)) {
                    $run = [pscustomobject]@{ Server = $env:COMPUTERNAME; Run = $dir.Name; Files = 0; Status = ''; Folder = $dir.FullName }
                    try {
                        $entries = Read-BackupManifest -Folder $dir.FullName
                        if ($null -eq $entries) {
                            $run.Files = @(Get-ChildItem -LiteralPath $dir.FullName -Filter '*.bak' -File).Count
                            $run.Status = 'No manifest (made by an older version of the script). Restore by hand.'
                        }
                        else {
                            $run.Files = $entries.Count
                            $states = @($entries | ForEach-Object { Get-BackupFileState -Entry $_ -Folder $dir.FullName })
                            $counts = foreach ($g in ($states | Group-Object | Sort-Object -Property Name)) {
                                $label = switch ($g.Name) {
                                    'Will restore'           { 'still rotated' }
                                    'Already restored'       { 'already restored' }
                                    'Changed since rotation' { 'changed since rotation' }
                                    default                  { $g.Name.ToLowerInvariant() }
                                }
                                "$($g.Count) $label"
                            }
                            $run.Status = $counts -join ', '
                        }
                    }
                    catch { $run.Status = "Could not read the manifest ($($_.Exception.GetBaseException().Message))" }
                    $runs.Add($run)
                }
            }
        }
        catch { $out.Error = $_.Exception.Message }
        $out.Elements = $runs.ToArray()
        $out.Warnings = $warnings.ToArray()
        return $out
    }

    if ($Mode -eq 'RevertCheck' -or $Mode -eq 'Revert') {
        $rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
        $folder = Join-Path -Path $backupRoot -ChildPath $RevertStamp
        $frameworkConfigChanged = $false
        try {
            if (-not (Test-Path -LiteralPath $folder -PathType Container)) {
                $warnings.Add("There are no backups from run $RevertStamp on this server. Nothing will be restored here.")
            }
            else {
                $entries = Read-BackupManifest -Folder $folder
                if ($null -eq $entries) {
                    throw "The backups from run $RevertStamp have no manifest.json (they were made by an older version of the script), so the original paths are not known. Restore them by hand from $folder."
                }
                $inScope = @($entries | Where-Object { Test-InScope -File ([string]$_.File) })
                if ($Path -and $inScope.Count -eq 0) { $warnings.Add("None of the backups from run $RevertStamp match -Path.") }
                foreach ($entry in $inScope) {
                    $file = [string]$entry.File
                    $state = Get-BackupFileState -Entry $entry -Folder $folder
                    $row = [pscustomobject]@{ Server = $env:COMPUTERNAME; Run = $RevertStamp; File = $file; State = $state; Action = '' }
                    $restore = ($state -eq 'Will restore') -or ($Force -and ($state -eq 'Changed since rotation' -or $state -eq 'File missing'))
                    if ($Mode -eq 'RevertCheck' -or -not $restore) {
                        $row.Action = if ($restore) { 'Will restore' } else { $state }
                        $rows.Add($row)
                        continue
                    }
                    # Copy the backup next to the file, check it, then swap it in, the same way a rotation saves a file.
                    $temp = "$file.mkrevert.tmp"
                    try {
                        Copy-Item -LiteralPath (Join-Path -Path $folder -ChildPath ([string]$entry.Backup)) -Destination $temp -Force -WhatIf:$false -Confirm:$false
                        if ((Get-FileSha256 -File $temp) -ne [string]$entry.BackupHash) { throw 'the copy of the backup did not match its hash' }
                        if (Test-Path -LiteralPath $file -PathType Leaf) { [IO.File]::Replace($temp, $file, [NullString]::Value) }
                        else { Move-Item -LiteralPath $temp -Destination $file -WhatIf:$false -Confirm:$false }
                        $row.Action = 'Restored'
                        $out.FilesChanged++
                        if ($file -like "$env:windir\Microsoft.NET\*") { $frameworkConfigChanged = $true }
                    }
                    catch { $row.Action = "Error: not restored ($($_.Exception.GetBaseException().Message))" }
                    finally {
                        if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force -WhatIf:$false -Confirm:$false -ErrorAction SilentlyContinue }
                    }
                    $rows.Add($row)
                }
                if ($Mode -eq 'Revert' -and $out.FilesChanged -gt 0) {
                    if ($RestartIIS) {
                        & iisreset.exe '/restart' | Out-Null
                        if ($LASTEXITCODE -ne 0) { $warnings.Add("iisreset /restart failed (exit code $LASTEXITCODE). Restart IIS on this server yourself.") }
                    }
                    elseif ($frameworkConfigChanged) { $warnings.Add('machine.config or root web.config was restored: run "iisreset /restart" (or use -RestartIIS).') }
                }
            }
        }
        catch { $out.Error = $_.Exception.Message }
        $out.Elements = $rows.ToArray()
        $out.Warnings = $warnings.ToArray()
        return $out
    }

    $backupFolder = Join-Path -Path $env:ProgramData -ChildPath "MachineKeyRotation\$Stamp"
    $manifest = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $elements = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $frameworkConfigChanged = $false

    try {
        # A queue, because a <machineKey configSource="..."> element adds the file it points to.
        $queue = New-Object -TypeName 'System.Collections.Generic.Queue[string]'
        $queued = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, [StringComparer]::OrdinalIgnoreCase)
        foreach ($f in @(Get-ConfigFiles)) { if ($queued.Add($f)) { $queue.Enqueue($f) } }
        if ($missingPaths.Count -gt 0) {
            throw "These files or -Path entries were not found on this server: $($missingPaths -join ', ')."
        }
        while ($queue.Count -gt 0) {
            $file = $queue.Dequeue()
            try {
                $doc = New-Object -TypeName System.Xml.XmlDocument
                $doc.PreserveWhitespace = $true
                $doc.Load($file)
            }
            catch {
                $elements.Add([pscustomobject]@{ Server = $env:COMPUTERNAME; File = $file; Location = ''; KeyType = ''; Encrypted = $false; Id = ''; KeyId = ''; NewId = ''; ValBytes = 0; DecBytes = 0; Action = "Skipped: file is not valid XML ($($_.Exception.GetBaseException().Message))" })
                continue
            }

            $nodes = @($doc.SelectNodes("//*[local-name()='machineKey']"))
            $pending = $false
            $index = 0
            foreach ($node in $nodes) {
                $index++
                $row = [pscustomobject]@{ Server = $env:COMPUTERNAME; File = $file; Location = (Get-ElementLocation -Node $node); KeyType = ''; Encrypted = $false; Id = ''; KeyId = ''; NewId = ''; ValBytes = 0; DecBytes = 0; ValidationKeyHash = ''; DecryptionKeyHash = ''; Action = '' }
                $elements.Add($row)

                # Encrypted sections (protected configuration) are decrypted in memory. The new keys are written to the
                # decrypted copy, which is then encrypted again with the same provider. Plain text never reaches the disk.
                # configSource: the keys are in a separate file. Queue that file and leave this element alone.
                # (ASP.NET does not allow other attributes next to configSource, so nothing may be written here.)
                if ($node.HasAttribute('configSource')) {
                    $source = $node.GetAttribute('configSource')
                    $sourcePath = Join-Path -Path (Split-Path -Path $file -Parent) -ChildPath $source
                    $row.KeyType = 'External'
                    if (Test-Path -LiteralPath $sourcePath -PathType Leaf) {
                        $sourcePath = (Resolve-Path -LiteralPath $sourcePath).ProviderPath
                        if ($queued.Add($sourcePath)) { $queue.Enqueue($sourcePath) }
                        $row.Action = "Not changed: keys are in the configSource file ($source)"
                    }
                    else { $row.Action = "Skipped: configSource file not found ($sourcePath)" }
                    continue
                }

                $keyNode = $node
                $provider = $null
                $encryptedData = $node.SelectSingleNode("*[local-name()='EncryptedData']")
                if ($node.HasAttribute('configProtectionProvider') -or $encryptedData) {
                    $row.Encrypted = $true
                    try {
                        if (-not $encryptedData) { throw 'the section has no EncryptedData element' }
                        $provider = Get-ProtectionProvider -Name $node.GetAttribute('configProtectionProvider') -Doc $doc
                        $keyNode = $provider.Decrypt($encryptedData)
                        if (-not ($keyNode -is [System.Xml.XmlElement]) -or $keyNode.LocalName -ne 'machineKey') { throw 'the decrypted section is not a machineKey element' }
                    }
                    catch {
                        $row.KeyType = 'Encrypted'
                        if ($_.Exception.GetBaseException() -is [System.PlatformNotSupportedException]) {
                            $row.Action = 'Skipped: encrypted section needs Windows PowerShell 5.1 (this protection provider does not work in PowerShell 7)'
                        }
                        else { $row.Action = "Skipped: encrypted section could not be decrypted ($($_.Exception.GetBaseException().Message))" }
                        continue
                    }
                }

                $vSplit = Split-KeyValue -Value $keyNode.GetAttribute('validationKey')
                $dSplit = Split-KeyValue -Value $keyNode.GetAttribute('decryptionKey')
                $vk = $vSplit.Key
                $dk = $dSplit.Key
                $vExplicit = Test-ExplicitKey -Value $vk
                $dExplicit = Test-ExplicitKey -Value $dk
                $row.KeyType = if ($vExplicit -and $dExplicit) { 'Explicit' } elseif ($vExplicit -or $dExplicit) { 'Partly explicit' } else { 'AutoGenerate' }
                # Hashes of each key the way Microsoft's list of disclosed keys has them (SHA-256 of the key in upper
                # case), for Test-MachineKeyExposure. A hash of a random key does not reveal the key.
                if ($vExplicit) { $row.ValidationKeyHash = Get-Sha256Hex -Text $vk.ToUpperInvariant() }
                if ($dExplicit) { $row.DecryptionKeyHash = Get-Sha256Hex -Text $dk.ToUpperInvariant() }

                # Identity of the OLD key: identical on every farm member that shares it. No key material is returned.
                if ($vExplicit -or $dExplicit) { $row.Id = 'EXPLICIT|' + (Get-Sha256Hex -Text ($vk.ToUpperInvariant() + '|' + $dk.ToUpperInvariant())) }
                else { $row.Id = 'AUTOGEN|' + $file.ToLowerInvariant() + '|' + $index }
                $row.KeyId = (Get-Sha256Hex -Text $row.Id).Substring(0, 12)

                if ($Only.Count -gt 0 -and $Only -notcontains "$env:COMPUTERNAME|$file|$($row.KeyId)") {
                    $row.Action = 'Not selected'
                    continue
                }
                if (-not ($vExplicit -or $dExplicit) -and -not $IncludeAutoGenerate) {
                    $row.Action = 'Not changed: AutoGenerate (use -IncludeAutoGenerate to replace with explicit keys)'
                    continue
                }
                # Key file mode: skip elements whose explicit key values already match a key in the file.
                # Parts that are not explicit (e.g. decryptionKey="AutoGenerate") are compared as '*'.
                $vPart = if ($vExplicit) { $vk.ToUpperInvariant() } else { '*' }
                $dPart = if ($dExplicit) { $dk.ToUpperInvariant() } else { '*' }
                if ($SkipIds.Count -gt 0 -and $SkipIds -contains ('EXPLICIT|' + (Get-Sha256Hex -Text ($vPart + '|' + $dPart)))) {
                    $row.Action = 'No change: already rotated (matches the key file)'
                    continue
                }
                $row.ValBytes = if ($vExplicit) { [int]($vk.Length / 2) } else { Get-DefaultByteCount -Kind 'validation' -Algorithm $keyNode.GetAttribute('validation') }
                $row.DecBytes = if ($dExplicit) { [int]($dk.Length / 2) } else { Get-DefaultByteCount -Kind 'decryption' -Algorithm $keyNode.GetAttribute('decryption') }

                if ($Mode -eq 'Discover') { $row.Action = 'Will rotate'; continue }

                if (-not $KeyMap.ContainsKey($row.Id)) {
                    if (-not $GenerateMissing) { $row.Action = 'Skipped: key was not in the phase 1 inventory (re-run the script)'; continue }
                    $KeyMap[$row.Id] = @{ ValidationKey = (New-HexKey -ByteCount $row.ValBytes); DecryptionKey = (New-HexKey -ByteCount $row.DecBytes) }
                }
                $pair = $KeyMap[$row.Id]
                $newV = $vk
                $newD = $dk
                if ($vExplicit -or $IncludeAutoGenerate) { $newV = $pair.ValidationKey; $keyNode.SetAttribute('validationKey', $newV + $vSplit.Suffix) }
                if ($dExplicit -or $IncludeAutoGenerate) { $newD = $pair.DecryptionKey; $keyNode.SetAttribute('decryptionKey', $newD + $dSplit.Suffix) }
                # Identity of the NEW key, worked out the same way as Id. It lets a later run recognise this element
                # as already rotated when a web farm rotation has to be resumed. No key material is returned.
                $row.NewId = 'EXPLICIT|' + (Get-Sha256Hex -Text ($newV.ToUpperInvariant() + '|' + $newD.ToUpperInvariant()))
                if ($row.Encrypted) {
                    try {
                        $newEncrypted = $doc.ImportNode($provider.Encrypt($keyNode), $true)
                        [void]$node.ReplaceChild($newEncrypted, $encryptedData)
                    }
                    catch {
                        $row.Action = "Error: could not encrypt the section again, so it was left unchanged ($($_.Exception.GetBaseException().Message))"
                        continue
                    }
                }
                $row.Action = 'Rotated'
                $pending = $true
            }

            if ($pending) {
                try {
                    if (-not (Test-Path -LiteralPath $backupFolder)) {
                        New-Item -ItemType Directory -Path $backupFolder -Force -WhatIf:$false -Confirm:$false | Out-Null
                        # The backups hold the old keys: Administrators and SYSTEM only.
                        & icacls.exe $backupFolder '/inheritance:r' '/grant:r' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
                        if ($LASTEXITCODE -ne 0) { $warnings.Add("Could not restrict permissions on $backupFolder (icacls exit code $LASTEXITCODE). It holds the old keys, so make sure only administrators can read it.") }
                    }
                    # Two different paths can give the same backup name (C:\a_b\web.config and C:\a\b\web.config),
                    # so add a number when the name is taken. manifest.json records which backup belongs to which file.
                    $bakName = ($file -replace '[:\\/]', '_') + '.bak'
                    $n = 1
                    while (Test-Path -LiteralPath (Join-Path -Path $backupFolder -ChildPath $bakName)) { $n++; $bakName = ($file -replace '[:\\/]', '_') + ".$n.bak" }
                    $bakPath = Join-Path -Path $backupFolder -ChildPath $bakName
                    Copy-Item -LiteralPath $file -Destination $bakPath -Force -WhatIf:$false -Confirm:$false
                    $backupHash = Get-FileSha256 -File $bakPath
                    Save-XmlPreservingFormat -Doc $doc -File $file -Encoding (Get-FileEncoding -File $file -Doc $doc)
                    $out.FilesChanged++
                    $out.BackupFolder = $backupFolder
                    if ($file -like "$env:windir\Microsoft.NET\*") { $frameworkConfigChanged = $true }
                    # Written after every file, so a run that stops half way still has a complete manifest for what it changed.
                    $manifest.Add([pscustomobject]@{ File = $file; Backup = $bakName; BackupHash = $backupHash; RotatedHash = (Get-FileSha256 -File $file) })
                    try {
                        ConvertTo-Json -InputObject ([ordered]@{ Version = 1; Run = $Stamp; Server = $env:COMPUTERNAME; Files = $manifest.ToArray() }) -Depth 4 |
                            Set-Content -LiteralPath (Join-Path -Path $backupFolder -ChildPath 'manifest.json') -Encoding UTF8 -WhatIf:$false -Confirm:$false
                    }
                    catch { $warnings.Add("Could not write the backup manifest in $backupFolder ($($_.Exception.GetBaseException().Message)). -Revert won't work for this run. The .bak files are still there.") }
                }
                catch {
                    $msg = $_.Exception.GetBaseException().Message
                    foreach ($r in $elements) { if ($r.File -eq $file -and $r.Action -eq 'Rotated') { $r.Action = "Error: file not saved ($msg)" } }
                }
            }
        }

        if ($Mode -eq 'Apply' -and $out.FilesChanged -gt 0) {
            if ($RestartIIS) {
                & iisreset.exe '/restart' | Out-Null
                if ($LASTEXITCODE -ne 0) { $warnings.Add("iisreset /restart failed (exit code $LASTEXITCODE). Restart IIS on this server yourself.") }
            }
            elseif ($frameworkConfigChanged) { $warnings.Add('machine.config or root web.config changed: run "iisreset /restart" (or use -RestartIIS).') }
        }
    }
    catch {
        $out.Error = $_.Exception.Message
    }

    $out.Warnings = $warnings.ToArray()
    $out.Elements = $elements.ToArray()
    return $out
}
#endregion
}

process {
    if (-not $accepted -or $null -eq $InputObject) { return }
    if ($InputObject -is [string]) { $computers.Add($InputObject); return }
    $p = $InputObject.PSObject.Properties
    if ($p['ValidationKeyHash'] -and $p['DecryptionKeyHash']) { $elements.Add($InputObject); return }
    if ($p['ComputerName'] -and $InputObject.ComputerName) { $computers.Add([string]$InputObject.ComputerName); return }
    throw "Test-MachineKeyExposure can't use the piped object: it is not an element from Get-MachineKey or a server name."
}

end {
    if (-not $accepted) { return }

    # Read the servers when no elements were piped in.
    if ($elements.Count -eq 0 -and -not ($MyInvocation.ExpectingInput -and $computers.Count -eq 0)) {
        $options = @{ Mode = 'Discover'; KeyMap = @{}; SkipIds = @(); GenerateMissing = $false; Path = $Path; IncludeAutoGenerate = $true; Stamp = ''; RestartIIS = $false }
        $run = Invoke-RemoteWorker -ComputerName @($computers | Select-Object -Unique) -Worker $Worker -Options $options -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
        foreach ($m in $run.Missing) { Write-Error -Message "$m did not answer." -ErrorAction $callerErrorAction; $failedServers.Add($m) }
        foreach ($r in $run.Results) {
            if ($r.Error) { Write-Error -Message "$($r.ComputerName): $($r.Error)" -ErrorAction $callerErrorAction; $failedServers.Add($r.ComputerName); continue }
            foreach ($w in @($r.Warnings)) { if ($w) { Write-Warning -Message "$($r.ComputerName): $w" } }
            foreach ($e in @($r.Elements | Sort-Object -Property File, Location)) {
                $note = if ($e.Action -eq 'Will rotate') { '' } else { $e.Action -replace '^(Skipped|Not changed): ', '' }
                $elements.Add([pscustomobject]@{
                    ComputerName = $r.ComputerName; Server = $e.Server; File = $e.File; Location = $e.Location; KeyType = $e.KeyType
                    Encrypted = $e.Encrypted; KeyId = $e.KeyId; ValidationKeyHash = $e.ValidationKeyHash; DecryptionKeyHash = $e.DecryptionKeyHash; Note = $note
                })
            }
        }
    }
    if ($elements.Count -eq 0) {
        if ($failedServers.Count -gt 0) { throw "The check did not finish on: $(($failedServers | Select-Object -Unique) -join ', ')." }
        return
    }

    # ---- The hash list ----
    if ($HashListPath) {
        $csvText = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $HashListPath).ProviderPath)
    }
    else {
        Write-Verbose -Message "Downloading the hash list from $HashListUri"
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        try { $csvText = (Invoke-WebRequest -Uri $HashListUri -UseBasicParsing).Content }
        catch { throw "The hash list could not be downloaded ($($_.Exception.Message)). Download MachineKeys.csv yourself and use -HashListPath." }
        if ($csvText -is [byte[]]) { $csvText = [Text.Encoding]::UTF8.GetString($csvText) }
    }
    $hashes = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, [string[]]@([regex]::Matches($csvText, '\b[0-9A-Fa-f]{64}\b') | ForEach-Object { $_.Value.ToLowerInvariant() }))
    if ($hashes.Count -lt 100) { throw "The hash list has only $($hashes.Count) hashes. Check that it is Microsoft's MachineKeys.csv." }
    Write-Verbose -Message "The hash list has $($hashes.Count) key hashes."

    $exposed = 0
    foreach ($e in $elements) {
        $which = @()
        if ($e.ValidationKeyHash -and $hashes.Contains(([string]$e.ValidationKeyHash).ToLowerInvariant())) { $which += 'validationKey' }
        if ($e.DecryptionKeyHash -and $hashes.Contains(([string]$e.DecryptionKeyHash).ToLowerInvariant())) { $which += 'decryptionKey' }
        $checked = [bool]($e.ValidationKeyHash -or $e.DecryptionKeyHash)
        $result = if ($which.Count -gt 0) { 'DISCLOSED' } elseif ($checked) { 'Not on the list' } elseif ($e.KeyType -eq 'AutoGenerate') { 'AutoGenerate (not on the list)' } else { "Not checked$(if ($e.Note) { ": $($e.Note)" })" }
        if ($which.Count -gt 0) {
            $exposed++
            Write-Warning -Message "$($e.ComputerName): the $($which -join ' and ') in $($e.File) ($($e.Location)) is on Microsoft's list of public keys."
        }
        $o = [pscustomobject]@{
            PSTypeName = 'ServerGuard.MachineKeyExposure'
            ComputerName = $e.ComputerName; Server = $e.Server; File = $e.File; Location = $e.Location; KeyType = $e.KeyType; Encrypted = $e.Encrypted
            KeyId = $e.KeyId; ValidationKeyHash = $e.ValidationKeyHash; DecryptionKeyHash = $e.DecryptionKeyHash; Note = $e.Note
            Disclosed = ($which.Count -gt 0); DisclosedKeys = @($which); Result = $result
        }
        $o
    }
    if ($exposed -gt 0) { Write-Warning -Message "$exposed elements use a disclosed key. Check those servers for signs of compromise, then replace the keys with Rotate-MachineKey." }
    if ($failedServers.Count -gt 0) { throw "The check did not finish on: $(($failedServers | Select-Object -Unique) -join ', ')." }
    if ($FailOnExposure -and $exposed -gt 0) { throw "$exposed elements use a publicly disclosed machine key." }
}