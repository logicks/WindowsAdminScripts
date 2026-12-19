# This file is generated from Module/ServerGuard/Public/DotNet/Clear-AspNetTempFile.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Reports and deletes old files in the Temporary ASP.NET Files folders on one or more IIS servers.

.DESCRIPTION
    ASP.NET on .NET Framework compiles pages and copies app assemblies into the Temporary ASP.NET Files folders.
    Old copies are not always cleaned up, so the folders can grow to many gigabytes, and stale copies can keep an
    old version of an app running after a deployment. This script lists those folders with their size, and deletes
    the files that are older than -OlderThanDays.

    Folders it cleans:
      %windir%\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files
      %windir%\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files
      %windir%\Microsoft.NET\Framework(64)\v2.0.50727\Temporary ASP.NET Files
      The tempDirectory set in the root web.config compilation element, if any.
      Any folder you give with -Path.

    The script asks for confirmation for each server before it deletes anything. Use -WhatIf to see what it would
    delete, and -Confirm:$false for unattended runs. Files that are in use are skipped and counted as Failed. Every
    run that deletes files writes a CSV log to -LogFolder on the machine running the script.

    ASP.NET rebuilds what it needs on the next request, so the first request to each app after a cleanup is
    slower. For a clean result, recycle the app pools or run iisreset first, so fewer files are in use.

.PARAMETER OlderThanDays
    Only delete files last written more than this many days ago. Default: 7. Use 0 to delete everything that is
    not in use.

.PARAMETER Path
    Extra temporary folders to clean on each target.

.PARAMETER ComputerName
    Servers to clean through PowerShell remoting (WinRM). Accepts pipeline input. Without it the local server is
    cleaned.

.PARAMETER Credential
    Account for -ComputerName connections.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional WinRM endpoint (session configuration).

.PARAMETER LogFolder
    Where the CSV log is written on the machine running the script.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Clear-AspNetTempFile.ps1 -WhatIf
    Shows how much would be deleted on this server.

.EXAMPLE
    .\Clear-AspNetTempFile.ps1 -ComputerName WEB01, WEB02 -OlderThanDays 30 -Confirm:$false -AcceptDisclaimer
    Deletes files older than 30 days on two servers without asking.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidateRange(0, 3650)]
    [int]$OlderThanDays = 7,

    [string[]]$Path,

    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('CN', 'Server')]
    [string[]]$ComputerName,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [string]$LogFolder = (Join-Path -Path (Get-Location).Path -ChildPath 'AspNetTempFileLogs'),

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

function Write-ResultLog {
    # Writes the CSV audit log of a command that changes something: <BaseName>-<Stamp>.csv in the -LogFolder
    # folder, with list properties joined by " | ". Returns the path of the file written.
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$BaseName,

        [Parameter(Mandatory = $true)]
        [string]$Stamp,

        [object[]]$Rows = @(),

        [Parameter(Mandatory = $true)]
        [string[]]$Property
    )
    New-Item -ItemType Directory -Path $Path -Force -WhatIf:$false -Confirm:$false | Out-Null
    $file = Join-Path -Path $Path -ChildPath "$BaseName-$Stamp.csv"
    # Each column keeps its own property name. A list (arrays are lists too) becomes one cell.
    $columns = foreach ($p in $Property) {
        @{ Name = $p; Expression = { $v = $_.$p; if ($v -is [System.Collections.IList]) { $v -join ' | ' } else { $v } }.GetNewClosure() }
    }
    $csv = @{ LiteralPath = $file; WhatIf = $false; Confirm = $false }
    if ($PSVersionTable.PSVersion.Major -lt 6) { $csv.NoTypeInformation = $true }    # the default from PowerShell 6
    $Rows | Select-Object -Property $columns | Export-Csv @csv
    return $file
}

$OutputFormats = @{
    'ServerGuard.AspNetTempFolder' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.AspNetTempFolder</Name>
            <ViewSelectedBy><TypeName>ServerGuard.AspNetTempFolder</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Status</Label></TableColumnHeader>
                    <TableColumnHeader><Label>OldFiles</Label></TableColumnHeader>
                    <TableColumnHeader><Label>OldSizeMB</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Deleted</Label></TableColumnHeader>
                    <TableColumnHeader><Label>FreedMB</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Folder</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Status</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>OldFiles</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>OldSizeMB</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Deleted</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>FreedMB</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Folder</PropertyName></TableColumnItem>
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
    Register-OutputFormat -TypeName 'ServerGuard.AspNetTempFolder'
    $remoting = Get-RemotingParameter -BoundParameters $PSBoundParameters

    $targets = New-Object -TypeName 'System.Collections.Generic.List[string]'

    #region Worker: runs on each target (locally or through Invoke-Command) ----------------------------------------
    # Mode List returns one object per folder with what would be deleted. Mode Delete deletes those files.
    $Worker = {
        param([hashtable]$Options)
        Set-StrictMode -Version 2.0
        $ErrorActionPreference = 'Stop'

        $computer = [Environment]::MachineName
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        $folders = New-Object -TypeName 'System.Collections.Generic.List[string]'
        if (-not $isAdmin) { Write-Warning -Message "${computer}: the session for '$($identity.Name)' is not elevated, so only the -Path folders are cleaned." }
        foreach ($fw in @(if ($isAdmin) { 'Framework', 'Framework64' })) {
            foreach ($ver in @('v4.0.30319', 'v2.0.50727')) {
                $folders.Add((Join-Path -Path $env:windir -ChildPath "Microsoft.NET\$fw\$ver\Temporary ASP.NET Files"))
                $rootConfig = Join-Path -Path $env:windir -ChildPath "Microsoft.NET\$fw\$ver\Config\web.config"
                if (Test-Path -LiteralPath $rootConfig -PathType Leaf) {
                    try {
                        $x = New-Object -TypeName System.Xml.XmlDocument
                        $x.XmlResolver = $null
                        $x.Load($rootConfig)
                        $c = $x.SelectSingleNode('/configuration/system.web/compilation[@tempDirectory]')
                        if ($c) { $folders.Add([Environment]::ExpandEnvironmentVariables($c.GetAttribute('tempDirectory'))) }
                    }
                    catch { Write-Warning -Message "${computer}: could not read $rootConfig ($($_.Exception.GetBaseException().Message))." }
                }
            }
        }
        foreach ($p in @($Options.Path)) { if ($p) { $folders.Add($p) } }
        $cutoff = (Get-Date).AddDays(-$Options.OlderThanDays)

        foreach ($folder in @($folders | Select-Object -Unique)) {
            if (-not (Test-Path -LiteralPath $folder -PathType Container)) { continue }
            # Each app gets its own subfolder. Report per app so the log shows where the space went.
            foreach ($app in @(Get-ChildItem -LiteralPath $folder -Directory -Force -ErrorAction SilentlyContinue)) {
                if ($Options.Mode -eq 'Delete' -and @($Options.Only) -notcontains $app.FullName) { continue }
                $files = @(Get-ChildItem -LiteralPath $app.FullName -File -Recurse -Force -ErrorAction SilentlyContinue)
                $old = @($files | Where-Object { $_.LastWriteTime -lt $cutoff })
                $size = 0L; foreach ($f in $files) { $size += $f.Length }
                $oldSize = 0L; foreach ($f in $old) { $oldSize += $f.Length }
                $deleted = 0
                $failed = 0
                $freed = 0L
                if ($Options.Mode -eq 'Delete') {
                    foreach ($f in $old) {
                        try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop; $deleted++; $freed += $f.Length }
                        catch { $failed++ }
                    }
                    # Remove folders that are empty now, deepest first.
                    foreach ($d in @(Get-ChildItem -LiteralPath $app.FullName -Directory -Recurse -Force -ErrorAction SilentlyContinue | Sort-Object -Property { $_.FullName.Length } -Descending)) {
                        if (-not (Get-ChildItem -LiteralPath $d.FullName -Force -ErrorAction SilentlyContinue)) { Remove-Item -LiteralPath $d.FullName -Force -ErrorAction SilentlyContinue }
                    }
                    if (-not (Get-ChildItem -LiteralPath $app.FullName -Force -ErrorAction SilentlyContinue)) { Remove-Item -LiteralPath $app.FullName -Force -ErrorAction SilentlyContinue }
                }
                [pscustomobject]@{
                    ComputerName = $computer
                    Folder = $app.FullName
                    Files = $files.Count
                    SizeMB = [math]::Round($size / 1MB, 1)
                    OldFiles = $old.Count
                    OldSizeMB = [math]::Round($oldSize / 1MB, 1)
                    Deleted = $deleted
                    Failed = $failed
                    FreedMB = [math]::Round($freed / 1MB, 1)
                    Status = ''
                }
            }
        }
    }
    #endregion

}

process {
    if ($cancelled) { return }
    foreach ($c in @($ComputerName)) { if ($c) { $targets.Add($c) } }
}

end {
    if ($cancelled) { return }
    $names = @($targets | Select-Object -Unique)
    $base = @{ Path = @($Path); OlderThanDays = $OlderThanDays }
    $rows = New-Object -TypeName 'System.Collections.Generic.List[object]'

    # One server at a time: list, ask, then delete only the folders that were listed.
    $servers = if ($names.Count -gt 0) { $names } else { @('') }
    foreach ($name in $servers) {
        $one = if ($name) { @($name) } else { @() }
        $list = @(Invoke-RemoteWorker -Worker $Worker -ComputerName $one -Stream @remoting -Options ($base + @{ Mode = 'List' }) | Add-OutputType -TypeName 'ServerGuard.AspNetTempFolder')
        if ($list.Count -eq 0) { continue }
        $label = if ($name) { $name } else { $list[0].ComputerName }
        $todo = @($list | Where-Object { $_.OldFiles -gt 0 })
        $mb = 0.0
        $n = 0
        foreach ($t in $todo) { $mb += $t.OldSizeMB; $n += $t.OldFiles }
        if ($todo.Count -eq 0) {
            foreach ($r in $list) { $r.Status = 'NothingToDelete'; $r }
            continue
        }
        $what = "Delete $n files ($([math]::Round($mb, 1)) MB) older than $OlderThanDays days from $($todo.Count) Temporary ASP.NET Files folders"
        if (-not $PSCmdlet.ShouldProcess($label, $what)) {
            foreach ($r in $list) { $r.Status = if ($WhatIfPreference) { 'WhatIf' } else { 'Skipped' }; $r }
            continue
        }
        foreach ($r in @(Invoke-RemoteWorker -Worker $Worker -ComputerName $one -Stream @remoting -Options ($base + @{ Mode = 'Delete'; Only = @($todo | ForEach-Object { $_.Folder }) }) | Add-OutputType -TypeName 'ServerGuard.AspNetTempFolder')) {
            $r.Status = if ($r.Failed -gt 0) { 'Partial' } else { 'Cleaned' }
            $rows.Add($r)
            $r
        }
        foreach ($r in $list) { if ($r.OldFiles -eq 0) { $r.Status = 'NothingToDelete'; $r } }
    }
    if ($rows.Count -gt 0) {
        $logFile = Write-ResultLog -Path $LogFolder -BaseName 'AspNetTempFiles' -Stamp (Get-Date -Format 'yyyyMMdd-HHmmss') -Rows $rows.ToArray() `
            -Property 'ComputerName', 'Folder', 'Files', 'SizeMB', 'OldFiles', 'OldSizeMB', 'Deleted', 'Failed', 'FreedMB', 'Status'
        Write-Verbose -Message "Log written to $logFile"
        if (@($rows | Where-Object { $_.Failed -gt 0 }).Count -gt 0) { Write-Warning -Message 'Some files were in use and were not deleted. Recycle the app pools and run the script again to remove them.' }
    }
}
