# This file is generated from Module/ServerGuard/Public/DotNet/Test-AspNetCoreConfig.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Checks the settings of deployed ASP.NET Core apps for things that weaken security, such as the Development
    environment, detailed errors or passwords in plain text.

.DESCRIPTION
    Finds ASP.NET Core apps under the folders you give and reads their appsettings files, the environment variables
    set for them in web.config (IIS) or in systemd units (Linux), and the machine-wide environment variables. It
    works out which environment each app runs in and which settings win, then reports what it found. Nothing is
    changed. It is the ASP.NET Core version of Test-AspNetHardening.ps1 and Find-PlaintextConfigSecret.ps1.

    What it flags:
      High    The app runs in the Development environment.
      High    Detailed errors are turned on (DetailedErrors or ASPNETCORE_DETAILEDERRORS).
      High    A password, key, token or secret is stored in plain text in an appsettings file or a connection
              string.
      Medium  AllowedHosts is "*", so host filtering is off.
      Medium  A CORS setting allows any origin ("*").
      Medium  RequireHttpsMetadata is false, so tokens can be validated with metadata read over plain HTTP.
      Medium  Kestrel listens on plain HTTP on an address other than localhost.
      Low     Logging is set to Debug or Trace.
      Low     An appsettings.Development.json file is deployed with an app that does not run as Development.
      Low     stdoutLogEnabled is on in web.config. The log grows without limit and can hold secrets.
      Info    AllowedHosts is not set.

    Values of secrets are masked in the output.

    Settings that the app sets in code, in user secrets, in Azure App Configuration or in IIS app pool environment
    variables are not seen.

.PARAMETER Path
    Folders to search on each target. Accepts pipeline input. Default on Windows: C:\inetpub and Program Files.
    Default on Linux: /var/www, /opt and /srv.

.PARAMETER Exclude
    Folder names to skip anywhere in the tree. Default: .git, node_modules, obj, wwwroot.

.PARAMETER ComputerName
    Windows machines to check through PowerShell remoting (WinRM). The paths are paths on those machines.

.PARAMETER HostName
    Linux, macOS or Windows machines to check through PowerShell remoting over SSH. Needs PowerShell 7.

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
    .\Test-AspNetCoreConfig.ps1 -Path D:\Sites
    Checks every ASP.NET Core app under D:\Sites.

.EXAMPLE
    .\Test-AspNetCoreConfig.ps1 -HostName web01, web02 -UserName admin | Where-Object { $_.Severity -eq 'High' }
    Shows only the High findings on two Linux servers.

.EXAMPLE
    .\Get-IisApplication.ps1 -ComputerName WEB01, WEB02 -Site Shop | .\Test-AspNetCoreConfig.ps1
    Checks the Shop site on two servers.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('FullName', 'PhysicalPath', 'Folder')]
    [string[]]$Path,

    [string[]]$Exclude = @('.git', 'node_modules', 'obj', 'wwwroot'),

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
    'ServerGuard.AspNetCoreConfigFinding' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.AspNetCoreConfigFinding</Name>
            <ViewSelectedBy><TypeName>ServerGuard.AspNetCoreConfigFinding</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Severity</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Finding</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Setting</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Value</Label></TableColumnHeader>
                    <TableColumnHeader><Label>App</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Severity</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Finding</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Setting</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Value</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>App</PropertyName></TableColumnItem>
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
    Register-OutputFormat -TypeName 'ServerGuard.AspNetCoreConfigFinding'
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
            if ($onWindows) { $roots = @((Join-Path -Path $env:SystemDrive -ChildPath 'inetpub'), $env:ProgramFiles) }
            else { $roots = @('/var/www', '/opt', '/srv') }
        }
        $roots = @($roots | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) })
        $exclude = @($Options.Exclude)

        # appsettings files may hold comments and trailing commas, which Windows PowerShell can't parse.
        function ConvertFrom-JsonText([string]$Text) {
            $sb = New-Object -TypeName System.Text.StringBuilder
            $inString = $false
            $i = 0
            while ($i -lt $Text.Length) {
                $ch = $Text[$i]
                if ($inString) {
                    [void]$sb.Append($ch)
                    if ($ch -eq '\' -and $i + 1 -lt $Text.Length) { [void]$sb.Append($Text[$i + 1]); $i += 2; continue }
                    if ($ch -eq '"') { $inString = $false }
                    $i++
                    continue
                }
                if ($ch -eq '"') { $inString = $true; [void]$sb.Append($ch); $i++; continue }
                if ($ch -eq '/' -and $i + 1 -lt $Text.Length -and $Text[$i + 1] -eq '/') {
                    while ($i -lt $Text.Length -and $Text[$i] -ne "`n") { $i++ }
                    continue
                }
                if ($ch -eq '/' -and $i + 1 -lt $Text.Length -and $Text[$i + 1] -eq '*') {
                    $end = $Text.IndexOf('*/', $i + 2)
                    $i = if ($end -lt 0) { $Text.Length } else { $end + 2 }
                    continue
                }
                [void]$sb.Append($ch)
                $i++
            }
            $clean = [regex]::Replace($sb.ToString(), ',(\s*[\]}])', '$1')
            return ($clean | ConvertFrom-Json)
        }

        # Turns a JSON tree into "Section:Key" = value pairs, the way ASP.NET Core configuration sees it.
        function Add-Flat($Node, [string]$Prefix, [hashtable]$Into, [string]$Source) {
            if ($null -eq $Node) { $Into[$Prefix] = @{ Value = ''; Source = $Source }; return }
            if ($Node -is [System.Management.Automation.PSCustomObject]) {
                foreach ($p in $Node.PSObject.Properties) {
                    $k = if ($Prefix) { "${Prefix}:$($p.Name)" } else { $p.Name }
                    Add-Flat -Node $p.Value -Prefix $k -Into $Into -Source $Source
                }
                return
            }
            if ($Node -is [Array]) {
                for ($i = 0; $i -lt $Node.Count; $i++) { Add-Flat -Node $Node[$i] -Prefix "${Prefix}:$i" -Into $Into -Source $Source }
                return
            }
            $Into[$Prefix] = @{ Value = [string]$Node; Source = $Source }
        }

        function Hide-Value([string]$Value) {
            if ($Value.Length -le 4) { return '****' }
            return $Value.Substring(0, 2) + '****'
        }

        # ---- Environment variables that apply to every app ----
        $machineVars = @{}
        foreach ($n in @('ASPNETCORE_ENVIRONMENT', 'DOTNET_ENVIRONMENT', 'ASPNETCORE_DETAILEDERRORS', 'ASPNETCORE_URLS')) {
            $v = $null
            if ($onWindows) { $v = [Environment]::GetEnvironmentVariable($n, 'Machine') }
            if ($v) { $machineVars[$n] = $v }
        }
        if (-not $onWindows -and (Test-Path -LiteralPath '/etc/environment' -PathType Leaf)) {
            foreach ($line in @(Get-Content -LiteralPath '/etc/environment' -ErrorAction SilentlyContinue)) {
                if ($line -match '^\s*(export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$') { $machineVars[$Matches[2]] = $Matches[3].Trim('"', "'") }
            }
        }

        # ---- systemd units on Linux: environment per working folder or app path ----
        $units = New-Object -TypeName 'System.Collections.Generic.List[object]'
        if (-not $onWindows) {
            foreach ($dir in @('/etc/systemd/system', '/usr/lib/systemd/system', '/lib/systemd/system')) {
                foreach ($u in @(Get-ChildItem -LiteralPath $dir -Filter '*.service' -File -ErrorAction SilentlyContinue)) {
                    $text = ''
                    try { $text = [IO.File]::ReadAllText($u.FullName) } catch { continue }
                    if ($text -notmatch 'dotnet|ASPNETCORE_|DOTNET_') { continue }
                    $vars = @{}
                    foreach ($m in [regex]::Matches($text, '(?m)^\s*Environment\s*=\s*(.+)$')) {
                        foreach ($pair in [regex]::Matches($m.Groups[1].Value, '"([^"=]+)=([^"]*)"|([^\s"=]+)=(\S*)')) {
                            if ($pair.Groups[1].Success) { $vars[$pair.Groups[1].Value] = $pair.Groups[2].Value } else { $vars[$pair.Groups[3].Value] = $pair.Groups[4].Value }
                        }
                    }
                    foreach ($m in [regex]::Matches($text, '(?m)^\s*EnvironmentFile\s*=\s*-?(.+)$')) {
                        $ef = $m.Groups[1].Value.Trim()
                        foreach ($line in @(Get-Content -LiteralPath $ef -ErrorAction SilentlyContinue)) {
                            if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$') { $vars[$Matches[1]] = $Matches[2].Trim('"', "'") }
                        }
                    }
                    $wd = ''
                    if ($text -match '(?m)^\s*WorkingDirectory\s*=\s*(.+)$') { $wd = $Matches[1].Trim() }
                    $exec = ''
                    if ($text -match '(?m)^\s*ExecStart\s*=\s*(.+)$') { $exec = $Matches[1].Trim() }
                    $units.Add([pscustomobject]@{ Name = $u.Name; WorkingDirectory = $wd; ExecStart = $exec; Vars = $vars })
                }
            }
        }

        function Test-App([string]$Dir, [IO.FileInfo[]]$Files) {
            $settings = @{}
            $envVars = @{}
            $envSource = @{}
            foreach ($k in $machineVars.Keys) { $envVars[$k] = $machineVars[$k]; $envSource[$k] = 'Machine environment' }
            $webConfig = $Files | Where-Object { $_.Name -eq 'web.config' } | Select-Object -First 1
            $stdout = $false
            if ($webConfig) {
                try {
                    $x = New-Object -TypeName System.Xml.XmlDocument
                    $x.XmlResolver = $null
                    $x.Load($webConfig.FullName)
                    foreach ($a in @($x.SelectNodes('//aspNetCore'))) {
                        if ($a.GetAttribute('stdoutLogEnabled') -eq 'true') { $stdout = $true }
                        foreach ($ev in @($a.SelectNodes('environmentVariables/environmentVariable'))) {
                            $envVars[$ev.GetAttribute('name')] = $ev.GetAttribute('value')
                            $envSource[$ev.GetAttribute('name')] = $webConfig.FullName
                        }
                    }
                }
                catch { Write-Warning -Message "${computer}: could not read $($webConfig.FullName) ($($_.Exception.GetBaseException().Message))" }
            }
            $sep = [IO.Path]::DirectorySeparatorChar
            foreach ($u in $units) {
                $wd = $u.WorkingDirectory.TrimEnd('/')
                if (($wd -and $wd -eq $Dir.TrimEnd($sep)) -or ($u.ExecStart -and $u.ExecStart.Contains($Dir.TrimEnd($sep) + $sep))) {
                    foreach ($k in $u.Vars.Keys) { $envVars[$k] = $u.Vars[$k]; $envSource[$k] = "systemd unit $($u.Name)" }
                }
            }

            $environment = 'Production'
            $environmentSource = 'Default'
            foreach ($n in @('DOTNET_ENVIRONMENT', 'ASPNETCORE_ENVIRONMENT')) {
                if ($envVars.ContainsKey($n) -and $envVars[$n]) { $environment = $envVars[$n]; $environmentSource = $envSource[$n] }
            }

            function Out-Finding([string]$Severity, [string]$Finding, [string]$Setting, [string]$Value, [string]$File, [string]$Fix) {
                [pscustomobject]@{
                    ComputerName = $computer
                    App = $Dir
                    Environment = $environment
                    Severity = $Severity
                    Finding = $Finding
                    Setting = $Setting
                    Value = $Value
                    File = $File
                    Fix = $Fix
                }
            }

            # ---- Each appsettings file on its own: secrets ----
            $jsonFiles = @($Files | Where-Object { $_.Name -match '^appsettings(\.[^.]+)?\.json$' })
            $parsed = @{}
            foreach ($jf in $jsonFiles) {
                try {
                    $flat = @{}
                    Add-Flat -Node (ConvertFrom-JsonText -Text ([IO.File]::ReadAllText($jf.FullName))) -Prefix '' -Into $flat -Source $jf.FullName
                    $parsed[$jf.Name.ToLowerInvariant()] = $flat
                }
                catch { Write-Warning -Message "${computer}: could not read $($jf.FullName) ($($_.Exception.GetBaseException().Message))"; continue }
                foreach ($k in $flat.Keys) {
                    $v = $flat[$k].Value
                    if (-not $v) { continue }
                    if ($v -match '^\s*(@Microsoft\.KeyVault\(|\$\{|#\{|__\w+__$|<[^>]+>$)') { continue }
                    if ($k -match '(^|:)ConnectionStrings:' -or $v -match '(?i)(Data Source|Server|Host)\s*=') {
                        if ($v -match '(?i)(^|;)\s*(Password|Pwd)\s*=\s*[^;\s]') { Out-Finding -Severity 'High' -Finding 'A connection string holds a password in plain text.' -Setting $k -Value (Hide-Value -Value $v) -File $jf.FullName -Fix 'Use a managed identity or Integrated Security, or load the password from a secret store.' }
                        elseif ($v -match '(?i)(AccountKey|SharedAccessKey)\s*=\s*[^;\s]') { Out-Finding -Severity 'High' -Finding 'A connection string holds an access key in plain text.' -Setting $k -Value (Hide-Value -Value $v) -File $jf.FullName -Fix 'Use a managed identity, or load the key from a secret store.' }
                        continue
                    }
                    $leaf = ($k -split ':')[-1]
                    if ($leaf -match '(?i)(password|passwd|pwd|secret|apikey|api_key|accesskey|privatekey|clientsecret|token|signingkey|encryptionkey)$' -and $v -notmatch '^(?i)(true|false|\d{1,6})$') {
                        Out-Finding -Severity 'High' -Finding 'A secret is stored in plain text.' -Setting $k -Value (Hide-Value -Value $v) -File $jf.FullName -Fix 'Move it to environment variables, Azure Key Vault or another secret store.'
                    }
                }
            }

            # ---- The settings that win for this environment ----
            $merged = @{}
            foreach ($name in @('appsettings.json', "appsettings.$($environment.ToLowerInvariant()).json")) {
                if ($parsed.ContainsKey($name)) { foreach ($k in $parsed[$name].Keys) { $merged[$k.ToLowerInvariant()] = @{ Key = $k; Value = $parsed[$name][$k].Value; Source = $parsed[$name][$k].Source } } }
            }
            foreach ($n in $envVars.Keys) {
                $key = $n -replace '^(ASPNETCORE_|DOTNET_)', '' -replace '__', ':'
                $merged[$key.ToLowerInvariant()] = @{ Key = $key; Value = [string]$envVars[$n]; Source = $envSource[$n] }
            }

            if ($environment -eq 'Development') {
                Out-Finding -Severity 'High' -Finding 'The app runs in the Development environment. It shows the developer exception page with code and settings to anyone.' -Setting 'ASPNETCORE_ENVIRONMENT' -Value $environment -File $environmentSource -Fix 'Remove the setting or set it to Production.'
            }
            elseif ($parsed.ContainsKey('appsettings.development.json')) {
                Out-Finding -Severity 'Low' -Finding 'appsettings.Development.json is deployed but not used. It often holds test secrets and connection strings.' -Setting '' -Value '' -File (Join-Path -Path $Dir -ChildPath 'appsettings.Development.json') -Fix 'Leave it out of the published output.'
            }

            foreach ($k in $merged.Keys) {
                $e = $merged[$k]
                $v = $e.Value
                if (($k -eq 'detailederrors' -or $k -like '*:detailederrors') -and $v -match '^(?i)(true|1)$') {
                    Out-Finding -Severity 'High' -Finding 'Detailed errors are on. Error pages and Blazor circuits show exception details to users.' -Setting $e.Key -Value $v -File $e.Source -Fix 'Set it to false.'
                }
                if ($k -eq 'allowedhosts' -and $v.Trim() -eq '*') {
                    Out-Finding -Severity 'Medium' -Finding 'AllowedHosts is "*", so host filtering is off. Host header attacks can reach the app.' -Setting $e.Key -Value $v -File $e.Source -Fix 'List the host names the app answers to, separated by semicolons.'
                }
                if ($k -match 'origins?(:\d+)?$' -and $k -match 'cors|origin' -and $v.Trim() -eq '*') {
                    Out-Finding -Severity 'Medium' -Finding 'A CORS setting allows any origin.' -Setting $e.Key -Value $v -File $e.Source -Fix 'List the origins that may call the app.'
                }
                if ($k -like '*requirehttpsmetadata' -and $v -match '^(?i)false$') {
                    Out-Finding -Severity 'Medium' -Finding 'RequireHttpsMetadata is false, so token signing keys can be read over plain HTTP.' -Setting $e.Key -Value $v -File $e.Source -Fix 'Set it to true.'
                }
                if (($k -match '^kestrel:endpoints:[^:]+:url$' -or $k -eq 'urls') -and -not $webConfig) {
                    foreach ($u in ($v -split ';')) {
                        if ($u -match '^\s*http://' -and $u -notmatch '^\s*http://(localhost|127\.0\.0\.1|\[::1\])(:|/|$)') {
                            Out-Finding -Severity 'Medium' -Finding 'Kestrel listens on plain HTTP on an address other than localhost.' -Setting $e.Key -Value $u.Trim() -File $e.Source -Fix 'Use HTTPS, or listen on localhost only behind a reverse proxy that uses HTTPS.'
                        }
                    }
                }
                if (($k -match '^logging(:[^:]+)?:loglevel:' -or $k -match '^serilog:minimumlevel(:default)?$') -and $v -match '^(?i)(trace|debug|verbose)$') {
                    Out-Finding -Severity 'Low' -Finding 'Logging is set to a debug level. Logs grow fast and can hold personal data or secrets.' -Setting $e.Key -Value $v -File $e.Source -Fix 'Use Information or Warning in production.'
                }
            }
            if (-not $merged.ContainsKey('allowedhosts')) {
                Out-Finding -Severity 'Info' -Finding 'AllowedHosts is not set, so host filtering is off unless the app turns it on in code.' -Setting 'AllowedHosts' -Value '' -File '' -Fix 'Set AllowedHosts to the host names the app answers to.'
            }
            if ($stdout) {
                Out-Finding -Severity 'Low' -Finding 'stdoutLogEnabled is on. The log has no size limit and can hold secrets.' -Setting 'stdoutLogEnabled' -Value 'true' -File $webConfig.FullName -Fix 'Turn it off after troubleshooting and use a logging provider instead.'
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

        foreach ($folder in @(Get-FolderTree -Root $roots -Exclude $exclude)) {
            $dir = $folder.Path
            $files = $folder.Files

            $isApp = $false
            if ($files | Where-Object { $_.Name -eq 'appsettings.json' }) { $isApp = $true }
            else {
                foreach ($rc in @($files | Where-Object { $_.Name -like '*.runtimeconfig.json' })) {
                    try { if ([IO.File]::ReadAllText($rc.FullName) -match 'Microsoft\.AspNetCore\.App') { $isApp = $true; break } } catch { }
                }
            }
            # Skip source trees. A project folder with appsettings.json is not a deployed app.
            if ($isApp -and ($files | Where-Object { $_.Extension -in @('.csproj', '.fsproj', '.vbproj') })) { $isApp = $false }
            if ($isApp) { Test-App -Dir $dir -Files $files }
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
    Invoke-PathGroup -Groups $groups -Worker $Worker -Remoting $remoting -Options @{ Exclude = $Exclude } | Add-OutputType -TypeName 'ServerGuard.AspNetCoreConfigFinding'
}
