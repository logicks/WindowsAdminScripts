# This file is generated from Module/ServerGuard/Public/DotNet/Get-DotNetServiceIdentity.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Lists the Windows services and Linux systemd units that run .NET apps, with the runtime they use and the account
    they run as, and flags accounts with too much power.

.DESCRIPTION
    A flaw in a .NET service gives an attacker the rights of the account the service runs as. This script finds
    every service that hosts a .NET app and reports its account. It is the service version of
    Get-AppPoolIdentityReport.ps1. Nothing is changed.

    How it spots a .NET service:
      - It starts dotnet or dotnet.exe with an app .dll.
      - Its program has a .runtimeconfig.json next to it (.NET Core and .NET 5 and later).
      - Its program is a .NET single-file bundle.
      - Its program is a .NET Framework assembly (Windows).

    What it flags:
      High    Windows: the service runs as LocalSystem, or as an account that is a direct member of the local
              Administrators group.
      High    Linux: the unit runs as root, either with User=root or with no User= line.
      Medium  Linux: the account is in the sudo, wheel or admin group.
      Low     Windows: the service runs as NetworkService or LocalService, which other services share.
      Low     Linux: the unit misses common hardening settings (NoNewPrivileges, ProtectSystem, PrivateTmp,
              ProtectHome).

    Membership of Administrators is checked for direct members only, as in Get-AppPoolIdentityReport.ps1.

.PARAMETER ComputerName
    Windows machines to check through PowerShell remoting (WinRM). Accepts pipeline input.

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
    .\Get-DotNetServiceIdentity.ps1
    Lists the .NET services on this machine.

.EXAMPLE
    .\Get-DotNetServiceIdentity.ps1 -HostName app01, app02 -UserName admin | Where-Object { $_.Severity -eq 'High' }
    Shows the .NET services that run as root on two Linux servers.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('CN', 'Server')]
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

$OutputFormats = @{
    'ServerGuard.DotNetServiceIdentity' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.DotNetServiceIdentity</Name>
            <ViewSelectedBy><TypeName>ServerGuard.DotNetServiceIdentity</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Severity</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Service</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Account</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Runtime</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Folder</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Severity</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Service</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Account</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Runtime</PropertyName></TableColumnItem>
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
    Register-OutputFormat -TypeName 'ServerGuard.DotNetServiceIdentity'
    $remoting = Get-RemotingParameter -BoundParameters $PSBoundParameters

    $targets = New-Object -TypeName 'System.Collections.Generic.List[string]'

    #region Worker: runs on each target (locally or through Invoke-Command) ----------------------------------------
    $Worker = {
        param([hashtable]$Options)
        Set-StrictMode -Version 2.0
        $ErrorActionPreference = 'Stop'

        $computer = [Environment]::MachineName
        $onWindows = [Environment]::OSVersion.Platform -eq 'Win32NT'
        $latin1 = [Text.Encoding]::GetEncoding(28591)
        $bundleMarker = $latin1.GetString([byte[]](0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
                0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae))

        # Splits a command line into the program and its arguments, honouring double quotes.
        function Split-CommandLine([string]$Line) {
            $list = New-Object -TypeName 'System.Collections.Generic.List[string]'
            foreach ($m in [regex]::Matches($Line, '"([^"]*)"|(\S+)')) {
                if ($m.Groups[1].Success) { $list.Add($m.Groups[1].Value) } else { $list.Add($m.Groups[2].Value) }
            }
            return $list.ToArray()
        }

        function Read-Runtime([string]$ConfigPath) {
            try {
                $j = [regex]::Replace([IO.File]::ReadAllText($ConfigPath), '(?m)^\s*//.*$', '') | ConvertFrom-Json
                $ro = $j.runtimeOptions
                $list = @()
                foreach ($n in @('includedFrameworks', 'frameworks', 'framework')) {
                    if ($ro.PSObject.Properties.Name -contains $n) { $list += @($ro.$n | ForEach-Object { "$($_.name) $($_.version)" }) }
                }
                $sc = if ($ro.PSObject.Properties.Name -contains 'includedFrameworks') { ' (self-contained)' } else { '' }
                return (($list -join ', ') + $sc)
            }
            catch { return 'Unknown' }
        }

        # Returns the runtime description for a program, or $null when it is not .NET.
        function Get-DotNetInfo([string]$Program, [string[]]$Arguments) {
            $leaf = [IO.Path]::GetFileName($Program)
            if ($leaf -in @('dotnet', 'dotnet.exe')) {
                $dll = $Arguments | Where-Object { $_ -like '*.dll' } | Select-Object -First 1
                if (-not $dll) { return [pscustomobject]@{ App = ''; Runtime = 'dotnet host (no app .dll in the command line)' } }
                $rc = [IO.Path]::ChangeExtension($dll, '.runtimeconfig.json')
                $rt = if (Test-Path -LiteralPath $rc -PathType Leaf) { Read-Runtime -ConfigPath $rc } else { 'Unknown' }
                return [pscustomobject]@{ App = $dll; Runtime = $rt }
            }
            if (-not $Program -or -not (Test-Path -LiteralPath $Program -PathType Leaf)) { return $null }
            $base = if ($onWindows) { [IO.Path]::ChangeExtension($Program, $null).TrimEnd('.') } else { $Program }
            $rc = "$base.runtimeconfig.json"
            if (Test-Path -LiteralPath $rc -PathType Leaf) { return [pscustomobject]@{ App = $Program; Runtime = Read-Runtime -ConfigPath $rc } }

            $fs = $null
            try {
                $fs = [IO.File]::Open($Program, 'Open', 'Read', 'ReadWrite')
                $limit = [int][math]::Min($fs.Length, 16MB)
                $buf = New-Object -TypeName byte[] -ArgumentList $limit
                $read = 0
                while ($read -lt $limit) { $n = $fs.Read($buf, $read, $limit - $read); if ($n -le 0) { break }; $read += $n }
                $pos = $latin1.GetString($buf, 0, $read).IndexOf($bundleMarker, [StringComparison]::Ordinal)
                if ($pos -ge 8 -and [BitConverter]::ToInt64($buf, $pos - 8) -gt 0) { return [pscustomobject]@{ App = $Program; Runtime = '.NET single-file app' } }
                # .NET Framework: a PE file whose CLR runtime header (data directory 14) is set.
                if ($read -gt 0x40 -and $buf[0] -eq 0x4D -and $buf[1] -eq 0x5A) {
                    $pe = [BitConverter]::ToInt32($buf, 0x3C)
                    if ($pe -gt 0 -and $pe + 0x100 -lt $read -and $buf[$pe] -eq 0x50 -and $buf[$pe + 1] -eq 0x45) {
                        $opt = $pe + 24
                        $magic = [BitConverter]::ToUInt16($buf, $opt)
                        $dirs = if ($magic -eq 0x20b) { $opt + 112 } else { $opt + 96 }
                        if ([BitConverter]::ToUInt32($buf, $dirs + 14 * 8) -ne 0) {
                            $rt = '.NET Framework'
                            $cfg = "$Program.config"
                            if (Test-Path -LiteralPath $cfg -PathType Leaf) {
                                try {
                                    $x = New-Object -TypeName System.Xml.XmlDocument
                                    $x.XmlResolver = $null
                                    $x.Load($cfg)
                                    $sr = $x.SelectSingleNode('/configuration/startup/supportedRuntime')
                                    if ($sr) { $rt = ".NET Framework $($sr.GetAttribute('version')) $($sr.GetAttribute('sku'))".Trim() }
                                }
                                catch { }
                            }
                            return [pscustomobject]@{ App = $Program; Runtime = $rt }
                        }
                    }
                }
            }
            catch { }
            finally { if ($fs) { $fs.Dispose() } }
            return $null
        }

        if ($onWindows) {
            # Direct members of the local Administrators group (well-known SID S-1-5-32-544).
            $admins = @{}
            try {
                $groupName = (New-Object -TypeName System.Security.Principal.SecurityIdentifier -ArgumentList 'S-1-5-32-544').Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
                $group = [ADSI]"WinNT://./$groupName,group"
                foreach ($m in @($group.psbase.Invoke('Members'))) {
                    $adsPath = $m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null)
                    $name = ($adsPath -replace '^WinNT://', '') -replace '/', '\'
                    $parts = $name.Split('\')
                    if ($parts.Count -ge 2) { $name = "$($parts[-2])\$($parts[-1])" }
                    $admins[$name.ToLowerInvariant()] = $true
                }
            }
            catch { Write-Warning -Message "${computer}: could not read the Administrators group ($($_.Exception.GetBaseException().Message))." }

            foreach ($svc in @(Get-CimInstance -ClassName Win32_Service)) {
                if (-not $svc.PathName) { continue }
                $line = [Environment]::ExpandEnvironmentVariables($svc.PathName.Trim())
                $program = ''
                $cmdArgs = @()
                if ($line.StartsWith('"')) {
                    $parts = @(Split-CommandLine -Line $line)
                    $program = $parts[0]
                    $cmdArgs = @($parts | Select-Object -Skip 1)
                }
                elseif ($line -match '^(.+?\.exe)(\s+(.*))?$') {
                    $program = $Matches[1]
                    if ($Matches[3]) { $cmdArgs = @(Split-CommandLine -Line $Matches[3]) }
                }
                else {
                    $parts = @(Split-CommandLine -Line $line)
                    $program = $parts[0]
                    $cmdArgs = @($parts | Select-Object -Skip 1)
                }

                $info = Get-DotNetInfo -Program $program -Arguments $cmdArgs
                if (-not $info) { continue }

                $account = if ($svc.StartName) { $svc.StartName } else { 'LocalSystem' }
                $norm = $account
                if ($norm.StartsWith('.\')) { $norm = "$computer\$($norm.Substring(2))" }
                $severity = ''
                $findings = New-Object -TypeName 'System.Collections.Generic.List[string]'
                if ($account -match '^(LocalSystem|NT AUTHORITY\\SYSTEM|\.\\LocalSystem)$') { $severity = 'High'; $findings.Add('Runs as LocalSystem, which has full control of the server.') }
                elseif ($admins.ContainsKey($norm.ToLowerInvariant())) { $severity = 'High'; $findings.Add('Runs as a member of the local Administrators group.') }
                elseif ($account -match '^NT AUTHORITY\\(NetworkService|LocalService|NETWORK SERVICE|LOCAL SERVICE)$') { $severity = 'Low'; $findings.Add('Runs as a built-in account that other services share. A virtual account (NT SERVICE\<name>) or a gMSA keeps it apart.') }

                [pscustomobject]@{
                    ComputerName = $computer
                    Platform = 'Windows'
                    Service = $svc.Name
                    DisplayName = $svc.DisplayName
                    State = $svc.State
                    StartMode = $svc.StartMode
                    Account = $account
                    Executable = $program
                    App = $info.App
                    Folder = if ($info.App) { [IO.Path]::GetDirectoryName($info.App) } else { '' }
                    Runtime = $info.Runtime
                    Severity = $severity
                    Findings = $findings.ToArray()
                }
            }
            return
        }

        # ---- Linux and macOS: systemd units ----
        if (-not (Get-Command -Name systemctl -ErrorAction SilentlyContinue)) {
            Write-Warning -Message "${computer}: systemctl was not found, so services can't be listed."
            return
        }
        $state = @{}
        foreach ($l in @(& systemctl list-units --type=service --all --no-legend --plain 2>$null)) {
            $p = ($l.Trim() -split '\s+')
            if ($p.Count -ge 4) { $state[$p[0]] = $p[3] }
        }
        $enabled = @{}
        foreach ($l in @(& systemctl list-unit-files --type=service --no-legend 2>$null)) {
            $p = ($l.Trim() -split '\s+')
            if ($p.Count -ge 2) { $enabled[$p[0]] = $p[1] }
        }
        $groups = @{}
        foreach ($l in @(Get-Content -LiteralPath '/etc/group' -ErrorAction SilentlyContinue)) {
            $p = $l.Split(':')
            if ($p.Count -ge 4 -and $p[0] -in @('sudo', 'wheel', 'admin')) { foreach ($u in $p[3].Split(',')) { if ($u) { $groups[$u] = $p[0] } } }
        }

        $seen = @{}
        foreach ($dir in @('/etc/systemd/system', '/run/systemd/system', '/usr/local/lib/systemd/system', '/usr/lib/systemd/system', '/lib/systemd/system')) {
            foreach ($u in @(Get-ChildItem -LiteralPath $dir -Filter '*.service' -File -ErrorAction SilentlyContinue)) {
                if ($seen.ContainsKey($u.Name)) { continue }
                $seen[$u.Name] = $true
                $text = ''
                try { $text = [IO.File]::ReadAllText($u.FullName) } catch { continue }
                # Drop-in files can change User= and the hardening settings.
                foreach ($d in @(Get-ChildItem -LiteralPath "$dir/$($u.Name).d" -Filter '*.conf' -File -ErrorAction SilentlyContinue)) {
                    try { $text += "`n" + [IO.File]::ReadAllText($d.FullName) } catch { }
                }
                $exec = ''
                foreach ($m in [regex]::Matches($text, '(?m)^\s*ExecStart\s*=\s*(.+)$')) { if ($m.Groups[1].Value.Trim()) { $exec = $m.Groups[1].Value.Trim() } }
                if (-not $exec) { continue }
                $parts = @(Split-CommandLine -Line ($exec.TrimStart('@', '-', ':', '+', '!')))
                if ($parts.Count -eq 0) { continue }
                $info = Get-DotNetInfo -Program $parts[0] -Arguments @($parts | Select-Object -Skip 1)
                if (-not $info) { continue }

                function Get-Setting([string]$Name) {
                    $v = ''
                    foreach ($m in [regex]::Matches($text, "(?m)^\s*$Name\s*=\s*(.*)$")) { $v = $m.Groups[1].Value.Trim() }
                    return $v
                }
                $user = Get-Setting -Name 'User'
                $dynamic = (Get-Setting -Name 'DynamicUser') -match '^(yes|true|1|on)$'
                $account = if ($user) { $user } elseif ($dynamic) { '(DynamicUser)' } else { 'root' }

                $severity = ''
                $findings = New-Object -TypeName 'System.Collections.Generic.List[string]'
                if ($account -in @('root', '0')) {
                    $severity = 'High'
                    $why = if ($user) { 'Runs as root.' } else { 'Runs as root because the unit has no User= line.' }
                    $findings.Add($why)
                }
                elseif ($groups.ContainsKey($account)) { $severity = 'Medium'; $findings.Add("The account is in the $($groups[$account]) group, so it can become root.") }
                $missing = @()
                if ((Get-Setting -Name 'NoNewPrivileges') -notmatch '^(yes|true|1|on)$') { $missing += 'NoNewPrivileges=true' }
                if (-not (Get-Setting -Name 'ProtectSystem')) { $missing += 'ProtectSystem=full' }
                if ((Get-Setting -Name 'PrivateTmp') -notmatch '^(yes|true|1|on)$') { $missing += 'PrivateTmp=true' }
                if (-not (Get-Setting -Name 'ProtectHome')) { $missing += 'ProtectHome=true' }
                if ($missing.Count -gt 0) {
                    if (-not $severity) { $severity = 'Low' }
                    $findings.Add("Missing hardening settings: $($missing -join ', ').")
                }

                $st = if ($state.ContainsKey($u.Name)) { $state[$u.Name] } else { 'inactive' }
                $en = if ($enabled.ContainsKey($u.Name)) { $enabled[$u.Name] } else { '' }
                [pscustomobject]@{
                    ComputerName = $computer
                    Platform = 'Linux'
                    Service = $u.Name
                    DisplayName = (Get-Setting -Name 'Description')
                    State = $st
                    StartMode = $en
                    Account = $account
                    Executable = $parts[0]
                    App = $info.App
                    Folder = if ($info.App) { [IO.Path]::GetDirectoryName($info.App) } else { '' }
                    Runtime = $info.Runtime
                    Severity = $severity
                    Findings = $findings.ToArray()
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
    Invoke-RemoteWorker -Worker $Worker -ComputerName $targets -Stream @remoting -Options @{} | Add-OutputType -TypeName 'ServerGuard.DotNetServiceIdentity'
}
