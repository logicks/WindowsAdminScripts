# This file is generated from Module/WindowsAdminScripts/Public/DotNet/Get-DotNetServiceIdentity.ps1 by Module/build.ps1.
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

#region Shared helpers (from Module/WindowsAdminScripts/Private)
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
    Write-Host $disclaimer -ForegroundColor Yellow
    $response = Read-Host "Do you accept the disclaimer and wish to continue? (Y/N)"
    if ($response -notin @('Y', 'Yes')) {
        Write-Host "Script execution cancelled." -ForegroundColor Red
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
        $folder = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath 'WindowsAdminScripts'
        if (-not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder -Force -WhatIf:$false -Confirm:$false | Out-Null }
        $file = Join-Path -Path $folder -ChildPath "$t.$hash.Format.ps1xml"
        if (-not (Test-Path -LiteralPath $file)) { [IO.File]::WriteAllText($file, $formats[$t]) }
        Update-FormatData -PrependPath $file
    }
}

$OutputFormats = @{
    'WindowsAdminScripts.DotNetServiceIdentity' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>WindowsAdminScripts.DotNetServiceIdentity</Name>
            <ViewSelectedBy><TypeName>WindowsAdminScripts.DotNetServiceIdentity</TypeName></ViewSelectedBy>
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
    Register-OutputFormat -TypeName 'WindowsAdminScripts.DotNetServiceIdentity'

    $targets = New-Object -TypeName 'System.Collections.Generic.List[string]'

    function Invoke-Worker([scriptblock]$Block, [hashtable]$Options) {
        $remoting = @{
            ComputerName = $targets; Credential = $Credential; UseSSL = $UseSSL; ConfigurationName = $ConfigurationName
            HostName = $HostName; UserName = $UserName; KeyFilePath = $KeyFilePath
        }
        Invoke-TargetScript -ScriptBlock $Block -Options $Options @remoting
    }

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
    Invoke-Worker -Block $Worker -Options @{} | Add-OutputType -TypeName 'WindowsAdminScripts.DotNetServiceIdentity'
}
