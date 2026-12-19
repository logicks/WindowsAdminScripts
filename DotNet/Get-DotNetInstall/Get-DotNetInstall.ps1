# This file is generated from Module/ServerGuard/Public/DotNet/Get-DotNetInstall.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Lists every installed .NET runtime, SDK and .NET Framework version on one or more machines, with its support status.

.DESCRIPTION
    Finds the .NET runtimes and SDKs in every .NET install folder on Windows, Linux and macOS, and the .NET Framework
    version on Windows. Each one is returned as an object with its support phase and end of support date, taken from
    the release index that Microsoft publishes for .NET. Nothing is changed.

    Install folders it checks:
      Windows  Program Files\dotnet, Program Files (x86)\dotnet, the folders in the dotnet Setup registry key and
               DOTNET_ROOT.
      Linux    /usr/share/dotnet, /usr/lib/dotnet, /usr/lib64/dotnet, /opt/dotnet, /usr/local/share/dotnet, the
               folders in /etc/dotnet/install_location*, the folder of the dotnet command on the PATH and DOTNET_ROOT.

    Status values:
      OutOfSupport  The version gets no more security fixes.
      EndingSoon    Support ends within -EndingSoonDays days.
      Supported     The version is in support.
      Preview       A preview or release candidate.
      Unknown       The version is not in the release index, or the index could not be read.

    The release index is read on the machine that runs the script, not on the targets, so the targets need no
    internet access. Use -ReleaseIndex with a saved copy of the file for machines with no internet access at all.

    .NET Framework 4.7 and later follow the support lifecycle of the Windows version they run on, so they show as
    Supported with no end date.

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

.PARAMETER ReleaseIndex
    URL or file path of the .NET releases-index.json. Default: the file Microsoft publishes.

.PARAMETER Offline
    Skip the release index. Versions are listed without support details.

.PARAMETER EndingSoonDays
    Versions whose support ends within this many days are marked EndingSoon. Default: 180.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Get-DotNetInstall.ps1
    Lists every .NET version on this machine.

.EXAMPLE
    .\Get-DotNetInstall.ps1 -HostName web01, web02 -UserName admin | Where-Object { $_.Status -ne 'Supported' }
    Lists the versions on two Linux servers that are out of support or close to it.

.EXAMPLE
    .\Get-DotNetInstall.ps1 -ComputerName APP01 | .\Test-DotNetPatchLevel.ps1
    Checks every runtime and SDK on APP01 for missing patches.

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

    [string]$ReleaseIndex = 'https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json',

    [switch]$Offline,

    [ValidateRange(0, 3650)]
    [int]$EndingSoonDays = 180,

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

function Read-JsonSource {
    # Reads JSON from a URL or a file path, such as the .NET release index or a saved copy of it.
    param(
        [Parameter(Mandatory = $true)]
        [string]$Source
    )
    if ($Source -match '^https?://') {
        if ($PSVersionTable.PSVersion.Major -lt 6) {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        }
        return Invoke-RestMethod -Uri $Source -UseBasicParsing
    }
    return (Get-Content -LiteralPath $Source -Raw | ConvertFrom-Json)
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
    'ServerGuard.DotNetInstall' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.DotNetInstall</Name>
            <ViewSelectedBy><TypeName>ServerGuard.DotNetInstall</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Product</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Version</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Architecture</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Status</Label></TableColumnHeader>
                    <TableColumnHeader><Label>LatestVersion</Label></TableColumnHeader>
                    <TableColumnHeader><Label>EndOfSupport</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Product</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Version</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Architecture</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Status</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>LatestVersion</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>EndOfSupport</PropertyName></TableColumnItem>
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
    Register-OutputFormat -TypeName 'ServerGuard.DotNetInstall'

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
        $platform = 'Windows'
        if (-not $onWindows) {
            $platform = 'Linux'
            if (Test-Path -LiteralPath '/System/Library/CoreServices' -PathType Container) { $platform = 'macOS' }
        }
        $osArch = ''
        try { $osArch = ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture).ToString().ToLowerInvariant() }
        catch { if ($env:PROCESSOR_ARCHITECTURE) { $osArch = $env:PROCESSOR_ARCHITECTURE.ToLowerInvariant() -replace 'amd64', 'x64' } }

        # ---- Find the .NET install folders ----
        $roots = New-Object -TypeName 'System.Collections.Generic.List[object]'
        function Add-Root([string]$Path, [string]$Arch) {
            if (-not $Path) { return }
            $Path = $Path.TrimEnd('\', '/')
            if (-not $Path) { return }
            if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return }
            try { $Path = (Get-Item -LiteralPath $Path -Force).FullName.TrimEnd('\', '/') } catch { }
            foreach ($r in $roots) { if ($r.Path -eq $Path) { return } }
            $roots.Add([pscustomobject]@{ Path = $Path; Arch = $Arch })
        }

        if ($onWindows) {
            Add-Root -Path (Join-Path -Path $env:ProgramFiles -ChildPath 'dotnet') -Arch $osArch
            Add-Root -Path (Join-Path -Path $env:ProgramFiles -ChildPath 'dotnet\x64') -Arch 'x64'
            if (${env:ProgramFiles(x86)}) { Add-Root -Path (Join-Path -Path ${env:ProgramFiles(x86)} -ChildPath 'dotnet') -Arch 'x86' }
            foreach ($view in @('SOFTWARE\dotnet\Setup\InstalledVersions', 'SOFTWARE\WOW6432Node\dotnet\Setup\InstalledVersions')) {
                $key = "HKLM:\$view"
                if (-not (Test-Path -LiteralPath $key)) { continue }
                foreach ($archKey in @(Get-ChildItem -LiteralPath $key -ErrorAction SilentlyContinue)) {
                    $loc = (Get-ItemProperty -LiteralPath $archKey.PSPath -ErrorAction SilentlyContinue)
                    if ($loc -and ($loc.PSObject.Properties.Name -contains 'InstallLocation')) { Add-Root -Path $loc.InstallLocation -Arch $archKey.PSChildName }
                }
            }
        }
        else {
            foreach ($p in @('/usr/share/dotnet', '/usr/lib/dotnet', '/usr/lib64/dotnet', '/opt/dotnet', '/usr/local/share/dotnet', '/snap/dotnet-sdk/current')) { Add-Root -Path $p -Arch $osArch }
            foreach ($f in @(Get-ChildItem -Path '/etc/dotnet' -Filter 'install_location*' -File -ErrorAction SilentlyContinue)) {
                $loc = @(Get-Content -LiteralPath $f.FullName -ErrorAction SilentlyContinue | Where-Object { $_.Trim() }) | Select-Object -First 1
                $arch = if ($f.Name -match '_(\w+)$') { $Matches[1] } else { $osArch }
                if ($loc) { Add-Root -Path $loc.Trim() -Arch $arch }
            }
            $cmd = Get-Command -Name 'dotnet' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($cmd) {
                $real = $cmd.Source
                try { $item = Get-Item -LiteralPath $real -Force; if ($item.LinkType -and $item.Target) { $t = @($item.Target)[0]; if (-not [IO.Path]::IsPathRooted($t)) { $t = Join-Path -Path (Split-Path -Path $real -Parent) -ChildPath $t }; $real = $t } } catch { }
                Add-Root -Path (Split-Path -Path $real -Parent) -Arch $osArch
            }
        }
        if ($env:DOTNET_ROOT) { Add-Root -Path $env:DOTNET_ROOT -Arch $osArch }

        $versionPattern = '^\d+\.\d+\.\d+(-[0-9A-Za-z\.\-]+)?$'
        foreach ($root in $roots) {
            $shared = Join-Path -Path $root.Path -ChildPath 'shared'
            foreach ($fw in @(Get-ChildItem -LiteralPath $shared -Directory -ErrorAction SilentlyContinue)) {
                foreach ($v in @(Get-ChildItem -LiteralPath $fw.FullName -Directory -ErrorAction SilentlyContinue)) {
                    if ($v.Name -notmatch $versionPattern) { continue }
                    # Uninstalls can leave empty version folders behind. The .NET host skips them, so do the same.
                    if (-not (Test-Path -LiteralPath (Join-Path -Path $v.FullName -ChildPath "$($fw.Name).deps.json") -PathType Leaf)) { continue }
                    [pscustomobject]@{
                        ComputerName = $computer
                        Platform = $platform
                        Product = $fw.Name
                        Version = $v.Name
                        Architecture = $root.Arch
                        Path = $v.FullName
                    }
                }
            }
            $sdk = Join-Path -Path $root.Path -ChildPath 'sdk'
            foreach ($v in @(Get-ChildItem -LiteralPath $sdk -Directory -ErrorAction SilentlyContinue)) {
                if ($v.Name -notmatch $versionPattern) { continue }
                if (-not (Test-Path -LiteralPath (Join-Path -Path $v.FullName -ChildPath 'dotnet.dll') -PathType Leaf)) { continue }
                [pscustomobject]@{
                    ComputerName = $computer
                    Platform = $platform
                    Product = 'SDK'
                    Version = $v.Name
                    Architecture = $root.Arch
                    Path = $v.FullName
                }
            }
        }

        if ($onWindows) {
            # .NET Framework 4.x is one in-place version for the whole machine. Release values from Microsoft docs.
            $ndp = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP'
            $v4 = Get-ItemProperty -LiteralPath "$ndp\v4\Full" -ErrorAction SilentlyContinue
            if ($v4 -and ($v4.PSObject.Properties.Name -contains 'Release')) {
                $release = [int]$v4.Release
                $map = @(
                    @(533320, '4.8.1'), @(528040, '4.8'), @(461808, '4.7.2'), @(461308, '4.7.1'), @(460798, '4.7'),
                    @(394802, '4.6.2'), @(394254, '4.6.1'), @(393295, '4.6'), @(379893, '4.5.2'), @(378675, '4.5.1'), @(378389, '4.5')
                )
                $ver = '4.0'
                foreach ($m in $map) { if ($release -ge $m[0]) { $ver = $m[1]; break } }
                [pscustomobject]@{
                    ComputerName = $computer
                    Platform = $platform
                    Product = '.NET Framework'
                    Version = $ver
                    Architecture = $osArch
                    Path = "Release $release"
                }
            }
            $v35 = Get-ItemProperty -LiteralPath "$ndp\v3.5" -ErrorAction SilentlyContinue
            if ($v35 -and ($v35.PSObject.Properties.Name -contains 'Install') -and $v35.Install -eq 1) {
                $sp = if ($v35.PSObject.Properties.Name -contains 'SP') { $v35.SP } else { 0 }
                [pscustomobject]@{
                    ComputerName = $computer
                    Platform = $platform
                    Product = '.NET Framework'
                    Version = '3.5'
                    Architecture = $osArch
                    Path = "SP $sp (includes 2.0 and 3.0)"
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

    # ---- Lifecycle data, read once on this machine ----
    $channels = @{}
    $indexOk = $false
    if (-not $Offline) {
        try {
            $index = Read-JsonSource -Source $ReleaseIndex
            foreach ($c in @($index.'releases-index')) { $channels[[string]$c.'channel-version'] = $c }
            $indexOk = $true
        }
        catch { Write-Warning -Message "The .NET release index could not be read from $ReleaseIndex ($($_.Exception.Message)). Support details are left empty." }
    }
    $now = Get-Date

    $frameworkLife = @{
        '3.5'   = @{ End = [datetime]'2029-01-09'; Note = '.NET Framework 3.5 SP1 support ends on 9 January 2029.' }
        '4.0'   = @{ End = [datetime]'2016-01-12'; Note = '' }
        '4.5'   = @{ End = [datetime]'2016-01-12'; Note = '' }
        '4.5.1' = @{ End = [datetime]'2016-01-12'; Note = '' }
        '4.5.2' = @{ End = [datetime]'2022-04-26'; Note = '' }
        '4.6'   = @{ End = [datetime]'2022-04-26'; Note = '' }
        '4.6.1' = @{ End = [datetime]'2022-04-26'; Note = '' }
        '4.6.2' = @{ End = [datetime]'2027-01-12'; Note = 'Move to .NET Framework 4.8 or 4.8.1.' }
    }

    $results = @(Invoke-Worker -Block $Worker -Options @{})
    foreach ($r in $results) {
        $channel = ''
        $phase = ''
        $eol = $null
        $latest = ''
        $status = 'Unknown'
        $note = ''

        if ($r.Product -eq '.NET Framework') {
            $channel = $r.Version
            $latest = '4.8.1'
            if ($frameworkLife.ContainsKey($r.Version)) {
                $eol = $frameworkLife[$r.Version].End
                $note = $frameworkLife[$r.Version].Note
            }
            else { $note = 'Supported for as long as the Windows version it runs on.' }
            if ($eol -and $eol -lt $now) { $status = 'OutOfSupport'; $phase = 'eol' }
            elseif ($eol -and $eol -lt $now.AddDays($EndingSoonDays)) { $status = 'EndingSoon'; $phase = 'active' }
            else { $status = 'Supported'; $phase = 'active' }
        }
        else {
            $parts = $r.Version.Split('.')
            $channel = "$($parts[0]).$($parts[1])"
            if ($indexOk) {
                if ($channels.ContainsKey($channel)) {
                    $c = $channels[$channel]
                    $phase = [string]$c.'support-phase'
                    if ($c.'eol-date') { $eol = [datetime]::ParseExact([string]$c.'eol-date', 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) }
                    $latest = if ($r.Product -eq 'SDK') { [string]$c.'latest-sdk' } else { [string]$c.'latest-runtime' }
                    if ($phase -eq 'eol' -or ($eol -and $eol -lt $now)) { $status = 'OutOfSupport' }
                    elseif ($phase -in @('preview', 'go-live') -or $r.Version -match '-') { $status = 'Preview' }
                    elseif ($eol -and $eol -lt $now.AddDays($EndingSoonDays)) { $status = 'EndingSoon' }
                    else { $status = 'Supported' }
                    if ($r.Product -eq 'SDK' -and $latest) {
                        $band = [math]::Floor([int](($r.Version -split '[.-]')[2]) / 100)
                        $latestBand = [math]::Floor([int](($latest -split '[.-]')[2]) / 100)
                        if ($band -ne $latestBand) { $note = "Feature band $($parts[0]).$($parts[1]).$($band)xx. Check that band for its own latest patch." }
                    }
                }
                else { $note = 'This version is not in the .NET release index.' }
            }
        }

        [pscustomobject]@{
            PSTypeName = 'ServerGuard.DotNetInstall'
            ComputerName  = $r.ComputerName
            Platform      = $r.Platform
            Product       = $r.Product
            Version       = $r.Version
            Channel       = $channel
            Architecture  = $r.Architecture
            Status        = $status
            SupportPhase  = $phase
            EndOfSupport  = $eol
            LatestVersion = $latest
            Path          = $r.Path
            Note          = $note
        }
    }
}
