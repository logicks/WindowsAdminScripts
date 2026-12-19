# This file is generated from Module/WindowsAdminScripts/Public/DotNet/Get-DotNetCompatibility.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Finds .NET processes and applications that run on a runtime older than a target version.

.DESCRIPTION
    The script has two modes.

    ProcessScan (default) looks at running processes that have a .NET runtime loaded.
      Core mode reports the .NET Core or .NET 5 and later runtime each process loaded.
      Framework mode reports which CLR each process loaded. .NET Framework 4.x is
      updated in place for the whole machine, so every process on the v4 CLR runs on
      the version shown by the Release value in the registry. Processes on the old
      v2 CLR (.NET Framework 2.0 to 3.5) are reported as 3.5.

    DirectoryScan searches a folder tree for *.runtimeconfig.json files and works out
    which installed runtime each application would actually run on, using the .NET
    roll-forward rules. Self-contained applications are checked against the runtime
    they ship with, because Windows Update does not patch that copy.

.PARAMETER TargetVersion
    Report anything that runs on a version lower than this one.
    Default is 8.0.18 for Core and directory scans, and 4.8.1 for Framework mode.

.PARAMETER RuntimeType
    ProcessScan mode only. Use 'Core' for .NET Core and .NET 5 and later, or
    'Framework' for .NET Framework. Default is 'Core'.

.PARAMETER Path
    Folder to scan. Giving a path switches the script to DirectoryScan mode.
    Use a trailing backslash for a drive root (C:\). Without it, C: means the
    current folder on drive C.

.PARAMETER IncludeDlls
    DirectoryScan mode only. Also match MyApp.dll when there is no MyApp.exe next to
    the runtimeconfig file. Use this to find applications that are started with
    "dotnet MyApp.dll", such as many ASP.NET Core sites published without an exe.

.PARAMETER OutputPath
    Save the results that need attention to a file. The extension picks the format,
    which can be csv, json or xml (Export-Clixml). A file is written even when
    nothing is found.

.PARAMETER PassThru
    Send every evaluated result to the pipeline as objects, including the ones that
    meet the target. Each object has a Status of RequiresUpdate, OK or Unknown.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    PS> .\Get-DotNetCompatibility.ps1
    Lists running .NET Core processes on a runtime older than 8.0.18.

.EXAMPLE
    PS> .\Get-DotNetCompatibility.ps1 -TargetVersion 9.0.0
    Lists running .NET Core processes on a runtime older than 9.0.0.

    Example output:
    2 of 14 .NET Core processes need .NET 9.0.0 or later

    Process : MyApp
    PID     : 24992
    Version : 8.0.25
    Status  : RequiresUpdate
    Path    : C:\Program Files\MyApp\MyApp.exe
    Reason  : Runs on .NET 8.0.25, which is below 9.0.0

.EXAMPLE
    PS> .\Get-DotNetCompatibility.ps1 -RuntimeType Framework
    Lists processes on the .NET Framework CLR when the machine has a version older
    than 4.8.1, and any process still on the v2 CLR.

.EXAMPLE
    PS> .\Get-DotNetCompatibility.ps1 -Path C:\MyApps -TargetVersion 9.0.0
    Scans C:\MyApps for applications that would run on a runtime older than 9.0.0.

    Example output:
    1 of 6 applications need .NET 9.0.0 or later

    Path            : C:\MyApps\Tools\Analyzer\Analyzer.exe
    Status          : RequiresUpdate
    SelfContained   : False
    Frameworks      : Microsoft.NETCore.App 8.0.0
    RollForward     : Minor
    ResolvedVersion : 8.0.25
    Reason          : Resolves to Microsoft.NETCore.App 8.0.25, which is below 9.0.0

.EXAMPLE
    PS> .\Get-DotNetCompatibility.ps1 -Path D:\Sites -IncludeDlls -OutputPath .\sites.csv -AcceptDisclaimer
    Scans IIS sites including apps without an exe and saves the findings to CSV.

.EXAMPLE
    PS> $all = .\Get-DotNetCompatibility.ps1 -Path C:\MyApps -PassThru -AcceptDisclaimer
    PS> $all | Where-Object { $_.Status -eq 'OK' }
    Keeps every result as objects for further filtering.

.NOTES
    Author: Norman Drews
    Last Updated: 2026-12-10
    Requires: Windows PowerShell 5.1 or PowerShell 7

    Disclaimer: This script is not supported by Microsoft. Use it at your own risk
    and test it before you rely on it.

    Run elevated. Without admin rights the process scan cannot open service
    processes (IIS worker processes, Windows services) and skips them.

    Known limits:
    - Single-file published apps keep their runtimeconfig inside the exe, so the
      directory scan does not see them.
    - The directory scan resolves against the runtimes installed on the machine
      running the scan. If you scan a share on another server, the result reflects
      this machine, not that server.
    - The DOTNET_ROLL_FORWARD environment variable and command line overrides are
      not considered. Preview runtimes are ignored.

    Roll-forward rules:
    https://learn.microsoft.com/en-us/dotnet/core/versions/selection#framework-dependent-apps-roll-forward
    Release values for each .NET Framework version:
    https://learn.microsoft.com/en-us/dotnet/framework/install/how-to-determine-which-versions-are-installed
#>
#Requires -Version 5.1

[CmdletBinding(DefaultParameterSetName = 'ProcessScan')]
param (
    [Parameter(ParameterSetName = 'ProcessScan')]
    [ValidateSet('Core', 'Framework')]
    [string]$RuntimeType = 'Core',

    [ValidatePattern('^\d+\.\d+(\.\d+){0,2}$')]
    [string]$TargetVersion,

    [Parameter(Mandatory, ParameterSetName = 'DirectoryScan')]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Container })]
    [string]$Path,

    [Parameter(ParameterSetName = 'DirectoryScan')]
    [switch]$IncludeDlls,

    [ValidatePattern('\.(csv|json|xml)$')]
    [string]$OutputPath,

    [switch]$PassThru,

    [switch]$AcceptDisclaimer
)

#region Shared helpers (from Module/WindowsAdminScripts/Private)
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
#endregion

if (-not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)) {
    return
}

#region Helpers

# Turns "8.0.25", "v4.0.30319", "9.0.0-preview.7.24405.7" or "8.0.25+abc123" into a
# three part [Version] (major.minor.patch). Returns $null when there is no version.
function ConvertTo-DotNetVersion {
    param ([string]$Text)

    if ($Text -notmatch '(\d+)\.(\d+)(?:\.(\d+))?') { return $null }
    $patch = 0
    if ($Matches[3]) { $patch = [int]$Matches[3] }
    return [Version]::new([int]$Matches[1], [int]$Matches[2], $patch)
}

function Test-IsAdministrator {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        return ([Security.Principal.WindowsPrincipal]$identity).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}

# Reads the machine wide .NET Framework 4.x version from the Release value.
function Get-InstalledFrameworkVersion {
    $key = 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
    $release = (Get-ItemProperty -LiteralPath $key -Name Release -ErrorAction SilentlyContinue).Release
    if (-not $release) { return $null }

    # Lowest Release value for each version, newest first.
    $map = @(
        @{ Release = 533320; Version = '4.8.1' }
        @{ Release = 528040; Version = '4.8' }
        @{ Release = 461808; Version = '4.7.2' }
        @{ Release = 461308; Version = '4.7.1' }
        @{ Release = 460798; Version = '4.7' }
        @{ Release = 394802; Version = '4.6.2' }
        @{ Release = 394254; Version = '4.6.1' }
        @{ Release = 393295; Version = '4.6' }
        @{ Release = 379893; Version = '4.5.2' }
        @{ Release = 378675; Version = '4.5.1' }
        @{ Release = 378389; Version = '4.5' }
    )
    foreach ($entry in $map) {
        if ($release -ge $entry.Release) {
            return [PSCustomObject]@{
                Version = ConvertTo-DotNetVersion -Text $entry.Version
                Display = $entry.Version
                Release = $release
            }
        }
    }
    return [PSCustomObject]@{ Version = [Version]'4.0.0'; Display = '4.0'; Release = $release }
}

# Returns a hashtable of framework name (Microsoft.NETCore.App, Microsoft.AspNetCore.App,
# Microsoft.WindowsDesktop.App) to a sorted list of installed versions. Reads the shared
# folder directly, which is what "dotnet --list-runtimes" does, without starting a process.
function Get-InstalledDotNetRuntimes {
    $roots = @()
    $programFiles = $env:ProgramW6432
    if (-not $programFiles) { $programFiles = $env:ProgramFiles }
    if ($programFiles) { $roots += Join-Path -Path $programFiles -ChildPath 'dotnet\shared' }
    if (${env:ProgramFiles(x86)}) { $roots += Join-Path -Path ${env:ProgramFiles(x86)} -ChildPath 'dotnet\shared' }

    $runtimes = @{}
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root -PathType Container)) { continue }

        foreach ($frameworkDir in Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue) {
            $versions = foreach ($versionDir in Get-ChildItem -LiteralPath $frameworkDir.FullName -Directory -ErrorAction SilentlyContinue) {
                # Skip previews. The host only uses them when the app asks for a preview.
                if ($versionDir.Name -match '^\d+\.\d+\.\d+$') { [Version]$versionDir.Name }
            }
            if ($versions) {
                $runtimes[$frameworkDir.Name] = @($versions | Sort-Object)
            }
        }

        # Use the 64-bit install when it exists. Fall back to the x86 one otherwise.
        if ($runtimes.Count -gt 0) {
            Write-Verbose -Message "Using runtimes under $root"
            break
        }
    }
    return $runtimes
}

# Picks the runtime the .NET host would choose for one framework reference.
function Resolve-FrameworkVersion {
    param (
        [Version[]]$Installed,
        [Version]$Requested,
        [string]$RollForward,
        [bool]$ApplyPatches = $true
    )

    if (-not $Installed) { return $null }

    # The host never picks a version lower than the one requested.
    $candidates = @($Installed | Where-Object -FilterScript { $_ -ge $Requested })
    if (-not $candidates) { return $null }

    $sameMajor = @($candidates | Where-Object -FilterScript { $_.Major -eq $Requested.Major })

    # Lowest minor first, then highest patch (or lowest patch when applyPatches is false).
    $pickMinorThenPatch = {
        param ($set)
        if (-not $set) { return $null }
        $minor = ($set | Sort-Object -Property Minor | Select-Object -First 1).Minor
        $sameMinor = $set | Where-Object -FilterScript { $_.Minor -eq $minor } | Sort-Object -Property Build
        if ($ApplyPatches) { $sameMinor | Select-Object -Last 1 } else { $sameMinor | Select-Object -First 1 }
    }

    switch ($RollForward) {
        'Disable' {
            return $candidates | Where-Object -FilterScript { $_ -eq $Requested } | Select-Object -First 1
        }
        'LatestPatch' {
            return $sameMajor | Where-Object -FilterScript { $_.Minor -eq $Requested.Minor } |
                Sort-Object | Select-Object -Last 1
        }
        'Minor' {
            return & $pickMinorThenPatch $sameMajor
        }
        'Major' {
            if ($sameMajor) { return & $pickMinorThenPatch $sameMajor }
            $major = ($candidates | Sort-Object -Property Major | Select-Object -First 1).Major
            return & $pickMinorThenPatch @($candidates | Where-Object -FilterScript { $_.Major -eq $major })
        }
        'LatestMinor' {
            return $sameMajor | Sort-Object | Select-Object -Last 1
        }
        'LatestMajor' {
            return $candidates | Sort-Object | Select-Object -Last 1
        }
        default {
            Write-Warning -Message "Unknown rollForward value '$RollForward'. Treating it as Disable."
            return $candidates | Where-Object -FilterScript { $_ -eq $Requested } | Select-Object -First 1
        }
    }
}

function Export-Results {
    param (
        [object[]]$Data,
        [Parameter(Mandatory)]
        [string]$OutputPath
    )

    if (-not $Data) { $Data = @() }
    switch ([System.IO.Path]::GetExtension($OutputPath).ToLowerInvariant()) {
        '.csv' {
            if ($Data.Count -gt 0) {
                $Data | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8
            }
            else {
                Set-Content -LiteralPath $OutputPath -Value '' -Encoding UTF8
            }
        }
        '.json' {
            ConvertTo-Json -InputObject @($Data) -Depth 5 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
        }
        '.xml' {
            Export-Clixml -InputObject @($Data) -LiteralPath $OutputPath
        }
    }
    Write-Host "Report saved to: $OutputPath"
}

#endregion

#region Process scan

function Get-DotNetProcesses {
    param (
        [Version]$Target,
        [string]$RuntimeType
    )

    $framework = $null
    if ($RuntimeType -eq 'Framework') {
        $framework = Get-InstalledFrameworkVersion
        if ($framework) {
            Write-Host "Installed .NET Framework: $($framework.Display) (Release $($framework.Release))"
        }
        else {
            Write-Warning -Message "Could not read the .NET Framework 4.x Release value from the registry."
        }
    }

    $versionCache = @{}
    $skipped = 0
    $results = [System.Collections.Generic.List[object]]::new()

    foreach ($process in Get-Process) {
        # Idle and System have no modules.
        if ($process.Id -in 0, 4) { continue }

        try {
            $modules = @($process.Modules)
        }
        catch {
            $skipped++
            Write-Verbose -Message "Cannot read modules of $($process.ProcessName) ($($process.Id)): $($_.Exception.Message)"
            continue
        }
        if ($modules.Count -eq 0) { continue }

        # Match exact module names so clr.dll does not match coreclr.dll.
        $byName = @{}
        foreach ($module in $modules) {
            $name = $module.ModuleName.ToLowerInvariant()
            if (-not $byName.ContainsKey($name)) { $byName[$name] = $module }
        }

        $runtimeModule = $null
        $version = $null
        $display = $null

        if ($RuntimeType -eq 'Core') {
            $runtimeModule = $byName['coreclr.dll']
            if (-not $runtimeModule) { $runtimeModule = $byName['system.private.corelib.dll'] }
            if (-not $runtimeModule) { continue }

            $runtimePath = $runtimeModule.FileName
            if ($runtimePath -match '\\Microsoft\.NETCore\.App\\([^\\]+)\\') {
                $display = $Matches[1]
            }
            else {
                # Self-contained app or unusual layout. Use the file's product version.
                if (-not $versionCache.ContainsKey($runtimePath)) {
                    try {
                        $versionCache[$runtimePath] = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($runtimePath).ProductVersion
                    }
                    catch {
                        $versionCache[$runtimePath] = $null
                    }
                }
                $display = $versionCache[$runtimePath] -replace '\+.*$', ''
            }
            $version = ConvertTo-DotNetVersion -Text $display
        }
        else {
            if ($byName['clr.dll']) {
                $runtimeModule = $byName['clr.dll']
                if ($framework) {
                    $version = $framework.Version
                    $display = $framework.Display
                }
            }
            elseif ($byName['mscorwks.dll'] -or $byName['mscorsvr.dll']) {
                # CLR 2.0 hosts .NET Framework 2.0, 3.0 and 3.5.
                $runtimeModule = if ($byName['mscorwks.dll']) { $byName['mscorwks.dll'] } else { $byName['mscorsvr.dll'] }
                $version = [Version]'3.5.0'
                $display = '3.5 (CLR 2.0)'
            }
            else {
                continue
            }
        }

        if ($null -eq $version) {
            $status = 'Unknown'
            $reason = "Could not work out the runtime version"
        }
        elseif ($version -lt $Target) {
            $status = 'RequiresUpdate'
            $reason = "Runs on .NET $RuntimeType $display, which is below $Target"
        }
        else {
            $status = 'OK'
            $reason = "Runs on .NET $RuntimeType $display"
        }
        if ($process.Id -eq $PID) {
            $reason += ". This is the PowerShell session running the scan"
        }

        $results.Add([PSCustomObject]@{
            ProcessName    = $process.ProcessName
            ProcessId      = $process.Id
            RuntimeVersion = $display
            Status         = $status
            Path           = $modules[0].FileName
            RuntimePath    = $runtimeModule.FileName
            Reason         = $reason
        })
    }

    if ($skipped -gt 0) {
        $hint = ''
        if (-not (Test-IsAdministrator)) { $hint = ' Run the script elevated to include service processes.' }
        Write-Warning -Message "Skipped $skipped process(es) that could not be opened.$hint"
    }

    return $results
}

#endregion

#region Directory scan

function Test-RuntimeConfig {
    param (
        [string]$RuntimeConfigPath,
        [string]$AppPath,
        [Version]$Target,
        [hashtable]$Installed
    )

    $result = [ordered]@{
        Path            = $AppPath
        Status          = 'Unknown'
        SelfContained   = $false
        Frameworks      = $null
        RollForward     = $null
        ResolvedVersion = $null
        Reason          = $null
        ConfigPath      = $RuntimeConfigPath
    }

    try {
        $config = Get-Content -LiteralPath $RuntimeConfigPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        $options = $config.runtimeOptions
        $appDir = [System.IO.Path]::GetDirectoryName($AppPath)

        # Self-contained apps list includedFrameworks and ship coreclr.dll next to the exe.
        $included = @($options.includedFrameworks | Where-Object -FilterScript { $_ })
        $hasCoreClr = [System.IO.File]::Exists([System.IO.Path]::Combine($appDir, 'coreclr.dll'))

        if ($included.Count -gt 0 -or $hasCoreClr) {
            $result.SelfContained = $true
            $bundled = $null
            $core = $included | Where-Object -FilterScript { $_.name -eq 'Microsoft.NETCore.App' } | Select-Object -First 1
            if ($core) {
                $bundled = $core.version
            }
            elseif ($hasCoreClr) {
                $bundled = [System.Diagnostics.FileVersionInfo]::GetVersionInfo(
                    [System.IO.Path]::Combine($appDir, 'coreclr.dll')).ProductVersion -replace '\+.*$', ''
            }
            $result.Frameworks = ($included | ForEach-Object -Process { "$($_.name) $($_.version)" }) -join ', '
            $result.RollForward = 'n/a'
            $version = ConvertTo-DotNetVersion -Text $bundled
            if ($null -eq $version) {
                $result.Reason = 'Self-contained app. Could not read the bundled runtime version'
            }
            else {
                $result.ResolvedVersion = $version.ToString()
                if ($version -lt $Target) {
                    $result.Status = 'RequiresUpdate'
                    $result.Reason = "Self-contained app ships .NET $version, which is below $Target. It must be rebuilt with a newer runtime"
                }
                else {
                    $result.Status = 'OK'
                    $result.Reason = "Self-contained app ships .NET $version"
                }
            }
            return [PSCustomObject]$result
        }

        $references = @()
        if ($options.framework) { $references += $options.framework }
        if ($options.frameworks) { $references += @($options.frameworks) }
        $references = @($references | Where-Object -FilterScript { $_.name -and $_.version })
        if ($references.Count -eq 0) {
            $result.Reason = 'No framework reference found in the runtimeconfig file'
            return [PSCustomObject]$result
        }
        $result.Frameworks = ($references | ForEach-Object -Process { "$($_.name) $($_.version)" }) -join ', '

        # rollForward wins. Older files use rollForwardOnNoCandidateFx (0, 1 or 2).
        $rollForward = 'Minor'
        if ($options.rollForward) {
            $rollForward = $options.rollForward
        }
        elseif ($null -ne $options.rollForwardOnNoCandidateFx) {
            $rollForward = @('LatestPatch', 'Minor', 'Major')[[int]$options.rollForwardOnNoCandidateFx]
        }
        $applyPatches = $true
        if ($options.applyPatches -eq $false) { $applyPatches = $false }
        $result.RollForward = $rollForward
        if (-not $applyPatches) { $result.RollForward += ' (applyPatches off)' }

        # Every referenced framework must resolve. The lowest result decides the status.
        $lowest = $null
        $lowestName = $null
        foreach ($reference in $references) {
            $requested = ConvertTo-DotNetVersion -Text $reference.version
            if ($null -eq $requested) {
                $result.Reason = "Cannot parse version '$($reference.version)' for $($reference.name)"
                return [PSCustomObject]$result
            }

            $resolved = Resolve-FrameworkVersion -Installed $Installed[$reference.name] -Requested $requested `
                -RollForward $rollForward -ApplyPatches $applyPatches
            if ($null -eq $resolved) {
                $result.Status = 'RequiresUpdate'
                $result.Reason = "No installed $($reference.name) runtime satisfies $requested with the $rollForward policy. The app will not start"
                return [PSCustomObject]$result
            }
            if ($null -eq $lowest -or $resolved -lt $lowest) {
                $lowest = $resolved
                $lowestName = $reference.name
            }
        }

        $result.ResolvedVersion = $lowest.ToString()
        if ($lowest -lt $Target) {
            $result.Status = 'RequiresUpdate'
            $result.Reason = "Resolves to $lowestName $lowest, which is below $Target"
        }
        else {
            $result.Status = 'OK'
            $result.Reason = "Resolves to $lowestName $lowest"
        }
    }
    catch {
        $result.Status = 'Unknown'
        $result.Reason = "Could not read the runtimeconfig file: $($_.Exception.Message)"
    }
    return [PSCustomObject]$result
}

function Get-DotNetDirectory {
    param (
        [string]$Path,
        [Version]$Target,
        [switch]$IncludeDlls
    )

    $installed = Get-InstalledDotNetRuntimes
    if ($installed.Count -eq 0) {
        Write-Warning -Message "No shared .NET runtimes found on this machine. Framework-dependent apps will be reported as unable to start."
    }
    else {
        foreach ($name in $installed.Keys | Sort-Object) {
            Write-Verbose -Message "$name : $($installed[$name] -join ', ')"
        }
    }

    $extensions = @('.exe')
    if ($IncludeDlls) { $extensions += '.dll' }

    $results = [System.Collections.Generic.List[object]]::new()
    $accessErrors = $null

    # Searching for runtimeconfig files is far faster than checking every exe and dll.
    Get-ChildItem -LiteralPath $Path -Filter '*.runtimeconfig.json' -File -Force -Recurse `
        -ErrorAction SilentlyContinue -ErrorVariable accessErrors | ForEach-Object -Process {

        $configPath = $_.FullName
        $basePath = $configPath.Substring(0, $configPath.Length - '.runtimeconfig.json'.Length)

        $appPath = $null
        foreach ($extension in $extensions) {
            if ([System.IO.File]::Exists("$basePath$extension")) {
                $appPath = "$basePath$extension"
                break
            }
        }
        if (-not $appPath) {
            Write-Verbose -Message "No matching application for $configPath"
            return
        }

        $results.Add((Test-RuntimeConfig -RuntimeConfigPath $configPath -AppPath $appPath -Target $Target -Installed $installed))
    }

    if ($accessErrors) {
        Write-Warning -Message "Could not read $(@($accessErrors).Count) folder(s) or file(s). Use -Verbose to list them, or run elevated."
        foreach ($accessError in $accessErrors) {
            Write-Verbose -Message "Access error: $($accessError.TargetObject)"
        }
    }

    return $results
}

#endregion

#region Main

if (-not $TargetVersion) {
    if ($PSCmdlet.ParameterSetName -eq 'ProcessScan' -and $RuntimeType -eq 'Framework') {
        $TargetVersion = '4.8.1'
    }
    else {
        $TargetVersion = '8.0.18'
    }
}
$target = ConvertTo-DotNetVersion -Text $TargetVersion

if ($PSCmdlet.ParameterSetName -eq 'ProcessScan') {
    if ($RuntimeType -eq 'Framework' -and $target.Major -ge 5) {
        Write-Warning -Message ".NET Framework versions are 4.x or lower. A target of $TargetVersion flags every Framework process."
    }

    $results = @(Get-DotNetProcesses -Target $target -RuntimeType $RuntimeType)
    $attention = @($results | Where-Object -FilterScript { $_.Status -ne 'OK' } | Sort-Object -Property Status, ProcessName)
    $flagged = @($attention | Where-Object -FilterScript { $_.Status -eq 'RequiresUpdate' }).Count
    $unknown = $attention.Count - $flagged

    Write-Host ""
    Write-Host "$flagged of $($results.Count) .NET $RuntimeType processes need .NET $TargetVersion or later"
    if ($unknown -gt 0) { Write-Host "$unknown process(es) with an unknown version" }

    if ($attention.Count -gt 0) {
        $attention |
            Format-List -Property @{ Name = 'Process'; Expression = { $_.ProcessName } }, @{ Name = 'PID'; Expression = { $_.ProcessId } },
                @{ Name = 'Version'; Expression = { $_.RuntimeVersion } }, Status, Path, Reason |
            Out-Host
    }
}
else {
    $results = @(Get-DotNetDirectory -Path $Path -Target $target -IncludeDlls:$IncludeDlls)
    $attention = @($results | Where-Object -FilterScript { $_.Status -ne 'OK' } | Sort-Object -Property Status, Path)
    $flagged = @($attention | Where-Object -FilterScript { $_.Status -eq 'RequiresUpdate' }).Count
    $unknown = $attention.Count - $flagged

    Write-Host ""
    Write-Host "$flagged of $($results.Count) applications need .NET $TargetVersion or later"
    if ($unknown -gt 0) { Write-Host "$unknown application(s) could not be checked" }

    if ($attention.Count -gt 0) {
        $attention |
            Format-List -Property Path, Status, SelfContained, Frameworks, RollForward, ResolvedVersion, Reason |
            Out-Host
    }
}

if ($OutputPath) {
    Export-Results -Data $attention -OutputPath $OutputPath
}

if ($PassThru) {
    $results
}

#endregion
