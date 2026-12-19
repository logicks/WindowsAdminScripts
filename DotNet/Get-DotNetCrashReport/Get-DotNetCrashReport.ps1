# This file is generated from Module/WindowsAdminScripts/Public/DotNet/Get-DotNetCrashReport.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Groups .NET app crashes and unhandled exceptions from the Windows event logs or the Linux journal, so you can see
    which apps fail most and why.

.DESCRIPTION
    Reads the crash events of the last days on one or more machines and groups them by app and exception type.
    Nothing is changed.

    Windows events it reads:
      Application log  .NET Runtime 1026 (unhandled exception) and 1023 (fatal runtime error).
      Application log  Application Error 1000 when the faulting module is the .NET runtime, or the exception code
                       is e0434352 (a .NET exception).
      Application log  ASP.NET 4.0.30319.0 1309 (unhandled exception in an ASP.NET app).
      Application log  Errors from the IIS ASP.NET Core Module (app failed to start or crashed).
      System log       WAS 5011 (an IIS worker process stopped unexpectedly).

    Linux: it reads the systemd journal for "Unhandled exception." lines, which .NET writes to stderr when an app
    crashes. Reading the whole journal needs root or the systemd-journal group.

    Each group shows the app, the exception type, the first stack frame when the event has one, the runtime
    version, how many times it happened and when it first and last happened. Use -Raw to get every event instead.

.PARAMETER Days
    How many days back to read. Default: 7.

.PARAMETER Raw
    Return one object per event instead of groups.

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
    .\Get-DotNetCrashReport.ps1
    Groups the .NET crashes of the last 7 days on this machine.

.EXAMPLE
    .\Get-DotNetCrashReport.ps1 -ComputerName WEB01, WEB02 -Days 30 | Sort-Object -Property Count -Descending | Select-Object -First 10
    Shows the ten most common crashes on two IIS servers in the last 30 days.

.EXAMPLE
    .\Get-DotNetCrashReport.ps1 -HostName app01 -UserName admin -Raw | Export-Csv -Path crashes.csv -NoTypeInformation
    Saves every unhandled exception from a Linux server.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3650)]
    [int]$Days = 7,

    [switch]$Raw,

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
    'WindowsAdminScripts.DotNetCrash' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>WindowsAdminScripts.DotNetCrash</Name>
            <ViewSelectedBy><TypeName>WindowsAdminScripts.DotNetCrash</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Application</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Exception</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Count</Label></TableColumnHeader>
                    <TableColumnHeader><Label>LastSeen</Label></TableColumnHeader>
                    <TableColumnHeader><Label>RuntimeVersion</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Application</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Exception</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Count</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>LastSeen</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>RuntimeVersion</PropertyName></TableColumnItem>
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
    Register-OutputFormat -TypeName 'WindowsAdminScripts.DotNetCrash'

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
        $since = (Get-Date).AddDays(-$Options.Days)

        function Out-Event([datetime]$Time, [string]$Source, [string]$App, [string]$Exception, [string]$Frame, [string]$Runtime, [string]$Message) {
            if ($Message.Length -gt 2000) { $Message = $Message.Substring(0, 2000) + '...' }
            [pscustomobject]@{
                ComputerName = $computer
                Time = $Time
                Source = $Source
                Application = $App
                Exception = $Exception
                TopFrame = $Frame
                RuntimeVersion = $Runtime
                Message = $Message
            }
        }

        function Read-Events([hashtable]$Filter) {
            try { return @(Get-WinEvent -FilterHashtable $Filter -ErrorAction Stop) }
            catch {
                if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $_.Exception.Message -match 'No events were found|There is not an event provider') { return @() }
                Write-Warning -Message "${computer}: could not read $($Filter.LogName) events from $($Filter.ProviderName) ($($_.Exception.Message))."
                return @()
            }
        }

        if ($onWindows) {
            foreach ($e in (Read-Events -Filter @{ LogName = 'Application'; ProviderName = '.NET Runtime'; Id = 1026, 1023; StartTime = $since })) {
                $m = [string]$e.Message
                $app = if ($m -match 'Application:\s*(.+)') { $Matches[1].Trim() } else { '' }
                $ex = if ($m -match 'Exception Info:\s*([\w\.`+<>]+)') { $Matches[1].TrimEnd(':') } elseif ($e.Id -eq 1023) { 'Fatal execution engine error' } else { '' }
                $rt = if ($m -match '\.NET Version:\s*(\S+)') { $Matches[1] } elseif ($m -match 'Framework Version:\s*(\S+)') { $Matches[1] } elseif ($m -match 'CoreCLR Version:\s*(\S+)') { "CoreCLR $($Matches[1])" } else { '' }
                $frame = if ($m -match '(?m)^\s+at\s+(.+?)\s*$') { $Matches[1] } else { '' }
                Out-Event -Time $e.TimeCreated -Source '.NET Runtime' -App $app -Exception $ex -Frame $frame -Runtime $rt -Message $m
            }
            foreach ($e in (Read-Events -Filter @{ LogName = 'Application'; ProviderName = 'Application Error'; Id = 1000; StartTime = $since })) {
                $p = @($e.Properties | ForEach-Object { [string]$_.Value })
                if ($p.Count -lt 7) { continue }
                $module = $p[3]
                $code = $p[6]
                if ($module -notmatch '^(coreclr|clr|clrjit|mscorwks|mscorlib\.ni|System\.Private\.CoreLib)\.dll$' -and $code -notmatch 'e0434352') { continue }
                Out-Event -Time $e.TimeCreated -Source 'Application Error' -App $p[0] -Exception "Crash in $module (code $code)" -Frame '' -Runtime '' -Message ([string]$e.Message)
            }
            foreach ($e in (Read-Events -Filter @{ LogName = 'Application'; ProviderName = 'ASP.NET 4.0.30319.0'; Id = 1309; StartTime = $since })) {
                $m = [string]$e.Message
                $vp = if ($m -match 'Application virtual path:\s*(\S+)') { $Matches[1] } else { '' }
                $proc = if ($m -match 'Process name:\s*(\S+)') { $Matches[1] } else { '' }
                $site = if ($m -match 'Application domain:\s*/LM/W3SVC/(\d+)/') { "site $($Matches[1]) " } else { '' }
                $ex = if ($m -match 'Exception type:\s*(\S+)') { $Matches[1] } else { '' }
                $frame = if ($m -match '(?m)^\s+at\s+(.+?)\s*$') { $Matches[1] } else { '' }
                Out-Event -Time $e.TimeCreated -Source 'ASP.NET' -App ("$site$vp ($proc)".Trim()) -Exception $ex -Frame $frame -Runtime 'v4.0.30319' -Message $m
            }
            foreach ($e in (Read-Events -Filter @{ LogName = 'Application'; ProviderName = 'IIS AspNetCore Module V2', 'IIS AspNetCore Module'; Level = 1, 2; StartTime = $since })) {
                $m = [string]$e.Message
                $app = if ($m -match "Application '([^']+)'") { $Matches[1] } else { '' }
                $first = ($m -split '(?<=\.)\s')[0]
                $first = $first -replace "Application '[^']+' ", ''
                Out-Event -Time $e.TimeCreated -Source 'ASP.NET Core Module' -App $app -Exception "Event $($e.Id): $first" -Frame '' -Runtime '' -Message $m
            }
            foreach ($e in (Read-Events -Filter @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WAS'; Id = 5011, 5009; StartTime = $since })) {
                $m = [string]$e.Message
                $pool = if ($m -match "application pool '([^']+)'") { $Matches[1] } else { '' }
                Out-Event -Time $e.TimeCreated -Source 'WAS' -App "App pool $pool" -Exception 'Worker process stopped unexpectedly' -Frame '' -Runtime '' -Message $m
            }
            return
        }

        if (-not (Get-Command -Name journalctl -ErrorAction SilentlyContinue)) {
            Write-Warning -Message "${computer}: journalctl was not found, so the journal can't be read."
            return
        }
        $sinceText = $since.ToString('yyyy-MM-dd HH:mm:ss')
        $lines = @(& journalctl --since $sinceText --no-pager -o json -g 'Unhandled exception' 2>$null)
        if ($LASTEXITCODE -ne 0 -and $lines.Count -eq 0) {
            # Older journalctl has no -g. Read everything and filter here instead.
            $lines = @(& journalctl --since $sinceText --no-pager -o json 2>$null | Where-Object { $_ -like '*Unhandled exception*' })
        }
        foreach ($l in $lines) {
            $j = $null
            try { $j = $l | ConvertFrom-Json } catch { continue }
            $msg = $j.MESSAGE
            if ($msg -is [Array]) { $msg = [Text.Encoding]::UTF8.GetString([byte[]]@($msg | ForEach-Object { [byte]$_ })) }
            $msg = [string]$msg
            if ($msg -notmatch 'Unhandled exception\.\s*([\w\.`+<>]+)') { continue }
            $ex = $Matches[1].TrimEnd(':')
            $app = ''
            foreach ($n in @('_SYSTEMD_UNIT', 'SYSLOG_IDENTIFIER', '_COMM')) { if (-not $app -and $j.PSObject.Properties.Name -contains $n) { $app = [string]$j.$n } }
            $time = [DateTimeOffset]::FromUnixTimeMilliseconds([int64]([int64]$j.__REALTIME_TIMESTAMP / 1000)).LocalDateTime
            Out-Event -Time $time -Source 'journal' -App $app -Exception $ex -Frame '' -Runtime '' -Message $msg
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
    $events = @(Invoke-Worker -Block $Worker -Options @{ Days = $Days })
    if ($Raw) { return $events }
    foreach ($g in @($events | Group-Object -Property ComputerName, Source, Application, Exception, TopFrame)) {
        $sorted = @($g.Group | Sort-Object -Property Time)
        $last = $sorted[-1]
        [pscustomobject]@{
            PSTypeName = 'WindowsAdminScripts.DotNetCrash'
            ComputerName   = $last.ComputerName
            Source         = $last.Source
            Application    = $last.Application
            Exception      = $last.Exception
            TopFrame       = $last.TopFrame
            RuntimeVersion = (@($sorted | ForEach-Object { $_.RuntimeVersion } | Where-Object { $_ } | Select-Object -Unique) -join ', ')
            Count          = $g.Count
            FirstSeen      = $sorted[0].Time
            LastSeen       = $last.Time
            Sample         = $last.Message
        }
    }
}
