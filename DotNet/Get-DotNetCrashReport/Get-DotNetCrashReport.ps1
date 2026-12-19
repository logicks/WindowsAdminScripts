# This file is generated from Module/ServerGuard/Public/DotNet/Get-DotNetCrashReport.ps1 by Module/build.ps1.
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
    'ServerGuard.DotNetCrash' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.DotNetCrash</Name>
            <ViewSelectedBy><TypeName>ServerGuard.DotNetCrash</TypeName></ViewSelectedBy>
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
    Register-OutputFormat -TypeName 'ServerGuard.DotNetCrash'
    $remoting = Get-RemotingParameter -BoundParameters $PSBoundParameters

    $targets = New-Object -TypeName 'System.Collections.Generic.List[string]'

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
    $events = @(Invoke-RemoteWorker -Worker $Worker -ComputerName $targets -Stream @remoting -Options @{ Days = $Days })
    if ($Raw) { return $events }
    foreach ($g in @($events | Group-Object -Property ComputerName, Source, Application, Exception, TopFrame)) {
        $sorted = @($g.Group | Sort-Object -Property Time)
        $last = $sorted[-1]
        [pscustomobject]@{
            PSTypeName = 'ServerGuard.DotNetCrash'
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
