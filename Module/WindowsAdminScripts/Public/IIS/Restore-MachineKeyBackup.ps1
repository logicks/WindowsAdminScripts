<#
.SYNOPSIS
    Puts back the configuration files from one Rotate-MachineKey run, on one or more servers.

.DESCRIPTION
    Restores whole files from the backups that Rotate-MachineKey made, so the old machine keys come back. A
    restore signs users out again. If you rotated because the old keys may have leaked, a restore exposes them
    again.

    1. It checks every server first: the backup must match its hash, and the file on disk must still be the one
       the rotation wrote. If any file on any server fails that check, nothing is restored.
    2. With several servers, the run must have the same number of backups on every server. Otherwise the servers
       would end up with different keys.
    3. Files that were already restored are skipped, so a restore that stopped half way can be run again.

    If the same file was rotated again later, restore the later run first.

    Runs can be piped in from Get-MachineKeyBackup. All piped runs must be the same run.

.PARAMETER Run
    The run to restore, by its name (for example 20261216-154812), or Latest for the newest run that every
    server has. Accepts the Run property of piped objects. Default: Latest.

.PARAMETER ComputerName
    Servers to restore through PowerShell remoting. Without it the local server is restored. Accepts the
    ComputerName property of piped objects.

.PARAMETER Path
    Optional. Only restore the backups of these files, or of files under these folders.

.PARAMETER Force
    Also restore files that were changed after the rotation (those changes are lost) and files that no longer
    exist, and go ahead when the servers have different numbers of backups for the run. A damaged or missing
    backup is never restored.

.PARAMETER RestartIIS
    Run "iisreset /restart" on each server where files were restored.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER LogFolder
    Where the CSV audit log is written on the machine running the script.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    Restore-MachineKeyBackup -ComputerName WEB01.contoso.com, WEB02.contoso.com -Run 20261216-154812 -WhatIf
    Checks that the files from that run can be restored on both servers, without changing anything.

.EXAMPLE
    Get-MachineKeyBackup -ComputerName $farm -Run 20261216-154812 | Restore-MachineKeyBackup
    Restores that run on every farm member that has it.

.EXAMPLE
    .\Restore-MachineKeyBackup.ps1 -WhatIf
    Shows which files the newest run on this server would restore.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(ValueFromPipelineByPropertyName = $true)]
    [ValidatePattern('^(\d{8}-\d{6}|Latest)$')]
    [string]$Run = 'Latest',

    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('Server', 'PSComputerName', 'CN')]
    [string[]]$ComputerName,

    [string[]]$Path,

    [switch]$Force,

    [switch]$RestartIIS,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [string]$LogFolder = (Join-Path -Path (Get-Location).Path -ChildPath 'MachineKeyRotationLogs'),

    [switch]$AcceptDisclaimer
)

begin {
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$accepted = Confirm-Disclaimer -Accepted:$AcceptDisclaimer
Register-OutputFormat -TypeName 'WindowsAdminScripts.MachineKeyRestore'
$computers = New-Object -TypeName 'System.Collections.Generic.List[string]'
$runs = New-Object -TypeName 'System.Collections.Generic.List[string]'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$LogFolder = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LogFolder)

#@include machinekeyworker

function Get-Plural([int]$Count, [string]$Singular, [string]$Plural) {
    if ($Count -eq 1) { "$Count $Singular" } else { "$Count $Plural" }
}

function Invoke-OnTargets([hashtable]$Options) {
    $result = Invoke-RemoteWorker -ComputerName $ComputerName -Worker $Worker -Options $Options -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
    $script:lastMissing = @($result.Missing)
    foreach ($r in $result.Results) { foreach ($e in @($r.Elements)) { $e | Add-Member -NotePropertyName ComputerName -NotePropertyValue $r.ComputerName -Force } }
    return , @($result.Results)
}

function Get-MissingTargets([object[]]$Results) {
    # The servers that did not answer the last Invoke-OnTargets call.
    return @($script:lastMissing)
}
function Get-BackupRuns {
    $list = Invoke-OnTargets -Options @{ Mode = 'ListBackups' }
    $issues = New-Object -TypeName 'System.Collections.Generic.List[string]'
    foreach ($m in (Get-MissingTargets -Results $list)) { $issues.Add("${m}: no response (check WinRM, DNS, firewall and credentials)") }
    foreach ($r in $list) {
        if (-not $r.IsAdmin) { $issues.Add("$($r.Server): $($r.Error) The backups can only be read by administrators.") }
        elseif ($r.Error) { $issues.Add("$($r.Server): $($r.Error)") }
    }
    return @{ Runs = @($list | ForEach-Object -Process { $_.Elements }); Issues = $issues.ToArray(); Servers = @($list | ForEach-Object -Process { $_.Server }) }
}

}

process {
    foreach ($c in @($ComputerName)) { if ($c) { $computers.Add($c) } }
    if (-not $runs.Contains($Run)) { $runs.Add($Run) }
}

end {
    if (-not $accepted) { return }
    if ($runs.Count -gt 1) { throw "Restore one run at a time. The piped objects name $($runs.Count) runs: $($runs -join ', ')." }
    $Run = $runs[0]
    $ComputerName = @($computers | Select-Object -Unique)
    $remote = $ComputerName.Count -gt 0
    $targetsText = if ($remote) { $ComputerName -join ', ' } else { "$env:COMPUTERNAME (local)" }
    $revertStamp = $Run
    if ($Run -eq 'Latest') {
        $found = Get-BackupRuns
        if ($found.Issues.Count -gt 0) {
            $found.Issues | ForEach-Object -Process { Write-Warning -Message $_ }
            throw 'Could not read the backups on every server. Nothing was changed.'
        }
        $usable = @($found.Runs | Where-Object -FilterScript { $_.Status -notlike 'No manifest*' })
        if ($usable.Count -eq 0) { throw 'No backups that can be restored were found. Nothing was changed.' }
        # Latest is the newest run that every listed server has, so the servers are put back to the same point.
        $serverCount = @($found.Servers).Count
        $latest = @($usable | Group-Object -Property Run | Where-Object -FilterScript { @($_.Group | Select-Object -ExpandProperty Server -Unique).Count -eq $serverCount } |
            Sort-Object -Property Name -Descending | Select-Object -First 1)
        if ($latest.Count -eq 0) {
            throw ('No backup run exists on every listed server, so Latest is not clear. Use Get-MachineKeyBackup to compare the servers, ' +
                   'then pass a run name to -Run. Nothing was changed.')
        }
        $newest = @($usable | Sort-Object -Property Run -Descending)[0].Run
        if ($newest -ne $latest[0].Name) { Write-Warning -Message "The newest run, $newest, is not on every listed server. Using $($latest[0].Name), the newest run they all have." }
        $revertStamp = $latest[0].Name
        Write-Host -Object "Latest run with backups: $revertStamp" -ForegroundColor Cyan
    }

    Write-Host -Object "Phase 1: checking the backups from run $revertStamp on $targetsText ..." -ForegroundColor Cyan
    $revertOptions = @{ Mode = 'RevertCheck'; RevertStamp = $revertStamp; Force = [bool]$Force; Path = $Path; RestartIIS = [bool]$RestartIIS }
    $check = Invoke-OnTargets -Options $revertOptions

    $problems = New-Object -TypeName 'System.Collections.Generic.List[string]'
    foreach ($m in (Get-MissingTargets -Results $check)) { $problems.Add("${m}: no response (check WinRM, DNS, firewall and credentials)") }
    foreach ($r in $check) {
        if (-not $r.IsAdmin) { $problems.Add("$($r.Server): $($r.Error) Use a domain account in the local Administrators group.") }
        elseif ($r.Error) { $problems.Add("$($r.Server): $($r.Error)") }
        foreach ($w in @($r.Warnings)) { if ($w) { Write-Warning -Message "$($r.Server): $w" } }
    }
    $rows = @($check | ForEach-Object -Process { $_.Elements })
    $revertHints = @{
        'Changed since rotation' = 'The file was changed after the rotation, so restoring it would undo those changes. Add -Force to restore it anyway.'
        'File missing'           = 'The file no longer exists. Add -Force to put the backup back in its place.'
        'Backup missing'         = 'The backup file is gone, so this file cannot be restored.'
        'Backup damaged'         = 'The backup no longer matches its hash, so it is not safe to restore.'
    }
    # With several servers, the run must have the same number of backups on each of them. Otherwise a revert
    # would put the old keys back on some servers and not on others.
    if ($remote) {
        $answered = @($check | Where-Object -FilterScript { $_.IsAdmin -and -not $_.Error } | ForEach-Object -Process { $_.Server })
        $perServer = foreach ($srv in $answered) { [pscustomobject]@{ Server = $srv; Count = @($rows | Where-Object -FilterScript { $_.Server -eq $srv }).Count } }
        $perServer = @($perServer)
        if (@($perServer | Select-Object -ExpandProperty Count -Unique).Count -gt 1) {
            $countText = ($perServer | ForEach-Object -Process { "$($_.Server): $($_.Count)" }) -join ', '
            $mismatch = "Run $revertStamp does not have the same number of backups on every server ($countText). Restoring it would leave the servers with different keys. " +
                        'Check with Get-MachineKeyBackup. If these servers are not a web farm, restore them one at a time.'
            if ($Force) { Write-Warning -Message "$mismatch Going ahead because -Force was used." }
            else { $problems.Add("$mismatch Add -Force to restore anyway.") }
        }
    }
    foreach ($row in $rows) {
        if (@('Will restore', 'Already restored') -notcontains $row.Action) { $problems.Add("$($row.Server): $($row.File): $($row.Action). $($revertHints[$row.Action])") }
    }

    Write-Host -Object ''
    Write-Host -Object "Phase 1: files from run $revertStamp (nothing changed yet)" -ForegroundColor Cyan
    foreach ($sg in ($rows | Group-Object -Property Server | Sort-Object -Property Name)) {
        Write-Host -Object "  $($sg.Name)" -ForegroundColor White
        foreach ($row in ($sg.Group | Sort-Object -Property File)) {
            $color = switch ($row.Action) { 'Will restore' { 'Yellow' } 'Already restored' { 'DarkGray' } default { 'Red' } }
            Write-Host -Object ("    {0,-24} {1}" -f $row.Action, $row.File) -ForegroundColor $color
        }
    }
    Write-Host -Object ''

    if ($problems.Count -gt 0) {
        $problems | ForEach-Object -Process { Write-Warning -Message $_ }
        throw 'Phase 1 found problems. Nothing was restored.'
    }
    $toRestore = @($rows | Where-Object -FilterScript { $_.Action -eq 'Will restore' })
    if ($toRestore.Count -eq 0) {
        Write-Host -Object 'Nothing to restore. Nothing was changed.' -ForegroundColor Green
        return
    }

    Write-Warning -Message ('A restore puts the OLD machine keys back and signs users out again. If you rotated because the old keys ' +
                            'may have leaked, they will be exposed again.')
    if (-not $PSCmdlet.ShouldProcess($targetsText, "Restore $(Get-Plural -Count $toRestore.Count -Singular 'file' -Plural 'files') from run $revertStamp (old machine keys, users will be signed out)")) {
        Write-Host -Object 'Preview only. Nothing was changed.' -ForegroundColor Yellow
        return
    }

    Write-Host -Object 'Phase 2: restoring ...' -ForegroundColor Cyan
    $revertOptions = $revertOptions.Clone()
    $revertOptions.Mode = 'Revert'
    $done = Invoke-OnTargets -Options $revertOptions
    $restored = @($done | ForEach-Object -Process { $_.Elements })
    foreach ($row in ($restored | Where-Object -FilterScript { $_.Action -eq 'Restored' -or $_.Action -like 'Error*' } | Sort-Object -Property Server, File)) {
        $color = if ($row.Action -eq 'Restored') { 'Green' } else { 'Red' }
        Write-Host -Object ("  {0}: {1}  {2}" -f $row.Server, $row.Action, $row.File) -ForegroundColor $color
    }
    foreach ($r in $done) {
        foreach ($w in @($r.Warnings)) { if ($w -and $w -notlike 'There are no backups from run*') { Write-Warning -Message "$($r.Server): $w" } }
        if ($r.Error) { Write-Warning -Message "$($r.Server): $($r.Error)" }
    }

    $logFile = Write-ResultLog -Path $LogFolder -BaseName 'MachineKeyRestore' -Stamp $stamp -Rows $restored -Property ComputerName, Server, Run, File, Action
    Write-Host -Object "Log: $logFile" -ForegroundColor Cyan
    foreach ($x in @($restored | Sort-Object -Property ComputerName, File)) {
        [pscustomobject]@{ PSTypeName = 'WindowsAdminScripts.MachineKeyRestore'; ComputerName = $x.ComputerName; Server = $x.Server; Run = $x.Run; File = $x.File; Action = $x.Action }
    }    $failed = @(@(Get-MissingTargets -Results $done) +
                @($done | Where-Object -FilterScript { $_.Error } | ForEach-Object -Process { $_.Server }) +
                @($restored | Where-Object -FilterScript { $_.Action -like 'Error*' } | ForEach-Object -Process { $_.Server }) | Sort-Object -Unique)
    if ($failed.Count -gt 0) {
        throw "The restore did not complete on: $($failed -join ', '). Fix the cause and run the same command again. Files that were already restored are skipped."
    }
    Write-Host -Object 'Restore complete. The backups are kept. Delete them when you no longer need the old keys.' -ForegroundColor Green
    return
}
