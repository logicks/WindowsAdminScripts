<#
.SYNOPSIS
    Lists the backups that Rotate-MachineKey made on one or more servers.

.DESCRIPTION
    Every Rotate-MachineKey run that changes files backs them up to %ProgramData%\MachineKeyRotation\<run> on
    each server, where the run is named by its date and time (yyyyMMdd-HHmmss). This command returns one object
    per run and server, with how many files are still rotated, already restored or changed since the rotation.
    Nothing is changed.

    Pipe the objects to Restore-MachineKeyBackup to put the files of a run back.

    The backups hold the old keys. Delete the run folders you no longer need.

.PARAMETER ComputerName
    Servers to read through PowerShell remoting. Without it the local server is read. Accepts pipeline input,
    including objects with a ComputerName property.

.PARAMETER Run
    Optional. Only return these runs. Wildcards are allowed.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    Get-MachineKeyBackup -ComputerName WEB01.contoso.com, WEB02.contoso.com
    Lists the backup runs on both servers.

.EXAMPLE
    Get-MachineKeyBackup -ComputerName $farm | Sort-Object -Property Run | Select-Object -Last 1 | Restore-MachineKeyBackup -WhatIf
    Shows which files the newest run would restore.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('Server', 'PSComputerName', 'CN')]
    [string[]]$ComputerName,

    [SupportsWildcards()]
    [string[]]$Run,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [switch]$AcceptDisclaimer
)

begin {
    # Errors for single servers follow the caller's -ErrorAction, while the script itself stops on any error.
    $callerErrorAction = $ErrorActionPreference
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $accepted = Confirm-Disclaimer -Accepted:$AcceptDisclaimer
    Register-OutputFormat -TypeName 'WindowsAdminScripts.MachineKeyBackup'
    $computers = New-Object -TypeName 'System.Collections.Generic.List[string]'

#@include machinekeyworker
}

process {
    foreach ($c in @($ComputerName)) { if ($c) { $computers.Add($c) } }
}

end {
    if (-not $accepted) { return }
    $result = Invoke-RemoteWorker -ComputerName @($computers | Select-Object -Unique) -Worker $Worker -Options @{ Mode = 'ListBackups' } -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
    foreach ($m in $result.Missing) { Write-Error -Message "$m did not answer." -ErrorAction $callerErrorAction }
    foreach ($r in $result.Results) {
        if ($r.Error) { Write-Error -Message "$($r.ComputerName): $($r.Error)$(if (-not $r.IsAdmin) { ' The backups can only be read by administrators.' })" -ErrorAction $callerErrorAction; continue }
        foreach ($b in @($r.Elements | Sort-Object -Property Run)) {
            if ($Run -and -not @($Run | Where-Object -FilterScript { $b.Run -like $_ }).Count) { continue }
            [pscustomobject]@{
                PSTypeName = 'WindowsAdminScripts.MachineKeyBackup'
                ComputerName = $r.ComputerName; Server = $b.Server; Run = $b.Run; Files = $b.Files; Status = $b.Status; Folder = $b.Folder
            }
        }
    }
}
