<#
.SYNOPSIS
    Lists the ASP.NET <machineKey> elements on one or more IIS servers, without showing the keys.

.DESCRIPTION
    Finds every <machineKey> element in the .NET Framework machine.config and root web.config files and in every
    web.config under the IIS sites (or under -Path), including <location> tags and files that a configSource
    attribute points to. Encrypted sections are decrypted in memory to read them. Nothing is changed.

    Each element is returned with a key id: the start of a hash of its keys. Elements with the same key id share a
    key, on one server or across servers. The keys themselves are never returned. Each object also has a SHA-256
    hash of each explicit key, in the form Microsoft uses for its list of publicly disclosed keys, so
    Test-MachineKeyExposure can check them without reading the servers again.

    The objects can be piped to Test-MachineKeyExposure and to Rotate-MachineKey. Objects from Get-IisApplication
    can be piped in to read only the folders of those applications.

.PARAMETER ComputerName
    Servers to read through PowerShell remoting. Without it the local server is read. Accepts pipeline input,
    including objects with a ComputerName property.

.PARAMETER Path
    Optional. Files or folders to read instead of automatic discovery. Folders are searched recursively for
    web.config files. Accepts the PhysicalPath property of objects from Get-IisApplication.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Get-MachineKey.ps1
    Lists the machine keys on this server.

.EXAMPLE
    Get-MachineKey -ComputerName $farm | Group-Object -Property KeyId | Where-Object { @($_.Group.ComputerName | Select-Object -Unique).Count -lt $farm.Count }
    Finds keys that are not on every member of the farm.

.EXAMPLE
    Get-IisApplication -ComputerName WEB01 -Site Shop | Get-MachineKey | Rotate-MachineKey
    Rotates the keys in the configuration files of the Shop site on WEB01.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('Server', 'PSComputerName', 'CN')]
    [string[]]$ComputerName,

    [Parameter(ValueFromPipelineByPropertyName = $true)]
    [Alias('PhysicalPath')]
    [string[]]$Path,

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
    Register-OutputFormat -TypeName 'WindowsAdminScripts.MachineKey'
    # Computer name -> the paths piped in for it. An empty list means automatic discovery.
    $targets = [ordered]@{}

#@include machinekeyworker
}

process {
    $names = if ($ComputerName) { @($ComputerName) } else { @('') }
    foreach ($c in $names) {
        if (-not $targets.Contains($c)) { $targets[$c] = New-Object -TypeName 'System.Collections.Generic.List[string]' }
        foreach ($p in @($Path)) { if ($p -and -not $targets[$c].Contains($p)) { $targets[$c].Add($p) } }
    }
}

end {
    if (-not $accepted) { return }
    # One remoting call for every group of servers that have the same paths.
    $groups = @($targets.Keys | Group-Object -Property { @($targets[$_] | Sort-Object) -join '|' })
    foreach ($g in $groups) {
        $computers = @($g.Group | Where-Object -FilterScript { $_ })
        $paths = @($targets[$g.Group[0]])
        $options = @{ Mode = 'Discover'; KeyMap = @{}; SkipIds = @(); GenerateMissing = $false; Path = $paths; IncludeAutoGenerate = $true; Stamp = ''; RestartIIS = $false }
        $run = Invoke-RemoteWorker -ComputerName $computers -Worker $Worker -Options $options -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
        foreach ($m in $run.Missing) { Write-Error -Message "$m did not answer." -ErrorAction $callerErrorAction }
        foreach ($r in $run.Results) {
            if ($r.Error) { Write-Error -Message "$($r.ComputerName): $($r.Error)" -ErrorAction $callerErrorAction; continue }
            foreach ($w in @($r.Warnings)) { if ($w) { Write-Warning -Message "$($r.ComputerName): $w" } }
            foreach ($e in @($r.Elements | Sort-Object -Property File, Location)) {
                # The worker marks every element it could read as one it would rotate. Anything else is a note.
                $note = if ($e.Action -eq 'Will rotate') { '' } else { $e.Action -replace '^(Skipped|Not changed): ', '' }
                [pscustomobject]@{
                    PSTypeName = 'WindowsAdminScripts.MachineKey'
                    ComputerName = $r.ComputerName; Server = $e.Server; File = $e.File; Location = $e.Location; KeyType = $e.KeyType
                    Encrypted = $e.Encrypted; KeyId = $e.KeyId; ValidationKeyHash = $e.ValidationKeyHash; DecryptionKeyHash = $e.DecryptionKeyHash; Note = $note
                }
            }
        }
    }
}
