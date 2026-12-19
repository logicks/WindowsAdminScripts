<#
.SYNOPSIS
    Lists the encrypted ASP.NET configuration sections on one or more IIS servers, with the provider and key size
    that protect each one.

.DESCRIPTION
    Finds every section encrypted with protected configuration in the .NET Framework machine.config and root
    web.config files and in every web.config under the IIS sites (or under -Path). It returns one object per
    section, with the provider, whether that is an RSA or DPAPI provider, and for RSA the key container and its
    key size. Nothing is decrypted and nothing is changed.

    Pipe the sections to Set-ConfigRsaKey to move exactly those sections to a new key, for example every section
    that uses a key smaller than 2048 bits.

    Run it from Windows PowerShell 5.1, or with -ComputerName. The RSA provider does not work in PowerShell 7.

.PARAMETER ComputerName
    Servers to read through PowerShell remoting. Without it the local server is read. Accepts pipeline input,
    including objects with a ComputerName property such as the output of Get-IisApplication.

.PARAMETER Path
    Optional. Files or folders to read instead of automatic discovery. Folders are searched recursively for
    web.config files. Accepts the PhysicalPath property of piped objects, so only the apps piped in are read.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    Get-ProtectedConfigSection
    Lists the encrypted sections on this server and the key behind each one.

.EXAMPLE
    Get-ProtectedConfigSection -ComputerName $farm | Where-Object { $_.KeySize -lt 2048 } | Set-ConfigRsaKey -KeySize 3072 -WhatIf
    Shows how the sections that use a key smaller than 2048 bits would move to a new 3072-bit key.

.EXAMPLE
    Get-IisApplication -ComputerName $farm -Site Billing | Get-ProtectedConfigSection
    Lists the encrypted sections of the Billing site on every farm member.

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
    Register-OutputFormat -TypeName 'WindowsAdminScripts.ProtectedConfigSection'
    # Computer name -> the paths piped in for it. An empty list means automatic discovery.
    $targets = [ordered]@{}

#@include rsakeyworker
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
    $localNames = @('', '.', 'localhost', $env:COMPUTERNAME, "$env:COMPUTERNAME.$env:USERDNSDOMAIN")
    if (@($targets.Keys | Where-Object -FilterScript { $localNames -contains $_ }).Count -gt 0 -and $PSVersionTable.PSEdition -ne 'Desktop') {
        throw 'Run this from Windows PowerShell 5.1 (powershell.exe) to read this server. The RSA protected configuration provider does not work in PowerShell 7.'
    }
    # One remoting call for every group of servers that have the same paths.
    foreach ($g in @($targets.Keys | Group-Object -Property { @($targets[$_] | Sort-Object) -join '|' })) {
        $computers = @($g.Group | Where-Object -FilterScript { $_ })
        $run = Invoke-RemoteWorker -ComputerName $computers -Worker $Worker -Options @{ Mode = 'Discover'; Path = @($targets[$g.Group[0]]) } -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
        foreach ($m in $run.Missing) { Write-Error -Message "$m did not answer." -ErrorAction $callerErrorAction }
        foreach ($r in $run.Results) {
            if ($r.Error) { Write-Error -Message "$($r.ComputerName): $($r.Error)" -ErrorAction $callerErrorAction; continue }
            foreach ($w in @($r.Warnings)) { if ($w) { Write-Warning -Message "$($r.ComputerName): $w" } }
            foreach ($s in @($r.Sections | Sort-Object -Property File, Section)) {
                $note = if ($s.Action -like 'Skipped*') { $s.Action -replace '^Skipped: ', '' } else { '' }
                [pscustomobject]@{
                    PSTypeName = 'WindowsAdminScripts.ProtectedConfigSection'
                    ComputerName = $r.ComputerName; Server = $s.Server; File = $s.File; Section = $s.Section
                    Provider = $s.Provider; Type = $s.Type; Container = $s.Container; KeySize = $s.KeySize; Note = $note
                }
            }
        }
    }
}
