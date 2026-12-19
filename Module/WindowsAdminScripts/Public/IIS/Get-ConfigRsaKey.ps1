<#
.SYNOPSIS
    Lists the RSA protected configuration providers on one or more IIS servers, with the key behind each one.

.DESCRIPTION
    ASP.NET protected configuration encrypts sections such as connectionStrings with a provider. An RSA provider
    keeps its key in a Windows machine key container. This command returns one object per RSA provider defined in
    the .NET Framework machine.config and root web.config files on each server, with:
      * the key container and its key size, and whether the key can be exported
      * a short fingerprint of the public key, so you can see whether farm members have the same key
      * the accounts that can read the key
      * whether it is the default provider
    Keys smaller than 2048 bits are flagged in the Note. Nothing is changed.

    Use Get-ProtectedConfigSection to see which sections each provider protects, Set-ConfigRsaKey to move
    sections to a new key, and Copy-ConfigRsaKey to copy a key to another server. A provider can be piped to
    Copy-ConfigRsaKey as the source of the copy.

    Run it from Windows PowerShell 5.1, or with -ComputerName. The RSA provider does not work in PowerShell 7.

.PARAMETER ComputerName
    Servers to read through PowerShell remoting. Without it the local server is read. Accepts pipeline input,
    including objects with a ComputerName property.

.PARAMETER Provider
    Optional. Only return these providers. Wildcards are allowed.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    Get-ConfigRsaKey
    Lists the RSA providers on this server and the key behind each one.

.EXAMPLE
    Get-ConfigRsaKey -ComputerName WEB01.contoso.com, WEB02.contoso.com | Sort-Object -Property Provider | Format-Table -Property Provider, ComputerName, KeySize, KeyHash
    Compares the keys of two farm members. Members that share encrypted files need the same KeyHash.

.EXAMPLE
    Get-ConfigRsaKey -ComputerName $farm | Where-Object { $_.KeySize -lt 2048 }
    Finds keys smaller than 2048 bits.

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
    [string[]]$Provider,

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
    Register-OutputFormat -TypeName 'WindowsAdminScripts.ConfigRsaKey'
    $computers = New-Object -TypeName 'System.Collections.Generic.List[string]'

#@include rsakeyworker
}

process {
    foreach ($c in @($ComputerName)) { if ($c -and -not $computers.Contains($c)) { $computers.Add($c) } }
}

end {
    if (-not $accepted) { return }
    $localNames = @('.', 'localhost', $env:COMPUTERNAME, "$env:COMPUTERNAME.$env:USERDNSDOMAIN")
    if (@($computers | Where-Object -FilterScript { $localNames -notcontains $_ }).Count -lt $computers.Count -or $computers.Count -eq 0) {
        if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Run this from Windows PowerShell 5.1 (powershell.exe) to read this server. The RSA protected configuration provider does not work in PowerShell 7.' }
    }
    $run = Invoke-RemoteWorker -ComputerName $computers.ToArray() -Worker $Worker -Options @{ Mode = 'Discover'; ProvidersOnly = $true } -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
    foreach ($m in $run.Missing) { Write-Error -Message "$m did not answer." -ErrorAction $callerErrorAction }
    foreach ($r in $run.Results) {
        if ($r.Error) { Write-Error -Message "$($r.ComputerName): $($r.Error)" -ErrorAction $callerErrorAction; continue }
        foreach ($w in @($r.Warnings)) { if ($w) { Write-Warning -Message "$($r.ComputerName): $w" } }
        $defaults = @($r.DefaultProvider -split ',\s*' | Where-Object -FilterScript { $_ })
        # A provider is usually defined in several machine.config files (32 and 64 bit, v2.0 and v4.0): one object for each.
        foreach ($g in @($r.Providers | Where-Object -FilterScript { $_.Type -eq 'RSA' } | Group-Object -Property Provider, Container | Sort-Object -Property Name)) {
            $p = $g.Group[0]
            if ($Provider -and -not @($Provider | Where-Object -FilterScript { $p.Provider -like $_ }).Count) { continue }
            [pscustomobject]@{
                PSTypeName = 'WindowsAdminScripts.ConfigRsaKey'
                ComputerName = $r.ComputerName; Server = $p.Server; Provider = $p.Provider; IsDefault = ($defaults -contains $p.Provider)
                Container = $p.Container; Store = $p.Store; KeySize = $p.KeySize; Exportable = $p.Exportable; KeyHash = $p.KeyHash
                Readers = @($p.Readers -split ';\s*' | Where-Object -FilterScript { $_ }); Note = $p.Note
                DefinedIn = @($g.Group | ForEach-Object -Process { $_.DefinedIn } | Sort-Object -Unique)
            }
        }
    }
}
