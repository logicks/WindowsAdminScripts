<#
.SYNOPSIS
    Lists the certificate behind every HTTPS binding in IIS on one or more servers, and flags certificates that
    are expiring or weak.

.DESCRIPTION
    For each HTTPS binding of each IIS site, this script finds the certificate the binding uses and checks it.
    Nothing is changed.

    It reads the bindings from IIS applicationHost.config, and the certificate each one really uses from the
    HTTP.sys SSL settings, through "netsh http show sslcert". It reports when the
    two don't agree. The certificate itself is read from the local machine certificate store.

    What it flags:
      High    The certificate has expired, can't be found in the store, or has no private key.
      High    HTTP.sys has no certificate for the binding, so HTTPS requests to it fail.
      Medium  The certificate expires within -WarningDays days.
      Medium  The host name of the binding is not in the certificate.
      Medium  The certificate is signed with SHA-1 or MD5, or has an RSA key under 2048 bits.
      Medium  The certificate chain can't be built to a trusted root.
      Medium  IIS and HTTP.sys name different certificates for the binding.
      Low     The certificate is self-signed.
      Info    The binding uses the Centralized Certificate Store. The script reports whether the .pfx file for the
              host name exists, but can't open it without its password.

    Revocation is not checked, so the script works on servers with no internet access.

    It returns one object per binding. Pipe them to Update-IisBindingCertificate to move the bindings to a new
    certificate, or to Where-Object, Sort-Object and Export-Csv. Objects from Get-IisApplication can be piped in
    to check only those sites.

.PARAMETER ComputerName
    Servers to check through PowerShell remoting. Without it the local server is checked. Accepts pipeline input,
    including objects with a ComputerName property.

.PARAMETER Site
    Only check the bindings of these sites. Wildcards are allowed. Accepts the Site property of piped objects.

.PARAMETER WarningDays
    Flag certificates that expire within this many days. Default: 30.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER LogFolder
    Optional. Also writes the results to a CSV file in this folder on the machine running the script.

.PARAMETER PassThru
    No longer needed, because the objects are always returned. Kept so existing commands still run.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Get-IisBindingCertificate.ps1
    Lists the HTTPS bindings on this server and their certificates.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Get-IisBindingCertificate.ps1 -ComputerName $farm -WarningDays 60 | Where-Object DaysLeft -lt 60
    Lists the bindings on both servers whose certificates expire within 60 days.

.EXAMPLE
    Get-IisBindingCertificate -ComputerName $farm | Where-Object Thumbprint -eq $old | Update-IisBindingCertificate -NewThumbprint $new
    Moves every binding on the farm that uses the old certificate to the new one.

.EXAMPLE
    Get-IisBindingCertificate -ComputerName $farm | Format-List Site, Binding, Severity, Findings
    Shows what was found for each binding.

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
    [SupportsWildcards()]
    [string[]]$Site,

    [ValidateRange(1, 3650)]
    [int]$WarningDays = 30,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [string]$LogFolder,

    [switch]$PassThru,

    [switch]$AcceptDisclaimer
)

begin {
# Errors for single servers follow the caller's -ErrorAction, while the script itself stops on any error.
$callerErrorAction = $ErrorActionPreference
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$accepted = Confirm-Disclaimer -Accepted:$AcceptDisclaimer
Register-OutputFormat -TypeName 'WindowsAdminScripts.IisBindingCertificate'
# Computer name -> the sites piped in for it. An empty list means every site.
$targets = [ordered]@{}

#region Worker: runs on each target server (locally or through Invoke-Command) -------------------------------
$Worker = {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    $WarningDays = [int]$Options['WarningDays']

    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; Bindings = @(); Warnings = @(); Error = '' }
    if (-not $isAdmin) {
        $out.Error = "Session for '$($identity.Name)' is not running with administrator rights on this server."
        return $out
    }

#@include iis

#@include certs

    try {
        if (-not $iis) { throw 'IIS is not installed on this server, or applicationHost.config could not be read.' }
        $ccsPath = ''
        $ccs = 'HKLM:\SOFTWARE\Microsoft\IIS\CentralCertProvider'
        if (Test-Path -LiteralPath $ccs) {
            $c = Get-ItemProperty -LiteralPath $ccs -ErrorAction SilentlyContinue
            if ($c -and $c.PSObject.Properties['Enabled'] -and $c.Enabled -eq 1 -and $c.PSObject.Properties['CertStoreLocation']) { $ccsPath = [string]$c.CertStoreLocation }
        }

        $rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
        foreach ($b in @(Get-HttpsBindings)) {
            $row = [pscustomobject]@{
                Server = $env:COMPUTERNAME; Site = $b.Site; Binding = $b.BindingInformation; HostName = $b.HostName; Sni = $b.Sni; Ccs = $b.Ccs
                Thumbprint = ''; Subject = ''; Issuer = ''; NotAfter = $null; DaysLeft = $null; KeyAlgorithm = ''; KeySize = 0; Signature = ''
                Severity = ''; Findings = @()
            }
            $f = New-Object -TypeName 'System.Collections.Generic.List[object]'
            if ($b.Ccs) {
                $pfx = if ($ccsPath -and $b.HostName) { Join-Path -Path $ccsPath -ChildPath "$($b.HostName).pfx" } else { '' }
                $state = if (-not $ccsPath) { 'the Centralized Certificate Store is not set up' } elseif (-not $pfx) { 'the binding has no host name' } elseif (Test-Path -LiteralPath $pfx) { "$pfx exists" } else { "$pfx was not found" }
                $f.Add(@('Info', "Uses the Centralized Certificate Store, so the certificate was not checked ($state)."))
            }
            else {
                $httpSys = Get-HttpSysCertificate -Binding $b
                $thumb = if ($b.ConfigHash) { $b.ConfigHash } else { $httpSys.Hash }
                if (-not $httpSys.Hash) { $f.Add(@('High', "HTTP.sys has no certificate for $($httpSys.Key), so HTTPS requests to this binding fail.")) }
                elseif ($b.ConfigHash -and $httpSys.Hash -ne $b.ConfigHash) { $f.Add(@('Medium', "IIS names the certificate $($b.ConfigHash) but HTTP.sys uses $($httpSys.Hash). HTTP.sys is what clients get.")); $thumb = $httpSys.Hash }
                $store = if ($httpSys.Store) { $httpSys.Store } elseif ($b.ConfigStore) { $b.ConfigStore } else { 'My' }
                $row.Thumbprint = $thumb
                if ($thumb) {
                    $check = Test-Certificate -Thumbprint $thumb -Store $store -HostName $b.HostName -WarningDays $WarningDays
                    foreach ($p in @('Subject', 'Issuer', 'NotAfter', 'DaysLeft', 'KeyAlgorithm', 'KeySize', 'Signature')) { $row.$p = $check.$p }
                    foreach ($x in $check.Findings) { $f.Add($x) }
                }
            }
            $row.Findings = @($f | ForEach-Object -Process { "$($_[0]): $($_[1])" })
            $top = @($f | ForEach-Object -Process { $_[0] } | Sort-Object -Property @{ Expression = { @{ Info = 1; Low = 2; Medium = 3; High = 4 }[$_] } } -Descending)
            $row.Severity = if ($top.Count -gt 0) { $top[0] } else { '' }
            $rows.Add($row)
        }
        $out.Bindings = $rows.ToArray()
    }
    catch { $out.Error = $_.Exception.Message }
    $out.Warnings = @($warnings | Select-Object -Unique)
    return $out
}
#endregion

}

process {
    $names = if ($ComputerName) { @($ComputerName) } else { @('') }
    foreach ($c in $names) {
        if (-not $targets.Contains($c)) { $targets[$c] = New-Object -TypeName 'System.Collections.Generic.List[string]' }
        if ($Site) { foreach ($s in $Site) { $targets[$c].Add($s) } }
        elseif ($MyInvocation.ExpectingInput) { $targets[$c].Add('*') }
    }
}

end {
    if (-not $accepted) { return }
    $computers = @($targets.Keys | Where-Object -FilterScript { $_ })
    $run = Invoke-RemoteWorker -ComputerName $computers -Worker $Worker -Options @{ WarningDays = $WarningDays } -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
    foreach ($m in $run.Missing) { Write-Error -Message "$m did not answer." -ErrorAction $callerErrorAction }
    $rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
    foreach ($r in $run.Results) {
        if ($r.Error) { Write-Error -Message "$($r.ComputerName): $($r.Error)" -ErrorAction $callerErrorAction; continue }
        foreach ($w in $r.Warnings) { Write-Warning -Message "$($r.ComputerName): $w" }
        $key = if ($targets.Contains($r.ComputerName)) { $r.ComputerName } elseif ($targets.Contains('')) { '' } else { $r.ComputerName }
        $sites = @(if ($targets.Contains($key)) { $targets[$key] })
        if ($sites -contains '*') { $sites = @() }
        foreach ($b in @($r.Bindings | Sort-Object -Property Site, Binding)) {
            if ($sites.Count -gt 0 -and -not @($sites | Where-Object -FilterScript { $b.Site -like $_ }).Count) { continue }
            $row = [pscustomobject]@{
                PSTypeName = 'WindowsAdminScripts.IisBindingCertificate'
                ComputerName = $r.ComputerName; Site = $b.Site; Binding = $b.Binding; HostName = $b.HostName; Sni = $b.Sni; Ccs = $b.Ccs
                Severity = $b.Severity; Thumbprint = $b.Thumbprint; Subject = $b.Subject; Issuer = $b.Issuer; NotAfter = $b.NotAfter
                DaysLeft = $b.DaysLeft; KeyAlgorithm = $b.KeyAlgorithm; KeySize = $b.KeySize; Signature = $b.Signature; Findings = @($b.Findings)
            }
            $rows.Add($row)
            $row
        }
    }
    if ($LogFolder) {
        if (-not (Test-Path -LiteralPath $LogFolder)) { New-Item -ItemType Directory -Path $LogFolder -Force | Out-Null }
        $logFile = Join-Path -Path $LogFolder -ChildPath "IisCertificates-$(Get-Date -Format 'yyyyMMdd-HHmmss').csv"
        $rows | Select-Object -Property ComputerName, Site, Binding, HostName, Sni, Ccs, Severity, Thumbprint, Subject, Issuer, NotAfter, DaysLeft, KeyAlgorithm, KeySize, Signature,
            @{ Name = 'Findings'; Expression = { $_.Findings -join ' | ' } } | Export-Csv -LiteralPath $logFile -NoTypeInformation
        Write-Verbose -Message "Log: $logFile"
    }
}
