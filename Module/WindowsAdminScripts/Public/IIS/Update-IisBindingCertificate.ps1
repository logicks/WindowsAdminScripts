<#
.SYNOPSIS
    Replaces a certificate on every IIS HTTPS binding that uses it, on one or more servers.

.DESCRIPTION
    When a certificate is renewed, every HTTPS binding that uses the old one has to be moved to the new one, on
    every server in the farm. This script does that in one run.

    1. With -PfxPath, it imports the new certificate and its private key into the local machine store on each
       server first. The file is read once on the machine running the script and sent through the encrypted
       remoting session. Without -PfxPath, the new certificate must already be in the store on each server.
    2. It finds every HTTPS binding whose certificate is -OldThumbprint, in IIS and in HTTP.sys.
    3. It checks the new certificate on every server before anything changes: it must be in the store, have its
       private key, be valid now, and cover the host names of the bindings. If any server fails a check, nothing
       is changed anywhere. -Force skips the host name check.
    4. It backs up applicationHost.config to %ProgramData%\UpdateIisBindingCertificate\<date and time> and saves
       the old HTTP.sys settings there too.
    5. It points the bindings to the new certificate through the IIS management API, then checks HTTP.sys and
       updates any SSL setting there that still has the old certificate.
    6. It reads the bindings back and reports the certificate each one now uses.

    The old certificate is left in the store. Remove it once you no longer need it.

    Bindings that use the Centralized Certificate Store are not changed. Replace the .pfx file in the store
    instead.

.PARAMETER OldThumbprint
    Thumbprint of the certificate to replace.

.PARAMETER NewThumbprint
    Thumbprint of the new certificate. Not needed with -PfxPath: it is read from the file.

.PARAMETER PfxPath
    Optional. A .pfx file with the new certificate and its private key, to import on each server.

.PARAMETER PfxPassword
    The password of the .pfx file, as a SecureString. You are asked for it when -PfxPath is given without it.

.PARAMETER CertificateStore
    The local machine store for the new certificate: My (default) or WebHosting.

.PARAMETER Site
    Optional. Only change bindings of these IIS sites.

.PARAMETER Force
    Change the bindings even when the new certificate does not cover their host names.

.PARAMETER ComputerName
    Servers to update through PowerShell remoting. Without it the local server is updated.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER LogFolder
    Where the CSV log is written on the machine running the script.

.PARAMETER PassThru
    Also return one object per binding.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Update-IisBindingCertificate.ps1 -OldThumbprint 4850EF5E0E203308991B524D3557DA8BE60BB5AB -NewThumbprint C328D89B74A84D5584483FF1A1E89BC328465D4E -WhatIf
    Shows which bindings on this server would move to the new certificate, which is already in the store.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Update-IisBindingCertificate.ps1 -ComputerName $farm -OldThumbprint 4850EF5E0E203308991B524D3557DA8BE60BB5AB -PfxPath 'D:\Certs\www2027.pfx'
    Imports the renewed certificate on both servers and moves every binding from the old one to it. You are asked
    for the .pfx password.

.EXAMPLE
    .\Update-IisBindingCertificate.ps1 -OldThumbprint 4850EF5E0E203308991B524D3557DA8BE60BB5AB -NewThumbprint C328D89B74A84D5584483FF1A1E89BC328465D4E -Site 'Shop'
    Moves only the bindings of the Shop site.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9A-Fa-f\s:]{40,}$')]
    [string]$OldThumbprint,

    [ValidatePattern('^[0-9A-Fa-f\s:]{40,}$')]
    [string]$NewThumbprint,

    [string]$PfxPath,

    [System.Security.SecureString]$PfxPassword,

    [ValidateSet('My', 'WebHosting')]
    [string]$CertificateStore = 'My',

    [string[]]$Site,

    [switch]$Force,

    [string[]]$ComputerName,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [string]$LogFolder = (Join-Path -Path (Get-Location).Path -ChildPath 'IisCertificateUpdateLogs'),

    [switch]$PassThru,

    [switch]$AcceptDisclaimer
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)) {
    return
}

$remote = [bool]$ComputerName
$OldThumbprint = ($OldThumbprint -replace '[\s:]', '').ToUpperInvariant()
if ($NewThumbprint) { $NewThumbprint = ($NewThumbprint -replace '[\s:]', '').ToUpperInvariant() }

$pfxBase64 = ''
if ($PfxPath) {
    if (-not $PfxPassword) { $PfxPassword = Read-Host -Prompt "Password for $PfxPath" -AsSecureString }
    $bytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $PfxPath).ProviderPath)
    $probe = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2Collection
    try { $probe.Import($bytes, (New-Object -TypeName System.Net.NetworkCredential -ArgumentList @('', $PfxPassword)).Password, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet) }
    catch { throw "$PfxPath could not be opened. Check the password. ($($_.Exception.GetBaseException().Message.Trim()))" }
    $leaf = @($probe | Where-Object -FilterScript { $_.HasPrivateKey }) | Select-Object -First 1
    if (-not $leaf) { throw "$PfxPath has no certificate with a private key." }
    if ($NewThumbprint -and $NewThumbprint -ne $leaf.Thumbprint) { throw "-NewThumbprint is $NewThumbprint, but the certificate in $PfxPath is $($leaf.Thumbprint)." }
    $NewThumbprint = $leaf.Thumbprint
    $pfxBase64 = [Convert]::ToBase64String($bytes)
    $bytes = $null
    foreach ($c in $probe) { $c.Reset() }
}
if (-not $NewThumbprint) { throw 'Give the new certificate with -NewThumbprint or -PfxPath.' }
if ($NewThumbprint -eq $OldThumbprint) { throw 'The old and new thumbprints are the same.' }

#region Worker: runs on each target server (locally or through Invoke-Command) -------------------------------
$Worker = {
    param(
        # Mode: 'Discover' or 'Apply'
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    $Mode        = [string]$Options['Mode']
    $Old         = [string]$Options['Old']
    $New         = [string]$Options['New']
    $Store       = [string]$Options['Store']
    $Sites       = [string[]]@($Options['Sites'] | Where-Object -FilterScript { $_ })
    $Force       = [bool]$Options['Force']
    $PfxBase64   = [string]$Options['Pfx']
    $PfxPassword = $Options['PfxPassword']
    $Stamp       = [string]$Options['Stamp']

    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; Bindings = @(); Certificate = ''; Imported = $false; Backup = ''; Warnings = @(); Error = '' }
    if (-not $isAdmin) {
        $out.Error = "Session for '$($identity.Name)' is not running with administrator rights on this server."
        return $out
    }

#@include iis

#@include certs

    function Get-Targets {
        $list = New-Object -TypeName 'System.Collections.Generic.List[object]'
        foreach ($b in @(Get-HttpsBindings)) {
            if ($Sites.Count -gt 0 -and $Sites -notcontains $b.Site) { continue }
            $httpSys = Get-HttpSysCertificate -Binding $b
            $usesOld = ($b.ConfigHash -eq $Old) -or ($httpSys.Hash -eq $Old)
            if (-not $usesOld) { continue }
            $list.Add([pscustomobject]@{ Server = $env:COMPUTERNAME; Site = $b.Site; Binding = $b.BindingInformation; HostName = $b.HostName; Ccs = $b.Ccs; HttpSys = $httpSys; Info = $b; Action = ''; Now = '' })
        }
        return , $list.ToArray()
    }

    try {
        if (-not $iis) { throw 'IIS is not installed on this server, or applicationHost.config could not be read.' }
        $targets = Get-Targets
        $cert = Get-CertificateFromStore -Thumbprint $New -Store $Store
        if (-not $cert -and $PfxBase64 -and $Mode -eq 'Apply') {
            $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]'MachineKeySet, PersistKeySet'
            $imported = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2Collection
            $imported.Import([Convert]::FromBase64String($PfxBase64), (New-Object -TypeName System.Net.NetworkCredential -ArgumentList @('', $PfxPassword)).Password, $flags)
            $s = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Store -ArgumentList @($Store, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
            $ca = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Store -ArgumentList @('CA', [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
            try {
                $s.Open('ReadWrite'); $ca.Open('ReadWrite')
                foreach ($c in $imported) {
                    if ($c.HasPrivateKey) { $s.Add($c) }
                    elseif ($c.Subject -ne $c.Issuer) { $ca.Add($c) }    # intermediate certificates from the file
                }
            }
            finally { $s.Close(); $ca.Close() }
            $out.Imported = $true
            $cert = Get-CertificateFromStore -Thumbprint $New -Store $Store
        }

        $pfxCert = $null
        if (-not $cert -and $PfxBase64) {
            # Not imported yet (a check run): open the file in memory to check it.
            $mem = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2Collection
            $mem.Import([Convert]::FromBase64String($PfxBase64), (New-Object -TypeName System.Net.NetworkCredential -ArgumentList @('', $PfxPassword)).Password, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
            $pfxCert = @($mem | Where-Object -FilterScript { $_.HasPrivateKey }) | Select-Object -First 1
        }

        $pfxCert = $null
        if (-not $cert -and $PfxBase64) {
            # Not imported yet (a check run): open the file in memory to check it.
            $mem = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2Collection
            $mem.Import([Convert]::FromBase64String($PfxBase64), (New-Object -TypeName System.Net.NetworkCredential -ArgumentList @('', $PfxPassword)).Password, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
            $pfxCert = @($mem | Where-Object -FilterScript { $_.HasPrivateKey }) | Select-Object -First 1
        }

        # Check the new certificate for every binding it will serve.
        $problems = New-Object -TypeName 'System.Collections.Generic.List[string]'
        if (-not $cert -and -not $PfxBase64) { $problems.Add("The new certificate $New is not in the LocalMachine\$Store store. Import it first, or use -PfxPath.") }
        $hostNames = @($targets | Where-Object -FilterScript { $_.HostName -and -not $_.Ccs } | ForEach-Object -Process { $_.HostName } | Select-Object -Unique)
        if ($cert -or $pfxCert) {
            $check = Test-Certificate -Thumbprint $New -Store $Store -HostName '' -WarningDays 0 -Certificate $(if ($cert) { $cert } else { $pfxCert })
            $out.Certificate = "$($check.Subject), expires $($check.NotAfter.ToString('yyyy-MM-dd'))"
            foreach ($x in $check.Findings) { if ($x[0] -eq 'High') { $problems.Add("New certificate: $($x[1])") } elseif ($x[0] -eq 'Medium') { $warnings.Add("New certificate: $($x[1])") } }
            foreach ($h in $hostNames) {
                if (-not (Test-HostNameMatch -HostName $h -Names $check.DnsNames)) {
                    $msg = "The new certificate does not cover $h (it covers $($check.DnsNames -join ', '))."
                    if ($Force) { $warnings.Add($msg) } else { $problems.Add("$msg Use -Force to change the binding anyway.") }
                }
            }
        }
        foreach ($t in $targets) {
            $t.Action = if ($t.Ccs) { 'Skipped: uses the Centralized Certificate Store' } else { 'Will update' }
        }
        if ($targets.Count -eq 0) { $warnings.Add("No HTTPS binding uses the certificate $Old$(if ($Sites.Count -gt 0) { " in the sites $($Sites -join ', ')" }).") }
        if ($problems.Count -gt 0) { throw ($problems -join ' ') }

        if ($Mode -eq 'Apply' -and @($targets | Where-Object -FilterScript { -not $_.Ccs }).Count -gt 0) {
            # Back up applicationHost.config and the HTTP.sys settings.
            $backup = Join-Path -Path $env:ProgramData -ChildPath "UpdateIisBindingCertificate\$Stamp"
            New-Item -ItemType Directory -Path $backup -Force -WhatIf:$false -Confirm:$false | Out-Null
            & icacls.exe $backup '/inheritance:r' '/grant:r' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
            Copy-Item -LiteralPath $iis.BaseURI.Replace('file:///', '').Replace('/', '\') -Destination $backup -Force -WhatIf:$false -Confirm:$false
            $targets | ForEach-Object -Process { [pscustomobject]@{ Site = $_.Site; Binding = $_.Binding; ConfigHash = $_.Info.ConfigHash; HttpSysKey = $_.HttpSys.Key; HttpSysHash = $_.HttpSys.Hash; HttpSysStore = $_.HttpSys.Store } } |
                ConvertTo-Json | Set-Content -LiteralPath (Join-Path -Path $backup -ChildPath 'bindings.json') -Encoding UTF8 -WhatIf:$false -Confirm:$false
            $out.Backup = $backup

            # IIS configuration, through the IIS management API.
            $mwa = Join-Path -Path $env:windir -ChildPath 'System32\inetsrv\Microsoft.Web.Administration.dll'
            [void][Reflection.Assembly]::LoadFrom($mwa)
            $sm = New-Object -TypeName Microsoft.Web.Administration.ServerManager
            try {
                $newHash = [byte[]]@(for ($i = 0; $i -lt $New.Length; $i += 2) { [Convert]::ToByte($New.Substring($i, 2), 16) })
                foreach ($t in @($targets | Where-Object -FilterScript { -not $_.Ccs })) {
                    $siteObj = $sm.Sites[$t.Site]
                    $binding = $siteObj.Bindings | Where-Object -FilterScript { $_.Protocol -eq 'https' -and $_.BindingInformation -eq $t.Binding } | Select-Object -First 1
                    if (-not $binding) { $t.Action = 'Failed: binding not found by the IIS API'; continue }
                    $binding.CertificateHash = $newHash
                    $binding.CertificateStoreName = $Store
                    $t.Action = 'Updated'
                }
                $sm.CommitChanges()
            }
            finally { $sm.Dispose() }

            # HTTP.sys: update any SSL setting that still has the old certificate.
            Start-Sleep -Seconds 2
            foreach ($t in @($targets | Where-Object -FilterScript { $_.Action -eq 'Updated' })) {
                $now = Get-HttpSysCertificate -Binding $t.Info
                if ($now.Hash -eq $New) { continue }
                $appId = if ($now.AppId) { $now.AppId } else { '{4dc3e181-e14b-4a21-b022-59fc669b0914}' }    # IIS
                $verb = if ($now.Hash) { 'update' } else { 'add' }
                $result = & netsh.exe http $verb sslcert $now.Key "certhash=$New" "certstorename=$Store" "appid=$appId" 2>&1
                if ($LASTEXITCODE -ne 0) { $t.Action = "Failed: netsh http $verb sslcert $($now.Key) returned: $(($result | Out-String).Trim())" }
            }
            foreach ($t in $targets) {
                if ($t.Ccs) { continue }
                $t.Now = (Get-HttpSysCertificate -Binding $t.Info).Hash
                if ($t.Action -eq 'Updated' -and $t.Now -ne $New) { $t.Action = "Failed: HTTP.sys still uses $($t.Now)" }
            }
        }
        $out.Bindings = @($targets | Select-Object -Property Server, Site, Binding, HostName, Action, @{ Name = 'Before'; Expression = { if ($_.HttpSys.Hash) { $_.HttpSys.Hash } else { $_.Info.ConfigHash } } }, Now)
    }
    catch { $out.Error = $_.Exception.Message }
    $out.Warnings = @($warnings | Select-Object -Unique)
    return $out
}
#endregion

#region Main --------------------------------------------------------------------------------------------------
#@include remoting

function Show-Results([object[]]$Results) {
    foreach ($r in $Results) {
        Write-Host -Object ''
        Write-Host -Object "=== $($r.Server)$(if ($r.Certificate) { " new certificate: $($r.Certificate)" }) ===" -ForegroundColor Cyan
        if ($r.Error) { Write-Host -Object "Error: $($r.Error)" -ForegroundColor Red }
        if (@($r.Bindings).Count -gt 0) { $r.Bindings | Format-Table -AutoSize -Wrap -Property Site, Binding, Action, Before, Now | Out-String -Width 220 | Write-Host }
        if ($r.Imported) { Write-Host -Object '  The new certificate was imported.' }
        if ($r.Backup) { Write-Host -Object "  Backup: $($r.Backup)" }
        foreach ($w in $r.Warnings) { Write-Host -Object "  $w" -ForegroundColor DarkYellow }
    }
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$baseOptions = @{ Old = $OldThumbprint; New = $NewThumbprint; Store = $CertificateStore; Sites = $Site; Force = [bool]$Force; Stamp = $stamp; Pfx = $pfxBase64; PfxPassword = $PfxPassword }
$targetsText = if ($remote) { $ComputerName -join ', ' } else { "$env:COMPUTERNAME (local)" }
Write-Host -Object "Checking $targetsText ..." -ForegroundColor Cyan
$options = $baseOptions.Clone(); $options.Mode = 'Discover'
$discovered = Invoke-OnTargets -Options $options
Show-Results -Results $discovered
$missing = @(Get-MissingTargets -Results $discovered)
foreach ($m in $missing) { Write-Warning -Message "$m did not answer." }
$failed = @($missing) + @($discovered | Where-Object -FilterScript { $_.Error } | ForEach-Object -Process { $_.Server })
if ($failed.Count -gt 0) { throw "Nothing was changed. Fix the problems on: $($failed -join ', ')." }
$count = @($discovered | ForEach-Object -Process { @($_.Bindings) } | Where-Object -FilterScript { $_.Action -eq 'Will update' }).Count
if ($count -eq 0) { Write-Host -Object 'Nothing to change.'; return }

if (-not $PSCmdlet.ShouldProcess($targetsText, "Move $count HTTPS bindings from certificate $OldThumbprint to $NewThumbprint")) {
    if ($PassThru) { $discovered | ForEach-Object -Process { $_.Bindings } }
    return
}

$options = $baseOptions.Clone(); $options.Mode = 'Apply'
$applied = Invoke-OnTargets -Options $options
Show-Results -Results $applied

$rows = @($applied | ForEach-Object -Process { @($_.Bindings) })
if (-not (Test-Path -LiteralPath $LogFolder)) { New-Item -ItemType Directory -Path $LogFolder -Force | Out-Null }
$logFile = Join-Path -Path $LogFolder -ChildPath "IisCertificateUpdate-$stamp.csv"
$rows | Select-Object -Property Server, Site, Binding, HostName, Action, Before, Now | Export-Csv -LiteralPath $logFile -NoTypeInformation
Write-Host -Object ''
Write-Host -Object "Log: $logFile. The old certificate is still in the store. Remove it when you no longer need it." -ForegroundColor Cyan
if ($PassThru) { $rows }

$failed = @(Get-MissingTargets -Results $applied) + @($applied | Where-Object -FilterScript { $_.Error -or @($_.Bindings | Where-Object -FilterScript { $_.Action -like 'Failed*' }).Count -gt 0 } | ForEach-Object -Process { $_.Server })
if ($failed.Count -gt 0) { throw "The update did not complete on: $(($failed | Select-Object -Unique) -join ', '). The backup folder on each server has the old applicationHost.config and HTTP.sys settings." }
#endregion
