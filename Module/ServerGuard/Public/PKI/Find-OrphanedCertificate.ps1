<#
.SYNOPSIS
    Finds certificates in the local machine certificate stores that nothing on the server uses.

.DESCRIPTION
    For each certificate in the stores you pick (My and WebHosting by default), this script looks for a
    service on the server that uses it. Nothing is changed.

    It checks these places:
      HTTP.sys     Every SSL binding, the same list "netsh http show sslcert" shows. This covers IIS, WinRM
                   over HTTPS, AD FS, Web Application Proxy, RD Gateway, Reporting Services and anything else
                   that serves HTTPS through HTTP.sys.
      IIS          HTTPS and FTPS certificates in applicationHost.config, including shared configuration.
      RDP          The certificate of each RDP listener.
      LDAPS / KDC  On a domain controller, certificates in the NTDS service store. If that store is empty, the
                   certificates Schannel can pick for LDAPS, and certificates with the KDC Authentication EKU.
      AD LDS       Certificates in the service store of each AD LDS instance.
      SQL Server   The certificate set for each SQL Server instance.
      WinRM        The certificate of each HTTPS listener.
      SSTP VPN     The certificate set for the SSTP service of Routing and Remote Access.
      AD CS        The CA certificates of a certification authority on the server.
      AD FS        Token signing and decryption certificates, when the AD FS module is installed.
      Services     Any other service certificate store that holds a copy of the certificate.
      Entra ID     Device registration and Intune enrollment certificates, which Windows manages itself.

    A certificate that none of these use gets one of these statuses:
      Expired       The certificate has expired.
      Replaced      A newer certificate with the same subject is in use, or is in the store. This is usually
                    the old certificate left behind after a renewal.
      NoPrivateKey  The certificate has no private key, so no service on the server can use it.
      NotForServers The certificate's EKUs don't allow server authentication. It may still be used by something
                    the script can't see, such as 802.1X, VPN client or IPsec authentication.
      Unused        A server certificate that nothing the script checks uses.

    Some programs keep their certificate setting somewhere the script can't read, for example Exchange, which
    stores it in Active Directory. Check before you remove a certificate.

.PARAMETER ComputerName
    Servers to check through PowerShell remoting. Accepts pipeline input, including objects with a
    ComputerName, DNSHostName or Name property such as the output of Get-ADComputer. Without it the local
    server is checked.

.PARAMETER StoreName
    The local machine stores to check. Default: My and WebHosting.

.PARAMETER IncludeInUse
    Also return the certificates that are in use, with the services that use them.

.PARAMETER Credential
    Optional. Account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Find-OrphanedCertificate.ps1
    Lists the certificates on this server that nothing uses.

.EXAMPLE
    .\Find-OrphanedCertificate.ps1 -ComputerName WEB01, WEB02 -IncludeInUse | Format-List
    Lists every certificate on both servers and what uses it.

.EXAMPLE
    Get-ADComputer -Filter 'OperatingSystem -like "*Server*"' | .\Find-OrphanedCertificate.ps1 -AcceptDisclaimer | Where-Object { $_.Status -in 'Expired', 'Replaced' } | Export-Csv -Path .\orphaned.csv -NoTypeInformation
    Finds expired and replaced certificates on every server in the domain and saves them to a CSV file.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('CN', 'DNSHostName', 'Name', 'Server')]
    [string[]]$ComputerName,

    [ValidateNotNullOrEmpty()]
    [string[]]$StoreName = @('My', 'WebHosting'),

    [switch]$IncludeInUse,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [switch]$AcceptDisclaimer
)

begin {
    # Per-server errors follow the caller's -ErrorAction. Everything else in the script stops on errors.
    $callerErrorAction = $ErrorActionPreference
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $cancelled = -not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)
    Register-OutputFormat -TypeName 'ServerGuard.OrphanedCertificate'

    $OutputTypeName = 'ServerGuard.OrphanedCertificate'
    Update-TypeData -TypeName $OutputTypeName -DefaultDisplayPropertySet ComputerName, Status, Thumbprint, Subject -Force
    $targets = New-Object -TypeName 'System.Collections.Generic.List[string]'

    #region Worker: runs on each target server (locally or through Invoke-Command) ---------------------------
    $Worker = {
        param(
            [Parameter(Mandatory = $true)]
            [hashtable]$Options
        )

        Set-StrictMode -Version 2.0
        $ErrorActionPreference = 'Stop'
        $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'

        $OID_ServerAuth = '1.3.6.1.5.5.7.3.1'
        $OID_AnyPurpose = '2.5.29.37.0'
        $OID_KdcAuth = '1.3.6.1.5.2.3.5'

        # ---- Small wrappers, so each source can be read on its own ----
        #@include registry

        #@include iisconfig

        #@include httpsys

        #@include x509

        function Get-RegSubKeyName([string]$Path) {
            if (-not (Test-Path -LiteralPath $Path)) { return @() }
            return @(Get-ChildItem -LiteralPath $Path -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
        }

        function Get-RegValueTable([string]$Path) {
            $table = @{}
            if (-not (Test-Path -LiteralPath $Path)) { return $table }
            $key = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
            if ($key) { foreach ($n in $key.GetValueNames()) { $table[$n] = $key.GetValue($n) } }
            return $table
        }

        function Get-NetshSslCert {
            $text = @(& netsh.exe http show sslcert 2>$null)
            if ($LASTEXITCODE -ne 0) { $warnings.Add('netsh http show sslcert failed, so HTTP.sys bindings were not checked.') }
            return $text
        }

        function Get-RdpListenerHash {
            $hashes = New-Object -TypeName 'System.Collections.Generic.List[object]'
            try {
                foreach ($s in @(Get-CimInstance -Namespace 'root\cimv2\TerminalServices' -ClassName 'Win32_TSGeneralSetting' -ErrorAction Stop)) {
                    if ($s.SSLCertificateSHA1Hash) { $hashes.Add([pscustomobject]@{ Listener = $s.TerminalName; Hash = $s.SSLCertificateSHA1Hash }) }
                }
            }
            catch { Write-Verbose -Message "Win32_TSGeneralSetting could not be read: $($_.Exception.Message)" }
            $root = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations'
            foreach ($w in @(Get-RegSubKeyName -Path $root)) {
                $h = Get-RegValue -Path "$root\$w" -Name 'SSLCertificateSHA1Hash'
                if ($h) { $hashes.Add([pscustomobject]@{ Listener = $w; Hash = $h }) }
            }
            return $hashes.ToArray()
        }

        function Get-AdfsCertificateThumbprint {
            if (-not (Get-Command -Name 'Get-AdfsCertificate' -ErrorAction SilentlyContinue)) { return @() }
            try { return @(Get-AdfsCertificate -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Type = [string]$_.CertificateType; Thumbprint = [string]$_.Thumbprint } }) }
            catch { $warnings.Add("AD FS certificates could not be read ($($_.Exception.Message)).") ; return @() }
        }

        function Get-StoreCertificate([string]$Store) {
            $s = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Store -ArgumentList @($Store, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
            try {
                $s.Open([System.Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly, OpenExistingOnly')
                return @($s.Certificates)
            }
            catch { return @() }
            finally { $s.Close() }
        }

        # ---- Parsing ----
        function ConvertTo-Thumbprint([object]$Value) {
            if ($null -eq $Value) { return '' }
            # Binary registry values come back from a function as an object array of bytes.
            if ($Value -is [array] -and $Value.Count -gt 0 -and $Value[0] -is [byte]) { return (($Value | ForEach-Object { ([byte]$_).ToString('X2') }) -join '') }
            $hex = ([string]$Value) -replace '[^0-9A-Fa-f]', ''
            return $hex.ToUpperInvariant()
        }

        function Get-Eku([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
            # Returns the EKU OIDs, or $null when the certificate has no EKU extension (any purpose).
            $ext = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | Select-Object -First 1
            if (-not $ext) { return $null }
            $eku = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension -ArgumentList @($ext, $ext.Critical)
            return , @($eku.EnhancedKeyUsages | ForEach-Object { [pscustomobject]@{ Oid = $_.Value; Name = if ($_.FriendlyName) { $_.FriendlyName } else { $_.Value } } })
        }

        # ---- What uses which certificate ----
        function Get-CertificateUse {
            # Returns one object per use: Thumbprint (SHA-1) or Sha256, and a description of the use.
            $uses = New-Object -TypeName 'System.Collections.Generic.List[object]'
            function Add-Use([string]$Thumbprint, [string]$UsedBy, [string]$Sha256 = '') {
                if (-not $Thumbprint -and -not $Sha256) { return }
                $uses.Add([pscustomobject]@{ Thumbprint = $Thumbprint; Sha256 = $Sha256; UsedBy = $UsedBy })
            }

            # HTTP.sys
            $appNames = @{
                '{4dc3e181-e14b-4a21-b022-59fc669b0914}' = 'IIS'
                '{afebb9ad-9b97-4a91-9ab5-daf4d59122f6}' = 'WinRM'
                '{5d89a20c-beab-4389-9447-324788eb944a}' = 'AD FS'
            }
            foreach ($b in @(ConvertFrom-NetshSslCert -Lines (Get-NetshSslCert))) {
                $app = if ($b.AppId -and $appNames.ContainsKey($b.AppId)) { $appNames[$b.AppId] } elseif ($b.AppId) { "app $($b.AppId)" } else { 'unknown app' }
                Add-Use -Thumbprint $b.Hash -UsedBy "HTTP.sys $($b.Binding) ($app)"
            }

            # IIS configuration
            $iis = Get-IisConfig
            if ($iis) {
                foreach ($site in @($iis.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
                    $siteName = $site.GetAttribute('name')
                    foreach ($b in @($site.SelectNodes("bindings/binding[@protocol='https']"))) {
                        Add-Use -Thumbprint (ConvertTo-Thumbprint -Value $b.GetAttribute('certificateHash')) -UsedBy "IIS site '$siteName' HTTPS binding $($b.GetAttribute('bindingInformation'))"
                    }
                    $ssl = $site.SelectSingleNode('ftpServer/security/ssl')
                    if ($ssl) { Add-Use -Thumbprint (ConvertTo-Thumbprint -Value $ssl.GetAttribute('serverCertHash')) -UsedBy "IIS FTP site '$siteName'" }
                }
                $ssl = $iis.SelectSingleNode('/configuration/system.applicationHost/sites/siteDefaults/ftpServer/security/ssl')
                if ($ssl) { Add-Use -Thumbprint (ConvertTo-Thumbprint -Value $ssl.GetAttribute('serverCertHash')) -UsedBy 'IIS FTP site defaults' }
            }

            # RDP listeners
            foreach ($r in @(Get-RdpListenerHash)) { Add-Use -Thumbprint (ConvertTo-Thumbprint -Value $r.Hash) -UsedBy "RDP listener $($r.Listener)" }

            # SQL Server instances
            $sqlRoot = 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server'
            $instances = Get-RegValueTable -Path "$sqlRoot\Instance Names\SQL"
            foreach ($name in @($instances.Keys)) {
                $cert = Get-RegValue -Path "$sqlRoot\$($instances[$name])\MSSQLServer\SuperSocketNetLib" -Name 'Certificate'
                Add-Use -Thumbprint (ConvertTo-Thumbprint -Value $cert) -UsedBy "SQL Server instance $name"
            }

            # WinRM HTTPS listeners
            $wsman = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener'
            foreach ($l in @(Get-RegSubKeyName -Path $wsman)) {
                Add-Use -Thumbprint (ConvertTo-Thumbprint -Value (Get-RegValue -Path "$wsman\$l" -Name 'certThumbprint')) -UsedBy "WinRM listener $l"
            }

            # SSTP VPN
            $sstp = 'HKLM:\SYSTEM\CurrentControlSet\Services\SstpSvc\Parameters'
            Add-Use -Thumbprint (ConvertTo-Thumbprint -Value (Get-RegValue -Path $sstp -Name 'SHA1CertificateHash')) -UsedBy 'SSTP VPN'
            Add-Use -Sha256 (ConvertTo-Thumbprint -Value (Get-RegValue -Path $sstp -Name 'SHA256CertificateHash')) -UsedBy 'SSTP VPN'

            # AD CS
            $certSvc = 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
            foreach ($ca in @(Get-RegSubKeyName -Path $certSvc)) {
                foreach ($h in @(Get-RegValue -Path "$certSvc\$ca" -Name 'CACertHash')) {
                    Add-Use -Thumbprint (ConvertTo-Thumbprint -Value $h) -UsedBy "AD CS certification authority '$ca'"
                }
            }

            # Service certificate stores (NTDS for LDAPS, ADAM_<instance> for AD LDS, and any other service)
            $services = 'HKLM:\SOFTWARE\Microsoft\Cryptography\Services'
            foreach ($svc in @(Get-RegSubKeyName -Path $services)) {
                $label = if ($svc -eq 'NTDS') { 'LDAPS (NTDS service store)' } elseif ($svc -like 'ADAM_*') { "AD LDS instance $($svc.Substring(5)) (service store)" } else { "$svc service certificate store" }
                foreach ($t in @(Get-RegSubKeyName -Path "$services\$svc\SystemCertificates\My\Certificates")) { Add-Use -Thumbprint (ConvertTo-Thumbprint -Value $t) -UsedBy $label }
            }

            # AD FS
            foreach ($a in @(Get-AdfsCertificateThumbprint)) { Add-Use -Thumbprint (ConvertTo-Thumbprint -Value $a.Thumbprint) -UsedBy "AD FS $($a.Type)" }

            return $uses.ToArray()
        }

        function Get-DomainControllerInfo {
            $isDc = Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
            $tcpip = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
            $hostName = [string](Get-RegValue -Path $tcpip -Name 'Hostname')
            $domain = [string](Get-RegValue -Path $tcpip -Name 'Domain')
            if (-not $domain) { $domain = [string](Get-RegValue -Path $tcpip -Name 'NV Domain') }
            $fqdn = if ($hostName -and $domain) { "$hostName.$domain" } else { $hostName }
            return [pscustomobject]@{ IsDomainController = $isDc; Fqdn = $fqdn }
        }

        # ---- Decide what each certificate is ----
        function Resolve-CertificateStatus([object[]]$Certificates, [object[]]$Uses, [object]$DomainController, [datetime]$Now) {
            # $Certificates: objects with Store and Certificate (X509Certificate2).
            $byThumb = @{}
            $bySha256 = @{}
            foreach ($u in $Uses) {
                if ($u.Thumbprint) { if (-not $byThumb.ContainsKey($u.Thumbprint)) { $byThumb[$u.Thumbprint] = New-Object -TypeName 'System.Collections.Generic.List[string]' }; $byThumb[$u.Thumbprint].Add($u.UsedBy) }
                if ($u.Sha256) { if (-not $bySha256.ContainsKey($u.Sha256)) { $bySha256[$u.Sha256] = New-Object -TypeName 'System.Collections.Generic.List[string]' }; $bySha256[$u.Sha256].Add($u.UsedBy) }
            }
            $sha256 = [System.Security.Cryptography.SHA256]::Create()
            $ntdsStoreUsed = @($Uses | Where-Object { $_.UsedBy -like 'LDAPS (NTDS*' }).Count -gt 0

            $rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
            foreach ($entry in $Certificates) {
                $cert = $entry.Certificate
                $thumb = $cert.Thumbprint.ToUpperInvariant()
                $usedBy = New-Object -TypeName 'System.Collections.Generic.List[string]'
                if ($byThumb.ContainsKey($thumb)) { $usedBy.AddRange($byThumb[$thumb]) }
                if ($bySha256.Count -gt 0) {
                    $h = ConvertTo-Thumbprint -Value $sha256.ComputeHash($cert.RawData)
                    if ($bySha256.ContainsKey($h)) { $usedBy.AddRange($bySha256[$h]) }
                }
                $eku = Get-Eku -Cert $cert
                $ekuOids = if ($null -eq $eku) { @() } else { @($eku | ForEach-Object { $_.Oid }) }
                $anyPurpose = ($null -eq $eku) -or ($ekuOids -contains $OID_AnyPurpose)
                $serverAuth = $anyPurpose -or ($ekuOids -contains $OID_ServerAuth)
                $valid = $cert.NotBefore -le $Now -and $cert.NotAfter -gt $Now
                $dnsNames = [string[]](Get-DnsNames -Cert $cert)

                # A domain controller picks its LDAPS and KDC certificates itself, so these can't be read from a setting.
                if ($DomainController.IsDomainController -and $entry.Store -eq 'My' -and $cert.HasPrivateKey -and $valid) {
                    if (-not $ntdsStoreUsed -and ($ekuOids -contains $OID_ServerAuth) -and $DomainController.Fqdn -and (Test-HostNameMatch -HostName $DomainController.Fqdn -Names $dnsNames)) {
                        $usedBy.Add('LDAPS (picked automatically by the domain controller)')
                    }
                    if ($ekuOids -contains $OID_KdcAuth) { $usedBy.Add('Kerberos KDC') }
                }

                # Certificates Windows enrolls and manages itself for Entra ID and Intune.
                if ($cert.Issuer -match 'CN=MS-Organization-Access\b') { $usedBy.Add('Entra ID device registration (managed by Windows)') }
                elseif ($cert.Issuer -match 'CN=MS-Organization-P2P-Access') { $usedBy.Add('Entra ID P2P sign-in (managed by Windows)') }
                elseif ($cert.Issuer -match 'CN=Microsoft Intune MDM Device CA') { $usedBy.Add('Intune enrollment (managed by Windows)') }

                $notes = New-Object -TypeName 'System.Collections.Generic.List[string]'
                $inUse = $usedBy.Count -gt 0
                $status = 'InUse'
                if (-not $inUse) {
                    $newer = @($Certificates | Where-Object { $_.Certificate.Subject -eq $cert.Subject -and $_.Certificate.Thumbprint -ne $cert.Thumbprint -and $_.Certificate.NotAfter -gt $cert.NotAfter } |
                        Sort-Object -Property @{ Expression = { $_.Certificate.NotAfter } } -Descending)
                    $newerInUse = @($newer | Where-Object { $byThumb.ContainsKey($_.Certificate.Thumbprint.ToUpperInvariant()) })
                    if ($cert.NotAfter -le $Now) {
                        $status = 'Expired'
                        $notes.Add("Expired on $($cert.NotAfter.ToString('yyyy-MM-dd')).")
                    }
                    if ($newerInUse.Count -gt 0) {
                        if ($status -eq 'InUse') { $status = 'Replaced' }
                        $n = $newerInUse[0].Certificate
                        $notes.Add("Replaced by $($n.Thumbprint) (expires $($n.NotAfter.ToString('yyyy-MM-dd'))), which is used by $($byThumb[$n.Thumbprint.ToUpperInvariant()][0]).")
                    }
                    elseif ($newer.Count -gt 0) {
                        if ($status -eq 'InUse') { $status = 'Replaced' }
                        $n = $newer[0].Certificate
                        $notes.Add("A newer certificate with the same subject, $($n.Thumbprint) (expires $($n.NotAfter.ToString('yyyy-MM-dd'))), is in the $($newer[0].Store) store.")
                    }
                    if (-not $cert.HasPrivateKey) {
                        if ($status -eq 'InUse') { $status = 'NoPrivateKey' }
                        $notes.Add('The certificate has no private key on this server, so no service here can use it.')
                    }
                    if (-not $serverAuth) {
                        if ($status -eq 'InUse') { $status = 'NotForServers' }
                        $notes.Add("Its EKUs ($(@($eku | ForEach-Object { $_.Name }) -join ', ')) don't allow server authentication. Windows may still use it for things this script can't see, such as 802.1X, VPN or IPsec.")
                    }
                    if ($status -eq 'InUse') {
                        $status = 'Unused'
                        $notes.Add('Nothing this script checks uses it. Some programs, such as Exchange, keep their certificate setting elsewhere.')
                    }
                }

                $daysLeft = [int][Math]::Floor(($cert.NotAfter - $Now).TotalDays)
                $rows.Add([pscustomobject]@{
                    ComputerName     = $env:COMPUTERNAME
                    Store            = $entry.Store
                    Thumbprint       = $thumb
                    Subject          = $cert.Subject
                    FriendlyName     = $cert.FriendlyName
                    Issuer           = $cert.Issuer
                    Template         = Get-TemplateName -Cert $cert
                    NotBefore        = $cert.NotBefore
                    NotAfter         = $cert.NotAfter
                    DaysLeft         = $daysLeft
                    HasPrivateKey    = $cert.HasPrivateKey
                    EnhancedKeyUsage = if ($null -eq $eku) { [string[]]@('Any purpose') } else { [string[]]@($eku | ForEach-Object { $_.Name }) }
                    DnsNames         = $dnsNames
                    InUse            = $inUse
                    Status           = $status
                    UsedBy           = [string[]]@($usedBy | Select-Object -Unique)
                    Notes            = [string[]]$notes.ToArray()
                })
            }
            $sha256.Dispose()
            return $rows.ToArray()
        }

        $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; Certificates = @(); Warnings = @(); Error = '' }
        try {
            $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
            $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
            if (-not $isAdmin) { throw "Session for '$($identity.Name)' is not running with administrator rights on this server." }

            $certs = New-Object -TypeName 'System.Collections.Generic.List[object]'
            foreach ($store in $Options['StoreName']) {
                foreach ($c in @(Get-StoreCertificate -Store $store)) { $certs.Add([pscustomobject]@{ Store = $store; Certificate = $c }) }
            }
            $uses = @(Get-CertificateUse)
            $out.Certificates = @(Resolve-CertificateStatus -Certificates $certs.ToArray() -Uses $uses -DomainController (Get-DomainControllerInfo) -Now (Get-Date))
        }
        catch { $out.Error = $_.Exception.Message }
        $out.Warnings = @($warnings | Select-Object -Unique)
        return $out
    }
    #endregion
}

process {
    if ($cancelled) { return }
    foreach ($c in @($ComputerName)) { if ($c -and -not $targets.Contains($c)) { $targets.Add($c) } }
}

end {
    if ($cancelled) { return }
    $remoting = Get-RemotingParameter -BoundParameters $PSBoundParameters
    $run = Invoke-RemoteWorker -Worker $Worker -Options @{ StoreName = [string[]]$StoreName } -ComputerName $targets.ToArray() @remoting

    foreach ($r in $run.Results) {
        foreach ($w in @($r.Warnings)) { Write-Warning -Message "$($r.Server): $w" }
        if ($r.Error) {
            Write-Error -Message "$($r.Server): $($r.Error)" -ErrorAction $callerErrorAction
            continue
        }
        foreach ($c in @($r.Certificates)) {
            if (-not $IncludeInUse -and $c.InUse) { continue }
            $c | Select-Object -Property ComputerName, Store, Thumbprint, Subject, FriendlyName, Issuer, Template, NotBefore, NotAfter, DaysLeft,
                HasPrivateKey, EnhancedKeyUsage, DnsNames, InUse, Status, UsedBy, Notes | Add-OutputType -TypeName $OutputTypeName
        }
    }
    foreach ($m in $run.Missing) { Write-Error -Message "$($m): the server did not answer, so it was not checked." -ErrorAction $callerErrorAction }
}
