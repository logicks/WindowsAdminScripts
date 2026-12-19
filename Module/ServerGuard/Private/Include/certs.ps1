    # ---- HTTPS bindings and their certificates ----
    function Get-HttpsBindings {
        foreach ($site in @($iis.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
            foreach ($b in @($site.SelectNodes("bindings/binding[@protocol='https']"))) {
                $info = $b.GetAttribute('bindingInformation')
                $i = $info.LastIndexOf(':')
                $hostName = $info.Substring($i + 1)
                $ipPort = $info.Substring(0, $i)
                $j = $ipPort.LastIndexOf(':')
                $flags = 0
                [void][int]::TryParse($b.GetAttribute('sslFlags'), [ref]$flags)
                [pscustomobject]@{
                    Site = $site.GetAttribute('name'); Node = $b; BindingInformation = $info; HostName = $hostName
                    Ip = $ipPort.Substring(0, $j); Port = $ipPort.Substring($j + 1)
                    Sni = [bool]($flags -band 1); Ccs = [bool]($flags -band 2)
                    ConfigHash = $b.GetAttribute('certificateHash').ToUpperInvariant(); ConfigStore = $b.GetAttribute('certificateStoreName')
                }
            }
        }
    }

    #@include httpsys

    #@include x509

    # The HTTP.sys SSL settings, read once with "netsh http show sslcert" and kept by binding. Newer Windows
    # versions don't always keep these in the registry, so netsh is the reliable source.
    $httpSysTable = @{ Loaded = $false; Entries = @{} }

    function Reset-HttpSysTable {
        # Makes the next Get-HttpSysCertificate read HTTP.sys again, after a change.
        $httpSysTable.Loaded = $false
    }

    function Get-HttpSysCertificate([object]$Binding) {
        # The HTTP.sys SSL setting for an IIS binding: its key (ipport=, hostnameport= or ccs=), certificate hash,
        # store and application ID.
        if (-not $httpSysTable.Loaded) {
            $httpSysTable.Entries = @{}
            foreach ($e in @(ConvertFrom-NetshSslCert -Lines @(& netsh.exe http show sslcert 2>$null))) { $httpSysTable.Entries[$e.Binding] = $e }
            $httpSysTable.Loaded = $true
        }
        $candidates = @()
        if ($Binding.Ccs) { $candidates = @("ccs=$($Binding.Port)") }
        elseif ($Binding.Sni) { $candidates = @("hostnameport=$($Binding.HostName):$($Binding.Port)") }
        else {
            $ip = if (-not $Binding.Ip -or $Binding.Ip -eq '*') { '0.0.0.0' } else { $Binding.Ip }
            $candidates += "ipport=$($ip):$($Binding.Port)"
            if ($ip -ne '0.0.0.0' -and $ip -notlike '`[*') { $candidates += "ipport=0.0.0.0:$($Binding.Port)" }
        }
        foreach ($c in $candidates) {
            # The table is keyed by the part after "ipport=", "hostnameport=" or "ccs=".
            $e = $httpSysTable.Entries[$c.Substring($c.IndexOf('=') + 1)]
            if ($e) { return [pscustomobject]@{ Key = $c; Hash = $e.Hash; Store = $e.Store; AppId = $e.AppId } }
        }
        return [pscustomobject]@{ Key = $candidates[0]; Hash = ''; Store = ''; AppId = '' }
    }
    function Get-CertificateFromStore([string]$Thumbprint, [string]$Store) {
        $s = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Store -ArgumentList @($Store, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
        try {
            $s.Open([System.Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly, OpenExistingOnly')
            $found = $s.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, $Thumbprint, $false)
            if ($found.Count -gt 0) { return $found[0] }
            return $null
        }
        catch { return $null }
        finally { $s.Close() }
    }

    # Checks of a certificate that don't depend on the binding, kept by store and thumbprint, so a certificate
    # shared by many bindings is opened and its chain built once.
    $certCheckCache = @{}

    function Test-Certificate([string]$Thumbprint, [string]$Store, [string]$HostName, [int]$WarningDays, [object]$Certificate) {
        $key = if ($Certificate) { '' } else { "$Store\$Thumbprint\$WarningDays" }
        $check = if ($key) { $certCheckCache[$key] } else { $null }
        if (-not $check) {
            $check = Get-CertificateCheck -Thumbprint $Thumbprint -Store $Store -WarningDays $WarningDays -Certificate $Certificate
            if ($key) { $certCheckCache[$key] = $check }
        }
        $r = $check.Result.PSObject.Copy()
        if ($r.Found -and $HostName -and -not (Test-HostNameMatch -HostName $HostName -Names $r.DnsNames)) {
            $f = New-Object -TypeName 'System.Collections.Generic.List[object]' -ArgumentList @(, [object[]]$r.Findings)
            $f.Insert($check.HostIndex, @('Medium', "The host name $HostName is not in the certificate ($($r.DnsNames -join ', '))."))
            $r.Findings = $f.ToArray()
        }
        return $r
    }

    function Get-CertificateCheck([string]$Thumbprint, [string]$Store, [int]$WarningDays, [object]$Certificate) {
        # Returns the result and where a host name finding goes in its list of findings.
        $r = [pscustomobject]@{ Found = $false; Subject = ''; Issuer = ''; NotAfter = $null; DaysLeft = $null; KeyAlgorithm = ''; KeySize = 0; Signature = ''; DnsNames = @(); Findings = @() }
        $f = New-Object -TypeName 'System.Collections.Generic.List[object]'
        $cert = if ($Certificate) { $Certificate } else { Get-CertificateFromStore -Thumbprint $Thumbprint -Store $Store }
        if (-not $cert) {
            $f.Add(@('High', "The certificate $Thumbprint is not in the LocalMachine\$Store store."))
            $r.Findings = $f.ToArray()
            return @{ Result = $r; HostIndex = 0 }
        }
        $r.Found = $true
        $r.Subject = $cert.Subject
        $r.Issuer = $cert.Issuer
        $r.NotAfter = $cert.NotAfter
        $r.DaysLeft = [int][Math]::Floor(($cert.NotAfter - (Get-Date)).TotalDays)
        $r.Signature = $cert.SignatureAlgorithm.FriendlyName
        $r.DnsNames = [string[]](Get-DnsNames -Cert $cert)
        $key = Get-PublicKeyInfo -Cert $cert
        $r.KeyAlgorithm = $key.Algorithm
        $r.KeySize = $key.Size

        if ($cert.NotAfter -lt (Get-Date)) { $f.Add(@('High', "The certificate expired on $($cert.NotAfter.ToString('yyyy-MM-dd')).")) }
        elseif ($r.DaysLeft -le $WarningDays) { $f.Add(@('Medium', "The certificate expires in $($r.DaysLeft) days, on $($cert.NotAfter.ToString('yyyy-MM-dd')).")) }
        if ($cert.NotBefore -gt (Get-Date)) { $f.Add(@('High', "The certificate is not valid until $($cert.NotBefore.ToString('yyyy-MM-dd')).")) }
        if (-not $cert.HasPrivateKey) { $f.Add(@('High', 'The certificate has no private key on this server, so HTTPS fails.')) }
        $hostIndex = $f.Count
        if ($r.Signature -match '(?i)sha1|md5') { $f.Add(@('Medium', "The certificate is signed with $($r.Signature). Browsers reject SHA-1 certificates.")) }
        if ($r.KeyAlgorithm -eq 'RSA' -and $r.KeySize -lt 2048) { $f.Add(@('Medium', "The RSA key is only $($r.KeySize) bits.")) }
        if ($cert.Subject -eq $cert.Issuer) { $f.Add(@('Low', 'The certificate is self-signed, so browsers will not trust it unless it is installed on each client.')) }
        else {
            $chain = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Chain
            try {
                $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
                if (-not $chain.Build($cert)) {
                    $status = @($chain.ChainStatus | ForEach-Object { $_.Status.ToString() } | Where-Object { $_ -notin @('NotTimeValid', 'RevocationStatusUnknown', 'OfflineRevocation') } | Select-Object -Unique)
                    if ($status.Count -gt 0) { $f.Add(@('Medium', "The certificate chain is not trusted on this server ($($status -join ', ')). Install the intermediate certificates.")) }
                }
            }
            finally { $chain.Reset() }
        }
        $r.Findings = $f.ToArray()
        return @{ Result = $r; HostIndex = $hostIndex }
    }
