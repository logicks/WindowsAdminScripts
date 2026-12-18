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

    function Get-HttpSysCertificate([object]$Binding) {
        # Asks HTTP.sys for the SSL setting of the binding, the same as "netsh http show sslcert". Newer Windows
        # versions don't always keep these in the registry, so netsh is the reliable source. The labels in its
        # output are translated, so values are read by position and pattern: host or IP and port, certificate
        # hash, application ID, then certificate store name.
        $candidates = @()
        if ($Binding.Ccs) { $candidates = @("ccs=$($Binding.Port)") }
        elseif ($Binding.Sni) { $candidates = @("hostnameport=$($Binding.HostName):$($Binding.Port)") }
        else {
            $ip = if (-not $Binding.Ip -or $Binding.Ip -eq '*') { '0.0.0.0' } else { $Binding.Ip }
            $candidates += "ipport=$($ip):$($Binding.Port)"
            if ($ip -ne '0.0.0.0' -and $ip -notlike '`[*') { $candidates += "ipport=0.0.0.0:$($Binding.Port)" }
        }
        foreach ($c in $candidates) {
            $text = @(& netsh.exe http show sslcert $c 2>$null)
            if ($LASTEXITCODE -ne 0) { continue }
            $values = @($text | Where-Object -FilterScript { $_ -match '^\s{2,}\S.*?:\s' } | ForEach-Object -Process { ($_ -split ':\s', 2)[1].Trim() })
            $hashIndex = -1
            for ($k = 0; $k -lt $values.Count; $k++) { if ($values[$k] -match '^[0-9A-Fa-f]{40,}$') { $hashIndex = $k; break } }
            if ($hashIndex -lt 0) { continue }
            $appId = if ($values.Count -gt $hashIndex + 1 -and $values[$hashIndex + 1] -match '^\{[0-9A-Fa-f-]{36}\}$') { $values[$hashIndex + 1] } else { '' }
            $store = if ($values.Count -gt $hashIndex + 2 -and $values[$hashIndex + 2] -match '^[A-Za-z]+$') { $values[$hashIndex + 2] } else { '' }
            return [pscustomobject]@{ Key = $c; Hash = $values[$hashIndex].ToUpperInvariant(); Store = $store; AppId = $appId }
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

    function Get-DnsNames([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
        # Reads the DNS names from the Subject Alternative Name extension (DER: SEQUENCE of GeneralName, dNSName is [2]).
        $names = New-Object -TypeName 'System.Collections.Generic.List[string]'
        $ext = $Cert.Extensions | Where-Object -FilterScript { $_.Oid.Value -eq '2.5.29.17' } | Select-Object -First 1
        if ($ext) {
            $d = $ext.RawData
            function Read-Length([byte[]]$Data, [ref]$Pos) {
                $l = [int]$Data[$Pos.Value]; $Pos.Value++
                if ($l -band 0x80) { $n = $l -band 0x7F; $l = 0; for ($k = 0; $k -lt $n; $k++) { $l = ($l -shl 8) -bor $Data[$Pos.Value]; $Pos.Value++ } }
                return $l
            }
            $pos = 1
            $end = (Read-Length -Data $d -Pos ([ref]$pos)) + $pos
            while ($pos -lt $end -and $pos -lt $d.Length) {
                $tag = $d[$pos]; $pos++
                $len = Read-Length -Data $d -Pos ([ref]$pos)
                if ($tag -eq 0x82) { $names.Add([Text.Encoding]::ASCII.GetString($d, $pos, $len)) }
                $pos += $len
            }
        }
        if ($names.Count -eq 0) { $cn = $Cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::DnsName, $false); if ($cn) { $names.Add($cn) } }
        return , $names.ToArray()
    }

    function Test-HostNameMatch([string]$HostName, [string[]]$Names) {
        foreach ($n in $Names) {
            if ($n -ieq $HostName) { return $true }
            if ($n -like '`*.*') {
                $suffix = $n.Substring(1)
                if ($HostName.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase) -and $HostName.Substring(0, $HostName.Length - $suffix.Length) -notmatch '\.' -and $HostName.Length -gt $suffix.Length) { return $true }
            }
        }
        return $false
    }

    function Test-Certificate([string]$Thumbprint, [string]$Store, [string]$HostName, [int]$WarningDays, [object]$Certificate) {
        $r = [pscustomobject]@{ Found = $false; Subject = ''; Issuer = ''; NotAfter = $null; DaysLeft = $null; KeyAlgorithm = ''; KeySize = 0; Signature = ''; DnsNames = @(); Findings = @() }
        $f = New-Object -TypeName 'System.Collections.Generic.List[object]'
        $cert = if ($Certificate) { $Certificate } else { Get-CertificateFromStore -Thumbprint $Thumbprint -Store $Store }
        if (-not $cert) {
            $f.Add(@('High', "The certificate $Thumbprint is not in the LocalMachine\$Store store."))
            $r.Findings = $f.ToArray()
            return $r
        }
        $r.Found = $true
        $r.Subject = $cert.Subject
        $r.Issuer = $cert.Issuer
        $r.NotAfter = $cert.NotAfter
        $r.DaysLeft = [int][Math]::Floor(($cert.NotAfter - (Get-Date)).TotalDays)
        $r.Signature = $cert.SignatureAlgorithm.FriendlyName
        $r.DnsNames = [string[]](Get-DnsNames -Cert $cert)
        $alg = $cert.PublicKey.Oid.Value
        try {
            if ($alg -eq '1.2.840.113549.1.1.1') { $r.KeyAlgorithm = 'RSA'; $r.KeySize = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($cert).KeySize }
            elseif ($alg -eq '1.2.840.10045.2.1') { $r.KeyAlgorithm = 'ECDSA'; $r.KeySize = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($cert).KeySize }
            else { $r.KeyAlgorithm = $cert.PublicKey.Oid.FriendlyName }
        }
        catch { $r.KeyAlgorithm = $cert.PublicKey.Oid.FriendlyName }

        if ($cert.NotAfter -lt (Get-Date)) { $f.Add(@('High', "The certificate expired on $($cert.NotAfter.ToString('yyyy-MM-dd')).")) }
        elseif ($r.DaysLeft -le $WarningDays) { $f.Add(@('Medium', "The certificate expires in $($r.DaysLeft) days, on $($cert.NotAfter.ToString('yyyy-MM-dd')).")) }
        if ($cert.NotBefore -gt (Get-Date)) { $f.Add(@('High', "The certificate is not valid until $($cert.NotBefore.ToString('yyyy-MM-dd')).")) }
        if (-not $cert.HasPrivateKey) { $f.Add(@('High', 'The certificate has no private key on this server, so HTTPS fails.')) }
        if ($HostName -and -not (Test-HostNameMatch -HostName $HostName -Names $r.DnsNames)) { $f.Add(@('Medium', "The host name $HostName is not in the certificate ($($r.DnsNames -join ', ')).")) }
        if ($r.Signature -match '(?i)sha1|md5') { $f.Add(@('Medium', "The certificate is signed with $($r.Signature). Browsers reject SHA-1 certificates.")) }
        if ($r.KeyAlgorithm -eq 'RSA' -and $r.KeySize -lt 2048) { $f.Add(@('Medium', "The RSA key is only $($r.KeySize) bits.")) }
        if ($cert.Subject -eq $cert.Issuer) { $f.Add(@('Low', 'The certificate is self-signed, so browsers will not trust it unless it is installed on each client.')) }
        else {
            $chain = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Chain
            try {
                $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
                if (-not $chain.Build($cert)) {
                    $status = @($chain.ChainStatus | ForEach-Object -Process { $_.Status.ToString() } | Where-Object -FilterScript { $_ -notin @('NotTimeValid', 'RevocationStatusUnknown', 'OfflineRevocation') } | Select-Object -Unique)
                    if ($status.Count -gt 0) { $f.Add(@('Medium', "The certificate chain is not trusted on this server ($($status -join ', ')). Install the intermediate certificates.")) }
                }
            }
            finally { $chain.Reset() }
        }
        $r.Findings = $f.ToArray()
        return $r
    }
