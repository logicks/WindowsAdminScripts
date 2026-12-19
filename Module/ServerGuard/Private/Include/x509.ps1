    # ---- Certificate helpers shared by the PKI and IIS workers ----
    function Read-DerLength([byte[]]$Data, [ref]$Pos) {
        $l = [int]$Data[$Pos.Value]; $Pos.Value++
        if ($l -band 0x80) {
            $n = $l -band 0x7F; $l = 0
            for ($k = 0; $k -lt $n; $k++) { $l = ($l -shl 8) -bor $Data[$Pos.Value]; $Pos.Value++ }
        }
        return $l
    }

    function Get-DerChildren([byte[]]$Data, [int]$Start, [int]$End) {
        # Splits the content of a DER structure into its child elements.
        $list = New-Object -TypeName 'System.Collections.Generic.List[object]'
        $pos = $Start
        while ($pos -lt $End -and $pos -lt $Data.Length) {
            $tag = [int]$Data[$pos]; $pos++
            $len = Read-DerLength -Data $Data -Pos ([ref]$pos)
            $list.Add([pscustomobject]@{ Tag = $tag; Start = $pos; End = $pos + $len })
            $pos += $len
        }
        $list.ToArray()
    }

    function Get-SanName([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert, [switch]$IncludeIp) {
        # DNS names from the Subject Alternative Name extension (dNSName is [2]), and IP addresses ([7]) with -IncludeIp.
        $names = New-Object -TypeName 'System.Collections.Generic.List[string]'
        $ext = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | Select-Object -First 1
        if ($ext) {
            try {
                $d = $ext.RawData
                $outer = @(Get-DerChildren -Data $d -Start 0 -End $d.Length)
                if ($outer.Count -gt 0) {
                    foreach ($c in (Get-DerChildren -Data $d -Start $outer[0].Start -End $outer[0].End)) {
                        $len = $c.End - $c.Start
                        if ($c.Tag -eq 0x82) { $names.Add([Text.Encoding]::ASCII.GetString($d, $c.Start, $len)) }
                        elseif ($IncludeIp -and $c.Tag -eq 0x87 -and ($len -eq 4 -or $len -eq 16)) {
                            $ip = New-Object -TypeName byte[] -ArgumentList $len
                            [Array]::Copy($d, $c.Start, $ip, 0, $len)
                            $names.Add(([Net.IPAddress]$ip).ToString())
                        }
                    }
                }
            }
            catch { $null = $_ }
        }
        return , $names.ToArray()
    }

    function Get-DnsNames([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert, [switch]$IncludeIp) {
        # The Subject Alternative Names, or the DNS name in the subject when there are none.
        $names = Get-SanName -Cert $Cert -IncludeIp:$IncludeIp
        if ($names.Count -gt 0) { return , $names }
        $cn = $Cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::DnsName, $false)
        if ($cn) { return , @($cn) }
        return , @()
    }

    function Test-HostNameMatch([string]$HostName, [string[]]$Names) {
        # True when a name matches the host name, also through a wildcard for one label (*.contoso.com).
        foreach ($n in $Names) {
            if ($n -ieq $HostName) { return $true }
            if ($n -like '`*.*') {
                $suffix = $n.Substring(1)
                if ($HostName.Length -gt $suffix.Length -and $HostName.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase) -and $HostName.Substring(0, $HostName.Length - $suffix.Length) -notmatch '\.') { return $true }
            }
        }
        return $false
    }

    function Get-TemplateName([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
        # Version 2 and later templates (1.3.6.1.4.1.311.21.7). Windows shows "<label>=Name(OID), ..." when it can
        # resolve the OID. The label is translated, so it is not matched.
        $v2 = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.311.21.7' } | Select-Object -First 1
        if ($v2) {
            $text = $v2.Format($false)
            if ($text -match '^[^=]+=(.*?)\(([\d.]+)\)') {
                $name = $Matches[1].Trim()
                if ($name) { return $name } else { return $Matches[2] }
            }
            # No readable text, so decode the template OID itself (DER: SEQUENCE { OID, INTEGER, INTEGER }).
            try {
                $d = $v2.RawData
                $outer = @(Get-DerChildren -Data $d -Start 0 -End $d.Length)
                $oid = @(Get-DerChildren -Data $d -Start $outer[0].Start -End $outer[0].End)[0]
                if ($oid.Tag -eq 0x06) {
                    $parts = New-Object -TypeName 'System.Collections.Generic.List[string]'
                    $parts.Add([string][Math]::Floor($d[$oid.Start] / 40)); $parts.Add([string]($d[$oid.Start] % 40))
                    [long]$v = 0
                    for ($i = $oid.Start + 1; $i -lt $oid.End; $i++) {
                        $v = ($v -shl 7) -bor ($d[$i] -band 0x7F)
                        if (-not ($d[$i] -band 0x80)) { $parts.Add([string]$v); $v = 0 }
                    }
                    return ($parts -join '.')
                }
            }
            catch { $null = $_ }
            return ''
        }
        # Version 1 templates (1.3.6.1.4.1.311.20.2) hold the name as a BMPString or UTF8String.
        $v1 = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.311.20.2' } | Select-Object -First 1
        if ($v1) {
            try {
                $d = $v1.RawData
                $pos = 1
                $len = Read-DerLength -Data $d -Pos ([ref]$pos)
                if ($d[0] -eq 0x1E) { return [Text.Encoding]::BigEndianUnicode.GetString($d, $pos, $len) }
                return [Text.Encoding]::UTF8.GetString($d, $pos, $len)
            }
            catch { return $v1.Format($false) }
        }
        return ''
    }

    function Get-PublicKeyInfo([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
        # The key algorithm (RSA, ECDSA, DSA or the OID's name) and its size in bits, or 0 when it can't be read.
        $oid = $Cert.PublicKey.Oid
        $algorithm = switch ($oid.Value) {
            '1.2.840.113549.1.1.1' { 'RSA' }
            '1.2.840.10045.2.1' { 'ECDSA' }
            '1.2.840.10040.4.1' { 'DSA' }
            default { if ($oid.FriendlyName) { [string]$oid.FriendlyName } else { [string]$oid.Value } }
        }
        $size = 0
        $key = $null
        try {
            $key = switch ($algorithm) {
                'RSA' { [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert) }
                'ECDSA' { [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Cert) }
                'DSA' { [System.Security.Cryptography.X509Certificates.DSACertificateExtensions]::GetDSAPublicKey($Cert) }
            }
            # Some key classes hide the KeySize getter from PowerShell, so read it through the base class.
            if ($key) { $size = [int]([System.Security.Cryptography.AsymmetricAlgorithm].GetProperty('KeySize').GetValue($key)) }
        }
        catch { $size = 0 }
        finally { if ($key) { $key.Dispose() } }
        return [pscustomobject]@{ Algorithm = $algorithm; Size = $size }
    }
