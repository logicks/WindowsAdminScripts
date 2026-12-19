    # Providers defined in the framework config files, by name. A web.config can define its own as well.
    function Read-ProviderNodes([System.Xml.XmlDocument]$Doc) {
        @($Doc.SelectNodes('/configuration/configProtectedData/providers/add'))
    }
    $frameworkProviders = @{}
    $defaultProviders = New-Object -TypeName 'System.Collections.Generic.List[object]'
    foreach ($f in @(Get-FrameworkConfigFiles -Names @('machine.config', 'web.config'))) {
        try {
            $x = New-Object -TypeName System.Xml.XmlDocument
            $x.Load($f)
            $cpd = $x.SelectSingleNode('/configuration/configProtectedData')
            if ($cpd -and $cpd.GetAttribute('defaultProvider')) { $defaultProviders.Add([pscustomobject]@{ File = $f; Name = $cpd.GetAttribute('defaultProvider') }) }
            foreach ($n in (Read-ProviderNodes -Doc $x)) {
                $name = $n.GetAttribute('name')
                if (-not $name) { continue }
                $key = "$name|$f"
                $frameworkProviders[$key] = [pscustomobject]@{ Name = $name; File = $f; Node = $n }
            }
        }
        catch { $warnings.Add("$f could not be read ($($_.Exception.GetBaseException().Message)).") }
    }

    function Find-ProviderSettings([string]$Name, [System.Xml.XmlDocument]$Doc) {
        foreach ($n in (Read-ProviderNodes -Doc $Doc)) { if ($n.GetAttribute('name') -eq $Name) { return $n } }
        # Prefer the 64 bit v4 definitions, then the rest, as ASP.NET 4 on a 64 bit server would.
        foreach ($p in ($frameworkProviders.Values | Sort-Object -Property @{ Expression = { $_.File -notlike '*Framework64\v4*' } }, @{ Expression = { $_.File -notlike '*v4.0*' } }, File)) {
            if ($p.Name -eq $Name) { return $p.Node }
        }
        return $null
    }

    function Get-ProviderKind([System.Xml.XmlElement]$Settings) {
        $type = $Settings.GetAttribute('type')
        if ($type -like '*RsaProtectedConfigurationProvider*') { return 'RSA' }
        if ($type -like '*DpapiProtectedConfigurationProvider*') { return 'DPAPI' }
        return 'Other'
    }

    function New-Provider([string]$Name, [System.Xml.XmlElement]$Settings) {
        $kind = Get-ProviderKind -Settings $Settings
        $typeName = switch ($kind) { 'RSA' { $rsaTypeName } 'DPAPI' { $dpapiTypeName } default { throw "the provider type '$($Settings.GetAttribute('type'))' is not supported" } }
        $provider = New-Object -TypeName $typeName
        $nvc = New-Object -TypeName System.Collections.Specialized.NameValueCollection
        foreach ($attr in @($Settings.Attributes)) { if (@('name', 'type') -notcontains $attr.Name) { $nvc.Add($attr.Name, $attr.Value) } }
        $provider.Initialize($Name, $nvc)
        return $provider
    }

