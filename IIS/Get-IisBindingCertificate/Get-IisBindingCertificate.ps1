# This file is generated from Module/WindowsAdminScripts/Public/IIS/Get-IisBindingCertificate.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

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
    Optional. Also writes the results on the machine running the script. A path ending in .json is written as
    that JSON file. Any other path is a folder, and a CSV file is written in it.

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

#region Shared helpers (from Module/WindowsAdminScripts/Private)
function Confirm-Disclaimer {
    # Shows the disclaimer and asks the user to accept it. Returns $true when the script may go on.
    # -Accepted skips the prompt, for unattended runs with -AcceptDisclaimer. Once accepted, it isn't asked again in
    # the same module session, so a pipeline of several commands asks only once.
    param(
        [switch]$Accepted
    )
    if ($Accepted) { $script:DisclaimerAccepted = $true }
    if (Get-Variable -Name DisclaimerAccepted -Scope Script -ValueOnly -ErrorAction SilentlyContinue) { return $true }
    $disclaimer = @"

DISCLAIMER:
This Sample Code is provided for the purpose of illustration only and is not
intended to be used in a production environment. THIS SAMPLE CODE AND ANY
RELATED INFORMATION ARE PROVIDED "AS IS" WITHOUT WARRANTY OF ANY KIND, EITHER
EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE IMPLIED WARRANTIES OF
MERCHANTABILITY AND/OR FITNESS FOR A PARTICULAR PURPOSE.

"@
    Write-Host $disclaimer -ForegroundColor Yellow
    $response = Read-Host "Do you accept the disclaimer and wish to continue? (Y/N)"
    if ($response -notin @('Y', 'Yes')) {
        Write-Host "Script execution cancelled." -ForegroundColor Red
        return $false
    }
    $script:DisclaimerAccepted = $true
    return $true
}

function Invoke-RemoteWorker {
    # Runs a worker script block on each computer: locally for this computer, through Invoke-Command for the rest.
    # Every result gets a ComputerName property with the name the caller used, so it can be piped to the next
    # command. Returns the results and the computers that did not answer.
    param(
        [string[]]$ComputerName,

        [Parameter(Mandatory = $true)]
        [scriptblock]$Worker,

        [hashtable]$Options = @{},

        [System.Management.Automation.PSCredential]$Credential,

        [switch]$UseSSL,

        [string]$ConfigurationName
    )
    $localNames = @('.', 'localhost', $env:COMPUTERNAME, "$env:COMPUTERNAME.$env:USERDNSDOMAIN")
    $targets = @($ComputerName | Where-Object -FilterScript { $_ } | Select-Object -Unique)
    $results = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $missing = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $remoteTargets = @($targets | Where-Object -FilterScript { $localNames -notcontains $_ })
    if ($targets.Count -eq 0 -or $remoteTargets.Count -lt $targets.Count) {
        $name = @($targets | Where-Object -FilterScript { $localNames -contains $_ } | Select-Object -First 1)
        $name = if ($name.Count -gt 0 -and $name[0] -ne '.') { $name[0] } else { $env:COMPUTERNAME }
        foreach ($r in @(& $Worker -Options $Options)) {
            $r | Add-Member -NotePropertyName ComputerName -NotePropertyValue $name -Force
            $results.Add($r)
        }
    }
    if ($remoteTargets.Count -gt 0) {
        $icm = @{ ComputerName = $remoteTargets; ScriptBlock = $Worker; ArgumentList = @(, $Options); ErrorAction = 'SilentlyContinue'; ErrorVariable = 'icmErrors' }
        if ($Credential) { $icm.Credential = $Credential }
        if ($UseSSL) { $icm.UseSSL = $true }
        if ($ConfigurationName) { $icm.ConfigurationName = $ConfigurationName }
        $remoteResults = @(Invoke-Command @icm)
        foreach ($e in $icmErrors) { Write-Warning -Message "Remoting error: $($e.Exception.Message)" }
        foreach ($r in $remoteResults) {
            $r | Add-Member -NotePropertyName ComputerName -NotePropertyValue $r.PSComputerName -Force
            $results.Add($r)
        }
        $answered = @($remoteResults | ForEach-Object -Process { $_.PSComputerName })
        foreach ($t in $remoteTargets) { if ($answered -notcontains $t) { $missing.Add($t) } }
    }
    return [pscustomobject]@{ Results = $results.ToArray(); Missing = $missing.ToArray() }
}

function Register-OutputFormat {
    # Makes sure PowerShell knows the table view for an output type. The module loads its views from the Formats
    # folder when it is imported, so this does nothing there. A standalone script carries the views it needs in
    # $OutputFormats (added by Module/build.ps1) and loads them for the current session.
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$TypeName
    )
    $formats = Get-Variable -Name OutputFormats -ValueOnly -ErrorAction SilentlyContinue
    foreach ($t in $TypeName) {
        if (Get-FormatData -TypeName $t -ErrorAction SilentlyContinue) { continue }
        if (-not $formats -or -not $formats.Contains($t)) { continue }
        # PowerShell reads every loaded view file again whenever another one is added, so the file has to stay.
        # Its name has a hash of the content, so the same view is written once and a changed view gets a new file.
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $hash = -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($formats[$t]))[0..7] | ForEach-Object -Process { $_.ToString('x2') }) }
        finally { $sha.Dispose() }
        $folder = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath 'WindowsAdminScripts'
        if (-not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder -Force -WhatIf:$false -Confirm:$false | Out-Null }
        $file = Join-Path -Path $folder -ChildPath "$t.$hash.Format.ps1xml"
        if (-not (Test-Path -LiteralPath $file)) { [IO.File]::WriteAllText($file, $formats[$t]) }
        Update-FormatData -PrependPath $file
    }
}

function Write-ResultLog {
    # Writes the results of a run for -LogFolder. A path ending in .json is a JSON file, written with every
    # property and dates in ISO 8601. Any other path is a folder, and a CSV log named <BaseName>-<Stamp>.csv is
    # written in it, with list properties joined by " | ". Returns the path of the file written.
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$BaseName,

        [Parameter(Mandatory = $true)]
        [string]$Stamp,

        [object[]]$Rows = @(),

        [Parameter(Mandatory = $true)]
        [string[]]$Property
    )
    if ([IO.Path]::GetExtension($Path) -ieq '.json') {
        $folder = Split-Path -Path $Path -Parent
        if ($folder -and -not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder -Force -WhatIf:$false -Confirm:$false | Out-Null }
        $items = foreach ($r in $Rows) {
            $o = [ordered]@{}
            foreach ($p in $Property) {
                $v = $r.$p
                $o[$p] = if ($v -is [datetime]) { $v.ToString('o') } elseif ($v -is [array] -or $v -is [System.Collections.IList]) { @($v | ForEach-Object -Process { "$_" }) } else { $v }
            }
            [pscustomobject]$o
        }
        $json = ConvertTo-Json -InputObject @($items) -Depth 4
        [IO.File]::WriteAllText($Path, $json, (New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false))
        return $Path
    }
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force -WhatIf:$false -Confirm:$false | Out-Null }
    $file = Join-Path -Path $Path -ChildPath "$BaseName-$Stamp.csv"
    $columns = foreach ($p in $Property) { @{ Name = $p; Expression = [scriptblock]::Create("`$v = `$_.'$p'; if (`$v -is [array] -or `$v -is [System.Collections.IList]) { `$v -join ' | ' } else { `$v }") } }
    $csv = @{ LiteralPath = $file; WhatIf = $false; Confirm = $false }
    if ($PSVersionTable.PSVersion.Major -lt 6) { $csv.NoTypeInformation = $true }    # the default from PowerShell 6
    $Rows | Select-Object -Property $columns | Export-Csv @csv
    return $file
}

$OutputFormats = @{
    'WindowsAdminScripts.IisBindingCertificate' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>WindowsAdminScripts.IisBindingCertificate</Name>
            <ViewSelectedBy><TypeName>WindowsAdminScripts.IisBindingCertificate</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>Severity</Label></TableColumnHeader>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Site</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Binding</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Subject</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Expires</Label></TableColumnHeader>
                    <TableColumnHeader><Label>DaysLeft</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Thumbprint</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>Severity</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Site</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Binding</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Subject</PropertyName></TableColumnItem>
                            <TableColumnItem><ScriptBlock>if ($_.NotAfter) { $_.NotAfter.ToString('yyyy-MM-dd') }</ScriptBlock></TableColumnItem>
                            <TableColumnItem><PropertyName>DaysLeft</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Thumbprint</PropertyName></TableColumnItem>
                        </TableColumnItems>
                    </TableRowEntry>
                </TableRowEntries>
            </TableControl>
        </View>
    </ViewDefinitions>
</Configuration>
'@
}
#endregion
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

    # ---- IIS: site folders, apps and app pool identities ----
    function Get-IisConfig {
        $config = $null
        foreach ($dir in @('System32', 'Sysnative')) {
            $candidate = Join-Path -Path $env:windir -ChildPath "$dir\inetsrv\config\applicationHost.config"
            if (Test-Path -LiteralPath $candidate -PathType Leaf) { $config = $candidate; break }
        }
        if (-not $config) { return $null }
        $redirection = Join-Path -Path (Split-Path -Path $config -Parent) -ChildPath 'redirection.config'
        if (Test-Path -LiteralPath $redirection -PathType Leaf) {
            try {
                $r = New-Object -TypeName System.Xml.XmlDocument
                $r.Load($redirection)
                $node = $r.SelectSingleNode('/configuration/configurationRedirection')
                if ($node -and $node.GetAttribute('enabled') -eq 'true') {
                    $shared = Join-Path -Path ([Environment]::ExpandEnvironmentVariables($node.GetAttribute('path'))) -ChildPath 'applicationHost.config'
                    if (Test-Path -LiteralPath $shared -PathType Leaf) { $config = $shared }
                    else { $warnings.Add("IIS shared configuration is turned on, but $shared can't be read from this session. The site and app pool list came from the local applicationHost.config and may be incomplete.") }
                }
            }
            catch { $warnings.Add("redirection.config could not be read ($($_.Exception.GetBaseException().Message)).") }
        }
        try {
            $doc = New-Object -TypeName System.Xml.XmlDocument
            $doc.Load($config)
            return $doc
        }
        catch {
            $warnings.Add("$config could not be read ($($_.Exception.GetBaseException().Message)).")
            return $null
        }
    }

    $iis = Get-IisConfig
    $apps = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $poolAccounts = @{}
    if ($iis) {
        $sitesNode = $iis.SelectSingleNode('/configuration/system.applicationHost/sites')
        $globalPool = 'DefaultAppPool'
        $gd = $iis.SelectSingleNode('/configuration/system.applicationHost/sites/applicationDefaults')
        if ($gd -and $gd.GetAttribute('applicationPool')) { $globalPool = $gd.GetAttribute('applicationPool') }
        foreach ($site in @($iis.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
            $sitePool = $globalPool
            $sd = $site.SelectSingleNode('applicationDefaults')
            if ($sd -and $sd.GetAttribute('applicationPool')) { $sitePool = $sd.GetAttribute('applicationPool') }
            foreach ($app in @($site.SelectNodes('application'))) {
                $pool = if ($app.GetAttribute('applicationPool')) { $app.GetAttribute('applicationPool') } else { $sitePool }
                foreach ($vd in @($app.SelectNodes('virtualDirectory'))) {
                    $phys = [Environment]::ExpandEnvironmentVariables($vd.GetAttribute('physicalPath'))
                    if ($phys) { $apps.Add([pscustomobject]@{ Path = $phys.TrimEnd('\'); Pool = $pool; Root = ($vd.GetAttribute('path') -eq '/') }) }
                }
            }
        }
        $defaults = $iis.SelectSingleNode('/configuration/system.applicationHost/applicationPools/applicationPoolDefaults/processModel')
        foreach ($p in @($iis.SelectNodes('/configuration/system.applicationHost/applicationPools/add'))) {
            $name = $p.GetAttribute('name')
            $pm = $p.SelectSingleNode('processModel')
            $idType = ''
            $user = ''
            if ($pm) { $idType = $pm.GetAttribute('identityType'); $user = $pm.GetAttribute('userName') }
            if (-not $idType -and $defaults) { $idType = $defaults.GetAttribute('identityType') }
            if (-not $user -and $defaults) { $user = $defaults.GetAttribute('userName') }
            if (-not $idType) { $idType = 'ApplicationPoolIdentity' }
            $account = switch ($idType) {
                'ApplicationPoolIdentity' { "IIS APPPOOL\$name" }
                'NetworkService'          { 'NT AUTHORITY\NETWORK SERVICE' }
                'LocalService'            { 'NT AUTHORITY\LOCAL SERVICE' }
                'LocalSystem'             { '' }    # SYSTEM has full control already
                'SpecificUser'            { $user }
                default                   { "IIS APPPOOL\$name" }
            }
            $poolAccounts[$name] = $account
        }
    }

    function Get-AccountsForFile([string]$File) {
        # machine.config and the root web.config apply to every app, so every app pool needs the key.
        # A web.config belongs to the app whose folder contains it (the deepest match wins).
        $frameworkRoot = Join-Path -Path $env:windir -ChildPath 'Microsoft.NET\'
        if ($File.StartsWith($frameworkRoot, [StringComparison]::OrdinalIgnoreCase)) { return @($poolAccounts.Values | Where-Object -FilterScript { $_ }) }
        $dir = Split-Path -Path $File -Parent
        $best = $null
        foreach ($a in $apps) {
            if ($dir.Equals($a.Path, [StringComparison]::OrdinalIgnoreCase) -or $dir.StartsWith($a.Path + '\', [StringComparison]::OrdinalIgnoreCase)) {
                if (-not $best -or $a.Path.Length -gt $best.Path.Length) { $best = $a }
            }
        }
        if (-not $best) {
            $warnings.Add("No IIS app was found for $File, so no app pool account was added for the key. Use -GrantAccount for the account that reads it.")
            return @()
        }
        if (-not $poolAccounts.ContainsKey($best.Pool)) {
            $warnings.Add("The app pool '$($best.Pool)' for $File is not defined in IIS. Use -GrantAccount for the account that reads it.")
            return @()
        }
        return @($poolAccounts[$best.Pool] | Where-Object -FilterScript { $_ })
    }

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
        $logFile = Write-ResultLog -Path $LogFolder -BaseName 'IisCertificates' -Stamp (Get-Date -Format 'yyyyMMdd-HHmmss') -Rows $rows.ToArray() -Property ComputerName, Site, Binding, HostName, Sni, Ccs, Severity, Thumbprint, Subject, Issuer, NotAfter, DaysLeft, KeyAlgorithm, KeySize, Signature, Findings
        Write-Verbose -Message "Log: $logFile"
    }
}
