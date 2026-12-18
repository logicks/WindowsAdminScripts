# This file is generated from Module/WindowsAdminScripts/Public/IIS/Find-PlaintextConfigSecret.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Finds passwords, keys and other secrets stored in plain text in ASP.NET configuration on one or more IIS servers.

.DESCRIPTION
    Searches the configuration that IIS apps read for secrets that are not encrypted, and reports where each one is.
    It never shows the secret itself, only where it is and how long it is. Nothing is changed.

    What it looks at on each server:
      * the .NET Framework machine.config and root web.config files
      * every web.config under the IIS sites (or under -Path)
      * files that a section points to with configSource, and appSettings file="..."
      * appsettings*.json files of ASP.NET Core apps under the same folders

    What it reports:
      * connection strings with a password, account key, shared access key or client secret
      * appSettings, applicationSettings and JSON settings whose name looks like a secret (password, secret, token,
        API key, client secret, credential and so on) and that have a value
      * <machineKey> elements with explicit keys
      * <identity impersonate="true"> with a user name and password
      * sessionState connection strings with a password
      * any other attribute named password, pwd or clientSecret, for example SMTP or membership settings

    Sections encrypted with protected configuration are skipped, because they are not plain text. Values that look
    like a placeholder for a deployment tool, such as #{Password}, $(Password), __Password__ or {{Password}}, are
    skipped too.

    Use Protect-ConfigSection to encrypt the sections it finds. Secrets in JSON files can't be encrypted that way:
    move them to a secret store, environment variables or user secrets.

.PARAMETER ComputerName
    Servers to search through PowerShell remoting. Without it the local server is searched.

.PARAMETER Path
    Optional. Files or folders to search instead of automatic discovery. Folders are searched recursively.

.PARAMETER ExcludeJson
    Don't search appsettings*.json files.

.PARAMETER FailOnFinding
    End with an error when anything is found, so a scheduled task or pipeline can flag it.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER LogFolder
    Where the CSV log is written on the machine running the script. It holds no secret values.

.PARAMETER PassThru
    Also return one object per finding.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Find-PlaintextConfigSecret.ps1
    Searches this server and shows what it finds.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Find-PlaintextConfigSecret.ps1 -ComputerName $farm -PassThru | Export-Csv .\plaintext-secrets.csv -NoTypeInformation
    Searches both servers and saves the findings to a CSV file.

.EXAMPLE
    .\Find-PlaintextConfigSecret.ps1 -Path 'D:\Sites\Billing' -ExcludeJson
    Searches only the web.config files under one app folder.

.EXAMPLE
    .\Find-PlaintextConfigSecret.ps1 -ComputerName $farm -AcceptDisclaimer -FailOnFinding
    Unattended check that ends with an error when any server has a plain text secret.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,

    [string[]]$Path,

    [switch]$ExcludeJson,

    [switch]$FailOnFinding,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [string]$LogFolder = (Join-Path -Path (Get-Location).Path -ChildPath 'ConfigSecretLogs'),

    [switch]$PassThru,

    [switch]$AcceptDisclaimer
)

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
#endregion

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)) {
    return
}

$remote = [bool]$ComputerName

#region Worker: runs on each target server (locally or through Invoke-Command) -------------------------------
$Worker = {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    $Path        = [string[]]@($Options['Path'] | Where-Object -FilterScript { $_ })
    $ExcludeJson = [bool]$Options['ExcludeJson']

    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $missingPaths = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; Findings = @(); FilesSearched = 0; Warnings = @(); Error = '' }
    if (-not $isAdmin) {
        $out.Error = "Session for '$($identity.Name)' is not running with administrator rights on this server."
        return $out
    }

    function Get-FrameworkConfigFiles([string[]]$Names) {
        foreach ($fw in @('Framework64', 'Framework')) {
            foreach ($ver in @('v4.0.30319', 'v2.0.50727')) {
                foreach ($name in $Names) {
                    $f = Join-Path -Path $env:windir -ChildPath "Microsoft.NET\$fw\$ver\Config\$name"
                    if (Test-Path -LiteralPath $f -PathType Leaf) { $f }
                }
            }
        }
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

    function Get-TopLevelFolders([string[]]$Folders) {
        $kept = New-Object -TypeName 'System.Collections.Generic.List[string]'
        foreach ($f in ($Folders | ForEach-Object -Process { $_.TrimEnd('\') } | Sort-Object -Property Length, { $_ } -Unique)) {
            $covered = $false
            foreach ($k in $kept) {
                if ($f.Equals($k, [StringComparison]::OrdinalIgnoreCase) -or $f.StartsWith($k + '\', [StringComparison]::OrdinalIgnoreCase)) { $covered = $true; break }
            }
            if (-not $covered) { $kept.Add($f) }
        }
        return $kept.ToArray()
    }

    function Get-ConfigFiles {
        $files = New-Object -TypeName 'System.Collections.Generic.List[string]'
        $folders = New-Object -TypeName 'System.Collections.Generic.List[string]'
        if ($Path) {
            foreach ($p in $Path) {
                if (Test-Path -LiteralPath $p -PathType Leaf) { $files.Add((Resolve-Path -LiteralPath $p).ProviderPath) }
                elseif (Test-Path -LiteralPath $p -PathType Container) { $folders.Add((Resolve-Path -LiteralPath $p).ProviderPath) }
                else { $missingPaths.Add($p) }
            }
        }
        else {
            foreach ($f in @(Get-FrameworkConfigFiles -Names @('machine.config', 'web.config'))) { $files.Add($f) }
            $roots = @($apps | ForEach-Object -Process { $_.Path } | Sort-Object -Unique)
            if (-not $iis) {
                $roots = @("$env:SystemDrive\inetpub")
                $warnings.Add("The IIS site list could not be read. Only $($roots -join ', ') was searched. Use -Path if sites live elsewhere.")
            }
            foreach ($p in $roots) {
                if (Test-Path -LiteralPath $p -PathType Container) { $folders.Add($p) }
                else { $warnings.Add("The IIS folder $p can't be reached from this session, so it was not searched. Content on a file share is not reachable through PowerShell remoting.") }
            }
        }
        foreach ($folder in (Get-TopLevelFolders -Folders $folders.ToArray())) {
            $searchErrors = @()
            Get-ChildItem -LiteralPath $folder -Filter 'web.config' -Recurse -File -Force -ErrorAction SilentlyContinue -ErrorVariable searchErrors |
                ForEach-Object -Process { $files.Add($_.FullName) }
            $shown = 0
            foreach ($e in $searchErrors) {
                $shown++
                if ($shown -gt 10) { $warnings.Add("$($searchErrors.Count - 10) more folders under $folder could not be searched."); break }
                $warnings.Add("Part of $folder could not be searched: $($e.Exception.Message)")
            }
        }
        $seen = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, [StringComparer]::OrdinalIgnoreCase)
        foreach ($f in $files) { if ($seen.Add($f)) { $f } }
    }

    function Get-SectionName([System.Xml.XmlElement]$Node) {
        $parts = New-Object -TypeName 'System.Collections.Generic.List[string]'
        $location = ''
        $n = $Node
        while ($n -and $n -is [System.Xml.XmlElement] -and $n.LocalName -ne 'configuration') {
            if ($n.LocalName -eq 'location') { if (-not $location -and $n.GetAttribute('path')) { $location = " (location '$($n.GetAttribute('path'))')" } }
            else { $parts.Insert(0, $n.LocalName) }
            $n = $n.ParentNode
        }
        return ($parts -join '/') + $location
    }

    function Get-FileEncoding([string]$File, [System.Xml.XmlDocument]$Doc) {
        $b = New-Object -TypeName 'byte[]' -ArgumentList 3
        $fs = [IO.File]::OpenRead($File)
        try { $n = $fs.Read($b, 0, 3) } finally { $fs.Dispose() }
        if ($n -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { return New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $true }
        if ($n -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE) { return New-Object -TypeName System.Text.UnicodeEncoding -ArgumentList @($false, $true) }
        if ($n -ge 2 -and $b[0] -eq 0xFE -and $b[1] -eq 0xFF) { return New-Object -TypeName System.Text.UnicodeEncoding -ArgumentList @($true, $true) }
        $declared = ''
        if ($Doc -and ($Doc.FirstChild -is [System.Xml.XmlDeclaration])) { $declared = [string]$Doc.FirstChild.Encoding }
        if ($declared -and $declared -notmatch '^(?i)utf-?8$') { return [Text.Encoding]::GetEncoding($declared) }
        return New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
    }

    function Save-XmlPreservingFormat([System.Xml.XmlDocument]$Doc, [string]$File) {
        # Writes to a temporary file in the same folder, reads it back to check it, then swaps it in. If anything
        # fails the original file is still complete. The swap keeps the permissions of the original file.
        $settings = New-Object -TypeName System.Xml.XmlWriterSettings
        $settings.Encoding = Get-FileEncoding -File $File -Doc $Doc
        $settings.Indent = $false
        $settings.NewLineChars = if ($Doc.OuterXml.Contains("`r`n")) { "`r`n" } else { "`n" }
        $settings.OmitXmlDeclaration = $true
        $temp = "$File.rsakey.tmp"
        try {
            $writer = [System.Xml.XmlWriter]::Create($temp, $settings)
            try {
                foreach ($child in $Doc.ChildNodes) {
                    if ($child -is [System.Xml.XmlDeclaration]) { $writer.WriteRaw($child.OuterXml) } else { $child.WriteTo($writer) }
                }
            }
            finally { $writer.Dispose() }
            $check = New-Object -TypeName System.Xml.XmlDocument
            $check.PreserveWhitespace = $true
            $check.Load($temp)
            if ($check.OuterXml.Replace("`r`n", "`n") -cne $Doc.OuterXml.Replace("`r`n", "`n")) { throw 'the new file did not read back the same as it was written, so the original was kept' }
            [IO.File]::Replace($temp, $File, [NullString]::Value)
        }
        finally {
            if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force -WhatIf:$false -Confirm:$false -ErrorAction SilentlyContinue }
        }
    }

    # Names that usually hold a secret. Plain "key" is left out because it matches too many harmless settings.
    $secretName = '(?i)(passw(or)?d|pwd|secret|api[_.-]?key|access[_.-]?key|private[_.-]?key|account[_.-]?key|auth[_.-]?key|signing[_.-]?key|encryption[_.-]?key|token|credential|connection[_.-]?string|sas[_.-]?key)'
    $secretInConnection = '(?i)(^|;)\s*(password|pwd|accountkey|sharedaccesskey|sharedaccesssignature|clientsecret)\s*=\s*([^;]*)'
    $findings = New-Object -TypeName 'System.Collections.Generic.List[object]'

    function Test-Placeholder([string]$Value) {
        $v = $Value.Trim()
        if (-not $v) { return $true }
        if ($v -match '^(#\{.*\}|\$\(.*\)|__.*__|\{\{.*\}\}|%.*%|<.*>|\*+|\[enc:.*\])$') { return $true }
        if ($v -match '^(?i)(true|false|null|none|\d+)$') { return $true }
        return $false
    }

    function Add-Finding([string]$File, [string]$Where, [string]$Kind, [string]$Severity, [string]$Value) {
        $findings.Add([pscustomobject]@{
            Server   = $env:COMPUTERNAME
            File     = $File
            Where    = $Where
            Kind     = $Kind
            Severity = $Severity
            Length   = $Value.Length
        })
    }

    function Test-ConnectionString([string]$File, [string]$Where, [string]$Value) {
        foreach ($m in [regex]::Matches($Value, $secretInConnection)) {
            $secret = $m.Groups[3].Value
            if (-not (Test-Placeholder -Value $secret)) {
                Add-Finding -File $File -Where $Where -Kind "Connection string with $($m.Groups[2].Value)" -Severity 'High' -Value $secret
                return $true
            }
        }
        return $false
    }

    function Test-Encrypted([System.Xml.XmlNode]$Node) {
        # True when the node or one of its parents is encrypted with protected configuration.
        $n = $Node
        while ($n -and $n -is [System.Xml.XmlElement]) {
            if ($n.HasAttribute('configProtectionProvider')) { return $true }
            $n = $n.ParentNode
        }
        return $false
    }

    function Search-XmlFile([string]$File, [string]$SectionHint) {
        $doc = New-Object -TypeName System.Xml.XmlDocument
        try { $doc.Load($File) }
        catch { $warnings.Add("$File is not valid XML and was skipped ($($_.Exception.GetBaseException().Message))."); return }
        $out.FilesSearched++
        $folder = Split-Path -Path $File -Parent
        $handled = New-Object -TypeName 'System.Collections.Generic.HashSet[object]'

        # Sections kept in another file (configSource, or appSettings file="...").
        foreach ($n in @($doc.SelectNodes('//*[@configSource or (local-name()=''appSettings'' and @file)]'))) {
            $ref = if ($n.HasAttribute('configSource')) { $n.GetAttribute('configSource') } else { $n.GetAttribute('file') }
            $target = Join-Path -Path $folder -ChildPath $ref
            if (Test-Path -LiteralPath $target -PathType Leaf) { $extraFiles.Add([pscustomobject]@{ File = (Resolve-Path -LiteralPath $target).ProviderPath; Section = (Get-SectionName -Node $n) }) }
            elseif ($n.HasAttribute('configSource')) { $warnings.Add("$File points to $ref with configSource, but that file was not found.") }
        }

        foreach ($n in @($doc.SelectNodes("//*[local-name()='connectionStrings']/*[local-name()='add']"))) {
            if (Test-Encrypted -Node $n) { continue }
            [void]$handled.Add($n)
            $where = "$(Get-SectionName -Node $n.ParentNode) name='$($n.GetAttribute('name'))'"
            [void](Test-ConnectionString -File $File -Where $where -Value $n.GetAttribute('connectionString'))
        }
        foreach ($n in @($doc.SelectNodes("//*[local-name()='appSettings']/*[local-name()='add']"))) {
            if (Test-Encrypted -Node $n) { continue }
            [void]$handled.Add($n)
            $key = $n.GetAttribute('key')
            $value = $n.GetAttribute('value')
            $where = "$(Get-SectionName -Node $n.ParentNode) key='$key'"
            if (Test-ConnectionString -File $File -Where $where -Value $value) { continue }
            if ($key -match $secretName -and -not (Test-Placeholder -Value $value)) { Add-Finding -File $File -Where $where -Kind 'Setting that looks like a secret' -Severity 'Medium' -Value $value }
        }
        foreach ($n in @($doc.SelectNodes("//*[local-name()='applicationSettings']//*[local-name()='setting']"))) {
            if (Test-Encrypted -Node $n) { continue }
            $value = [string]$n.InnerText
            $where = "$(Get-SectionName -Node $n.ParentNode) name='$($n.GetAttribute('name'))'"
            if (Test-ConnectionString -File $File -Where $where -Value $value) { continue }
            if ($n.GetAttribute('name') -match $secretName -and -not (Test-Placeholder -Value $value)) { Add-Finding -File $File -Where $where -Kind 'Setting that looks like a secret' -Severity 'Medium' -Value $value }
        }
        foreach ($n in @($doc.SelectNodes("//*[local-name()='machineKey']"))) {
            if (Test-Encrypted -Node $n) { continue }
            [void]$handled.Add($n)
            foreach ($attr in @('validationKey', 'decryptionKey')) {
                $v = ($n.GetAttribute($attr) -split ',')[0].Trim()
                if ($v -match '^[0-9A-Fa-f]{16,}$') { Add-Finding -File $File -Where "$(Get-SectionName -Node $n) $attr" -Kind 'Explicit machine key' -Severity 'High' -Value $v }
            }
        }
        foreach ($n in @($doc.SelectNodes("//*[local-name()='sessionState']"))) {
            if (Test-Encrypted -Node $n) { continue }
            [void]$handled.Add($n)
            foreach ($attr in @('sqlConnectionString', 'stateConnectionString')) {
                if ($n.HasAttribute($attr)) { [void](Test-ConnectionString -File $File -Where "$(Get-SectionName -Node $n) $attr" -Value $n.GetAttribute($attr)) }
            }
        }
        # Any other attribute that holds a password or client secret (identity, SMTP, membership providers and so on).
        foreach ($attr in @($doc.SelectNodes('//@*'))) {
            $owner = $attr.OwnerElement
            if ($handled.Contains($owner) -or (Test-Encrypted -Node $owner)) { continue }
            if ($attr.LocalName -match '^(?i)(password|pwd|clientSecret|secret|apiKey)$' -and -not (Test-Placeholder -Value $attr.Value)) {
                $kind = if ($owner.LocalName -eq 'identity') { 'Impersonation password' } else { 'Password attribute' }
                Add-Finding -File $File -Where "$(Get-SectionName -Node $owner) $($attr.LocalName)" -Kind $kind -Severity 'High' -Value $attr.Value
            }
            elseif ($attr.LocalName -match '(?i)connectionString$') {
                [void](Test-ConnectionString -File $File -Where "$(Get-SectionName -Node $owner) $($attr.LocalName)" -Value $attr.Value)
            }
        }
    }

    function Search-Json($Node, [string]$Prefix, [string]$File) {
        if ($null -eq $Node) { return }
        if ($Node -is [System.Management.Automation.PSCustomObject]) {
            foreach ($p in $Node.PSObject.Properties) {
                $name = if ($Prefix) { "$Prefix`:$($p.Name)" } else { $p.Name }
                if ($p.Value -is [string]) {
                    if (Test-ConnectionString -File $File -Where $name -Value $p.Value) { continue }
                    if ($p.Name -match $secretName -and -not (Test-Placeholder -Value $p.Value)) { Add-Finding -File $File -Where $name -Kind 'JSON setting that looks like a secret' -Severity 'Medium' -Value $p.Value }
                }
                else { Search-Json -Node $p.Value -Prefix $name -File $File }
            }
        }
        elseif ($Node -is [array]) {
            $i = 0
            foreach ($item in $Node) { Search-Json -Node $item -Prefix "$Prefix`:$i" -File $File; $i++ }
        }
    }

    try {
        $extraFiles = New-Object -TypeName 'System.Collections.Generic.List[object]'
        $files = @(Get-ConfigFiles)
        if ($missingPaths.Count -gt 0) { throw "These -Path entries were not found on this server: $($missingPaths -join ', ')." }
        $seen = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, [StringComparer]::OrdinalIgnoreCase)
        foreach ($f in $files) { if ($seen.Add($f)) { Search-XmlFile -File $f -SectionHint '' } }
        for ($i = 0; $i -lt $extraFiles.Count; $i++) {
            $x = $extraFiles[$i]
            if ($seen.Add($x.File)) { Search-XmlFile -File $x.File -SectionHint $x.Section }
        }

        if (-not $ExcludeJson) {
            $roots = if ($Path) { @($Path | Where-Object -FilterScript { Test-Path -LiteralPath $_ -PathType Container }) } else { @($apps | ForEach-Object -Process { $_.Path } | Where-Object -FilterScript { Test-Path -LiteralPath $_ -PathType Container }) }
            foreach ($folder in (Get-TopLevelFolders -Folders $roots)) {
                foreach ($j in @(Get-ChildItem -LiteralPath $folder -Filter 'appsettings*.json' -Recurse -File -Force -ErrorAction SilentlyContinue)) {
                    if (-not $seen.Add($j.FullName)) { continue }
                    try {
                        # appsettings files may have // comments, which ConvertFrom-Json in Windows PowerShell does not accept.
                        $text = [IO.File]::ReadAllText($j.FullName)
                        $text = [regex]::Replace($text, '(?m)^\s*//.*$', '')
                        $text = [regex]::Replace($text, '/\*.*?\*/', '', [Text.RegularExpressions.RegexOptions]::Singleline)
                        $json = ConvertFrom-Json -InputObject $text
                        $out.FilesSearched++
                        Search-Json -Node $json -Prefix '' -File $j.FullName
                    }
                    catch { $warnings.Add("$($j.FullName) could not be read as JSON ($($_.Exception.GetBaseException().Message)).") }
                }
            }
        }
    }
    catch { $out.Error = $_.Exception.Message }
    $out.Findings = $findings.ToArray()
    $out.Warnings = @($warnings | Select-Object -Unique)
    return $out
}
#endregion

#region Main --------------------------------------------------------------------------------------------------
function Invoke-OnTargets([hashtable]$Options) {
    if (-not $remote) { return , @(& $Worker -Options $Options) }
    $icm = @{
        ComputerName  = $ComputerName
        ScriptBlock   = $Worker
        ArgumentList  = @(, $Options)
        ErrorAction   = 'SilentlyContinue'
        ErrorVariable = 'icmErrors'
    }
    if ($Credential) { $icm.Credential = $Credential }
    if ($UseSSL) { $icm.UseSSL = $true }
    if ($ConfigurationName) { $icm.ConfigurationName = $ConfigurationName }
    $results = @(Invoke-Command @icm)
    foreach ($e in $icmErrors) { Write-Warning -Message "Remoting error: $($e.Exception.Message)" }
    return , $results
}

function Get-MissingTargets([object[]]$Results) {
    if (-not $remote) { return @() }
    $answered = @($Results | ForEach-Object -Process { $_.PSComputerName })
    @($ComputerName | Where-Object -FilterScript { $answered -notcontains $_ })
}

$targetsText = if ($remote) { $ComputerName -join ', ' } else { "$env:COMPUTERNAME (local)" }
Write-Host -Object "Searching $targetsText ..." -ForegroundColor Cyan
$results = Invoke-OnTargets -Options @{ Path = $Path; ExcludeJson = [bool]$ExcludeJson }

$rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
foreach ($r in $results) {
    Write-Host -Object ''
    Write-Host -Object "=== $($r.Server) ($($r.FilesSearched) files searched) ===" -ForegroundColor Cyan
    if ($r.Error) { Write-Host -Object "Error: $($r.Error)" -ForegroundColor Red }
    $f = @($r.Findings)
    if ($f.Count -gt 0) {
        $f | Sort-Object -Property @{ Expression = { if ($_.Severity -eq 'High') { 0 } else { 1 } } }, File, Where |
            Format-Table -AutoSize -Wrap -Property Severity, Kind, File, Where, Length | Out-String -Width 220 | Write-Host
    }
    elseif (-not $r.Error) { Write-Host -Object 'No plain text secrets found.' -ForegroundColor Green }
    foreach ($w in $r.Warnings) { Write-Host -Object "  $w" -ForegroundColor DarkYellow }
    foreach ($x in $f) { $rows.Add($x) }
}
$missing = @(Get-MissingTargets -Results $results)
foreach ($m in $missing) { Write-Warning -Message "$m did not answer." }

if (-not (Test-Path -LiteralPath $LogFolder)) { New-Item -ItemType Directory -Path $LogFolder -Force | Out-Null }
$logFile = Join-Path -Path $LogFolder -ChildPath "ConfigSecrets-$(Get-Date -Format 'yyyyMMdd-HHmmss').csv"
$rows | Select-Object -Property Server, File, Where, Kind, Severity, Length | Export-Csv -LiteralPath $logFile -NoTypeInformation
Write-Host -Object ''
Write-Host -Object "Found $($rows.Count) plain text secrets. Log: $logFile" -ForegroundColor Cyan
if ($rows.Count -gt 0) { Write-Host -Object 'Encrypt the XML sections with Protect-ConfigSection.ps1. Move secrets in JSON files to a secret store.' -ForegroundColor DarkGray }

if ($PassThru) { $rows | Select-Object -Property Server, File, Where, Kind, Severity, Length }
$failedServers = @($missing) + @($results | Where-Object -FilterScript { $_.Error } | ForEach-Object -Process { $_.Server })
if ($failedServers.Count -gt 0) { throw "The search did not finish on: $($failedServers -join ', ')." }
if ($FailOnFinding -and $rows.Count -gt 0) { throw "$($rows.Count) plain text secrets were found." }
#endregion
