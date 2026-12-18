# This file is generated from Module/WindowsAdminScripts/Public/IIS/Test-MachineKeyExposure.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Checks the ASP.NET machine keys on one or more IIS servers against Microsoft's list of publicly disclosed keys.

.DESCRIPTION
    Microsoft found more than 3,000 ASP.NET machine keys published in code samples, documentation and public
    repositories, and saw attackers use them for ViewState code injection. Microsoft published SHA-256 hashes of
    those keys. This script compares the keys on your servers with that list. Nothing is changed.

    1. The hash list is downloaded once, on the machine running the script, from Microsoft's GitHub repository
       (microsoft/mstic, RapidReleaseTI/MachineKeys.csv). Use -HashListPath for a copy you downloaded yourself,
       for example on a server with no internet access. The target servers don't need internet access.
    2. On each server it finds every <machineKey> element in the .NET Framework machine.config and root web.config
       files and in every web.config under the IIS sites (or under -Path), including <location> tags and files
       that a configSource attribute points to. Encrypted sections are decrypted in memory to check them.
    3. Each explicit validationKey and decryptionKey is hashed the same way Microsoft's list is (SHA-256 of the
       key in upper case) and looked up. The keys themselves are never shown or logged.

    Keys set to AutoGenerate are made by Windows for each server and can't be on the list.

    If a key is on the list, treat the server as possibly compromised. Check it for signs of compromise first, then
    replace the key with Rotate-MachineKey.ps1. Rotating the key alone does not remove a backdoor an attacker may
    already have left. See "Code injection attacks using publicly disclosed ASP.NET machine keys" on the Microsoft
    Security Blog.

.PARAMETER ComputerName
    Servers to check through PowerShell remoting. Without it the local server is checked.

.PARAMETER Path
    Optional. Files or folders to check instead of automatic discovery. Folders are searched recursively for
    web.config files.

.PARAMETER HashListPath
    A local copy of MachineKeys.csv to use instead of downloading it.

.PARAMETER HashListUri
    Where to download the hash list from. Default: Microsoft's file on GitHub.

.PARAMETER FailOnExposure
    End with an error when any disclosed key is found, so a scheduled task or pipeline can flag it.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER LogFolder
    Where the CSV log is written on the machine running the script. It holds no key values.

.PARAMETER PassThru
    Also return one object per key.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Test-MachineKeyExposure.ps1
    Checks every machine key on this server.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Test-MachineKeyExposure.ps1 -ComputerName $farm -FailOnExposure -AcceptDisclaimer
    Checks both servers and ends with an error if either uses a disclosed key.

.EXAMPLE
    .\Test-MachineKeyExposure.ps1 -HashListPath 'D:\Tools\MachineKeys.csv' -Path 'D:\Sites'
    Checks the web.config files under D:\Sites with a hash list that was copied to the server by hand.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.

.LINK
    https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/

.LINK
    https://github.com/microsoft/mstic/tree/master/RapidReleaseTI
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,

    [string[]]$Path,

    [string]$HashListPath,

    [string]$HashListUri = 'https://raw.githubusercontent.com/microsoft/mstic/master/RapidReleaseTI/MachineKeys.csv',

    [switch]$FailOnExposure,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [string]$LogFolder = (Join-Path -Path (Get-Location).Path -ChildPath 'MachineKeyExposureLogs'),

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

# ---- The hash list ----
if ($HashListPath) {
    $csvText = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $HashListPath).ProviderPath)
}
else {
    Write-Host -Object "Downloading the hash list from $HashListUri ..." -ForegroundColor Cyan
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    try { $csvText = (Invoke-WebRequest -Uri $HashListUri -UseBasicParsing).Content }
    catch { throw "The hash list could not be downloaded ($($_.Exception.Message)). Download MachineKeys.csv yourself and use -HashListPath." }
    if ($csvText -is [byte[]]) { $csvText = [Text.Encoding]::UTF8.GetString($csvText) }
}
$hashes = @([regex]::Matches($csvText, '\b[0-9A-Fa-f]{64}\b') | ForEach-Object -Process { $_.Value.ToLowerInvariant() } | Sort-Object -Unique)
if ($hashes.Count -lt 100) { throw "The hash list has only $($hashes.Count) hashes. Check that it is Microsoft's MachineKeys.csv." }
Write-Host -Object "The hash list has $($hashes.Count) key hashes."

#region Worker: runs on each target server (locally or through Invoke-Command) -------------------------------
$Worker = {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    $Path = [string[]]@($Options['Path'] | Where-Object -FilterScript { $_ })
    $disclosed = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, [string[]]$Options['Hashes'])

    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $missingPaths = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; Rows = @(); Warnings = @(); Error = '' }
    if (-not $isAdmin) {
        $out.Error = "Session for '$($identity.Name)' is not running with administrator rights on this server."
        return $out
    }
    $canDecrypt = $PSVersionTable.PSEdition -eq 'Desktop'
    if ($canDecrypt) { Add-Type -AssemblyName System.Configuration }
    $rsaTypeName = 'System.Configuration.RsaProtectedConfigurationProvider'
    $dpapiTypeName = 'System.Configuration.DpapiProtectedConfigurationProvider'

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

    function Get-KeyHash([string]$Key) {
        # Same as Microsoft's list: SHA-256 of the key in upper case, as UTF-8.
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Key.ToUpperInvariant())) } finally { $sha.Dispose() }
        -join ($h | ForEach-Object -Process { $_.ToString('x2') })
    }

    $rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
    function Test-MachineKeyNode([System.Xml.XmlElement]$Node, [string]$File, [string]$Location, [bool]$Encrypted) {
        foreach ($kind in @('validationKey', 'decryptionKey')) {
            $raw = $Node.GetAttribute($kind)
            $key = ($raw -split ',')[0].Trim()
            $row = [pscustomobject]@{ Server = $env:COMPUTERNAME; File = $File; Location = $Location; KeyType = $kind; Encrypted = $Encrypted; KeyId = ''; Result = '' }
            if (-not $key -or $key -like 'AutoGenerate*') { $row.Result = 'AutoGenerate (not on the list)' }
            elseif ($key -notmatch '^[0-9A-Fa-f]+$') { $row.Result = 'Not a hex key, not checked' }
            else {
                $h = Get-KeyHash -Key $key
                $row.KeyId = $h.Substring(0, 12)
                $row.Result = if ($disclosed.Contains($h)) { 'DISCLOSED' } else { 'Not on the list' }
            }
            $rows.Add($row)
        }
    }

    try {
        $queue = New-Object -TypeName 'System.Collections.Generic.Queue[string]'
        $queued = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, [StringComparer]::OrdinalIgnoreCase)
        foreach ($f in @(Get-ConfigFiles)) { if ($queued.Add($f)) { $queue.Enqueue($f) } }
        if ($missingPaths.Count -gt 0) { throw "These -Path entries were not found on this server: $($missingPaths -join ', ')." }
        while ($queue.Count -gt 0) {
            $file = $queue.Dequeue()
            $doc = New-Object -TypeName System.Xml.XmlDocument
            try { $doc.Load($file) }
            catch { $warnings.Add("$file is not valid XML and was skipped ($($_.Exception.GetBaseException().Message))."); continue }
            foreach ($node in @($doc.SelectNodes("//*[local-name()='machineKey']"))) {
                $location = Get-SectionName -Node $node
                if ($node.HasAttribute('configSource')) {
                    $target = Join-Path -Path (Split-Path -Path $file -Parent) -ChildPath $node.GetAttribute('configSource')
                    if ((Test-Path -LiteralPath $target -PathType Leaf) -and $queued.Add($target)) { $queue.Enqueue($target) }
                    elseif (-not (Test-Path -LiteralPath $target -PathType Leaf)) { $warnings.Add("$file points to $target with configSource, but that file was not found.") }
                    continue
                }
                $providerName = $node.GetAttribute('configProtectionProvider')
                if (-not $providerName) { Test-MachineKeyNode -Node $node -File $file -Location $location -Encrypted $false; continue }
                if (-not $canDecrypt) {
                    $rows.Add([pscustomobject]@{ Server = $env:COMPUTERNAME; File = $file; Location = $location; KeyType = ''; Encrypted = $true; KeyId = ''; Result = 'Encrypted, not checked: needs Windows PowerShell 5.1' })
                    continue
                }
                try {
                    $settings = Find-ProviderSettings -Name $providerName -Doc $doc
                    if (-not $settings) { throw "the provider '$providerName' is not defined" }
                    $encryptedData = $node.SelectSingleNode("*[local-name()='EncryptedData']")
                    $plain = (New-Provider -Name $providerName -Settings $settings).Decrypt($encryptedData)
                    $plainDoc = New-Object -TypeName System.Xml.XmlDocument
                    $plainDoc.LoadXml($plain.OuterXml)
                    Test-MachineKeyNode -Node $plainDoc.DocumentElement -File $file -Location $location -Encrypted $true
                }
                catch {
                    $rows.Add([pscustomobject]@{ Server = $env:COMPUTERNAME; File = $file; Location = $location; KeyType = ''; Encrypted = $true; KeyId = ''; Result = "Encrypted, not checked: $($_.Exception.GetBaseException().Message)" })
                }
            }
        }
    }
    catch { $out.Error = $_.Exception.Message }
    $out.Rows = $rows.ToArray()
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
Write-Host -Object "Checking $targetsText ..." -ForegroundColor Cyan
$results = Invoke-OnTargets -Options @{ Path = $Path; Hashes = $hashes }

$rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
foreach ($r in $results) {
    Write-Host -Object ''
    Write-Host -Object "=== $($r.Server) ===" -ForegroundColor Cyan
    if ($r.Error) { Write-Host -Object "Error: $($r.Error)" -ForegroundColor Red }
    $found = @($r.Rows)
    if ($found.Count -gt 0) { $found | Sort-Object -Property File, Location, KeyType | Format-Table -AutoSize -Wrap -Property Result, KeyType, Location, Encrypted, KeyId, File | Out-String -Width 220 | Write-Host }
    elseif (-not $r.Error) { Write-Host -Object 'No <machineKey> elements found.' }
    foreach ($d in @($found | Where-Object -FilterScript { $_.Result -eq 'DISCLOSED' })) {
        Write-Host -Object "  DISCLOSED: the $($d.KeyType) in $($d.File) ($($d.Location)) is on Microsoft's list of public keys." -ForegroundColor Red
    }
    foreach ($w in $r.Warnings) { Write-Host -Object "  $w" -ForegroundColor DarkYellow }
    foreach ($x in $found) { $rows.Add($x) }
}
$missing = @(Get-MissingTargets -Results $results)
foreach ($m in $missing) { Write-Warning -Message "$m did not answer." }

if (-not (Test-Path -LiteralPath $LogFolder)) { New-Item -ItemType Directory -Path $LogFolder -Force | Out-Null }
$logFile = Join-Path -Path $LogFolder -ChildPath "MachineKeyExposure-$(Get-Date -Format 'yyyyMMdd-HHmmss').csv"
$rows | Select-Object -Property Server, File, Location, KeyType, Encrypted, KeyId, Result | Export-Csv -LiteralPath $logFile -NoTypeInformation
$exposed = @($rows | Where-Object -FilterScript { $_.Result -eq 'DISCLOSED' })
Write-Host -Object ''
if ($exposed.Count -gt 0) {
    Write-Host -Object "$($exposed.Count) disclosed keys found. Check those servers for signs of compromise, then replace the keys with Rotate-MachineKey.ps1." -ForegroundColor Red
}
else { Write-Host -Object 'No disclosed keys found.' -ForegroundColor Green }
Write-Host -Object "Log: $logFile" -ForegroundColor Cyan
if ($PassThru) { $rows | Select-Object -Property Server, File, Location, KeyType, Encrypted, KeyId, Result }

$failedServers = @($missing) + @($results | Where-Object -FilterScript { $_.Error } | ForEach-Object -Process { $_.Server })
if ($failedServers.Count -gt 0) { throw "The check did not finish on: $($failedServers -join ', ')." }
if ($FailOnExposure -and $exposed.Count -gt 0) { throw "$($exposed.Count) publicly disclosed machine keys were found." }
#endregion
