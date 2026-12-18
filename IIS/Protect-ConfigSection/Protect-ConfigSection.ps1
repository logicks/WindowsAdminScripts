# This file is generated from Module/WindowsAdminScripts/Public/IIS/Protect-ConfigSection.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Encrypts (or decrypts) ASP.NET configuration sections with protected configuration on one or more IIS servers.

.DESCRIPTION
    Encrypts sections such as connectionStrings, appSettings or system.web/machineKey in web.config files, the same
    way "aspnet_regiis -pef" does, but for many files and many servers at once. Apps read encrypted sections
    without any change to their code.

    On each server the script:
      1. Finds the web.config files in scope: every web.config under the IIS sites, or the files and folders in
         -Path. The .NET Framework machine.config and root web.config are only included when -Path names them.
      2. Finds each section named in -Section, including copies inside <location> tags.
      3. Checks the provider. For an RSA provider the key container must already exist, and the app pools that read
         each file must be able to read the key. Add -GrantAppPoolAccess to give them access.
      4. Encrypts each section in memory, decrypts it again to check the result, backs up the file to
         %ProgramData%\ProtectConfigSection\<timestamp> (Administrators and SYSTEM only), writes it to a temporary
         file, reads it back and swaps it in.

    Every server is checked first. Nothing is changed if a server can't be reached, isn't elevated, is missing a
    -Path entry, or doesn't have the provider's key.

    The RSA provider uses the key on each server. Servers in a web farm only need the same key if they share
    configuration files or copy them between each other. Use Set-ConfigRsaKey.ps1 to create a key of a chosen size
    on every member, and Copy-ConfigRsaKey.ps1 to copy an existing key to a new member. The DPAPI provider uses
    a key that is unique to each server, so a file encrypted with it only works on the server that encrypted it.

    With -Unprotect the sections are decrypted and written back in plain text. Use it only when you have to,
    for example before you move an app to another server.

    Sections that IIS reads itself (system.webServer and below) can't be encrypted. A section that uses configSource
    is skipped, because its content is in another file. Point -Path at that file to encrypt it there.

    Writing a web.config restarts the app that uses it.

.PARAMETER Section
    Sections to encrypt, by name or path. Default: connectionStrings. Examples: appSettings, system.web/machineKey,
    system.web/identity, system.web/sessionState.

.PARAMETER ProviderName
    The protected configuration provider to use. Default: the defaultProvider set in machine.config, which is
    usually RsaProtectedConfigurationProvider.

.PARAMETER Path
    Optional. Files or folders to work on instead of every web.config under the IIS sites.

.PARAMETER Unprotect
    Decrypt the sections and write them back in plain text.

.PARAMETER GrantAppPoolAccess
    Give the app pool of each file read access to the RSA key, when it doesn't have it yet.

.PARAMETER ComputerName
    Servers to run on through PowerShell remoting. Without it the local server is used.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER LogFolder
    Where the CSV log is written on the machine running the script. It holds no secret values.

.PARAMETER PassThru
    Also return one object per section.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Protect-ConfigSection.ps1 -WhatIf
    Shows which connectionStrings sections on this server would be encrypted with the default provider.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Protect-ConfigSection.ps1 -ComputerName $farm -Section connectionStrings, appSettings -GrantAppPoolAccess
    Encrypts connectionStrings and appSettings in every web.config on both servers, and lets each app pool read
    the RSA key.

.EXAMPLE
    .\Protect-ConfigSection.ps1 -Path 'D:\Sites\Billing\web.config' -Section connectionStrings, system.web/machineKey -ProviderName RsaConfigProvider4096
    Encrypts two sections of one app with a provider created by Set-ConfigRsaKey.ps1.

.EXAMPLE
    .\Protect-ConfigSection.ps1 -Path 'D:\Sites\Billing\web.config' -Unprotect
    Decrypts connectionStrings in one file and writes it back in plain text.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string[]]$Section = @('connectionStrings'),

    [string]$ProviderName,

    [string[]]$Path,

    [switch]$Unprotect,

    [switch]$GrantAppPoolAccess,

    [string[]]$ComputerName,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [string]$LogFolder = (Join-Path -Path (Get-Location).Path -ChildPath 'ProtectConfigSectionLogs'),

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
if (-not $remote -and $PSVersionTable.PSEdition -ne 'Desktop') {
    throw 'Run this script from Windows PowerShell 5.1 (powershell.exe). The protected configuration providers do not work in PowerShell 7.'
}
# Sections that the .NET configuration system or IIS reads before protected configuration is available.
$groups = @('configuration', 'system.web', 'system.net', 'system.serviceModel')
$blocked = @('configProtectedData', 'configSections', 'system.webServer', 'system.web/processModel', 'system.web/runtime',
             'mscorlib', 'startup', 'system.runtime.remoting', 'satelliteassemblies', 'cryptographySettings', 'cryptoNameMapping', 'cryptoClasses')
$Section = @($Section | ForEach-Object -Process { $_.Trim().Trim('/').Replace('\', '/') } | Where-Object -FilterScript { $_ })
foreach ($s in $Section) {
    if ($groups -contains $s) { throw "$s is a section group. Name the sections inside it, such as system.web/machineKey." }
    foreach ($b in $blocked) {
        if ($s -ieq $b -or $s.StartsWith("$b/", [StringComparison]::OrdinalIgnoreCase)) { throw "The section $s can't be encrypted with protected configuration." }
    }
}

#region Worker: runs on each target server (locally or through Invoke-Command) -------------------------------
$Worker = {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    $Mode         = [string]$Options['Mode']
    $Path         = [string[]]@($Options['Path'] | Where-Object -FilterScript { $_ })
    $Sections     = [string[]]@($Options['Section'])
    $ProviderName = [string]$Options['ProviderName']
    $Unprotect    = [bool]$Options['Unprotect']
    $GrantAccess  = [bool]$Options['GrantAppPoolAccess']
    $Stamp        = [string]$Options['Stamp']

    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $missingPaths = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; Provider = ''; ProviderType = ''; Container = ''; KeyHash = ''; Rows = @(); FilesChanged = 0; BackupFolder = ''; Warnings = @(); Error = '' }
    if (-not $isAdmin) {
        $out.Error = "Session for '$($identity.Name)' is not running with administrator rights on this server."
        return $out
    }
    if ($PSVersionTable.PSEdition -ne 'Desktop') {
        $out.Error = 'This session is not Windows PowerShell 5.1. The protected configuration providers need it.'
        return $out
    }
    Add-Type -AssemblyName System.Configuration
    Add-Type -AssemblyName System.Security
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

    function Get-KeyHash([byte[]]$Bytes) {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $h = $sha.ComputeHash($Bytes) } finally { $sha.Dispose() }
        (-join ($h | ForEach-Object -Process { $_.ToString('x2') })).Substring(0, 16)
    }

    function New-CspParameters([string]$Container, [bool]$Existing) {
        $cp = New-Object -TypeName System.Security.Cryptography.CspParameters -ArgumentList 1   # PROV_RSA_FULL, as the provider uses
        $cp.KeyContainerName = $Container
        $cp.Flags = [System.Security.Cryptography.CspProviderFlags]::UseMachineKeyStore
        if ($Existing) { $cp.Flags = $cp.Flags -bor [System.Security.Cryptography.CspProviderFlags]::UseExistingKey }
        return $cp
    }

    # Machine keys made by the legacy RSA CSP are files in this folder. Their ACL is the key's ACL.
    $keyStoreFolder = Join-Path -Path ([Environment]::GetFolderPath('CommonApplicationData')) -ChildPath 'Microsoft\Crypto\RSA\MachineKeys'
    function Get-KeyFile($Rsa) {
        $f = Join-Path -Path $keyStoreFolder -ChildPath $Rsa.CspKeyContainerInfo.UniqueKeyContainerName
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { throw "the key file $f was not found" }
        return $f
    }

    $containerCache = @{}
    function Get-ContainerInfo([string]$Container) {
        # Opens a machine key container without creating it, and reads its size, export flag, readers and a hash
        # of the public key (to tell whether two servers hold the same key).
        if ($containerCache.ContainsKey($Container)) { return $containerCache[$Container] }
        $info = [pscustomobject]@{ Container = $Container; Exists = $false; KeySize = 0; Exportable = $false; KeyHash = ''; Readers = ''; Error = '' }
        $rsa = $null
        try {
            $rsa = New-Object -TypeName System.Security.Cryptography.RSACryptoServiceProvider -ArgumentList @(, (New-CspParameters -Container $Container -Existing $true))
            $rsa.PersistKeyInCsp = $true
            $info.Exists = $true
            $info.KeySize = $rsa.KeySize
            $info.Exportable = $rsa.CspKeyContainerInfo.Exportable
            $info.KeyHash = Get-KeyHash -Bytes $rsa.ExportCspBlob($false)
            try {
                $acl = Get-Acl -LiteralPath (Get-KeyFile -Rsa $rsa)
                $info.Readers = (@($acl.Access | Where-Object -FilterScript { $_.AccessControlType -eq 'Allow' } | ForEach-Object -Process { [string]$_.IdentityReference } | Sort-Object -Unique) -join '; ')
            }
            catch { $info.Readers = '(could not read)' }
        }
        catch {
            $msg = $_.Exception.GetBaseException().Message
            if ($msg -match 'does not exist|not found|Keyset') { $info.Error = '' } else { $info.Error = $msg }
        }
        finally { if ($rsa) { $rsa.Dispose() } }
        $containerCache[$Container] = $info
        return $info
    }

    function Grant-KeyAccess([string]$Container, [string[]]$Accounts) {
        # Adds read access for each account and full control for SYSTEM and Administrators. Rules that are already
        # there are kept: they are read from the key file, because CspKeyContainerInfo.CryptoKeySecurity can come back
        # empty. Setting CryptoKeySecurity on CspParameters then applies the new ACL to the existing container.
        $cp = New-CspParameters -Container $Container -Existing $true
        $probe = New-Object -TypeName System.Security.Cryptography.RSACryptoServiceProvider -ArgumentList @(, $cp)
        try { $keyFile = Get-KeyFile -Rsa $probe } finally { $probe.PersistKeyInCsp = $true; $probe.Dispose() }
        $sec = New-Object -TypeName System.Security.AccessControl.CryptoKeySecurity
        $sec.SetSecurityDescriptorSddlForm((Get-Acl -LiteralPath $keyFile).GetSecurityDescriptorSddlForm('Access'), 'Access')
        $full = [System.Security.AccessControl.CryptoKeyRights]::FullControl
        $read = [System.Security.AccessControl.CryptoKeyRights]::GenericRead
        $allow = [System.Security.AccessControl.AccessControlType]::Allow
        foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
            $sec.AddAccessRule((New-Object -TypeName System.Security.AccessControl.CryptoKeyAccessRule -ArgumentList @((New-Object -TypeName Security.Principal.SecurityIdentifier -ArgumentList $sid), $full, $allow)))
        }
        $granted = New-Object -TypeName 'System.Collections.Generic.List[string]'
        foreach ($a in ($Accounts | Where-Object -FilterScript { $_ } | Sort-Object -Unique)) {
            try {
                $sid = (New-Object -TypeName Security.Principal.NTAccount -ArgumentList $a).Translate([Security.Principal.SecurityIdentifier])
                $sec.AddAccessRule((New-Object -TypeName System.Security.AccessControl.CryptoKeyAccessRule -ArgumentList @($sid, $read, $allow)))
                $granted.Add($a)
            }
            catch { $warnings.Add("The account '$a' was not found on this server, so it was not given access to the key.") }
        }
        $cp2 = New-CspParameters -Container $Container -Existing $true
        $cp2.CryptoKeySecurity = $sec
        $rsa = New-Object -TypeName System.Security.Cryptography.RSACryptoServiceProvider -ArgumentList @(, $cp2)
        $rsa.PersistKeyInCsp = $true
        $rsa.Dispose()
        $containerCache.Remove($Container)
        return $granted.ToArray()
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

    $rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $backupFolder = Join-Path -Path $env:ProgramData -ChildPath "ProtectConfigSection\$Stamp"
    $manifest = New-Object -TypeName 'System.Collections.Generic.List[object]'

    try {
        # ---- The provider: named, or the default from machine.config ----
        if (-not $ProviderName) {
            $ProviderName = @($defaultProviders | Sort-Object -Property @{ Expression = { $_.File -notlike '*Framework64\v4*' } } | ForEach-Object -Process { $_.Name }) | Select-Object -First 1
            if (-not $ProviderName) { $ProviderName = 'RsaProtectedConfigurationProvider' }
        }
        $out.Provider = $ProviderName
        $emptyDoc = New-Object -TypeName System.Xml.XmlDocument
        $settings = Find-ProviderSettings -Name $ProviderName -Doc $emptyDoc
        if (-not $settings) { throw "The provider $ProviderName is not defined in machine.config or the root web.config on this server." }
        $out.ProviderType = Get-ProviderKind -Settings $settings
        if ($out.ProviderType -eq 'Other') { throw "The provider $ProviderName is not an RSA or DPAPI provider." }
        $readers = @()
        if ($out.ProviderType -eq 'RSA') {
            $container = $settings.GetAttribute('keyContainerName')
            if (-not $container) { $container = 'NetFrameworkConfigurationKey' }
            $out.Container = $container
            if ($settings.GetAttribute('useMachineContainer') -eq 'false') { throw "The provider $ProviderName uses a user key container. Use a provider with a machine key container." }
            $info = Get-ContainerInfo -Container $container
            if (-not $info.Exists) {
                # Left alone, the provider would create a new 1024-bit key on first use, different on every server.
                throw "The key container $container used by $ProviderName does not exist on this server. Create it first with Set-ConfigRsaKey.ps1, or copy it with Copy-ConfigRsaKey.ps1."
            }
            $out.KeyHash = $info.KeyHash
            if ($info.KeySize -lt 2048) { $warnings.Add("The key $container is $($info.KeySize) bits. Set-ConfigRsaKey.ps1 can move sections to a bigger key.") }
            $readers = @($info.Readers -split ';\s*' | Where-Object -FilterScript { $_ })
        }
        $provider = New-Provider -Name $ProviderName -Settings $settings

        # ---- Files in scope ----
        $files = @()
        if ($Path) { $files = @(Get-ConfigFiles) }
        else {
            # Without -Path only the IIS sites are searched. The framework files apply to every app on the server.
            $frameworkFiles = @(Get-FrameworkConfigFiles -Names @('machine.config', 'web.config'))
            $files = @(Get-ConfigFiles | Where-Object -FilterScript { $frameworkFiles -notcontains $_ })
        }
        if ($missingPaths.Count -gt 0) { throw "These -Path entries were not found on this server: $($missingPaths -join ', ')." }

        $accounts = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, [StringComparer]::OrdinalIgnoreCase)
        foreach ($file in $files) {
            $doc = New-Object -TypeName System.Xml.XmlDocument
            $doc.PreserveWhitespace = $true
            try { $doc.Load($file) }
            catch { $warnings.Add("$file is not valid XML and was skipped ($($_.Exception.GetBaseException().Message))."); continue }
            $fileRows = New-Object -TypeName 'System.Collections.Generic.List[object]'
            $changed = $false
            foreach ($node in @($doc.SelectNodes('//*'))) {
                $name = (Get-SectionName -Node $node) -replace ' \(location .*\)$', ''
                if (-not ($Sections | Where-Object -FilterScript { $_ -ieq $name })) { continue }
                $row = [pscustomobject]@{ Server = $env:COMPUTERNAME; File = $file; Section = (Get-SectionName -Node $node); Provider = $ProviderName; Action = '' }
                $rows.Add($row)
                $fileRows.Add($row)
                $current = $node.GetAttribute('configProtectionProvider')
                if ($node.HasAttribute('configSource')) { $row.Action = "Skipped: uses configSource='$($node.GetAttribute('configSource'))'. Encrypt that file with -Path."; continue }

                if ($Unprotect) {
                    if (-not $current) { $row.Action = 'Already plain text'; continue }
                    $row.Provider = $current
                    $encrypted = $node.SelectSingleNode("*[local-name()='EncryptedData']")
                    $s = if ($current -eq $ProviderName) { $settings } else { Find-ProviderSettings -Name $current -Doc $doc }
                    if (-not $encrypted -or -not $s) { $row.Action = "Skipped: the provider '$current' or the EncryptedData element was not found"; continue }
                    try { $plain = (New-Provider -Name $current -Settings $s).Decrypt($encrypted) }
                    catch { $row.Action = "Error: could not decrypt ($($_.Exception.GetBaseException().Message))"; continue }
                    if ($Mode -eq 'Discover') { $row.Action = 'Will decrypt'; continue }
                    $imported = $doc.ImportNode($plain, $true)
                    [void]$node.ParentNode.ReplaceChild($imported, $node)
                    $row.Action = 'Decrypted'
                    $changed = $true
                    continue
                }

                if ($current) {
                    $row.Action = if ($current -eq $ProviderName) { 'Already encrypted' } else { "Skipped: already encrypted with $current. Set-ConfigRsaKey.ps1 can move it to another RSA key." }
                    continue
                }
                if ($node.ChildNodes.Count -eq 0 -and $node.Attributes.Count -eq 0) { $row.Action = 'Skipped: the section is empty'; continue }
                if ($out.ProviderType -eq 'RSA') {
                    foreach ($a in (Get-AccountsForFile -File $file)) {
                        $covered = $readers | Where-Object -FilterScript { $_ -ieq $a -or $_ -ieq 'BUILTIN\IIS_IUSRS' -or $_ -ieq 'Everyone' }
                        if (-not $covered) { [void]$accounts.Add($a) }
                    }
                }
                if ($Mode -eq 'Discover') { $row.Action = 'Will encrypt'; continue }
                try {
                    $original = $node.OuterXml
                    $encryptedNode = $doc.ImportNode($provider.Encrypt($node), $true)
                    $check = $provider.Decrypt($encryptedNode)
                    # The provider returns the section with LF line endings, while a file saved on Windows has CRLF.
                    if ($check.OuterXml.Replace("`r`n", "`n") -cne $original.Replace("`r`n", "`n")) { throw 'the section did not decrypt back to the same content' }
                    $node.RemoveAll()
                    $node.SetAttribute('configProtectionProvider', $ProviderName)
                    [void]$node.AppendChild($encryptedNode)
                    $row.Action = 'Encrypted'
                    $changed = $true
                }
                catch { $row.Action = "Error: $($_.Exception.GetBaseException().Message)" }
            }

            if ($Mode -ne 'Apply' -or -not $changed) { continue }
            if (@($fileRows | Where-Object -FilterScript { $_.Action -like 'Error*' }).Count -gt 0) {
                foreach ($r in $fileRows) { if ($r.Action -in @('Encrypted', 'Decrypted')) { $r.Action = 'Not written: another section in this file failed' } }
                continue
            }
            if (-not (Test-Path -LiteralPath $backupFolder)) {
                New-Item -ItemType Directory -Path $backupFolder -Force -WhatIf:$false -Confirm:$false | Out-Null
                & icacls.exe $backupFolder '/inheritance:r' '/grant:r' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
                $out.BackupFolder = $backupFolder
            }
            $backupName = '{0:D3}_{1}' -f ($manifest.Count + 1), (Split-Path -Path $file -Leaf)
            Copy-Item -LiteralPath $file -Destination (Join-Path -Path $backupFolder -ChildPath $backupName) -Force -WhatIf:$false -Confirm:$false
            $manifest.Add([pscustomobject]@{ File = $file; Backup = $backupName })
            ConvertTo-Json -InputObject @{ Files = $manifest.ToArray() } | Set-Content -LiteralPath (Join-Path -Path $backupFolder -ChildPath 'manifest.json') -Encoding UTF8 -WhatIf:$false -Confirm:$false
            try {
                Save-XmlPreservingFormat -Doc $doc -File $file
                $out.FilesChanged++
            }
            catch {
                foreach ($r in $fileRows) { if ($r.Action -in @('Encrypted', 'Decrypted')) { $r.Action = "Error: the file was not written ($($_.Exception.GetBaseException().Message))" } }
            }
        }

        # ---- App pool access to the RSA key ----
        if ($out.ProviderType -eq 'RSA' -and $accounts.Count -gt 0) {
            if ($Mode -eq 'Apply' -and $GrantAccess) {
                [void](Grant-KeyAccess -Container $out.Container -Accounts @($accounts))
            }
            elseif (-not $GrantAccess) {
                $warnings.Add("These app pool accounts can't read the key $($out.Container) yet: $(@($accounts) -join ', '). Their apps will fail to start once the section is encrypted. Add -GrantAppPoolAccess, or grant access with aspnet_regiis -pa.")
            }
            else { $warnings.Add("Will give read access to the key $($out.Container) to: $(@($accounts) -join ', ').") }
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

function Write-ServerResult($Result) {
    Write-Host -Object ''
    $what = if ($Result.Provider) { "provider $($Result.Provider) ($($Result.ProviderType)$(if ($Result.Container) { ", key $($Result.Container)" }))" } else { '' }
    Write-Host -Object "=== $($Result.Server) $what ===" -ForegroundColor Cyan
    if ($Result.Error) { Write-Host -Object "Error: $($Result.Error)" -ForegroundColor Red }
    $r = @($Result.Rows)
    if ($r.Count -gt 0) { $r | Sort-Object -Property File, Section | Format-Table -AutoSize -Wrap -Property File, Section, Provider, Action | Out-String -Width 220 | Write-Host }
    elseif (-not $Result.Error) { Write-Host -Object "No $($Section -join ', ') sections found." }
    foreach ($w in $Result.Warnings) { Write-Host -Object "  $w" -ForegroundColor DarkYellow }
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$targetsText = if ($remote) { $ComputerName -join ', ' } else { "$env:COMPUTERNAME (local)" }
$baseOptions = @{ Path = $Path; Section = $Section; ProviderName = $ProviderName; Unprotect = [bool]$Unprotect; GrantAppPoolAccess = [bool]$GrantAppPoolAccess; Stamp = $stamp }

Write-Host -Object "Checking $targetsText ..." -ForegroundColor Cyan
$discoverOptions = $baseOptions.Clone()
$discoverOptions.Mode = 'Discover'
$discovered = Invoke-OnTargets -Options $discoverOptions
foreach ($r in $discovered) { Write-ServerResult -Result $r }

$problems = @(Get-MissingTargets -Results $discovered | ForEach-Object -Process { "$_ did not answer." }) +
            @($discovered | Where-Object -FilterScript { $_.Error } | ForEach-Object -Process { "$($_.Server): $($_.Error)" })
if ($problems.Count -gt 0) {
    foreach ($p in $problems) { Write-Warning -Message $p }
    throw 'Nothing was changed. Fix the problems above and run the command again.'
}
$hashes = @($discovered | Where-Object -FilterScript { $_.KeyHash } | ForEach-Object -Process { $_.KeyHash } | Sort-Object -Unique)
if ($hashes.Count -gt 1) {
    Write-Warning -Message 'The servers have different RSA keys for this provider. That is fine while each server only reads its own files, but a file encrypted on one server can''t be read on another. Use Set-ConfigRsaKey.ps1 or Copy-ConfigRsaKey.ps1 to give them the same key.'
}

$verb = if ($Unprotect) { 'decrypt' } else { 'encrypt' }
$pending = @($discovered | ForEach-Object -Process { $_.Rows } | Where-Object -FilterScript { $_.Action -like 'Will *' })
if ($pending.Count -eq 0) {
    Write-Host -Object "Nothing to $verb." -ForegroundColor Green
    if ($PassThru) { @($discovered | ForEach-Object -Process { $_.Rows }) }
    return
}
if ($Unprotect) { Write-Warning -Message 'The decrypted sections will be written to disk in plain text.' }
if (-not $PSCmdlet.ShouldProcess($targetsText, "$((Get-Culture).TextInfo.ToTitleCase($verb)) $($pending.Count) sections")) {
    if ($PassThru) { @($discovered | ForEach-Object -Process { $_.Rows }) }
    return
}

$applyOptions = $baseOptions.Clone()
$applyOptions.Mode = 'Apply'
$applied = Invoke-OnTargets -Options $applyOptions
foreach ($r in $applied) {
    Write-ServerResult -Result $r
    if ($r.BackupFolder) { Write-Host -Object "  Backups: $($r.BackupFolder)" -ForegroundColor DarkGray }
}
$rows = @($applied | ForEach-Object -Process { $_.Rows })
if (-not (Test-Path -LiteralPath $LogFolder)) { New-Item -ItemType Directory -Path $LogFolder -Force -WhatIf:$false -Confirm:$false | Out-Null }
$logFile = Join-Path -Path $LogFolder -ChildPath "ProtectConfigSection-$stamp.csv"
$rows | Select-Object -Property Server, File, Section, Provider, Action | Export-Csv -LiteralPath $logFile -NoTypeInformation
Write-Host -Object "Log: $logFile" -ForegroundColor Cyan
if ($PassThru) { $rows }

$failed = @(Get-MissingTargets -Results $applied) + @($applied | Where-Object -FilterScript { $_.Error } | ForEach-Object -Process { $_.Server }) +
          @($rows | Where-Object -FilterScript { $_.Action -like 'Error*' -or $_.Action -like 'Not written*' } | ForEach-Object -Process { $_.Server })
$failed = @($failed | Sort-Object -Unique)
if ($failed.Count -gt 0) { throw "The run did not complete on: $($failed -join ', '). Fix the cause and run the same command again. Sections that are already done are skipped." }
#endregion
