<#
.SYNOPSIS
    Finds and rotates explicit ASP.NET <machineKey> values on one or more IIS servers.

.DESCRIPTION
    Replaces the machine keys used by ASP.NET apps, for example as part of regular secret rotation, when a
    server is decommissioned, or when keys may have been exposed. After a security update such as the one for
    CVE-2026-105519, install the update first and then rotate the keys if they may have been read. See
    "Code injection attacks using publicly disclosed ASP.NET machine keys" (Microsoft Security Blog, Feb 6 2025).

    On each server the script:
      1. Finds configuration files: the .NET Framework machine.config and root web.config files, plus every
         web.config under each IIS site / application / virtual directory physical path (or under -Path).
      2. Finds every <machineKey> element (including ones inside <location> tags).
      3. Replaces explicit validationKey / decryptionKey values with new, cryptographically random values of
         the same length. Algorithm attributes (validation=, decryption=) and the rest of the file are unchanged.
      4. Backs up each file before changing it (%ProgramData%\MachineKeyRotation\<timestamp> on that server).

    Elements that share the same old key get the same new key, so applications that share a key today
    keep sharing one after rotation. Elements with different keys get different new keys.

    HOW IT RUNS
      * No -ComputerName: runs on the local server (elevated prompt required).
      * -ComputerName: runs on each listed server through PowerShell remoting (Invoke-Command).
      * -WebFarm (requires -ComputerName with ALL farm members): runs in two phases.
          Phase 1 (read-only) inventories every server and verifies permissions.
          The new keys are then generated ONCE, in memory, on the machine running the script.
          Phase 2 sends the same new keys to every server and applies them.
        No key file is written. Keys exist only in memory and in the target servers' config files.
      * -WebFarm -KeyFile (fallback when PowerShell remoting is not available): run the script locally on each
        farm member, one after another. The first run generates the new keys and saves them to the key file.
        Copy the key file securely to the next server and run the same command there; it applies the same new
        keys. Re-running on a server that is already rotated makes no changes. Delete the key file from every
        server when you are done: it contains the new keys.
      * Without -WebFarm, each server generates its own new keys locally; keys never leave that server.

    REMOTING REQUIREMENTS (-ComputerName)
      * The target servers must be domain-joined and you must sign in with a domain account (Kerberos).
        Remoting from a device that is only Microsoft Entra ID-joined, or with a cloud-only account, fails
        with error 0x8009030e ("A specified logon session does not exist"). Run the script from a
        domain-joined admin server or jump host instead, or use -WebFarm -KeyFile.
      * WinRM must be enabled on each target (Enable-PSRemoting), and TCP 5985 (HTTP) or 5986 (HTTPS with
        -UseSSL) must be reachable from the machine running the script.
      * Do not add servers to TrustedHosts or enable CredSSP to work around authentication errors.

    PERMISSIONS / SAFETY CHECKS
      * Phase 1 runs on every server before anything is changed. If any server is unreachable, or the remote
        session on any server is not running with administrator rights, the script stops and changes nothing.
      * Use a DOMAIN account that is a member of the local Administrators group on each server (or pass
        -Credential). Remote sessions for domain admins get a full administrator token. Local accounts other
        than the built-in Administrator get a filtered (non-admin) token remotely because of UAC remote
        restrictions; the script detects this and stops. Do not weaken UAC remote restrictions to work around it.
      * Default authentication is Kerberos (Negotiate). WinRM encrypts the session payload with Kerberos/NTLM
        even over HTTP; use -UseSSL if your environment requires an HTTPS listener. CredSSP is not used and is not
        needed (all work is done locally on each target, so there is no second hop).
      * Key values are passed to the remote servers as arguments, not embedded in the script text. If your
        organization uses PowerShell transcription or module logging, review those policies before running.
      * The confirmation prompt (ConfirmImpact High) lists the servers before anything is changed.
        Use -WhatIf to preview only.

    Elements set to AutoGenerate (or with no key attributes) are reported but NOT changed unless
    -IncludeAutoGenerate is used. With -IncludeAutoGenerate, explicit keys are written into those elements,
    which take precedence over the keys Windows generated. Files with no <machineKey> element are never changed.

    Encrypted <machineKey> sections (protected configuration, RSA or DPAPI provider) are decrypted in memory,
    given new keys and encrypted again with the same provider, so the keys are never written to disk in plain
    text. The account running the script needs access to the provider's key on each server (for the default
    RSA provider, the NetFrameworkConfigurationKey container). If a section can't be decrypted it is skipped.

    Changing a key signs users out and invalidates existing ViewState / forms-authentication tickets.
    Install the latest Windows and .NET Framework security updates BEFORE rotating keys.
    Key rotation does not remove an attacker who already has access to the server.

.PARAMETER ComputerName
    Servers to run on through PowerShell remoting. With -WebFarm, list every member of the farm.

.PARAMETER WebFarm
    Use the same new keys on every server in -ComputerName.

.PARAMETER KeyFile
    Fallback for -WebFarm when remoting is not available. Runs on the local server only. Created on the first
    server if it does not exist; reused on the other servers. Can be a local path (copy the file to each server) or a UNC
    path on an admin-only, SMB-encrypted share (no copying needed). Restricted to Administrators and SYSTEM when
    created. It contains secrets: transfer it securely and delete it from all servers when you are done.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER Path
    Optional. Files or folders to scan on each server instead of automatic discovery. Folders are searched
    recursively for web.config files.

.PARAMETER IncludeAutoGenerate
    Also write explicit new keys into <machineKey> elements currently set to AutoGenerate.

.PARAMETER RestartIIS
    Run "iisreset /restart" on each changed server. (web.config changes already restart the affected
    applications; a restart is recommended when machine.config or the root web.config changed.)

.PARAMETER LogFolder
    Where the combined CSV log is written on the machine running the script (contains no key values).

.PARAMETER PassThru
    Also return one object per <machineKey> element (Server, File, Location, KeyType, Encrypted, Action, KeyId) so the
    results can be piped to Export-Csv, Out-GridView, Where-Object, etc. Without -PassThru the script only
    writes a readable console report.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Rotate-MachineKey.ps1 -WhatIf
    Preview on the local server. Nothing is changed.

.EXAMPLE
    .\Rotate-MachineKey.ps1
    Standalone server: rotate every explicit key on this server.

.EXAMPLE
    $servers = @('WEB01.contoso.com', 'WEB02.contoso.com', 'WEB03.contoso.com')
    .\Rotate-MachineKey.ps1 -ComputerName $servers -WhatIf
    Preview on three servers, each treated as a standalone server.

.EXAMPLE
    $farmMembers = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Rotate-MachineKey.ps1 -ComputerName $farmMembers -WebFarm
    Web farm: inventory both servers, then apply the same new keys to both.

.EXAMPLE
    $farmMembers = @('WEB01.contoso.com', 'WEB02.contoso.com')
    $scanPaths   = @("$env:SystemDrive\inetpub\wwwroot\MyApp")
    $adminCred   = Get-Credential -Message 'Domain account with local admin rights on the web servers'
    .\Rotate-MachineKey.ps1 -ComputerName $farmMembers -WebFarm -Credential $adminCred -Path $scanPaths -WhatIf
    Preview a web farm rotation limited to one application folder, using a specific admin account.

.EXAMPLE
    $keyFile = Join-Path -Path $env:ProgramData -ChildPath 'MachineKeyRotation\farmkeys.json'
    .\Rotate-MachineKey.ps1 -WebFarm -KeyFile $keyFile -WhatIf
    Web farm without remoting: run on the first member (creates the key file), copy the key file to the same
    path on each other member, then run the same command there. Delete the key file everywhere afterwards.

.EXAMPLE
    $keyFile = '\\FILESERVER\MachineKeyRotation$\farmkeys.json'
    .\Rotate-MachineKey.ps1 -WebFarm -KeyFile $keyFile -WhatIf
    Web farm without remoting, using an admin-only file share (share and NTFS permissions limited to farm
    administrators, SMB encryption enabled): run the same command on each member; nothing needs to be copied.
    Delete the key file from the share when every member is done.

.NOTES
    Requires Windows PowerShell 5.1 or PowerShell 7 on the machine running the script, and WinRM enabled on
    the targets when -ComputerName is used. Provided as a sample, as is and without warranty. It is not
    supported by Microsoft. Use it at your own risk and test it thoroughly in a non-production environment
    first. If a product manages its own configuration and copies it between servers, check the vendor's
    supported procedure first: that copy may overwrite changes made directly on other members.

.LINK
    https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_remote_requirements

.LINK
    https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/enable-psremoting

.LINK
    https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_remote_troubleshooting
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'Default')]
param(
    [Parameter(ParameterSetName = 'Default')]
    [Parameter(ParameterSetName = 'WebFarmRemote', Mandatory = $true)]
    [string[]]$ComputerName,

    [Parameter(ParameterSetName = 'WebFarmRemote', Mandatory = $true)]
    [Parameter(ParameterSetName = 'WebFarmKeyFile', Mandatory = $true)]
    [switch]$WebFarm,

    [Parameter(ParameterSetName = 'WebFarmKeyFile', Mandatory = $true)]
    [string]$KeyFile,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [string[]]$Path,

    [switch]$IncludeAutoGenerate,

    [switch]$RestartIIS,

    [string]$LogFolder = (Join-Path -Path (Get-Location).Path -ChildPath 'MachineKeyRotationLogs'),

    [switch]$PassThru,

    [switch]$AcceptDisclaimer
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$disclaimer = @"

DISCLAIMER:
This Sample Code is provided for the purpose of illustration only and is not
intended to be used in a production environment. THIS SAMPLE CODE AND ANY
RELATED INFORMATION ARE PROVIDED "AS IS" WITHOUT WARRANTY OF ANY KIND, EITHER
EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE IMPLIED WARRANTIES OF
MERCHANTABILITY AND/OR FITNESS FOR A PARTICULAR PURPOSE.

"@
if (-not $AcceptDisclaimer) {
    Write-Host $disclaimer -ForegroundColor Yellow
    $response = Read-Host "Do you accept the disclaimer and wish to continue? (Y/N)"
    if ($response -notin @('Y', 'Yes')) {
        Write-Host "Script execution cancelled." -ForegroundColor Red
        return
    }
}

#region Worker: runs on each target server (locally or through Invoke-Command) -------------------------------
$Worker = {
    param(
        # Mode                'Discover' (read-only) or 'Apply'
        # KeyMap              Id -> @{ ValidationKey; DecryptionKey }  (web farm: generated centrally)
        # GenerateMissing     standalone: generate keys for ids not in KeyMap
        # Path, IncludeAutoGenerate, Stamp, RestartIIS
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    $Mode                = [string]$Options.Mode
    $KeyMap              = $Options.KeyMap
    $GenerateMissing     = [bool]$Options.GenerateMissing
    $Path                = [string[]]$Options.Path
    $IncludeAutoGenerate = [bool]$Options.IncludeAutoGenerate
    $Stamp               = [string]$Options.Stamp
    $RestartIIS          = [bool]$Options.RestartIIS
    $SkipIds             = @($Options.SkipIds | Where-Object -FilterScript { $_ })    # current keys that are already the new keys (key file mode)

    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    function New-HexKey([int]$ByteCount) {
        $bytes = New-Object -TypeName 'byte[]' -ArgumentList $ByteCount
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
        -join ($bytes | ForEach-Object -Process { $_.ToString('X2') })
    }

    function Get-Sha256Hex([string]$Text) {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)) } finally { $sha.Dispose() }
        -join ($h | ForEach-Object -Process { $_.ToString('x2') })
    }

    function Test-ExplicitKey([string]$Value) {
        return ($Value -match '^[0-9A-Fa-f]+$') -and ($Value.Length % 2 -eq 0)
    }

    function Get-DefaultByteCount([string]$Kind, [string]$Algorithm) {
        if ($Kind -eq 'decryption') {
            switch -Regex ($Algorithm) { '^DES$' { return 8 } '^3DES$' { return 24 } default { return 32 } }
        }
        switch -Regex ($Algorithm) { '^HMACSHA(384|512)$' { return 128 } default { return 64 } }
    }

    function Get-FileEncoding([string]$File) {
        $b = New-Object -TypeName 'byte[]' -ArgumentList 3
        $fs = [IO.File]::OpenRead($File)
        try { $n = $fs.Read($b, 0, 3) } finally { $fs.Dispose() }
        if ($n -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { return New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $true }
        if ($n -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE) { return New-Object -TypeName System.Text.UnicodeEncoding -ArgumentList @($false, $true) }
        if ($n -ge 2 -and $b[0] -eq 0xFE -and $b[1] -eq 0xFF) { return New-Object -TypeName System.Text.UnicodeEncoding -ArgumentList @($true, $true) }
        return New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
    }

    function Save-XmlPreservingFormat([System.Xml.XmlDocument]$Doc, [string]$File, [Text.Encoding]$Encoding) {
        $settings = New-Object -TypeName System.Xml.XmlWriterSettings
        $settings.Encoding = $Encoding
        $settings.Indent = $false
        $settings.OmitXmlDeclaration = -not ($Doc.FirstChild -is [System.Xml.XmlDeclaration])
        $writer = [System.Xml.XmlWriter]::Create($File, $settings)
        try { $Doc.Save($writer) } finally { $writer.Dispose() }
    }

    function Get-IisPhysicalPaths {
        # Reads applicationHost.config directly. This works the same in Windows PowerShell 5.1 and PowerShell 7,
        # where loading Microsoft.Web.Administration.dll is not reliable. Sysnative covers a 32-bit host process.
        $fallback = @("$env:SystemDrive\inetpub")
        $config = $null
        foreach ($dir in @('System32', 'Sysnative')) {
            $candidate = Join-Path -Path $env:windir -ChildPath "$dir\inetsrv\config\applicationHost.config"
            if (Test-Path -LiteralPath $candidate -PathType Leaf) { $config = $candidate; break }
        }
        if (-not $config) { return $fallback }
        try {
            $doc = New-Object -TypeName System.Xml.XmlDocument
            $doc.Load($config)
            $paths = @($doc.SelectNodes('/configuration/system.applicationHost/sites/site/application/virtualDirectory/@physicalPath') |
                ForEach-Object -Process { [Environment]::ExpandEnvironmentVariables($_.Value) } |
                Where-Object -FilterScript { $_ })
        }
        catch { return $fallback }
        if ($paths.Count -eq 0) { return $fallback }
        return $paths
    }

    function Get-TopLevelFolders([string[]]$Folders) {
        # Drops folders that sit inside another folder in the list, so each tree is only searched once.
        # (Applications usually live under their site's folder, and a recursive search of the site already covers them.)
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
            }
        }
        else {
            foreach ($fw in @('Framework', 'Framework64')) {
                foreach ($ver in @('v2.0.50727', 'v4.0.30319')) {
                    foreach ($name in @('machine.config', 'web.config')) {
                        $f = Join-Path -Path $env:windir -ChildPath "Microsoft.NET\$fw\$ver\Config\$name"
                        if (Test-Path -LiteralPath $f) { $files.Add($f) }
                    }
                }
            }
            foreach ($p in (Get-IisPhysicalPaths | Sort-Object -Unique)) {
                if (Test-Path -LiteralPath $p -PathType Container) { $folders.Add($p) }
            }
        }
        foreach ($folder in (Get-TopLevelFolders -Folders $folders.ToArray())) {
            Get-ChildItem -LiteralPath $folder -Filter 'web.config' -Recurse -File -Force -ErrorAction SilentlyContinue |
                ForEach-Object -Process { $files.Add($_.FullName) }
        }
        $seen = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, [StringComparer]::OrdinalIgnoreCase)
        foreach ($f in $files) { if ($seen.Add($f)) { $f } }
    }

    function Get-ElementLocation([System.Xml.XmlElement]$Node) {
        $loc = $Node.SelectSingleNode("ancestor::*[local-name()='location'][1]")
        if ($loc -and $loc.Attributes['path']) { return "location path='" + $loc.Attributes['path'].Value + "'" }
        return '(file root)'
    }

    $providerCache = @{}
    function Get-ProtectionProvider([string]$Name, [System.Xml.XmlDocument]$Doc) {
        # Finds the protected configuration provider by name (in the file itself, the root web.config or
        # machine.config) and returns an initialized provider. Decryption and encryption happen in memory.
        if ($providerCache.ContainsKey($Name)) { return $providerCache[$Name] }
        $settings = $null
        $fromMachine = $false
        $xpath = "/configuration/configProtectedData/providers/add"
        foreach ($n in @($Doc.SelectNodes($xpath))) { if ($n.GetAttribute('name') -eq $Name) { $settings = $n; break } }
        if (-not $settings) {
            foreach ($fw in @('Framework64', 'Framework')) {
                foreach ($cfg in @('web.config', 'machine.config')) {
                    $f = Join-Path -Path $env:windir -ChildPath "Microsoft.NET\$fw\v4.0.30319\Config\$cfg"
                    if (-not $settings -and (Test-Path -LiteralPath $f -PathType Leaf)) {
                        $x = New-Object -TypeName System.Xml.XmlDocument
                        $x.Load($f)
                        foreach ($n in @($x.SelectNodes($xpath))) { if ($n.GetAttribute('name') -eq $Name) { $settings = $n; $fromMachine = $true; break } }
                    }
                }
            }
        }
        if (-not $settings) { throw "the protection provider '$Name' is not defined on this server" }

        $type = $settings.GetAttribute('type')
        $typeName = if ($type -like '*RsaProtectedConfigurationProvider*') { 'System.Configuration.RsaProtectedConfigurationProvider' }
                    elseif ($type -like '*DpapiProtectedConfigurationProvider*') { 'System.Configuration.DpapiProtectedConfigurationProvider' }
                    else { throw "the protection provider type '$type' is not supported" }
        if (-not ($typeName -as [type])) {
            foreach ($asm in @('System.Configuration', 'System.Configuration.ConfigurationManager')) {
                try { Add-Type -AssemblyName $asm -ErrorAction Stop } catch { }
                if ($typeName -as [type]) { break }
            }
        }
        if (-not ($typeName -as [type])) { throw "the type $typeName could not be loaded in this PowerShell version" }

        $provider = New-Object -TypeName $typeName
        $nvc = New-Object -TypeName System.Collections.Specialized.NameValueCollection
        foreach ($attr in @($settings.Attributes)) { if (@('name', 'type') -notcontains $attr.Name) { $nvc.Add($attr.Name, $attr.Value) } }
        $provider.Initialize($Name, $nvc)
        if ($fromMachine) { $providerCache[$Name] = $provider }
        return $provider
    }

    # ---- Permission check (runs before anything else) ----
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out = [pscustomobject]@{
        Server       = $env:COMPUTERNAME
        User         = $identity.Name
        IsAdmin      = $isAdmin
        PSVersion    = $PSVersionTable.PSVersion.ToString()
        Elements     = @()
        FilesChanged = 0
        BackupFolder = ''
        Error        = ''
    }
    if (-not $isAdmin) {
        $out.Error = "Session for '$($identity.Name)' is not running with administrator rights on this server."
        return $out
    }
    if (-not $KeyMap) { $KeyMap = @{} }

    $backupFolder = Join-Path -Path $env:ProgramData -ChildPath "MachineKeyRotation\$Stamp"
    $elements = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $frameworkConfigChanged = $false

    try {
        foreach ($file in @(Get-ConfigFiles)) {
            try {
                $doc = New-Object -TypeName System.Xml.XmlDocument
                $doc.PreserveWhitespace = $true
                $doc.Load($file)
            }
            catch {
                $elements.Add([pscustomobject]@{ Server = $env:COMPUTERNAME; File = $file; Location = ''; KeyType = ''; Encrypted = $false; Id = ''; KeyId = ''; ValBytes = 0; DecBytes = 0; Action = "Skipped: file is not valid XML ($($_.Exception.GetBaseException().Message))" })
                continue
            }

            $nodes = @($doc.SelectNodes("//*[local-name()='machineKey']"))
            $pending = $false
            $index = 0
            foreach ($node in $nodes) {
                $index++
                $row = [pscustomobject]@{ Server = $env:COMPUTERNAME; File = $file; Location = (Get-ElementLocation -Node $node); KeyType = ''; Encrypted = $false; Id = ''; KeyId = ''; ValBytes = 0; DecBytes = 0; Action = '' }
                $elements.Add($row)

                # Encrypted sections (protected configuration) are decrypted in memory. The new keys are written to the
                # decrypted copy, which is then encrypted again with the same provider. Plain text never reaches the disk.
                $keyNode = $node
                $provider = $null
                $encryptedData = $node.SelectSingleNode("*[local-name()='EncryptedData']")
                if ($node.HasAttribute('configProtectionProvider') -or $encryptedData) {
                    $row.Encrypted = $true
                    try {
                        if (-not $encryptedData) { throw 'the section has no EncryptedData element' }
                        $provider = Get-ProtectionProvider -Name $node.GetAttribute('configProtectionProvider') -Doc $doc
                        $keyNode = $provider.Decrypt($encryptedData)
                        if (-not ($keyNode -is [System.Xml.XmlElement]) -or $keyNode.LocalName -ne 'machineKey') { throw 'the decrypted section is not a machineKey element' }
                    }
                    catch {
                        $row.KeyType = 'Encrypted'
                        $row.Action = "Skipped: encrypted section could not be decrypted ($($_.Exception.GetBaseException().Message))"
                        continue
                    }
                }

                $vk = $keyNode.GetAttribute('validationKey')
                $dk = $keyNode.GetAttribute('decryptionKey')
                $vExplicit = Test-ExplicitKey $vk
                $dExplicit = Test-ExplicitKey $dk
                $row.KeyType = if ($vExplicit -and $dExplicit) { 'Explicit' } elseif ($vExplicit -or $dExplicit) { 'Partly explicit' } else { 'AutoGenerate' }
                if (-not ($vExplicit -or $dExplicit) -and -not $IncludeAutoGenerate) {
                    $row.Action = 'Not changed: AutoGenerate (use -IncludeAutoGenerate to replace with explicit keys)'
                    continue
                }

                # Identity of the OLD key: identical on every farm member that shares it. No key material is returned.
                if ($vExplicit -or $dExplicit) { $row.Id = 'EXPLICIT|' + (Get-Sha256Hex -Text ($vk.ToUpperInvariant() + '|' + $dk.ToUpperInvariant())) }
                else { $row.Id = 'AUTOGEN|' + $file.ToLowerInvariant() + '|' + $index }
                $row.KeyId = (Get-Sha256Hex -Text $row.Id).Substring(0, 12)
                # Key file mode: skip elements whose explicit key values already match a key in the file.
                # Parts that are not explicit (e.g. decryptionKey="AutoGenerate") are compared as '*'.
                $vPart = if ($vExplicit) { $vk.ToUpperInvariant() } else { '*' }
                $dPart = if ($dExplicit) { $dk.ToUpperInvariant() } else { '*' }
                if ($SkipIds.Count -gt 0 -and $SkipIds -contains ('EXPLICIT|' + (Get-Sha256Hex -Text ($vPart + '|' + $dPart)))) {
                    $row.Action = 'No change: already rotated (matches the key file)'
                    continue
                }
                $row.ValBytes = if ($vExplicit) { [int]($vk.Length / 2) } else { Get-DefaultByteCount -Kind 'validation' -Algorithm $keyNode.GetAttribute('validation') }
                $row.DecBytes = if ($dExplicit) { [int]($dk.Length / 2) } else { Get-DefaultByteCount -Kind 'decryption' -Algorithm $keyNode.GetAttribute('decryption') }

                if ($Mode -eq 'Discover') { $row.Action = 'Will rotate'; continue }

                if (-not $KeyMap.ContainsKey($row.Id)) {
                    if (-not $GenerateMissing) { $row.Action = 'Skipped: key was not in the phase 1 inventory (re-run the script)'; continue }
                    $KeyMap[$row.Id] = @{ ValidationKey = (New-HexKey -ByteCount $row.ValBytes); DecryptionKey = (New-HexKey -ByteCount $row.DecBytes) }
                }
                $pair = $KeyMap[$row.Id]
                if ($vExplicit -or $IncludeAutoGenerate) { $keyNode.SetAttribute('validationKey', $pair.ValidationKey) }
                if ($dExplicit -or $IncludeAutoGenerate) { $keyNode.SetAttribute('decryptionKey', $pair.DecryptionKey) }
                if ($row.Encrypted) {
                    try {
                        $newEncrypted = $doc.ImportNode($provider.Encrypt($keyNode), $true)
                        [void]$node.ReplaceChild($newEncrypted, $encryptedData)
                    }
                    catch {
                        $row.Action = "Error: could not encrypt the section again, so it was left unchanged ($($_.Exception.GetBaseException().Message))"
                        continue
                    }
                }
                $row.Action = 'Rotated'
                $pending = $true
            }

            if ($pending) {
                try {
                    if (-not (Test-Path -LiteralPath $backupFolder)) { New-Item -ItemType Directory -Path $backupFolder -Force -WhatIf:$false -Confirm:$false | Out-Null }
                    Copy-Item -LiteralPath $file -Destination (Join-Path -Path $backupFolder -ChildPath (($file -replace '[:\\/]', '_') + '.bak')) -Force -WhatIf:$false -Confirm:$false
                    Save-XmlPreservingFormat -Doc $doc -File $file -Encoding (Get-FileEncoding -File $file)
                    $out.FilesChanged++
                    $out.BackupFolder = $backupFolder
                    if ($file -like "$env:windir\Microsoft.NET\*") { $frameworkConfigChanged = $true }
                }
                catch {
                    $msg = $_.Exception.Message
                    foreach ($r in $elements) { if ($r.File -eq $file -and $r.Action -eq 'Rotated') { $r.Action = "Error: file not saved ($msg)" } }
                }
            }
        }

        if ($Mode -eq 'Apply' -and $out.FilesChanged -gt 0) {
            if ($RestartIIS) { & iisreset.exe '/restart' | Out-Null }
            elseif ($frameworkConfigChanged) { $out.Error = 'machine.config or root web.config changed: run "iisreset /restart" (or use -RestartIIS).' }
        }
    }
    catch {
        $out.Error = $_.Exception.Message
    }

    $out.Elements = $elements.ToArray()
    return $out
}
#endregion

#region Controller -----------------------------------------------------------------------------------------

function New-HexKey([int]$ByteCount) {
    $bytes = New-Object -TypeName 'byte[]' -ArgumentList $ByteCount
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    -join ($bytes | ForEach-Object -Process { $_.ToString('X2') })
}

function Get-Sha256Hex([string]$Text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)) } finally { $sha.Dispose() }
    -join ($h | ForEach-Object -Process { $_.ToString('x2') })
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$useKeyFile = ($PSCmdlet.ParameterSetName -eq 'WebFarmKeyFile')
$resultProperties = @('Server', 'File', 'Location', 'KeyType', 'Encrypted', 'Action', 'KeyId')

function Get-Plural([int]$Count, [string]$Singular, [string]$Plural) {
    if ($Count -eq 1) { "$Count $Singular" } else { "$Count $Plural" }
}

function Get-ElementStatus($Element) {
    # Turns an element's Action into a short status for the console, a color, a summary label,
    # an optional hint (printed once below the report) and optional per-row detail.
    $a = [string]$Element.Action
    $detail = ''
    if ($a -match '\((.+)\)$' -and ($a -like 'Error*' -or $a -like 'Skipped: file is not valid XML*' -or $a -like 'Skipped: encrypted*')) { $detail = $Matches[1] }
    switch -Wildcard ($a) {
        'Will rotate'           { return @{ Text = 'Will rotate';     Color = 'Yellow';   Summary = 'to rotate';             Hint = '';         Detail = '' } }
        'Rotated'               { return @{ Text = 'Rotated';         Color = 'Green';    Summary = 'rotated';               Hint = '';         Detail = '' } }
        'No change*'            { return @{ Text = 'Already rotated'; Color = 'DarkGray'; Summary = 'already rotated';       Hint = '';         Detail = '' } }
        'Not changed*'          { return @{ Text = 'AutoGenerate';    Color = 'DarkGray'; Summary = 'AutoGenerate';          Hint = 'AutoGen';  Detail = '' } }
        'Skipped: encrypted*'   { return @{ Text = 'Cannot decrypt';  Color = 'Red';      Summary = 'could not be decrypted'; Hint = 'Decrypt';  Detail = $detail } }
        'Skipped: file is not*' { return @{ Text = 'Not valid XML';   Color = 'Red';      Summary = 'not valid XML';         Hint = 'BadXml';   Detail = $detail } }
        'Skipped: key was not*' { return @{ Text = 'Not inventoried'; Color = 'Red';      Summary = 'not in the inventory';  Hint = 'Rerun';    Detail = '' } }
        'Error*'                { return @{ Text = 'Not saved';       Color = 'Red';      Summary = 'not saved';             Hint = '';         Detail = $detail } }
        default                 { return @{ Text = $a;                Color = 'Red';      Summary = $a;                      Hint = '';         Detail = '' } }
    }
}

$hintText = [ordered]@{
    AutoGen   = 'AutoGenerate: the app uses keys that Windows generates. Add -IncludeAutoGenerate to replace them with explicit keys.'
    Decrypt   = 'Cannot decrypt: the account running the script needs read access to the provider key. For the default RSA provider, grant it with aspnet_regiis -pa "NetFrameworkConfigurationKey" "DOMAIN\account".'
    BadXml    = 'Not valid XML: the file could not be read, so it was left alone. Fix the file and run the script again.'
    Rerun     = 'Not inventoried: the key was not seen in phase 1. Run the script again.'
}

function Write-Report {
    # Console report grouped by server and then by file, so long paths are printed once.
    # -ChangesOnly shows just the rows that changed or failed (used after phase 2).
    param([object[]]$Elements, [string]$Title, [switch]$ChangesOnly)

    $rows = foreach ($e in $Elements) {
        $st = Get-ElementStatus -Element $e
        [pscustomobject]@{ Element = $e; Status = $st }
    }
    if ($ChangesOnly) { $rows = @($rows | Where-Object -FilterScript { $_.Status.Text -in @('Rotated', 'Not saved', 'Not inventoried') }) }
    $rows = @($rows)

    Write-Host -Object ''
    Write-Host -Object $Title -ForegroundColor Cyan
    if ($rows.Count -eq 0) {
        Write-Host -Object '  Nothing to show.' -ForegroundColor DarkGray
        Write-Host -Object ''
        return
    }
    $width = ($rows | ForEach-Object -Process { $_.Status.Text.Length } | Measure-Object -Maximum).Maximum
    $hints = New-Object -TypeName 'System.Collections.Generic.List[string]'

    foreach ($serverGroup in ($rows | Group-Object -Property { $_.Element.Server } | Sort-Object -Property Name)) {
        Write-Host -Object ''
        Write-Host -Object "  $($serverGroup.Name)" -ForegroundColor White
        foreach ($fileGroup in ($serverGroup.Group | Group-Object -Property { $_.Element.File } | Sort-Object -Property Name)) {
            Write-Host -Object "    $($fileGroup.Name)" -ForegroundColor Gray
            foreach ($row in $fileGroup.Group) {
                $e = $row.Element
                $st = $row.Status
                $keyText = if ($e.KeyId) { "key $($e.KeyId)" } else { '' }
                $where = if ($e.Location -and $e.Location -ne '(file root)') { $e.Location } else { '' }
                if ($e.KeyType -eq 'Partly explicit') { $where = ($where + ' (only one key is explicit)').Trim() }
                if ($e.PSObject.Properties['Encrypted'] -and $e.Encrypted) { $where = ($where + ' (encrypted)').Trim() }
                $line = ('      {0}  {1,-16}  {2}' -f $st.Text.PadRight($width), $keyText, $where).TrimEnd()
                Write-Host -Object $line -ForegroundColor $st.Color
                if ($st.Detail) { Write-Host -Object "        $($st.Detail)" -ForegroundColor DarkGray }
                if ($st.Hint -and -not $hints.Contains($st.Hint)) { $hints.Add($st.Hint) }
            }
        }
    }

    # One summary line per server, from all elements (not only the rows shown)
    Write-Host -Object ''
    foreach ($serverGroup in ($Elements | Group-Object -Property Server | Sort-Object -Property Name)) {
        $parts = foreach ($g in ($serverGroup.Group | Group-Object -Property { (Get-ElementStatus -Element $_).Summary } | Sort-Object -Property Count -Descending)) {
            $encryptedCount = @($g.Group | Where-Object -FilterScript { $_.PSObject.Properties['Encrypted'] -and $_.Encrypted }).Count
            if ($encryptedCount -gt 0 -and $g.Name -ne 'could not be decrypted') { "$($g.Count) $($g.Name) ($encryptedCount encrypted)" }
            else { "$($g.Count) $($g.Name)" }
        }
        Write-Host -Object ("  {0}: {1}" -f $serverGroup.Name, ($parts -join ', ')) -ForegroundColor Cyan
    }

    if ($hints.Count -gt 0) {
        Write-Host -Object ''
        foreach ($k in $hintText.Keys) { if ($hints.Contains($k)) { Write-Host -Object "  $($hintText[$k])" -ForegroundColor DarkGray } }
    }
    Write-Host -Object ''
}

function Get-ResultObjects([object[]]$Elements) {
    $Elements | Sort-Object -Property @('Server', 'File') | Select-Object -Property $resultProperties
}
$remote = [bool]$ComputerName

function Invoke-OnTargets([hashtable]$Options) {
    if (-not $remote) {
        return , @(& $Worker -Options $Options)
    }
    $icm = @{
        ComputerName  = $ComputerName
        ScriptBlock   = $Worker
        ArgumentList  = @(, $Options)    # Invoke-Command passes arguments positionally; the worker takes one named -Options hashtable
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

# ---- Key file mode: load the key file (if this is not the first server) ----
$keyMap = @{}
$skipIds = @()
$keyFileExisted = $false
$keyFileChanged = $false
$keyFileIsUnc = $false
if ($useKeyFile) {
    # Resolve a relative path against the current PowerShell location. .NET methods and icacls.exe would
    # otherwise resolve it against the process working folder, which can be a different place.
    $KeyFile = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($KeyFile)
    $keyFileIsUnc = $KeyFile.StartsWith('\\')    # \\server\share\...
    if ($keyFileIsUnc) {
        # Check the share is reachable now, before the inventory, so a typo or a missing share fails fast.
        $keyFileDir = Split-Path -Path $KeyFile -Parent
        if (-not (Test-Path -LiteralPath $keyFileDir -PathType Container)) {
            throw "The key file folder '$keyFileDir' cannot be reached. Check the share name, that the folder exists, and that '$([Security.Principal.WindowsIdentity]::GetCurrent().Name)' has access to it."
        }
    }
    if (Test-Path -LiteralPath $KeyFile) {
        $json = Get-Content -LiteralPath $KeyFile -Raw | ConvertFrom-Json
        foreach ($p in $json.Keys.PSObject.Properties) {
            $keyMap[$p.Name] = @{ ValidationKey = [string]$p.Value.ValidationKey; DecryptionKey = [string]$p.Value.DecryptionKey }
        }
        $keyFileExisted = $true
        # Ids of elements whose CURRENT key is already one of the new keys (lets re-runs be no-ops)
        # Elements where only one key is explicit keep the other attribute (e.g. AutoGenerate), so match those too.
        $skipIds = @($keyMap.Values | ForEach-Object -Process {
            $v = $_.ValidationKey.ToUpperInvariant()
            $d = $_.DecryptionKey.ToUpperInvariant()
            foreach ($pair in @("$v|$d", "$v|*", "*|$d")) { 'EXPLICIT|' + (Get-Sha256Hex -Text $pair) }
        })
        Write-Host -Object "Loaded $(Get-Plural -Count $keyMap.Count -Singular 'key pair' -Plural 'key pairs') from $KeyFile (created on $($json.CreatedOn))." -ForegroundColor Cyan
    }
    else {
        Write-Host -Object "Key file $KeyFile does not exist; this server will create it." -ForegroundColor Cyan
    }
}

# ---- Phase 1: read-only inventory and permission check on every server ----
$targetsText = if ($remote) { $ComputerName -join ', ' } else { "$env:COMPUTERNAME (local)" }
Write-Host -Object "Phase 1: checking permissions and inventorying <machineKey> elements on $targetsText ..." -ForegroundColor Cyan

$discover = Invoke-OnTargets -Options @{
    Mode                = 'Discover'
    KeyMap              = @{}
    SkipIds             = $skipIds
    GenerateMissing     = $false
    Path                = $Path
    IncludeAutoGenerate = [bool]$IncludeAutoGenerate
    Stamp               = $stamp
    RestartIIS          = $false
}

$problems = New-Object -TypeName 'System.Collections.Generic.List[string]'
foreach ($m in (Get-MissingTargets -Results $discover)) { $problems.Add("${m}: no response (check WinRM, DNS, firewall and credentials)") }
foreach ($r in $discover) {
    if (-not $r.IsAdmin) {
        $problems.Add("$($r.Server): $($r.Error) Use a domain account in the local Administrators group (local accounts other than the built-in Administrator are filtered by UAC remote restrictions).")
    }
    elseif ($r.Error) { $problems.Add("$($r.Server): $($r.Error)") }
}

$allElements = @($discover | ForEach-Object -Process { $_.Elements })
if ($allElements.Count -gt 0) {
    Write-Report -Elements $allElements -Title 'Phase 1 inventory (nothing changed yet). Elements with the same key id share a key.'
}
else {
    Write-Host -Object 'No <machineKey> elements found. Applications use automatically generated keys.' -ForegroundColor Green
}

if ($problems.Count -gt 0) {
    $problems | ForEach-Object -Process { Write-Warning -Message $_ }
    throw 'Phase 1 failed on one or more servers. Nothing was changed.'
}

$toRotate = @($allElements | Where-Object -FilterScript { $_.Action -eq 'Will rotate' })
if ($toRotate.Count -eq 0) {
    Write-Host -Object 'Nothing to rotate. Nothing was changed.' -ForegroundColor Green
    if ($PassThru) { Get-ResultObjects -Elements $allElements }
    return
}

# ---- Web farm (key file): reuse keys from the file, generate any that are missing ----
if ($useKeyFile) {
    foreach ($g in ($toRotate | Group-Object -Property Id)) {
        if ($keyMap.ContainsKey($g.Name)) { continue }
        $first = $g.Group[0]
        $keyMap[$g.Name] = @{ ValidationKey = (New-HexKey -ByteCount $first.ValBytes); DecryptionKey = (New-HexKey -ByteCount $first.DecBytes) }
        $keyFileChanged = $true
        if ($keyFileExisted) {
            Write-Warning -Message ("Key $($first.KeyId) on this server is not in the key file. A new key will be generated and added. " +
                                    'Servers that were already processed did not have this key; review whether the farm members match.')
        }
    }
}
# ---- Web farm (remoting): generate the new keys once, in memory, and check that members match ----
elseif ($WebFarm) {
    $serverCount = @($discover).Count
    foreach ($g in ($toRotate | Group-Object -Property Id)) {
        $first = $g.Group[0]
        $keyMap[$g.Name] = @{ ValidationKey = (New-HexKey -ByteCount $first.ValBytes); DecryptionKey = (New-HexKey -ByteCount $first.DecBytes) }
        $servers = @($g.Group | Select-Object -ExpandProperty Server -Unique)
        if ($servers.Count -lt $serverCount) {
            Write-Warning -Message ("Key $($first.KeyId) exists only on $($servers -join ', '). Farm members do not have matching " +
                           'keys today; review this before continuing (the same new key will be applied wherever the old one exists).')
        }
    }
    Write-Host -Object "Generated $(Get-Plural -Count $keyMap.Count -Singular 'new key pair' -Plural 'new key pairs') in memory for $(Get-Plural -Count $serverCount -Singular 'server' -Plural 'servers')." -ForegroundColor Cyan
}

# ---- Phase 2: apply ----
$action = if ($useKeyFile) { "Apply the web farm keys from $KeyFile on this server" }
          elseif ($WebFarm) { 'Apply the SAME new machine keys to all servers' }
          else { 'Generate and apply new machine keys on each server' }
if (-not $PSCmdlet.ShouldProcess($targetsText, "$action ($(Get-Plural -Count $toRotate.Count -Singular 'element' -Plural 'elements'), users will be signed out)")) {
    Write-Host -Object 'Preview only. Nothing was changed.' -ForegroundColor Yellow
    if ($PassThru) { Get-ResultObjects -Elements $allElements }
    return
}

if ($useKeyFile -and $keyFileChanged) {
    # Written BEFORE the configs change, so a failed run can be repeated with the same keys.
    $keyFileDir = Split-Path -Path $KeyFile -Parent
    if (-not (Test-Path -LiteralPath $keyFileDir)) { New-Item -ItemType Directory -Path $keyFileDir -Force -WhatIf:$false -Confirm:$false | Out-Null }
    $created = if ($keyFileExisted) { [string]$json.CreatedOn } else { $env:COMPUTERNAME }
    [ordered]@{ Version = 1; CreatedOn = $created; Updated = (Get-Date).ToString('o'); Keys = $keyMap } |
        ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $KeyFile -Encoding ASCII -WhatIf:$false -Confirm:$false
    & icacls.exe $KeyFile '/inheritance:r' '/grant:r' '*S-1-5-32-544:F' '*S-1-5-18:F' | Out-Null    # Administrators and SYSTEM only
    if ($LASTEXITCODE -ne 0) {
        Write-Warning -Message "Could not restrict permissions on $KeyFile (icacls exit code $LASTEXITCODE). Make sure only administrators can read it."
    }
    Write-Host -Object "Key file saved: $KeyFile" -ForegroundColor Yellow
}

Write-Host -Object 'Phase 2: applying ...' -ForegroundColor Cyan
$apply = Invoke-OnTargets -Options @{
    Mode                = 'Apply'
    KeyMap              = $keyMap
    SkipIds             = $skipIds
    GenerateMissing     = (-not $WebFarm)
    Path                = $Path
    IncludeAutoGenerate = [bool]$IncludeAutoGenerate
    Stamp               = $stamp
    RestartIIS          = [bool]$RestartIIS
}
$keyMap.Clear()   # drop key material from this session

$applied = @($apply | ForEach-Object -Process { $_.Elements })
Write-Report -Elements $applied -Title 'Phase 2 results (changes and problems only)' -ChangesOnly

foreach ($r in $apply) {
    $backupText = if ($r.BackupFolder) { ". Backups are in $($r.BackupFolder)" } else { '' }
    Write-Host -Object ("{0}: {1} changed{2}" -f $r.Server, (Get-Plural -Count $r.FilesChanged -Singular 'file' -Plural 'files'), $backupText) -ForegroundColor Cyan
    if ($r.Error) { Write-Warning -Message "$($r.Server): $($r.Error)" }
}
$failed = @(Get-MissingTargets -Results $apply) + @($applied | Where-Object -FilterScript { $_.Action -like 'Error*' -or $_.Action -like 'Skipped: key was not*' } | Select-Object -ExpandProperty Server -Unique)
if ($failed.Count -gt 0) {
    Write-Warning -Message ("Phase 2 did not complete on: $(($failed | Sort-Object -Unique) -join ', '). " +
                   $(if ($useKeyFile) { 'Fix the cause and re-run the same command on this server; it reuses the keys in the key file.' }
                     elseif ($WebFarm) { 'Farm members may now have DIFFERENT keys. Fix the cause and re-run the script for all members (it will generate a fresh, consistent set).' }
                     else { 'Fix the cause and re-run for those servers.' }))
}

# Combined log on this machine (no key values)
$LogFolder = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LogFolder)
if (-not (Test-Path -LiteralPath $LogFolder)) { New-Item -ItemType Directory -Path $LogFolder -Force -WhatIf:$false -Confirm:$false | Out-Null }
$logFile = Join-Path -Path $LogFolder -ChildPath "MachineKeyRotation-$stamp.csv"
$csvParams = @{ LiteralPath = $logFile }
if ($PSVersionTable.PSVersion.Major -lt 6) { $csvParams.NoTypeInformation = $true }   # PowerShell 6+ omits type info by default (parameter is obsolete there)
Get-ResultObjects -Elements $applied | Export-Csv @csvParams
Write-Host -Object "Log: $logFile" -ForegroundColor Cyan
if ($useKeyFile) {
    Write-Host -Object ''
    if ($keyFileIsUnc) {
        Write-Host -Object 'Next: run the same command on the next farm member. It will read the key file from the share.' -ForegroundColor Yellow
        Write-Host -Object "When every member is done, delete $KeyFile from the share: it contains the new keys." -ForegroundColor Yellow
    }
    else {
        Write-Host -Object "Next: copy $KeyFile securely to the same path on the next farm member and run the same command there." -ForegroundColor Yellow
        Write-Host -Object 'When every member is done, delete the key file from all servers: it contains the new keys.' -ForegroundColor Yellow
    }
}
if ($PassThru) { Get-ResultObjects -Elements $applied }
#endregion
