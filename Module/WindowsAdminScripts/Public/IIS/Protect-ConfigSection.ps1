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

#@include framework

#@include keys

#@include providers

#@include iis

#@include files

#@include xml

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
#@include remoting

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
