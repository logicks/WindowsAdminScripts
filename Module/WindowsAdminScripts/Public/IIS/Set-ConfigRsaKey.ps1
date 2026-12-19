<#
.SYNOPSIS
    Moves encrypted ASP.NET configuration sections to a new RSA key of a chosen size on one or more IIS servers.

.DESCRIPTION
    ASP.NET protected configuration encrypts sections such as connectionStrings or machineKey with a provider.
    The RSA provider keeps its key in a Windows machine key container (NetFrameworkConfigurationKey by default).
    An RSA key can't be resized, so moving to a bigger key means a new container, a new provider that points to
    it, and encrypting each section again with that provider. This script does those steps.

    WHAT IT DOES
      1. Checks every server first (read-only). It stops before anything is changed if a server can't be reached,
         the session is not elevated, a -Path entry is missing, or the key container already exists with a
         different key.
      2. Makes one new RSA key of the chosen size, in memory, on the machine running the script. The same key is
         sent to every server in -ComputerName, so servers in a web farm can read each other's configuration.
         The key is imported into a new machine key container on each server. No key file is written.
         If the import fails on any server, the container is removed again from the servers where this run
         created it, and nothing else is changed.
      3. Gives read access to the key to the app pool identities that need it, plus any -GrantAccount accounts.
         SYSTEM and Administrators get full control.
      4. Registers a new RSA provider that points to the container, in each .NET Framework machine.config
         (32 and 64 bit, v2.0 and v4.0 where present). With -SetDefault it also becomes the default provider, so
         later "aspnet_regiis -pe" runs use it.
      5. Encrypts each RSA section in scope again with the new provider. The section is decrypted in memory and
         encrypted again, so it never reaches the disk in plain text. Each file is backed up first to
         %ProgramData%\ConfigRsaKey\<timestamp> on that server (Administrators and SYSTEM only), written to a
         temporary file, read back and checked, and then swapped in.

      The old key container and the old provider are left in place. Remove them yourself once nothing uses them.
      If the command is run again after a failure, the existing container is reused when it holds the same key
      on every server, and sections that already use the new provider are skipped.

    PER APP KEYS
      Each provider has its own container and key size, so different apps can use different keys. Use -Path to
      scope a run to one app, and -ProviderName and -ContainerName to give each key its own name. Run
      Get-ProtectedConfigSection afterwards to check which key protects each section.

    PIPELINE
      Pipe sections from Get-ProtectedConfigSection to move exactly those sections, on the servers they came
      from. Pipe apps from Get-IisApplication to move the sections in their folders. Server names can be piped
      too. Every server in one run gets the same new key.

      It returns one object per section, and always writes a CSV audit log to -LogFolder.

    REQUIREMENTS
      * Windows PowerShell 5.1 on each target server. The RSA provider does not work in PowerShell 7. Servers
        reached with -ComputerName use Windows PowerShell 5.1 by default. For a local run, start the script from
        Windows PowerShell 5.1.
      * An elevated session with local admin rights on every target server, and WinRM for -ComputerName.
      * The key is passed to the remote servers as an argument. If your organization uses PowerShell
        transcription or module logging, review those policies before running.

    Writing machine.config or a web.config restarts the affected applications. Plan for a short outage.

.PARAMETER InputObject
    Sections from Get-ProtectedConfigSection, apps from Get-IisApplication, or server names.

.PARAMETER KeySize
    Size in bits of the new RSA key: 1024, 2048, 3072 or 4096. 1024 is allowed so it can match an existing key,
    but it is weaker than the Windows default of 2048 and the script warns about it.

.PARAMETER ProviderName
    Name of the new provider. Default: RsaConfigProvider<KeySize>, for example RsaConfigProvider4096.

.PARAMETER ContainerName
    Name of the new machine key container. Default: ConfigRsaKey<KeySize>, for example ConfigRsaKey4096.

.PARAMETER FromProvider
    Only move sections that use these providers today. By default every section protected by an RSA provider
    other than -ProviderName is moved. Sections protected by the DPAPI provider are never touched.

.PARAMETER GrantAccount
    Extra accounts to give read access to the new key, for example a service account or a domain group.

.PARAMETER SkipAppPoolAccess
    Don't give app pool identities read access to the new key. Use -GrantAccount to name the accounts instead.

.PARAMETER SetDefault
    Make the new provider the default protected configuration provider in machine.config.

.PARAMETER Exportable
    Mark the new key as exportable on each server, so "aspnet_regiis -px" can export it later, for example to add
    a new server to a farm. Without it the key can't be exported, and a server added later needs its key from a
    new run of this script that lists every member.

.PARAMETER ComputerName
    Servers to run on through PowerShell remoting. For a web farm, list every member, so they all get the same key.

.PARAMETER Path
    Optional. Files or folders to scan instead of automatic discovery. Folders are searched recursively for
    web.config files. Without -Path the script scans the .NET Framework machine.config and root web.config files
    and every web.config under the IIS sites.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER LogFolder
    Where the CSV audit log is written on the machine running the script. It holds no keys or decrypted values.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    Get-ProtectedConfigSection -ComputerName $farm | Where-Object { $_.KeySize -lt 2048 } | Set-ConfigRsaKey -KeySize 3072
    Moves every section that uses a key smaller than 2048 bits to one new 3072-bit key on every farm member.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Set-ConfigRsaKey.ps1 -ComputerName $farm -KeySize 4096 -WhatIf
    .\Set-ConfigRsaKey.ps1 -ComputerName $farm -KeySize 4096
    Previews, then moves every RSA encrypted section on both members to one new 4096-bit key.

.EXAMPLE
    .\Set-ConfigRsaKey.ps1 -KeySize 3072 -Path 'C:\inetpub\MyApp\web.config' -ProviderName MyAppRsa3072 -ContainerName MyAppKey3072
    Gives one app its own 3072-bit key on this server. Other apps keep the key they use today.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Set-ConfigRsaKey.ps1 -ComputerName $farm -KeySize 2048 -FromProvider RsaProtectedConfigurationProvider -SetDefault
    Moves only the sections that use the built-in RsaProtectedConfigurationProvider to a new 2048-bit key, and makes
    the new provider the default for later "aspnet_regiis -pe" runs. Sections that use other providers are left alone.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    $cred = Get-Credential -Message 'Domain account with local admin rights on the web servers'
    .\Set-ConfigRsaKey.ps1 -ComputerName $farm -Credential $cred -UseSSL -KeySize 4096 -Exportable -WhatIf
    Previews a farm switch to an exportable 4096-bit key, using a specific admin account over WinRM HTTPS.
    An exportable key can be copied to a new farm member later with "aspnet_regiis -px" and "-pi".

.EXAMPLE
    .\Set-ConfigRsaKey.ps1 -KeySize 4096 -Path 'D:\Sites\Billing' -SkipAppPoolAccess -GrantAccount 'CONTOSO\svc-billing'
    Moves one app to a 4096-bit key and gives read access only to the named service account, not to the app pool
    identities the script finds in IIS.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Set-ConfigRsaKey.ps1 -ComputerName $farm -KeySize 4096 -AcceptDisclaimer -Confirm:$false
    Unattended run, for example from a scheduled task or a deployment tool. Run it with -WhatIf first.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.

.LINK
    https://learn.microsoft.com/en-us/previous-versions/aspnet/yxw286t2(v=vs.100)

.LINK
    https://learn.microsoft.com/en-us/previous-versions/aspnet/2w117ede(v=vs.100)
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(ValueFromPipeline = $true)]
    [object]$InputObject,

    [Parameter(Mandatory = $true)]
    [ValidateSet(1024, 2048, 3072, 4096)]
    [int]$KeySize,

    [ValidatePattern('^[A-Za-z0-9_.-]+$')]
    [string]$ProviderName,

    [ValidatePattern('^[A-Za-z0-9_.-]+$')]
    [string]$ContainerName,

    [string[]]$FromProvider,

    [string[]]$GrantAccount,

    [switch]$SkipAppPoolAccess,

    [switch]$SetDefault,

    [switch]$Exportable,

    [string[]]$ComputerName,

    [string[]]$Path,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [string]$LogFolder = (Join-Path -Path (Get-Location).Path -ChildPath 'ConfigRsaKeyLogs'),

    [switch]$AcceptDisclaimer
)

begin {
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$accepted = Confirm-Disclaimer -Accepted:$AcceptDisclaimer
Register-OutputFormat -TypeName 'WindowsAdminScripts.ConfigRsaKeyMove'
$LogFolder = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LogFolder)
if (-not $ProviderName) { $ProviderName = "RsaConfigProvider$KeySize" }
if (-not $ContainerName) { $ContainerName = "ConfigRsaKey$KeySize" }
if ($accepted -and $KeySize -lt 2048) { Write-Warning -Message "A $KeySize-bit key is weaker than the Windows default of 2048 bits. Use 2048 or more unless you need to match an existing key." }

# Computer name -> what was piped in for it: Paths (files and folders) and Only ("file|section" entries from
# piped sections). A computer with neither uses -Path, or automatic discovery.
$targets = [ordered]@{}
function Get-Target([string]$Name) {
    if (-not $targets.Contains($Name)) {
        $targets[$Name] = [pscustomobject]@{
            Paths = New-Object -TypeName 'System.Collections.Generic.List[string]'
            Only  = New-Object -TypeName 'System.Collections.Generic.List[string]'
        }
    }
    return $targets[$Name]
}
function Get-Property($Object, [string[]]$Names) {
    foreach ($n in $Names) { $p = $Object.PSObject.Properties[$n]; if ($p -and $p.Value) { return [string]$p.Value } }
    return ''
}
#@include rsakeyworker
}

process {
    if ($null -eq $InputObject) { return }
    if ($InputObject -is [string]) { [void](Get-Target -Name $InputObject); return }
    $computer = Get-Property -Object $InputObject -Names @('ComputerName', 'PSComputerName')
    if ($InputObject.PSObject.Properties['File'] -and $InputObject.PSObject.Properties['Section'] -and $InputObject.PSObject.Properties['Provider']) {
        # A section from Get-ProtectedConfigSection.
        $file = Get-Property -Object $InputObject -Names @('File')
        $name = (Get-Property -Object $InputObject -Names @('Section')) -replace ' \(location .*\)$', ''
        $target = Get-Target -Name $computer
        if (-not $target.Paths.Contains($file)) { $target.Paths.Add($file) }
        if (-not $target.Only.Contains("$file|$name")) { $target.Only.Add("$file|$name") }
        return
    }
    $folder = Get-Property -Object $InputObject -Names @('WebConfig', 'PhysicalPath', 'Path', 'FullName')
    if (-not $folder -and -not $computer) { throw "Can't use the piped object: it has no File and Section, WebConfig, PhysicalPath or ComputerName property." }
    $target = Get-Target -Name $computer
    if ($folder -and -not $target.Paths.Contains($folder)) { $target.Paths.Add($folder) }
}

end {
    if (-not $accepted) { return }
    if ($targets.Count -eq 0) {
        $names = if ($ComputerName) { @($ComputerName) } else { @('') }
        foreach ($c in $names) { $t = Get-Target -Name $c; foreach ($p in @($Path)) { if ($p) { $t.Paths.Add($p) } } }
    }
    $localNames = @('', '.', 'localhost', $env:COMPUTERNAME, "$env:COMPUTERNAME.$env:USERDNSDOMAIN")
    if (@($targets.Keys | Where-Object -FilterScript { $localNames -contains $_ }).Count -gt 0 -and $PSVersionTable.PSEdition -ne 'Desktop') {
        throw 'Run this from Windows PowerShell 5.1 (powershell.exe). The RSA protected configuration provider does not work in PowerShell 7.'
    }
    $allComputers = @($targets.Keys | Where-Object -FilterScript { $_ })
    $targetsText = if ($allComputers.Count -gt 0) { $allComputers -join ', ' } else { "$env:COMPUTERNAME (local)" }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $grantList = @($GrantAccount | Where-Object -FilterScript { $_ })
    $baseOptions = @{
        ProviderName  = $ProviderName
        ContainerName = $ContainerName
        KeySize       = $KeySize
        FromProvider  = $FromProvider
        GrantAccount  = $grantList
        AppPoolAccess = -not $SkipAppPoolAccess
        SetDefault    = [bool]$SetDefault
        Exportable    = [bool]$Exportable
        Stamp         = $stamp
    }

    # One remoting call for every group of servers that were given the same files and sections.
    $groups = @($targets.Keys | Group-Object -Property { $t = $targets[$_]; (@($t.Paths | Sort-Object) -join '|') + '#' + (@($t.Only | Sort-Object) -join '|') })
    function Invoke-Groups([string]$Mode) {
        $all = New-Object -TypeName 'System.Collections.Generic.List[object]'
        $missing = New-Object -TypeName 'System.Collections.Generic.List[string]'
        foreach ($g in $groups) {
            $t = $targets[$g.Group[0]]
            $options = $baseOptions.Clone()
            $options.Mode = $Mode
            $options.Path = @($t.Paths)
            $options.Only = @($t.Only)
            $run = Invoke-RemoteWorker -ComputerName @($g.Group | Where-Object -FilterScript { $_ }) -Worker $Worker -Options $options -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
            foreach ($r in $run.Results) { foreach ($row in @($r.Sections)) { $row | Add-Member -NotePropertyName ComputerName -NotePropertyValue $r.ComputerName -Force }; $all.Add($r) }
            foreach ($m in $run.Missing) { $missing.Add($m) }
        }
        return [pscustomobject]@{ Results = $all.ToArray(); Missing = $missing.ToArray() }
    }
    function Write-ServerReport($Result) {
        Write-Host -Object ''
        Write-Host -Object "=== $($Result.ComputerName) ===" -ForegroundColor Cyan
        if ($Result.Error) { Write-Host -Object "Error: $($Result.Error)" -ForegroundColor Red }
        $sec = @($Result.Sections)
        if ($sec.Count -gt 0) {
            $sec | Sort-Object -Property File, Section | Format-Table -AutoSize -Wrap -Property File, Section, Provider, Container, KeySize, NewProvider, Action | Out-String -Width 220 | Write-Host
        }
        else { Write-Host -Object 'No encrypted sections found.' }
        foreach ($w in $Result.Warnings) { Write-Host -Object "  $w" -ForegroundColor DarkYellow }
    }

    # ---- Phase 1: read-only check of every server ----
    Write-Host -Object "Checking $targetsText ..." -ForegroundColor Cyan
    $discovered = Invoke-Groups -Mode 'Discover'
    $problems = New-Object -TypeName 'System.Collections.Generic.List[string]'
    foreach ($m in $discovered.Missing) { $problems.Add("$m did not answer.") }
    foreach ($r in $discovered.Results) {
        if ($r.Error) { $problems.Add("$($r.ComputerName): $($r.Error)") }
        if ($r.ProviderClash) { $problems.Add("$($r.ComputerName): $($r.ProviderClash)") }
    }
    foreach ($r in $discovered.Results) { Write-ServerReport -Result $r }
    if ($problems.Count -gt 0) {
        foreach ($p in $problems) { Write-Warning -Message $p }
        throw 'Nothing was changed. Fix the problems above and run the command again.'
    }

    # The key container: new on every server, or already there with the same key on every server.
    $containers = @($discovered.Results | ForEach-Object -Process { $_.Container })
    $present = @($containers | Where-Object -FilterScript { $_.Exists })
    $openErrors = @($containers | Where-Object -FilterScript { -not $_.Exists -and $_.Error })
    if ($openErrors.Count -gt 0) { throw "The key container $ContainerName could not be checked on every server: $(($openErrors | ForEach-Object -Process { $_.Error }) -join '; '). Nothing was changed." }
    $newKey = $present.Count -eq 0
    if (-not $newKey) {
        $hashes = @($present | ForEach-Object -Process { $_.KeyHash } | Sort-Object -Unique)
        if ($present.Count -ne @($discovered.Results).Count -or $hashes.Count -ne 1) {
            throw "The key container $ContainerName already exists on some servers, or holds different keys on different servers. Use another -ContainerName and -ProviderName, or remove that container first. Nothing was changed."
        }
        if ($present[0].KeySize -ne $KeySize) {
            throw "The key container $ContainerName already exists with a $($present[0].KeySize)-bit key. Use another -ContainerName and -ProviderName for a $KeySize-bit key. Nothing was changed."
        }
        Write-Host -Object "The key container $ContainerName already holds the same $KeySize-bit key on every server. It will be reused." -ForegroundColor Cyan
    }

    $allSections = @($discovered.Results | ForEach-Object -Process { $_.Sections })
    $toMove = @($allSections | Where-Object -FilterScript { $_.Action -eq 'Will move' })
    foreach ($s in @($allSections | Where-Object -FilterScript { $_.Action -like 'Skipped*' })) { Write-Warning -Message "$($s.ComputerName) $($s.File) $($s.Section): $($s.Action)" }
    $poolAccounts = @($discovered.Results | ForEach-Object -Process { $_.Accounts } | Sort-Object -Unique)

    Write-Host -Object ''
    Write-Host -Object "Plan for $targetsText" -ForegroundColor Cyan
    Write-Host -Object "  Key:       $(if ($newKey) { "new $KeySize-bit key in machine key container $ContainerName$(if ($Exportable) { ', exportable' } else { ', not exportable' })" } else { "reuse $ContainerName" })"
    Write-Host -Object "  Provider:  $ProviderName, registered in machine.config$(if ($SetDefault) { ' and made the default' })"
    Write-Host -Object "  Sections:  $($toMove.Count) to move"
    if ($SkipAppPoolAccess) { Write-Host -Object "  Access:    $(if ($grantList.Count) { $grantList -join ', ' } else { 'SYSTEM and Administrators only' })" }
    else { Write-Host -Object "  Access:    $(if ($poolAccounts.Count) { $poolAccounts -join ', ' } else { 'SYSTEM and Administrators only' })" }

    $action = "Use a $KeySize-bit RSA key ($ContainerName, provider $ProviderName) and move $($toMove.Count) encrypted sections to it"
    if (-not $PSCmdlet.ShouldProcess($targetsText, $action)) { return }

    # ---- Phase 2a: put the same key on every server ----
    if ($newKey) {
        Write-Host -Object "Creating the $KeySize-bit key ..." -ForegroundColor Cyan
        $gen = New-Object -TypeName System.Security.Cryptography.RSACryptoServiceProvider -ArgumentList $KeySize
        try {
            $gen.PersistKeyInCsp = $false
            $blob = [Convert]::ToBase64String($gen.ExportCspBlob($true))
        }
        finally { $gen.Dispose() }
        $importOptions = $baseOptions.Clone()
        $importOptions.Mode = 'ImportKey'
        $importOptions.KeyBlob = $blob
        $imported = Invoke-RemoteWorker -ComputerName $allComputers -Worker $Worker -Options $importOptions -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
        $blob = $null
        $importOptions = $null
        $importFailed = @($imported.Missing | ForEach-Object -Process { "$_ did not answer." }) + @($imported.Results | Where-Object -FilterScript { $_.Error } | ForEach-Object -Process { "$($_.ComputerName): $($_.Error)" })
        if ($importFailed.Count -gt 0) {
            foreach ($x in $importFailed) { Write-Warning -Message $x }
            $created = @($imported.Results | Where-Object -FilterScript { $_.Created })
            if ($created.Count -gt 0) {
                Write-Host -Object "Removing the new key container from $(($created | ForEach-Object -Process { $_.ComputerName }) -join ', ') ..." -ForegroundColor Yellow
                $removeOptions = $baseOptions.Clone()
                $removeOptions.Mode = 'RemoveKey'
                $removed = Invoke-RemoteWorker -ComputerName @($created | ForEach-Object -Process { $_.ComputerName }) -Worker $Worker -Options $removeOptions -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
                foreach ($r in $removed.Results) { if ($r.Error) { Write-Warning -Message "$($r.ComputerName): $($r.Error). Remove it by hand with: aspnet_regiis -pz $ContainerName" } }
            }
            throw 'The key could not be imported on every server. No configuration file was changed.'
        }
    }

    # ---- Phase 2b: access, provider registration and the sections ----
    Write-Host -Object 'Moving the sections ...' -ForegroundColor Cyan
    $applied = Invoke-Groups -Mode 'Apply'
    $rows = @($applied.Results | ForEach-Object -Process { $_.Sections })
    foreach ($r in $applied.Results) {
        Write-ServerReport -Result $r
        if ($r.Container -and $r.Container.Exists) { Write-Host -Object "  Key $ContainerName`: $($r.Container.KeySize) bits, readers: $($r.Container.Readers)" }
        if ($r.BackupFolder) { Write-Host -Object "  Backups: $($r.BackupFolder)" -ForegroundColor DarkGray }
    }
    $logFile = Write-ResultLog -Path $LogFolder -BaseName 'ConfigRsaKey' -Stamp $stamp -Rows $rows -Property ComputerName, Server, File, Section, Provider, Type, Container, KeySize, NewProvider, Action
    Write-Host -Object "Log: $logFile" -ForegroundColor Cyan
    foreach ($x in @($rows | Sort-Object -Property ComputerName, File, Section)) {
        [pscustomobject]@{
            PSTypeName = 'WindowsAdminScripts.ConfigRsaKeyMove'
            ComputerName = $x.ComputerName; Server = $x.Server; File = $x.File; Section = $x.Section; Provider = $x.Provider
            Container = $x.Container; KeySize = $x.KeySize; NewProvider = $x.NewProvider; Action = $x.Action
        }
    }

    $failed = @($applied.Missing) + @($applied.Results | Where-Object -FilterScript { $_.Error } | ForEach-Object -Process { $_.ComputerName }) +
              @($rows | Where-Object -FilterScript { $_.Action -like 'Error*' -or $_.Action -like 'Not written*' } | ForEach-Object -Process { $_.ComputerName })
    $failed = @($failed | Sort-Object -Unique)
    Write-Host -Object ''
    Write-Host -Object "The old key containers and providers were left in place. Remove them once nothing uses them (aspnet_regiis -pz <container>)." -ForegroundColor DarkGray
    if ($failed.Count -gt 0) {
        throw "The switch did not complete on: $($failed -join ', '). Fix the cause and run the same command again. The key on the servers is reused and sections already moved are skipped."
    }
}
