# This file is generated from Module/WindowsAdminScripts/Public/IIS/Set-ConfigRsaKey.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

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
    Get-ProtectedConfigSection -ComputerName $farm | Where-Object KeySize -lt 2048 | Set-ConfigRsaKey -KeySize 3072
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
    # Writes the CSV audit log of a command that changes something: <BaseName>-<Stamp>.csv in the -LogFolder
    # folder, with list properties joined by " | ". Returns the path of the file written.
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
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force -WhatIf:$false -Confirm:$false | Out-Null }
    $file = Join-Path -Path $Path -ChildPath "$BaseName-$Stamp.csv"
    $columns = foreach ($p in $Property) { @{ Name = $p; Expression = [scriptblock]::Create("`$v = `$_.'$p'; if (`$v -is [array] -or `$v -is [System.Collections.IList]) { `$v -join ' | ' } else { `$v }") } }
    $csv = @{ LiteralPath = $file; WhatIf = $false; Confirm = $false }
    if ($PSVersionTable.PSVersion.Major -lt 6) { $csv.NoTypeInformation = $true }    # the default from PowerShell 6
    $Rows | Select-Object -Property $columns | Export-Csv @csv
    return $file
}

$OutputFormats = @{
    'WindowsAdminScripts.ConfigRsaKeyMove' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>WindowsAdminScripts.ConfigRsaKeyMove</Name>
            <ViewSelectedBy><TypeName>WindowsAdminScripts.ConfigRsaKeyMove</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Section</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Provider</Label></TableColumnHeader>
                    <TableColumnHeader><Label>NewProvider</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Action</Label></TableColumnHeader>
                    <TableColumnHeader><Label>File</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Section</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Provider</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>NewProvider</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Action</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>File</PropertyName></TableColumnItem>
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
#region Worker: runs on each target server (locally or through Invoke-Command) -------------------------------
$Worker = {
    param(
        # Mode: 'Discover' (read-only), 'ImportKey', 'RemoveKey' or 'Apply'
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    $Mode          = [string]$Options['Mode']
    $Path          = [string[]]@($Options['Path'] | Where-Object -FilterScript { $_ })
    $ProviderName  = [string]$Options['ProviderName']
    $ContainerName = [string]$Options['ContainerName']
    $KeySize       = [int]$Options['KeySize']
    $FromProvider  = [string[]]@($Options['FromProvider'] | Where-Object -FilterScript { $_ })
    $GrantAccount  = [string[]]@($Options['GrantAccount'] | Where-Object -FilterScript { $_ })
    $AppPoolAccess = [bool]$Options['AppPoolAccess']
    $SetDefault    = [bool]$Options['SetDefault']
    $Exportable    = [bool]$Options['Exportable']
    $KeyBlob       = [string]$Options['KeyBlob']
    $Stamp         = [string]$Options['Stamp']
    # "file|section" entries: when given, only those sections are reported or moved.
    $Only          = [string[]]@($Options['Only'] | Where-Object -FilterScript { $_ })
    # Only the providers and their keys, without reading any configuration file.
    $ProvidersOnly = [bool]$Options['ProvidersOnly']

    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $missingPaths = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $rsaTypeName = 'System.Configuration.RsaProtectedConfigurationProvider'
    $dpapiTypeName = 'System.Configuration.DpapiProtectedConfigurationProvider'

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out = [pscustomobject]@{
        Server        = $env:COMPUTERNAME
        User          = $identity.Name
        IsAdmin       = $isAdmin
        PSEdition     = [string]$PSVersionTable.PSEdition
        Providers     = @()
        Sections      = @()
        Container     = $null
        ProviderClash = ''
        DefaultProvider = ''
        Accounts      = @()
        FilesChanged  = 0
        BackupFolder  = ''
        Created       = $false
        Warnings      = @()
        Error         = ''
    }
    if (-not $isAdmin) {
        $out.Error = "Session for '$($identity.Name)' is not running with administrator rights on this server."
        return $out
    }
    if ($PSVersionTable.PSEdition -ne 'Desktop') {
        $out.Error = 'This session is not Windows PowerShell 5.1. The RSA protected configuration provider needs it.'
        return $out
    }
    Add-Type -AssemblyName System.Configuration
    Add-Type -AssemblyName System.Security

#@include framework

#@include keys

#@include providers

    function Get-ProviderRow([string]$Name, [System.Xml.XmlElement]$Settings, [string]$DefinedIn) {
        $kind = Get-ProviderKind -Settings $Settings
        $row = [pscustomobject]@{ Server = $env:COMPUTERNAME; Provider = $Name; Type = $kind; DefinedIn = $DefinedIn; Container = ''; Store = ''; KeySize = 0; Exportable = ''; KeyHash = ''; Readers = ''; Note = '' }
        if ($kind -ne 'RSA') { return $row }
        $container = $Settings.GetAttribute('keyContainerName')
        if (-not $container) { $container = 'NetFrameworkConfigurationKey' }
        $row.Container = $container
        if ($Settings.GetAttribute('useMachineContainer') -eq 'false') {
            $row.Store = 'User'
            $row.Note = 'User key store, not checked'
            return $row
        }
        $row.Store = 'Machine'
        $info = Get-ContainerInfo -Container $container
        if ($info.Exists) {
            $row.KeySize = $info.KeySize
            $row.Exportable = $info.Exportable
            $row.KeyHash = $info.KeyHash
            $row.Readers = $info.Readers
            if ($info.KeySize -lt 2048) { $row.Note = 'Smaller than 2048 bits' }
        }
        elseif ($info.Error) { $row.Note = "Could not open the key: $($info.Error)" }
        else { $row.Note = 'Key container does not exist yet' }
        return $row
    }

#@include iis

#@include files

#@include xml


    # ---- Modes that only touch the key container ----
    if ($Mode -eq 'ImportKey') {
        try {
            $existing = Get-ContainerInfo -Container $ContainerName
            if ($existing.Exists) { throw "the key container $ContainerName already exists on this server" }
            $cp = New-CspParameters -Container $ContainerName -Existing $false
            if (-not $Exportable) { $cp.Flags = $cp.Flags -bor [System.Security.Cryptography.CspProviderFlags]::UseNonExportableKey }
            $rsa = New-Object -TypeName System.Security.Cryptography.RSACryptoServiceProvider -ArgumentList @($KeySize, $cp)
            $out.Created = $true
            try {
                $rsa.PersistKeyInCsp = $true
                $rsa.ImportCspBlob([Convert]::FromBase64String($KeyBlob))
            }
            finally { $rsa.Dispose() }
            [void](Grant-KeyAccess -Container $ContainerName -Accounts @())
            $out.Container = Get-ContainerInfo -Container $ContainerName
        }
        catch { $out.Error = "The key could not be imported: $($_.Exception.GetBaseException().Message)" }
        $out.Warnings = @($warnings | Select-Object -Unique)
        return $out
    }
    if ($Mode -eq 'RemoveKey') {
        try {
            $rsa = New-Object -TypeName System.Security.Cryptography.RSACryptoServiceProvider -ArgumentList @(, (New-CspParameters -Container $ContainerName -Existing $true))
            $rsa.PersistKeyInCsp = $false
            $rsa.Clear()
        }
        catch { $out.Error = "The key container $ContainerName could not be removed: $($_.Exception.GetBaseException().Message)" }
        return $out
    }

    # ---- Discover and Apply: read every config file in scope ----
    $newSettings = $null
    if ($Mode -eq 'Apply' -or $Mode -eq 'Discover') {
        if ($ProviderName) {
            $x = New-Object -TypeName System.Xml.XmlDocument
            $newSettings = $x.CreateElement('add')
            $newSettings.SetAttribute('name', $ProviderName)
            $newSettings.SetAttribute('type', "$rsaTypeName,System.Configuration, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a")
            $newSettings.SetAttribute('keyContainerName', $ContainerName)
            $newSettings.SetAttribute('useMachineContainer', 'true')
            # A provider with this name may already exist. It must point to the same container, or the run stops.
            foreach ($p in $frameworkProviders.Values) {
                if ($p.Name -ne $ProviderName) { continue }
                $c = $p.Node.GetAttribute('keyContainerName')
                if ((Get-ProviderKind -Settings $p.Node) -ne 'RSA' -or $c -ne $ContainerName -or $p.Node.GetAttribute('useMachineContainer') -eq 'false') {
                    $out.ProviderClash = "A provider named $ProviderName is already defined in $($p.File) and does not use the machine key container $ContainerName."
                }
            }
        }
    }

    $out.Container = if ($ContainerName) { Get-ContainerInfo -Container $ContainerName } else { $null }
    $providerRows = New-Object -TypeName 'System.Collections.Generic.List[object]'
    foreach ($p in ($frameworkProviders.Values | Sort-Object -Property Name, File)) { $providerRows.Add((Get-ProviderRow -Name $p.Name -Settings $p.Node -DefinedIn $p.File)) }
    $out.DefaultProvider = (@($defaultProviders | ForEach-Object -Process { $_.Name } | Sort-Object -Unique) -join ', ')

    $sections = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $accounts = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, [StringComparer]::OrdinalIgnoreCase)
    foreach ($a in $GrantAccount) { [void]$accounts.Add($a) }
    $backupFolder = Join-Path -Path $env:ProgramData -ChildPath "ConfigRsaKey\$Stamp"
    $manifest = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $machineConfigs = @(Get-FrameworkConfigFiles -Names @('machine.config'))

    try {
        $files = New-Object -TypeName 'System.Collections.Generic.List[string]'
        if (-not $ProvidersOnly) { foreach ($f in @(Get-ConfigFiles)) { $files.Add($f) } }
        if ($missingPaths.Count -gt 0) { throw "These -Path entries were not found on this server: $($missingPaths -join ', ')." }
        if ($Mode -eq 'Apply') {
            # machine.config goes first: the new provider must be registered before any section uses it.
            $ordered = New-Object -TypeName 'System.Collections.Generic.List[string]'
            foreach ($m in $machineConfigs) { $ordered.Add($m) }
            foreach ($f in $files) { if (-not $ordered.Contains($f)) { $ordered.Add($f) } }
            $files = $ordered
        }
        $registrationFailed = $false

        foreach ($file in $files) {
            try {
                $doc = New-Object -TypeName System.Xml.XmlDocument
                $doc.PreserveWhitespace = $true
                $doc.Load($file)
            }
            catch {
                $warnings.Add("$file is not valid XML and was skipped ($($_.Exception.GetBaseException().Message)).")
                continue
            }
            $isMachineConfig = $machineConfigs -contains $file
            $changed = $false
            $mustWrite = $false
            $fileSections = New-Object -TypeName 'System.Collections.Generic.List[object]'
            # Moves are done on the document in memory. They are only written if every section in the file worked.
            foreach ($node in @($doc.SelectNodes('//*[@configProtectionProvider]'))) {
                $name = $node.GetAttribute('configProtectionProvider')
                if ($Only.Count -gt 0 -and -not ($Only -contains "$file|$((Get-SectionName -Node $node) -replace ' \(location .*\)$', '')")) { continue }
                $row = [pscustomobject]@{ Server = $env:COMPUTERNAME; File = $file; Section = (Get-SectionName -Node $node); Provider = $name; Type = ''; Container = ''; KeySize = 0; NewProvider = ''; Action = '' }
                $sections.Add($row)
                $fileSections.Add($row)
                $settings = Find-ProviderSettings -Name $name -Doc $doc
                if (-not $settings) { $row.Action = "Skipped: the provider '$name' is not defined on this server"; continue }
                $row.Type = Get-ProviderKind -Settings $settings
                if ($row.Type -eq 'RSA') {
                    $pr = Get-ProviderRow -Name $name -Settings $settings -DefinedIn $file
                    $row.Container = $pr.Container
                    $row.KeySize = $pr.KeySize
                }
                if (-not $ProviderName) { $row.Action = 'Reported'; continue }
                if ($name -eq $ProviderName) {
                    # A run that is repeated after a failure still makes sure the app pools can read the key.
                    if ($AppPoolAccess) { foreach ($a in (Get-AccountsForFile -File $file)) { [void]$accounts.Add($a) } }
                    $row.Action = 'Already uses the new provider'
                    continue
                }
                if ($row.Type -ne 'RSA') { $row.Action = 'Left alone: not an RSA provider'; continue }
                if ($FromProvider.Count -gt 0 -and $FromProvider -notcontains $name) { $row.Action = 'Left alone: not in -FromProvider'; continue }

                $encrypted = $node.SelectSingleNode("*[local-name()='EncryptedData']")
                if (-not $encrypted) { $row.Action = 'Skipped: the section has no EncryptedData element'; continue }
                try {
                    $old = New-Provider -Name $name -Settings $settings
                    $plain = $old.Decrypt($encrypted)
                }
                catch { $row.Action = "Skipped: could not decrypt ($($_.Exception.GetBaseException().Message))"; continue }
                if ($AppPoolAccess) { foreach ($a in (Get-AccountsForFile -File $file)) { [void]$accounts.Add($a) } }
                $row.NewProvider = $ProviderName
                if ($Mode -eq 'Discover') { $row.Action = 'Will move'; continue }
                if ($registrationFailed) { $row.Action = 'Not written: the new provider could not be registered in machine.config'; continue }

                try {
                    $new = New-Provider -Name $ProviderName -Settings $newSettings
                    $newEncrypted = $doc.ImportNode($new.Encrypt($plain), $true)
                    # Check that the new key gives back the same section before it is written.
                    $roundTrip = $new.Decrypt($newEncrypted)
                    if ($roundTrip.OuterXml -cne $plain.OuterXml) { throw 'the section did not decrypt back to the same content with the new key' }
                    [void]$node.ReplaceChild($newEncrypted, $encrypted)
                    $node.SetAttribute('configProtectionProvider', $ProviderName)
                    $row.Action = 'Moved'
                    $changed = $true
                }
                catch { $row.Action = "Error: $($_.Exception.GetBaseException().Message)" }
            }

            if ($Mode -eq 'Apply' -and $isMachineConfig) {
                $cpd = $doc.SelectSingleNode('/configuration/configProtectedData')
                $providersNode = if ($cpd) { $cpd.SelectSingleNode('providers') } else { $null }
                if (-not $providersNode) {
                    $warnings.Add("$file has no configProtectedData/providers element, so the new provider could not be registered there. No sections were moved on this server.")
                    $registrationFailed = $true
                }
                else {
                    $present = $false
                    foreach ($n in @($providersNode.SelectNodes('add'))) { if ($n.GetAttribute('name') -eq $ProviderName) { $present = $true } }
                    if (-not $present) {
                        $add = $doc.CreateElement('add')
                        $version = if ($file -like '*\v2.0.50727\*') { '2.0.0.0' } else { '4.0.0.0' }
                        $add.SetAttribute('name', $ProviderName)
                        $add.SetAttribute('type', "$rsaTypeName,System.Configuration, Version=$version, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a")
                        $add.SetAttribute('description', "RSA key of $KeySize bits in the $ContainerName machine key container")
                        $add.SetAttribute('keyContainerName', $ContainerName)
                        $add.SetAttribute('cspProviderName', '')
                        $add.SetAttribute('useMachineContainer', 'true')
                        $add.SetAttribute('useOAEP', 'false')
                        # Match the indentation of the provider entries already in the file.
                        $last = $providersNode.LastChild
                        $indent = $null
                        if ($last -and $last.NodeType -eq 'Whitespace' -and $last.PreviousSibling -and $last.PreviousSibling.PreviousSibling -and $last.PreviousSibling.PreviousSibling.NodeType -eq 'Whitespace') {
                            $indent = $last.PreviousSibling.PreviousSibling.Value
                        }
                        if ($indent -and $last) {
                            [void]$providersNode.InsertBefore($doc.CreateWhitespace($indent), $last)
                            [void]$providersNode.InsertBefore($add, $last)
                        }
                        else { [void]$providersNode.AppendChild($add) }
                        $changed = $true
                        $mustWrite = $true
                    }
                    if ($SetDefault -and $cpd.GetAttribute('defaultProvider') -ne $ProviderName) {
                        $cpd.SetAttribute('defaultProvider', $ProviderName)
                        $changed = $true
                    }
                }
            }

            if ($Mode -eq 'Apply' -and $changed) {
                if (@($fileSections | Where-Object -FilterScript { $_.Action -like 'Error*' }).Count -gt 0) {
                    foreach ($r in $fileSections) { if ($r.Action -eq 'Moved') { $r.Action = 'Not written: another section in this file failed' } }
                    if ($mustWrite) { $registrationFailed = $true; $warnings.Add("$file was not written, so the new provider is not registered there. No other sections were moved on this server.") }
                    continue
                }
                # The new key must be readable by the apps before their sections use it.
                $toGrant = @($accounts)
                if ($toGrant.Count -gt 0) { $out.Accounts = @(@($out.Accounts) + @(Grant-KeyAccess -Container $ContainerName -Accounts $toGrant) | Sort-Object -Unique) }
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
                    foreach ($r in $fileSections) { if ($r.Action -eq 'Moved') { $r.Action = "Error: the file was not written ($($_.Exception.GetBaseException().Message))" } }
                    $warnings.Add("$file could not be written: $($_.Exception.GetBaseException().Message)")
                    if ($mustWrite) { $registrationFailed = $true; $out.Error = "The new provider could not be registered in $file, so no other sections were moved on this server." }
                }
            }
        }

        # Accounts named with -GrantAccount get access even when no section moved on this server.
        if ($Mode -eq 'Apply') {
            $toGrant = @($accounts)
            $out.Accounts = @(@($out.Accounts) + @(Grant-KeyAccess -Container $ContainerName -Accounts $toGrant) | Sort-Object -Unique)
            $out.Container = Get-ContainerInfo -Container $ContainerName
        }
        else {
            $out.Accounts = @($accounts | Sort-Object)
        }
    }
    catch { $out.Error = $_.Exception.Message }

    $out.Providers = $providerRows.ToArray()
    $out.Sections = $sections.ToArray()
    $out.Warnings = @($warnings | Select-Object -Unique)
    return $out
}
#endregion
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
