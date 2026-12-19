# This file is generated from Module/ServerGuard/Public/IIS/Protect-ConfigSection.ps1 by Module/build.ps1.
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

PIPELINE
    Pipe the output of Find-PlaintextConfigSecret to encrypt exactly the sections that hold the secrets it found,
    in the files and on the servers where it found them. -Section and -Path are not used for those objects.
    Findings that can't be encrypted this way (JSON files, sections that IIS reads) are skipped with a warning.
    Pipe the output of Get-IisApplication to work on the web.config of each app piped in, with -Section.
    Server names can be piped too.

    It returns one object per section, and always writes a CSV audit log to -LogFolder.

.PARAMETER InputObject
    Findings from Find-PlaintextConfigSecret, apps from Get-IisApplication, or server names.

.PARAMETER Section
    Sections to encrypt, by name or path. Default: connectionStrings. Examples: appSettings, system.web/machineKey,
    system.web/identity, system.web/sessionState. Not used for piped findings, which name their own section.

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
    Where the CSV audit log is written on the machine running the script. It holds no secret values.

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
    Find-PlaintextConfigSecret -ComputerName $farm | Where-Object { $_.CanProtect } | Protect-ConfigSection -GrantAppPoolAccess
    Encrypts every section that holds a plain text secret on both servers, and nothing else.

.EXAMPLE
    Get-IisApplication -ComputerName $farm -Site Billing | Protect-ConfigSection -Section connectionStrings, appSettings -WhatIf
    Shows what would be encrypted in the web.config files of the Billing site on both servers.

.EXAMPLE
    .\Protect-ConfigSection.ps1 -Path 'D:\Sites\Billing\web.config' -Unprotect
    Decrypts connectionStrings in one file and writes it back in plain text.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(ValueFromPipeline = $true)]
    [object]$InputObject,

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

    [switch]$AcceptDisclaimer
)

begin {

#region Shared helpers (from Module/ServerGuard/Private)
function Assert-DesktopEdition {
    # Some protected configuration providers work only in Windows PowerShell 5.1. Throws when this computer is
    # one of the targets (no name means this computer) and this session is PowerShell 7.
    param(
        [AllowEmptyCollection()]
        [string[]]$ComputerName,

        [string]$Message = 'Run this from Windows PowerShell 5.1 (powershell.exe). The RSA protected configuration provider does not work in PowerShell 7.'
    )
    if ($PSVersionTable.PSEdition -eq 'Desktop') { return }
    $names = @($ComputerName)
    if ($names.Count -eq 0) { $names = @('') }
    if (@($names | Where-Object { Test-LocalComputer -Name $_ }).Count -gt 0) { throw $Message }
}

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
    Write-Host -Object $disclaimer -ForegroundColor Yellow
    $response = Read-Host -Prompt 'Do you accept the disclaimer and wish to continue? (Y/N)'
    if ($response -notin @('Y', 'Yes')) {
        Write-Host -Object 'Script execution cancelled.' -ForegroundColor Red
        return $false
    }
    $script:DisclaimerAccepted = $true
    return $true
}

function Invoke-RemoteWorker {
    # Runs a worker script block on each computer: here, without remoting, for this computer (also when no
    # computer is named), and through Invoke-Command for the rest, over WinRM (-ComputerName) or SSH (-HostName,
    # PowerShell 7). The worker gets $Options.
    # By default it returns Results, Missing (the computers that did not answer) and Errors (remoting errors),
    # and every result gets a ComputerName property with the name the caller used. Remoting errors are written
    # as warnings unless -ReturnErrors is set, for commands that report them their own way.
    # -Stream writes the results as they come instead, without the properties remoting adds, for workers that
    # return finished output objects. Remoting errors then go to the error stream.
    param(
        [Parameter(Mandatory = $true)]
        [scriptblock]$Worker,

        [hashtable]$Options = @{},

        [AllowEmptyCollection()]
        [string[]]$ComputerName,

        [System.Management.Automation.PSCredential]$Credential,

        [switch]$UseSSL,

        [string]$ConfigurationName,

        [string[]]$HostName,

        [string]$UserName,

        [string]$KeyFilePath,

        [int]$ThrottleLimit = 32,

        [switch]$Stream,

        [switch]$ReturnErrors
    )
    $named = @($ComputerName | Where-Object { $_ } | Select-Object -Unique)
    $localNamed = @($named | Where-Object { Test-LocalComputer -Name $_ })
    $HostName = @($HostName | Where-Object { $_ } | Select-Object -Unique)
    $calls = New-Object -TypeName 'System.Collections.Generic.List[hashtable]'
    $remote = @($named | Where-Object { -not (Test-LocalComputer -Name $_) })
    if ($remote.Count -gt 0) {
        $call = @{ ComputerName = $remote }
        if ($Credential) { $call.Credential = $Credential }
        if ($UseSSL) { $call.UseSSL = $true }
        if ($ConfigurationName) { $call.ConfigurationName = $ConfigurationName }
        $calls.Add($call)
    }
    if ($HostName.Count -gt 0) {
        if ($PSVersionTable.PSVersion.Major -lt 7) { throw '-HostName needs PowerShell 7 or later.' }
        $call = @{ HostName = $HostName }
        if ($UserName) { $call.UserName = $UserName }
        if ($KeyFilePath) { $call.KeyFilePath = $KeyFilePath }
        $calls.Add($call)
    }

    $results = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $missing = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $errors = New-Object -TypeName 'System.Collections.Generic.List[object]'
    if ($localNamed.Count -gt 0 -or $calls.Count -eq 0) {
        # The name the caller used for this computer, so piped objects keep it. '.', localhost and loopback
        # addresses become the computer name.
        $given = @($localNamed | Where-Object { $_ -notin @('.', 'localhost', '127.0.0.1', '::1') })
        $name = if ($given.Count -gt 0) { $given[0] } else { [Environment]::MachineName }
        foreach ($r in @(& $Worker -Options $Options)) {
            if ($Stream) { $r; continue }
            $r | Add-Member -NotePropertyName ComputerName -NotePropertyValue $name -Force
            $results.Add($r)
        }
    }
    foreach ($call in $calls) {
        $call.ScriptBlock = $Worker
        $call.ArgumentList = @(, $Options)
        $call.ThrottleLimit = $ThrottleLimit
        if ($Stream) {
            Invoke-Command @call -ErrorAction Continue | Select-Object -Property * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName
            continue
        }
        $icmErrors = @()
        $answers = @(Invoke-Command @call -ErrorAction SilentlyContinue -ErrorVariable icmErrors)
        foreach ($e in @($icmErrors)) {
            $target = if ($e.OriginInfo -and $e.OriginInfo.PSComputerName) { $e.OriginInfo.PSComputerName } elseif ($e.TargetObject -is [string]) { $e.TargetObject } else { '' }
            $errors.Add([pscustomobject]@{ ComputerName = $target; Message = $e.Exception.Message })
            if (-not $ReturnErrors) { Write-Warning -Message "Remoting error: $($e.Exception.Message)" }
        }
        foreach ($r in $answers) {
            $r | Add-Member -NotePropertyName ComputerName -NotePropertyValue $r.PSComputerName -Force
            $results.Add($r)
        }
        $answered = @($answers | ForEach-Object { $_.PSComputerName })
        $asked = if ($call.ContainsKey('ComputerName')) { $call.ComputerName } else { $call.HostName }
        foreach ($t in $asked) { if ($answered -notcontains $t) { $missing.Add($t) } }
    }
    if (-not $Stream) { return [pscustomobject]@{ Results = $results.ToArray(); Missing = $missing.ToArray(); Errors = $errors.ToArray() } }
}

function Register-OutputFormat {
    # Makes sure PowerShell knows the table view for an output type. The module loads its views from the Formats
    # folder when it is imported, so this does nothing there. A standalone script carries the views it needs in
    # $OutputFormats (added by Module/build.ps1) and loads them for the current session.
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$TypeName
    )
    # GetValue returns $null when the variable is missing, without adding an error to the caller's -ErrorVariable.
    $formats = $ExecutionContext.SessionState.PSVariable.GetValue('OutputFormats')
    foreach ($t in $TypeName) {
        if (Get-FormatData -TypeName $t -ErrorAction SilentlyContinue) { continue }
        if (-not $formats -or -not $formats.Contains($t)) { continue }
        # PowerShell reads every loaded view file again whenever another one is added, so the file has to stay.
        # Its name has a hash of the content, so the same view is written once and a changed view gets a new file.
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $hash = -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($formats[$t]))[0..7] | ForEach-Object { $_.ToString('x2') }) }
        finally { $sha.Dispose() }
        $folder = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath 'ServerGuard'
        New-Item -ItemType Directory -Path $folder -Force -WhatIf:$false -Confirm:$false | Out-Null
        $file = Join-Path -Path $folder -ChildPath "$t.$hash.Format.ps1xml"
        if (-not (Test-Path -LiteralPath $file)) { [IO.File]::WriteAllText($file, $formats[$t]) }
        Update-FormatData -PrependPath $file
    }
}

function Test-LocalComputer {
    # True when a computer name means this computer: no name, '.', localhost, a loopback address, the computer
    # name or a full DNS name that starts with it. Commands run the worker here, without remoting, for these.
    param(
        [AllowEmptyString()]
        [string]$Name
    )
    $me = [Environment]::MachineName
    return (-not $Name) -or ($Name -in @('.', 'localhost', '127.0.0.1', '::1')) -or ($Name -ieq $me) -or ($Name -like "$me.*")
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
    New-Item -ItemType Directory -Path $Path -Force -WhatIf:$false -Confirm:$false | Out-Null
    $file = Join-Path -Path $Path -ChildPath "$BaseName-$Stamp.csv"
    # Each column keeps its own property name. A list (arrays are lists too) becomes one cell.
    $columns = foreach ($p in $Property) {
        @{ Name = $p; Expression = { $v = $_.$p; if ($v -is [System.Collections.IList]) { $v -join ' | ' } else { $v } }.GetNewClosure() }
    }
    $csv = @{ LiteralPath = $file; WhatIf = $false; Confirm = $false }
    if ($PSVersionTable.PSVersion.Major -lt 6) { $csv.NoTypeInformation = $true }    # the default from PowerShell 6
    $Rows | Select-Object -Property $columns | Export-Csv @csv
    return $file
}

$OutputFormats = @{
    'ServerGuard.ConfigSectionChange' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.ConfigSectionChange</Name>
            <ViewSelectedBy><TypeName>ServerGuard.ConfigSectionChange</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Section</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Provider</Label></TableColumnHeader>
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
Register-OutputFormat -TypeName 'ServerGuard.ConfigSectionChange'
$LogFolder = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LogFolder)

# Sections that the .NET configuration system or IIS reads before protected configuration is available.
$sectionGroups = @('configuration', 'system.web', 'system.net', 'system.serviceModel')
$blocked = @('configProtectedData', 'configSections', 'system.webServer', 'system.web/processModel', 'system.web/runtime',
             'mscorlib', 'startup', 'system.runtime.remoting', 'satelliteassemblies', 'cryptographySettings', 'cryptoNameMapping', 'cryptoClasses')
function Get-SectionProblem([string]$Name) {
    if ($sectionGroups -contains $Name) { return "$Name is a section group. Name the sections inside it, such as system.web/machineKey." }
    foreach ($b in $blocked) {
        if ($Name -ieq $b -or $Name.StartsWith("$b/", [StringComparison]::OrdinalIgnoreCase)) { return "The section $Name can't be encrypted with protected configuration." }
    }
    return ''
}
$Section = @($Section | ForEach-Object { $_.Trim().Trim('/').Replace('\', '/') } | Where-Object { $_ })
foreach ($s in $Section) { $problem = Get-SectionProblem -Name $s; if ($problem) { throw $problem } }

# Computer name -> what was piped in for it: Paths (files and folders) and Only ("file|section" entries from
# findings). A computer with neither uses -Path and -Section.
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
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    $Mode         = [string]$Options['Mode']
    $Path         = [string[]]@($Options['Path'] | Where-Object { $_ })
    $Sections     = [string[]]@($Options['Section'])
    $ProviderName = [string]$Options['ProviderName']
    $Unprotect    = [bool]$Options['Unprotect']
    $GrantAccess  = [bool]$Options['GrantAppPoolAccess']
    $Stamp        = [string]$Options['Stamp']
    # "file|section" entries: when given, only those sections of those files are touched.
    $Only         = [string[]]@($Options['Only'] | Where-Object { $_ })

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
        (-join ($h | ForEach-Object { $_.ToString('x2') })).Substring(0, 16)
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
                $info.Readers = (@($acl.Access | Where-Object { $_.AccessControlType -eq 'Allow' } | ForEach-Object { [string]$_.IdentityReference } | Sort-Object -Unique) -join '; ')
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
        foreach ($a in ($Accounts | Where-Object { $_ } | Sort-Object -Unique)) {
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
    # ---- IIS: applicationHost.config, or the shared configuration when that is turned on ----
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
                    else { $warnings.Add("IIS shared configuration is turned on, but $shared can't be read from this session. The local applicationHost.config was read instead and may be incomplete.") }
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
        if ($File.StartsWith($frameworkRoot, [StringComparison]::OrdinalIgnoreCase)) { return @($poolAccounts.Values | Where-Object { $_ }) }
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
        return @($poolAccounts[$best.Pool] | Where-Object { $_ })
    }

    function Read-Folder([string]$Path, [string[]]$Exclude = @()) {
        # Lists one folder: its files, and the subfolders to walk next. Subfolders named in $Exclude and reparse
        # points (junctions, symbolic links) are left out. [IO.DirectoryInfo] is many times faster than
        # Get-ChildItem on big trees. Returns $null when the folder can't be read.
        # .NET resolves a relative path from the process folder, not the PowerShell location, so resolve it here.
        if (-not [IO.Path]::IsPathRooted($Path)) { $Path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path) }
        try { $entries = (New-Object -TypeName System.IO.DirectoryInfo -ArgumentList $Path).GetFileSystemInfos() }
        catch { Write-Verbose -Message "Skipped $Path ($($_.Exception.Message))"; return $null }
        $files = New-Object -TypeName 'System.Collections.Generic.List[System.IO.FileInfo]'
        $folders = New-Object -TypeName 'System.Collections.Generic.List[string]'
        foreach ($e in $entries) {
            if ($e -is [System.IO.FileInfo]) { $files.Add($e); continue }
            if ($Exclude -contains $e.Name) { continue }
            if ($e.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
            $folders.Add($e.FullName)
        }
        return [pscustomobject]@{ Path = $Path; Files = $files.ToArray(); Folders = $folders.ToArray() }
    }

    function Get-FolderTree([string[]]$Root, [string[]]$Exclude = @()) {
        # Every folder under the roots, one Read-Folder result at a time, for scans that look at a folder's files
        # together. A folder is read once, also when the roots overlap.
        $stack = New-Object -TypeName 'System.Collections.Generic.Stack[string]'
        # Folder names ignore case on Windows only.
        $comparer = if ([IO.Path]::DirectorySeparatorChar -eq '\') { [StringComparer]::OrdinalIgnoreCase } else { [StringComparer]::Ordinal }
        $seen = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, $comparer)
        foreach ($r in $Root) { $stack.Push($r) }
        while ($stack.Count -gt 0) {
            $path = $stack.Pop()
            if (-not $seen.Add($path.TrimEnd('\', '/'))) { continue }
            $folder = Read-Folder -Path $path -Exclude $Exclude
            if (-not $folder) { continue }
            foreach ($d in $folder.Folders) { $stack.Push($d) }
            $folder
        }
    }

    function Get-FolderFile([string[]]$Root, [string[]]$Exclude = @()) {
        # Every file under the roots.
        Get-FolderTree -Root $Root -Exclude $Exclude | ForEach-Object { $_.Files }
    }

    function Get-TopLevelFolders([string[]]$Folders) {
        # Drops folders that sit inside another folder in the list, so each tree is searched once. Applications usually
        # live under their site's folder, and a search of the site already covers them.
        $kept = New-Object -TypeName 'System.Collections.Generic.List[string]'
        foreach ($f in ($Folders | ForEach-Object { $_.TrimEnd('\') } | Sort-Object -Property Length, { $_ } -Unique)) {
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
            $roots = @($apps | ForEach-Object { $_.Path } | Sort-Object -Unique)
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
                ForEach-Object { $files.Add($_.FullName) }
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
        # The byte order mark decides. Without one, the encoding named in the XML declaration is used, so a file
        # declared as (for example) windows-1252 is written back in that encoding and not as UTF-8.
        $b = New-Object -TypeName 'byte[]' -ArgumentList 3
        $fs = [IO.File]::OpenRead($File)
        try { $n = $fs.Read($b, 0, 3) } finally { $fs.Dispose() }
        if ($n -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { return New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $true }
        if ($n -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE) { return New-Object -TypeName System.Text.UnicodeEncoding -ArgumentList @($false, $true) }
        if ($n -ge 2 -and $b[0] -eq 0xFE -and $b[1] -eq 0xFF) { return New-Object -TypeName System.Text.UnicodeEncoding -ArgumentList @($true, $true) }
        $declared = ''
        if ($Doc -and ($Doc.FirstChild -is [System.Xml.XmlDeclaration])) { $declared = [string]$Doc.FirstChild.Encoding }
        if ($declared -and $declared -notmatch '^(?i)utf-?8$') {
            try {
                # PowerShell 7 needs the code pages provider for encodings such as windows-1252.
                if ('System.Text.CodePagesEncodingProvider' -as [type]) { [Text.Encoding]::RegisterProvider([Text.CodePagesEncodingProvider]::Instance) }
                return [Text.Encoding]::GetEncoding($declared)
            }
            catch { throw "the file declares the encoding '$declared', which is not available in this PowerShell version" }
        }
        return New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
    }

    function Save-XmlPreservingFormat([System.Xml.XmlDocument]$Doc, [string]$File, [Text.Encoding]$Encoding) {
        # Writes to a temporary file in the same folder, reads it back to check it, then swaps it in. If anything
        # fails, or the run is interrupted, the original file is still complete. The swap keeps the permissions of
        # the original file. Without -Encoding the file's own encoding is kept.
        $settings = New-Object -TypeName System.Xml.XmlWriterSettings
        $settings.Encoding = if ($Encoding) { $Encoding } else { Get-FileEncoding -File $File -Doc $Doc }
        $settings.Indent = $false
        # Keep the file's own line endings (the writer would otherwise turn LF into CRLF on Windows).
        $settings.NewLineChars = if ($Doc.OuterXml.Contains("`r`n")) { "`r`n" } else { "`n" }
        # The writer would replace the XML declaration with its own, so it writes none and the file's own
        # declaration is written as it is.
        $settings.OmitXmlDeclaration = $true
        $temp = "$File.serverguard.tmp"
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
            $ProviderName = @($defaultProviders | Sort-Object -Property @{ Expression = { $_.File -notlike '*Framework64\v4*' } } | ForEach-Object { $_.Name }) | Select-Object -First 1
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
            $readers = @($info.Readers -split ';\s*' | Where-Object { $_ })
        }
        $provider = New-Provider -Name $ProviderName -Settings $settings

        # ---- Files in scope ----
        $files = @()
        if ($Path) { $files = @(Get-ConfigFiles) }
        else {
            # Without -Path only the IIS sites are searched. The framework files apply to every app on the server.
            $frameworkFiles = @(Get-FrameworkConfigFiles -Names @('machine.config', 'web.config'))
            $files = @(Get-ConfigFiles | Where-Object { $frameworkFiles -notcontains $_ })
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
                if (-not ($Sections | Where-Object { $_ -ieq $name })) { continue }
                if ($Only.Count -gt 0 -and -not ($Only -contains "$file|$name")) { continue }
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
                        $covered = $readers | Where-Object { $_ -ieq $a -or $_ -ieq 'BUILTIN\IIS_IUSRS' -or $_ -ieq 'Everyone' }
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
            if (@($fileRows | Where-Object { $_.Action -like 'Error*' }).Count -gt 0) {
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
}

process {
    if ($null -eq $InputObject) { return }
    if ($InputObject -is [string]) { [void](Get-Target -Name $InputObject); return }
    $computer = Get-Property -Object $InputObject -Names @('ComputerName', 'PSComputerName')
    $file = Get-Property -Object $InputObject -Names @('File')
    $name = Get-Property -Object $InputObject -Names @('Section')
    if ($InputObject.PSObject.Properties['Section'] -and $InputObject.PSObject.Properties['File']) {
        # A finding from Find-PlaintextConfigSecret.
        $where = Get-Property -Object $InputObject -Names @('Where')
        $problem = if (-not $name) { 'it is not in a configuration section that can be encrypted, for example a JSON file' } else { Get-SectionProblem -Name $name }
        if ($InputObject.PSObject.Properties['CanProtect'] -and -not $InputObject.CanProtect -and -not $problem) { $problem = 'Find-PlaintextConfigSecret marked it as one that cannot be encrypted' }
        if ($problem) { Write-Warning -Message "Skipped $file $where on $(if ($computer) { $computer } else { 'this server' }): $problem"; return }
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
    Assert-DesktopEdition -ComputerName @($targets.Keys) -Message 'Run this from Windows PowerShell 5.1 (powershell.exe). The protected configuration providers do not work in PowerShell 7.'
    $allComputers = @($targets.Keys | Where-Object { $_ })
    $targetsText = if ($allComputers.Count -gt 0) { $allComputers -join ', ' } else { "$env:COMPUTERNAME (local)" }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

    # One remoting call for every group of servers that were given the same files and sections.
    $groups = @($targets.Keys | Group-Object -Property { $t = $targets[$_]; (@($t.Paths | Sort-Object) -join '|') + '#' + (@($t.Only | Sort-Object) -join '|') })
    function Invoke-Groups([string]$Mode) {
        $all = New-Object -TypeName 'System.Collections.Generic.List[object]'
        $missing = New-Object -TypeName 'System.Collections.Generic.List[string]'
        foreach ($g in $groups) {
            $t = $targets[$g.Group[0]]
            $only = @($t.Only)
            $sections = if ($only.Count -gt 0) { @($only | ForEach-Object { ($_ -split '\|')[-1] } | Sort-Object -Unique) } else { $Section }
            $options = @{ Mode = $Mode; Path = @($t.Paths); Section = $sections; Only = $only; ProviderName = $ProviderName; Unprotect = [bool]$Unprotect; GrantAppPoolAccess = [bool]$GrantAppPoolAccess; Stamp = $stamp }
            $run = Invoke-RemoteWorker -ComputerName @($g.Group | Where-Object { $_ }) -Worker $Worker -Options $options -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
            foreach ($r in $run.Results) { foreach ($row in @($r.Rows)) { $row | Add-Member -NotePropertyName ComputerName -NotePropertyValue $r.ComputerName -Force }; $all.Add($r) }
            foreach ($m in $run.Missing) { $missing.Add($m) }
        }
        return [pscustomobject]@{ Results = $all.ToArray(); Missing = $missing.ToArray() }
    }
    function Write-ServerResult($Result) {
        Write-Host -Object ''
        $what = if ($Result.Provider) { "provider $($Result.Provider) ($($Result.ProviderType)$(if ($Result.Container) { ", key $($Result.Container)" }))" } else { '' }
        Write-Host -Object "=== $($Result.ComputerName) $what ===" -ForegroundColor Cyan
        if ($Result.Error) { Write-Host -Object "Error: $($Result.Error)" -ForegroundColor Red }
        $r = @($Result.Rows)
        if ($r.Count -gt 0) { $r | Sort-Object -Property File, Section | Format-Table -AutoSize -Wrap -Property File, Section, Provider, Action | Out-String -Width 220 | Write-Host }
        elseif (-not $Result.Error) { Write-Host -Object 'No matching sections found.' }
        foreach ($w in $Result.Warnings) { Write-Host -Object "  $w" -ForegroundColor DarkYellow }
    }
    function Get-Output([object[]]$Rows) {
        foreach ($x in @($Rows | Sort-Object -Property ComputerName, File, Section)) {
            [pscustomobject]@{ PSTypeName = 'ServerGuard.ConfigSectionChange'; ComputerName = $x.ComputerName; Server = $x.Server; File = $x.File; Section = $x.Section; Provider = $x.Provider; Action = $x.Action }
        }
    }

    Write-Host -Object "Checking $targetsText ..." -ForegroundColor Cyan
    $discovered = Invoke-Groups -Mode 'Discover'
    foreach ($r in $discovered.Results) { Write-ServerResult -Result $r }

    $problems = @($discovered.Missing | ForEach-Object { "$_ did not answer." }) +
                @($discovered.Results | Where-Object { $_.Error } | ForEach-Object { "$($_.ComputerName): $($_.Error)" })
    if ($problems.Count -gt 0) {
        foreach ($p in $problems) { Write-Warning -Message $p }
        throw 'Nothing was changed. Fix the problems above and run the command again.'
    }
    $hashes = @($discovered.Results | Where-Object { $_.KeyHash } | ForEach-Object { $_.KeyHash } | Sort-Object -Unique)
    if ($hashes.Count -gt 1) {
        Write-Warning -Message 'The servers have different RSA keys for this provider. That is fine while each server only reads its own files, but a file encrypted on one server can''t be read on another. Use Set-ConfigRsaKey or Copy-ConfigRsaKey to give them the same key.'
    }

    $verb = if ($Unprotect) { 'decrypt' } else { 'encrypt' }
    $allRows = @($discovered.Results | ForEach-Object { $_.Rows })
    $pending = @($allRows | Where-Object { $_.Action -like 'Will *' })
    if ($pending.Count -eq 0) {
        Write-Host -Object "Nothing to $verb." -ForegroundColor Green
        Get-Output -Rows $allRows
        return
    }
    if ($Unprotect) { Write-Warning -Message 'The decrypted sections will be written to disk in plain text.' }
    if (-not $PSCmdlet.ShouldProcess($targetsText, "$((Get-Culture).TextInfo.ToTitleCase($verb)) $($pending.Count) sections")) { return }

    $applied = Invoke-Groups -Mode 'Apply'
    foreach ($r in $applied.Results) {
        Write-ServerResult -Result $r
        if ($r.BackupFolder) { Write-Host -Object "  Backups: $($r.BackupFolder)" -ForegroundColor DarkGray }
    }
    $rows = @($applied.Results | ForEach-Object { $_.Rows })
    $logFile = Write-ResultLog -Path $LogFolder -BaseName 'ProtectConfigSection' -Stamp $stamp -Rows $rows -Property ComputerName, Server, File, Section, Provider, Action
    Write-Host -Object "Log: $logFile" -ForegroundColor Cyan
    Get-Output -Rows $rows

    $failed = @($applied.Missing) + @($applied.Results | Where-Object { $_.Error } | ForEach-Object { $_.ComputerName }) +
              @($rows | Where-Object { $_.Action -like 'Error*' -or $_.Action -like 'Not written*' } | ForEach-Object { $_.ComputerName })
    $failed = @($failed | Sort-Object -Unique)
    if ($failed.Count -gt 0) { throw "The run did not complete on: $($failed -join ', '). Fix the cause and run the same command again. Sections that are already done are skipped." }
}
