# This file is generated from Module/ServerGuard/Public/IIS/Get-ConfigRsaKey.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Lists the RSA protected configuration providers on one or more IIS servers, with the key behind each one.

.DESCRIPTION
    ASP.NET protected configuration encrypts sections such as connectionStrings with a provider. An RSA provider
    keeps its key in a Windows machine key container. This command returns one object per RSA provider defined in
    the .NET Framework machine.config and root web.config files on each server, with:
      * the key container and its key size, and whether the key can be exported
      * a short fingerprint of the public key, so you can see whether farm members have the same key
      * the accounts that can read the key
      * whether it is the default provider
    Keys smaller than 2048 bits are flagged in the Note. Nothing is changed.

    Use Get-ProtectedConfigSection to see which sections each provider protects, Set-ConfigRsaKey to move
    sections to a new key, and Copy-ConfigRsaKey to copy a key to another server. A provider can be piped to
    Copy-ConfigRsaKey as the source of the copy.

    Run it from Windows PowerShell 5.1, or with -ComputerName. The RSA provider does not work in PowerShell 7.

.PARAMETER ComputerName
    Servers to read through PowerShell remoting. Without it the local server is read. Accepts pipeline input,
    including objects with a ComputerName property.

.PARAMETER Provider
    Optional. Only return these providers. Wildcards are allowed.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    Get-ConfigRsaKey
    Lists the RSA providers on this server and the key behind each one.

.EXAMPLE
    Get-ConfigRsaKey -ComputerName WEB01.contoso.com, WEB02.contoso.com | Sort-Object -Property Provider | Format-Table -Property Provider, ComputerName, KeySize, KeyHash
    Compares the keys of two farm members. Members that share encrypted files need the same KeyHash.

.EXAMPLE
    Get-ConfigRsaKey -ComputerName $farm | Where-Object { $_.KeySize -lt 2048 }
    Finds keys smaller than 2048 bits.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('Server', 'PSComputerName', 'CN')]
    [string[]]$ComputerName,

    [SupportsWildcards()]
    [string[]]$Provider,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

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

$OutputFormats = @{
    'ServerGuard.ConfigRsaKey' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.ConfigRsaKey</Name>
            <ViewSelectedBy><TypeName>ServerGuard.ConfigRsaKey</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Provider</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Default</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Container</Label></TableColumnHeader>
                    <TableColumnHeader><Label>KeySize</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Exportable</Label></TableColumnHeader>
                    <TableColumnHeader><Label>KeyHash</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Note</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Provider</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>IsDefault</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Container</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>KeySize</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Exportable</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>KeyHash</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Note</PropertyName></TableColumnItem>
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
    Register-OutputFormat -TypeName 'ServerGuard.ConfigRsaKey'
    $computers = New-Object -TypeName 'System.Collections.Generic.List[string]'

#region Worker: runs on each target server (locally or through Invoke-Command) -------------------------------
$Worker = {
    param(
        # Mode: 'Discover' (read-only), 'ImportKey', 'RemoveKey' or 'Apply'
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    $Mode          = [string]$Options['Mode']
    $Path          = [string[]]@($Options['Path'] | Where-Object { $_ })
    $ProviderName  = [string]$Options['ProviderName']
    $ContainerName = [string]$Options['ContainerName']
    $KeySize       = [int]$Options['KeySize']
    $FromProvider  = [string[]]@($Options['FromProvider'] | Where-Object { $_ })
    $GrantAccount  = [string[]]@($Options['GrantAccount'] | Where-Object { $_ })
    $AppPoolAccess = [bool]$Options['AppPoolAccess']
    $SetDefault    = [bool]$Options['SetDefault']
    $Exportable    = [bool]$Options['Exportable']
    $KeyBlob       = [string]$Options['KeyBlob']
    $Stamp         = [string]$Options['Stamp']
    # "file|section" entries: when given, only those sections are reported or moved.
    $Only          = [string[]]@($Options['Only'] | Where-Object { $_ })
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
    $out.DefaultProvider = (@($defaultProviders | ForEach-Object { $_.Name } | Sort-Object -Unique) -join ', ')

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
                if (@($fileSections | Where-Object { $_.Action -like 'Error*' }).Count -gt 0) {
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
    foreach ($c in @($ComputerName)) { if ($c -and -not $computers.Contains($c)) { $computers.Add($c) } }
}

end {
    if (-not $accepted) { return }
    Assert-DesktopEdition -ComputerName $computers.ToArray() -Message 'Run this from Windows PowerShell 5.1 (powershell.exe) to read this server. The RSA protected configuration provider does not work in PowerShell 7.'
    $run = Invoke-RemoteWorker -ComputerName $computers.ToArray() -Worker $Worker -Options @{ Mode = 'Discover'; ProvidersOnly = $true } -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
    foreach ($m in $run.Missing) { Write-Error -Message "$m did not answer." -ErrorAction $callerErrorAction }
    foreach ($r in $run.Results) {
        if ($r.Error) { Write-Error -Message "$($r.ComputerName): $($r.Error)" -ErrorAction $callerErrorAction; continue }
        foreach ($w in @($r.Warnings)) { if ($w) { Write-Warning -Message "$($r.ComputerName): $w" } }
        $defaults = @($r.DefaultProvider -split ',\s*' | Where-Object { $_ })
        # A provider is usually defined in several machine.config files (32 and 64 bit, v2.0 and v4.0): one object for each.
        foreach ($g in @($r.Providers | Where-Object { $_.Type -eq 'RSA' } | Group-Object -Property Provider, Container | Sort-Object -Property Name)) {
            $p = $g.Group[0]
            if ($Provider -and -not @($Provider | Where-Object { $p.Provider -like $_ }).Count) { continue }
            [pscustomobject]@{
                PSTypeName = 'ServerGuard.ConfigRsaKey'
                ComputerName = $r.ComputerName; Server = $p.Server; Provider = $p.Provider; IsDefault = ($defaults -contains $p.Provider)
                Container = $p.Container; Store = $p.Store; KeySize = $p.KeySize; Exportable = $p.Exportable; KeyHash = $p.KeyHash
                Readers = @($p.Readers -split ';\s*' | Where-Object { $_ }); Note = $p.Note
                DefinedIn = @($g.Group | ForEach-Object { $_.DefinedIn } | Sort-Object -Unique)
            }
        }
    }
}
