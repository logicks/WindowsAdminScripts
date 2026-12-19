# This file is generated from Module/ServerGuard/Public/IIS/Copy-ConfigRsaKey.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Copies an RSA protected configuration key from one IIS server, or from an exported key file, to other servers.

.DESCRIPTION
    A web farm needs the same RSA key on every member when the members share encrypted configuration. When you add
    a server to the farm, or rebuild one, it needs a copy of the key the others already have. This script copies it.

    1. It reads the key from -SourceComputer (the local server by default), or from an XML file made with
       "aspnet_regiis -px <container> <file> -pri". The key must be exportable. Keys made by Set-ConfigRsaKey.ps1
       are only exportable when it ran with -Exportable.
    2. It checks every target first. It stops before anything is changed if a target can't be reached, isn't
       elevated, or already has a container with that name that holds a different key.
    3. It imports the key into a machine key container with the same name on each target. Targets that already have
       the same key are left as they are. The copy is not exportable unless you add -Exportable.
    4. It gives read access to the key to SYSTEM, Administrators, any -GrantAccount accounts and, with
       -GrantAppPoolAccess, every app pool identity in IIS on that target.
    5. With -ProviderName it also registers that provider on each target, in every .NET Framework machine.config,
       with the same settings as on the source. Targets that already have it are left as they are.

    The key travels from the source to this machine and on to the targets inside the encrypted PowerShell remoting
    session. It is never written to disk, except for the key file you give with -KeyFile.

PIPELINE
    Pipe one provider from Get-ConfigRsaKey to use it as the source: its server, container and provider name.
    Pipe server names to use them as the targets. It returns one object per target, and always writes a CSV audit
    log to -LogFolder.

.PARAMETER InputObject
    One provider from Get-ConfigRsaKey as the source, or server names as the targets.

.PARAMETER ContainerName
    Name of the machine key container to copy, for example NetFrameworkConfigurationKey. Not needed when
    -ProviderName is given: the container is then read from the provider's settings on the source.

.PARAMETER ProviderName
    Also register this provider on the targets, with the settings it has on the source.

.PARAMETER SourceComputer
    The server to copy the key from. Default: this server.

.PARAMETER KeyFile
    Copy the key from an XML file exported with "aspnet_regiis -px <container> <file> -pri", instead of from a
    server. Delete the file once you're done: it holds the private key.

.PARAMETER ComputerName
    The servers to copy the key to. Server names piped in are added to them.

.PARAMETER GrantAccount
    Extra accounts to give read access to the key on each target.

.PARAMETER GrantAppPoolAccess
    Give every app pool identity in IIS on each target read access to the key.

.PARAMETER Exportable
    Mark the copies as exportable.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on the source and every target.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER LogFolder
    Where the CSV audit log is written on the machine running the script. It holds no keys.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Copy-ConfigRsaKey.ps1 -SourceComputer WEB01.contoso.com -ComputerName WEB03.contoso.com -ProviderName RsaConfigProvider4096 -GrantAppPoolAccess -WhatIf
    Checks that the key behind RsaConfigProvider4096 on WEB01 can be copied to a new farm member WEB03.

.EXAMPLE
    .\Copy-ConfigRsaKey.ps1 -SourceComputer WEB01.contoso.com -ComputerName WEB03.contoso.com, WEB04.contoso.com -ContainerName NetFrameworkConfigurationKey -GrantAppPoolAccess
    Copies the default key from WEB01 to two servers and lets their app pools read it.

.EXAMPLE
    Get-ConfigRsaKey -ComputerName WEB01.contoso.com -Provider RsaConfigProvider4096 | Copy-ConfigRsaKey -ComputerName WEB03.contoso.com -GrantAppPoolAccess
    Copies the key behind RsaConfigProvider4096 from WEB01 to WEB03, and registers the provider there.

.EXAMPLE
    'WEB03.contoso.com', 'WEB04.contoso.com' | Copy-ConfigRsaKey -SourceComputer WEB01.contoso.com -ContainerName NetFrameworkConfigurationKey -WhatIf
    Checks that the default key on WEB01 can be copied to two new servers.

.EXAMPLE
    .\Copy-ConfigRsaKey.ps1 -KeyFile 'D:\Secure\farmkey.xml' -ContainerName FarmConfigKey -ComputerName WEB03.contoso.com
    Copies a key that was exported with aspnet_regiis -px -pri.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(ValueFromPipeline = $true)]
    [object]$InputObject,

    [ValidatePattern('^[A-Za-z0-9_.-]+$')]
    [string]$ContainerName,

    [string]$ProviderName,

    [string]$SourceComputer,

    [string]$KeyFile,

    [string[]]$ComputerName,

    [string[]]$GrantAccount,

    [switch]$GrantAppPoolAccess,

    [switch]$Exportable,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [string]$LogFolder = (Join-Path -Path (Get-Location).Path -ChildPath 'ConfigRsaKeyLogs'),

    [switch]$AcceptDisclaimer
)

begin {

#region Shared helpers (from Module/ServerGuard/Private)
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
    'ServerGuard.ConfigRsaKeyCopy' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.ConfigRsaKeyCopy</Name>
            <ViewSelectedBy><TypeName>ServerGuard.ConfigRsaKeyCopy</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Container</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Action</Label></TableColumnHeader>
                    <TableColumnHeader><Label>ProviderState</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Read access</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Container</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Action</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>ProviderState</PropertyName></TableColumnItem>
                            <TableColumnItem><ScriptBlock>$_.Accounts -join &apos;, &apos;</ScriptBlock></TableColumnItem>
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
Register-OutputFormat -TypeName 'ServerGuard.ConfigRsaKeyCopy'
$LogFolder = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LogFolder)
$targets = New-Object -TypeName 'System.Collections.Generic.List[string]'
foreach ($c in @($ComputerName)) { if ($c -and -not $targets.Contains($c)) { $targets.Add($c) } }
$sources = New-Object -TypeName 'System.Collections.Generic.List[object]'
#region Worker: runs on the source and on each target ---------------------------------------------------------
$Worker = {
    param(
        # Mode: 'Export', 'Discover' or 'Import'
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    $Mode          = [string]$Options['Mode']
    $ContainerName = [string]$Options['ContainerName']
    $ProviderName  = [string]$Options['ProviderName']
    $ProviderAttrs = $Options['ProviderAttributes']
    $KeyBlob       = [string]$Options['KeyBlob']
    $KeyHash       = [string]$Options['KeyHash']
    $GrantAccount  = [string[]]@($Options['GrantAccount'] | Where-Object { $_ })
    $AppPoolAccess = [bool]$Options['GrantAppPoolAccess']
    $Exportable    = [bool]$Options['Exportable']
    $Stamp         = [string]$Options['Stamp']

    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out = [pscustomobject]@{
        Server = $env:COMPUTERNAME; Container = $ContainerName; Exists = $false; KeySize = 0; KeyHash = ''; Exportable = $false
        KeyBlob = ''; ProviderAttributes = $null; ProviderState = ''; Accounts = @(); Action = ''; Warnings = @(); Error = ''
    }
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

    function Get-ProviderNode([string]$Name) {
        foreach ($f in @(Get-FrameworkConfigFiles -Names @('machine.config', 'web.config'))) {
            $x = New-Object -TypeName System.Xml.XmlDocument
            $x.Load($f)
            foreach ($n in @($x.SelectNodes('/configuration/configProtectedData/providers/add'))) { if ($n.GetAttribute('name') -eq $Name) { return $n } }
        }
        return $null
    }

    try {
        if ($Mode -eq 'Export') {
            if ($ProviderName) {
                $node = Get-ProviderNode -Name $ProviderName
                if (-not $node) { throw "The provider $ProviderName is not defined on this server." }
                if ($node.GetAttribute('type') -notlike '*RsaProtectedConfigurationProvider*') { throw "The provider $ProviderName is not an RSA provider." }
                if ($node.GetAttribute('useMachineContainer') -eq 'false') { throw "The provider $ProviderName uses a user key container, which can't be copied this way." }
                $attrs = [ordered]@{}
                foreach ($a in @($node.Attributes)) { $attrs[$a.Name] = $a.Value }
                $out.ProviderAttributes = $attrs
                $c = $node.GetAttribute('keyContainerName')
                if (-not $c) { $c = 'NetFrameworkConfigurationKey' }
                if ($ContainerName -and $ContainerName -ne $c) { throw "The provider $ProviderName uses the container $c, not $ContainerName." }
                $ContainerName = $c
                $out.Container = $c
            }
            $info = Get-ContainerInfo -Container $ContainerName
            if (-not $info.Exists) { throw "The key container $ContainerName does not exist on this server.$(if ($info.Error) { " $($info.Error)" })" }
            if (-not $info.Exportable) { throw "The key in $ContainerName can't be exported. Copy it from a server where it is exportable, or create a new exportable key on every member with Set-ConfigRsaKey.ps1 -Exportable." }
            $rsa = New-Object -TypeName System.Security.Cryptography.RSACryptoServiceProvider -ArgumentList @(, (New-CspParameters -Container $ContainerName -Existing $true))
            try {
                $rsa.PersistKeyInCsp = $true
                $out.KeyBlob = [Convert]::ToBase64String($rsa.ExportCspBlob($true))
            }
            finally { $rsa.Dispose() }
            $out.Exists = $true; $out.KeySize = $info.KeySize; $out.KeyHash = $info.KeyHash; $out.Exportable = $true
            return $out
        }

        # ---- Discover and Import on a target ----
        $info = Get-ContainerInfo -Container $ContainerName
        $out.Exists = $info.Exists; $out.KeySize = $info.KeySize; $out.KeyHash = $info.KeyHash; $out.Exportable = $info.Exportable
        if (-not $info.Exists -and $info.Error) { throw "The key container $ContainerName could not be checked: $($info.Error)" }
        if ($info.Exists -and $info.KeyHash -ne $KeyHash) { throw "The key container $ContainerName already exists here with a different key. Nothing was changed. Remove it first (aspnet_regiis -pz $ContainerName) if nothing uses it." }

        if ($ProviderName) {
            $existing = Get-ProviderNode -Name $ProviderName
            if (-not $existing) { $out.ProviderState = 'Will register' }
            elseif ($existing.GetAttribute('keyContainerName') -ne $ContainerName) { throw "A provider named $ProviderName is already defined here with the container $($existing.GetAttribute('keyContainerName'))." }
            else { $out.ProviderState = 'Already registered' }
        }

        $accounts = New-Object -TypeName 'System.Collections.Generic.List[string]'
        foreach ($a in $GrantAccount) { $accounts.Add($a) }
        if ($AppPoolAccess) {
            $config = Join-Path -Path $env:windir -ChildPath 'System32\inetsrv\config\applicationHost.config'
            if (Test-Path -LiteralPath $config -PathType Leaf) {
                $x = New-Object -TypeName System.Xml.XmlDocument
                $x.Load($config)
                $defaults = $x.SelectSingleNode('/configuration/system.applicationHost/applicationPools/applicationPoolDefaults/processModel')
                foreach ($p in @($x.SelectNodes('/configuration/system.applicationHost/applicationPools/add'))) {
                    $pm = $p.SelectSingleNode('processModel')
                    $idType = if ($pm -and $pm.GetAttribute('identityType')) { $pm.GetAttribute('identityType') } elseif ($defaults -and $defaults.GetAttribute('identityType')) { $defaults.GetAttribute('identityType') } else { 'ApplicationPoolIdentity' }
                    switch ($idType) {
                        'ApplicationPoolIdentity' { $accounts.Add("IIS APPPOOL\$($p.GetAttribute('name'))") }
                        'NetworkService'          { $accounts.Add('NT AUTHORITY\NETWORK SERVICE') }
                        'LocalService'            { $accounts.Add('NT AUTHORITY\LOCAL SERVICE') }
                        'SpecificUser'            { if ($pm -and $pm.GetAttribute('userName')) { $accounts.Add($pm.GetAttribute('userName')) } }
                    }
                }
            }
            else { $warnings.Add('IIS is not installed here, so no app pool accounts were found.') }
        }
        $out.Accounts = @($accounts | Sort-Object -Unique)
        $out.Action = if ($info.Exists) { 'Already has the key' } else { 'Will copy the key' }
        if ($Mode -eq 'Discover') { $out.Warnings = @($warnings | Select-Object -Unique); return $out }

        # Import
        if (-not $info.Exists) {
            $cp = New-CspParameters -Container $ContainerName -Existing $false
            if (-not $Exportable) { $cp.Flags = $cp.Flags -bor [System.Security.Cryptography.CspProviderFlags]::UseNonExportableKey }
            $blob = [Convert]::FromBase64String($KeyBlob)
            $rsa = New-Object -TypeName System.Security.Cryptography.RSACryptoServiceProvider -ArgumentList @([int]$Options['KeySize'], $cp)
            try {
                $rsa.PersistKeyInCsp = $true
                $rsa.ImportCspBlob($blob)
            }
            finally { $rsa.Dispose() }
            $containerCache.Remove($ContainerName)
            $check = Get-ContainerInfo -Container $ContainerName
            if ($check.KeyHash -ne $KeyHash) { throw 'the imported key does not match the source key' }
            $out.Action = 'Copied'
        }
        $out.Accounts = @(Grant-KeyAccess -Container $ContainerName -Accounts @($accounts))

        if ($ProviderName -and $out.ProviderState -eq 'Will register') {
            $backupFolder = Join-Path -Path $env:ProgramData -ChildPath "ConfigRsaKeyCopy\$Stamp"
            foreach ($f in @(Get-FrameworkConfigFiles -Names @('machine.config'))) {
                $doc = New-Object -TypeName System.Xml.XmlDocument
                $doc.PreserveWhitespace = $true
                $doc.Load($f)
                $providers = $doc.SelectSingleNode('/configuration/configProtectedData/providers')
                if (-not $providers) { $warnings.Add("$f has no configProtectedData/providers element, so the provider was not registered there."); continue }
                $add = $doc.CreateElement('add')
                $version = if ($f -like '*\v2.0.50727\*') { '2.0.0.0' } else { '4.0.0.0' }
                foreach ($k in $ProviderAttrs.Keys) {
                    $v = [string]$ProviderAttrs[$k]
                    if ($k -eq 'type') { $v = $v -replace 'Version=\d+\.\d+\.\d+\.\d+', "Version=$version" }
                    $add.SetAttribute($k, $v)
                }
                $last = $providers.LastChild
                if ($last -and $last.NodeType -eq 'Whitespace' -and $last.PreviousSibling -and $last.PreviousSibling.PreviousSibling -and $last.PreviousSibling.PreviousSibling.NodeType -eq 'Whitespace') {
                    [void]$providers.InsertBefore($doc.CreateWhitespace($last.PreviousSibling.PreviousSibling.Value), $last)
                    [void]$providers.InsertBefore($add, $last)
                }
                else { [void]$providers.AppendChild($add) }
                if (-not (Test-Path -LiteralPath $backupFolder)) {
                    New-Item -ItemType Directory -Path $backupFolder -Force -WhatIf:$false -Confirm:$false | Out-Null
                    & icacls.exe $backupFolder '/inheritance:r' '/grant:r' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
                }
                Copy-Item -LiteralPath $f -Destination (Join-Path -Path $backupFolder -ChildPath (($f -replace '^.*Microsoft\.NET\\', '') -replace '\\', '_')) -Force -WhatIf:$false -Confirm:$false
                Save-XmlPreservingFormat -Doc $doc -File $f
            }
            $out.ProviderState = 'Registered'
        }
    }
    catch { $out.Error = $_.Exception.Message }
    $out.Warnings = @($warnings | Select-Object -Unique)
    return $out
}
#endregion
}

process {
    if ($null -eq $InputObject) { return }
    if ($InputObject -is [string]) { if (-not $targets.Contains($InputObject)) { $targets.Add($InputObject) }; return }
    $p = $InputObject.PSObject.Properties
    if ($p['Container'] -and $p['Provider'] -and $p['KeyHash']) {
        # A provider from Get-ConfigRsaKey: the source of the copy.
        $sources.Add([pscustomobject]@{ ComputerName = [string]$InputObject.ComputerName; Container = [string]$InputObject.Container; Provider = [string]$InputObject.Provider })
        return
    }
    if ($p['ComputerName'] -and $InputObject.ComputerName) { if (-not $targets.Contains([string]$InputObject.ComputerName)) { $targets.Add([string]$InputObject.ComputerName) }; return }
    throw "Can't use the piped object: it is not a provider from Get-ConfigRsaKey, a server name or an object with a ComputerName property."
}

end {
if (-not $accepted) { return }
if ($sources.Count -gt 0) {
    $distinct = @($sources | Select-Object -Property ComputerName, Container -Unique)
    if ($distinct.Count -gt 1) { throw "Copy one key at a time. The piped providers name $($distinct.Count) keys: $(($distinct | ForEach-Object { "$($_.Container) on $($_.ComputerName)" }) -join ', ')." }
    if ($KeyFile) { throw 'A piped provider is the source of the copy, so -KeyFile can''t be used with it.' }
    if ($SourceComputer -and $SourceComputer -ne $sources[0].ComputerName) { throw "The piped provider is on $($sources[0].ComputerName), but -SourceComputer names $SourceComputer." }
    $SourceComputer = $sources[0].ComputerName
    if (-not $ContainerName) { $ContainerName = $sources[0].Container }
    if (-not $ProviderName) { $ProviderName = @($sources | ForEach-Object { $_.Provider } | Select-Object -First 1)[0] }
}
$ComputerName = $targets.ToArray()
if ($ComputerName.Count -eq 0) { throw 'Name the servers to copy the key to with -ComputerName, or pipe their names in.' }
if (-not $ContainerName -and -not $ProviderName) { throw 'Name the key with -ContainerName, or the provider that uses it with -ProviderName.' }
if ($KeyFile -and $SourceComputer) { throw 'Copy the key from -SourceComputer or from -KeyFile, not both.' }
if ($KeyFile -and -not $ContainerName) { throw 'With -KeyFile, name the container to create on the targets with -ContainerName.' }
if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Run this script from Windows PowerShell 5.1 (powershell.exe). Setting the key permissions needs it.' }
if ($KeyFile -and $ProviderName) { throw '-ProviderName needs a source server to read the provider settings from, so it does not work with -KeyFile. Register the provider with Set-ConfigRsaKey or by hand.' }

function Invoke-Worker([string[]]$Targets, [hashtable]$Options) {
    $run = Invoke-RemoteWorker -ComputerName $Targets -Worker $Worker -Options $Options -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
    foreach ($m in $run.Missing) { throw "$m did not answer. Nothing was changed." }
    return , @($run.Results)
}
function Get-Output([object[]]$Results) {
    foreach ($r in $Results) {
        [pscustomobject]@{ PSTypeName = 'ServerGuard.ConfigRsaKeyCopy'; ComputerName = $r.ComputerName; Server = $r.Server; Container = $r.Container; Action = $r.Action; ProviderState = $r.ProviderState; Accounts = @($r.Accounts); Error = $r.Error }
    }
}
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

# ---- Read the key ----
if ($KeyFile) {
    $xml = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $KeyFile).ProviderPath)
    $rsa = New-Object -TypeName System.Security.Cryptography.RSACryptoServiceProvider
    try {
        $rsa.PersistKeyInCsp = $false
        $rsa.FromXmlString($xml)
        if ($rsa.PublicOnly) { throw "$KeyFile holds only the public key. Export it again with aspnet_regiis -px <container> <file> -pri." }
        $source = [pscustomobject]@{ Server = $KeyFile; Container = $ContainerName; KeySize = $rsa.KeySize; KeyBlob = [Convert]::ToBase64String($rsa.ExportCspBlob($true)); ProviderAttributes = $null; Error = '' }
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $source | Add-Member -NotePropertyName KeyHash -NotePropertyValue ((-join ($sha.ComputeHash($rsa.ExportCspBlob($false)) | ForEach-Object { $_.ToString('x2') })).Substring(0, 16)) } finally { $sha.Dispose() }
    }
    finally { $rsa.Dispose(); $xml = $null }
}
else {
    $from = if ($SourceComputer) { $SourceComputer } else { $env:COMPUTERNAME }
    Write-Host -Object "Reading the key from $from ..." -ForegroundColor Cyan
    $source = (Invoke-Worker -Targets @($from) -Options @{ Mode = 'Export'; ContainerName = $ContainerName; ProviderName = $ProviderName })[0]
    if ($source.Error) { throw "$($source.Server): $($source.Error)" }
    $ContainerName = $source.Container
}
Write-Host -Object "Key: $ContainerName, $($source.KeySize) bits, fingerprint $($source.KeyHash)"

# ---- Check the targets ----
$baseOptions = @{
    ContainerName = $ContainerName; ProviderName = $ProviderName; ProviderAttributes = $source.ProviderAttributes; KeyHash = $source.KeyHash; KeySize = $source.KeySize
    GrantAccount = $GrantAccount; GrantAppPoolAccess = [bool]$GrantAppPoolAccess; Exportable = [bool]$Exportable; Stamp = $stamp
}
$options = $baseOptions.Clone(); $options.Mode = 'Discover'
$discovered = Invoke-Worker -Targets $ComputerName -Options $options
$discovered | Format-Table -AutoSize -Property ComputerName, Action, ProviderState, @{ Name = 'Read access'; Expression = { $_.Accounts -join ', ' } }, Error | Out-String -Width 220 | Write-Host
foreach ($r in $discovered) { foreach ($w in $r.Warnings) { Write-Warning -Message "$($r.ComputerName): $w" } }
$errors = @($discovered | Where-Object { $_.Error })
if ($errors.Count -gt 0) { throw "Nothing was changed. Fix the problems on: $(($errors | ForEach-Object { $_.ComputerName }) -join ', ')." }

if (-not $PSCmdlet.ShouldProcess($ComputerName -join ', ', "Copy the RSA key $ContainerName$(if ($ProviderName) { " and register the provider $ProviderName" })")) {
    $source.KeyBlob = $null
    return
}

$options = $baseOptions.Clone(); $options.Mode = 'Import'; $options.KeyBlob = $source.KeyBlob
try { $imported = Invoke-Worker -Targets $ComputerName -Options $options }
finally { $options.KeyBlob = $null; $source.KeyBlob = $null }
$imported | Format-Table -AutoSize -Property ComputerName, Action, ProviderState, @{ Name = 'Read access'; Expression = { $_.Accounts -join ', ' } }, Error | Out-String -Width 220 | Write-Host
foreach ($r in $imported) { foreach ($w in $r.Warnings) { Write-Warning -Message "$($r.ComputerName): $w" } }
if ($KeyFile) { Write-Host -Object "Delete $KeyFile once every server has the key. It holds the private key." -ForegroundColor Yellow }
$logFile = Write-ResultLog -Path $LogFolder -BaseName 'CopyConfigRsaKey' -Stamp $stamp -Rows $imported -Property ComputerName, Server, Container, Action, ProviderState, Accounts, Error
Write-Host -Object "Log: $logFile" -ForegroundColor Cyan
Get-Output -Results $imported
$failed = @($imported | Where-Object { $_.Error })
if ($failed.Count -gt 0) { throw "The copy did not complete on: $(($failed | ForEach-Object { $_.ComputerName }) -join ', '). Fix the cause and run the same command again." }
}
