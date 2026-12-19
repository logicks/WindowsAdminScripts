# This file is generated from Module/WindowsAdminScripts/Public/IIS/Get-ProtectedConfigSection.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Lists the encrypted ASP.NET configuration sections on one or more IIS servers, with the provider and key size
    that protect each one.

.DESCRIPTION
    Finds every section encrypted with protected configuration in the .NET Framework machine.config and root
    web.config files and in every web.config under the IIS sites (or under -Path). It returns one object per
    section, with the provider, whether that is an RSA or DPAPI provider, and for RSA the key container and its
    key size. Nothing is decrypted and nothing is changed.

    Pipe the sections to Set-ConfigRsaKey to move exactly those sections to a new key, for example every section
    that uses a key smaller than 2048 bits.

    Run it from Windows PowerShell 5.1, or with -ComputerName. The RSA provider does not work in PowerShell 7.

.PARAMETER ComputerName
    Servers to read through PowerShell remoting. Without it the local server is read. Accepts pipeline input,
    including objects with a ComputerName property such as the output of Get-IisApplication.

.PARAMETER Path
    Optional. Files or folders to read instead of automatic discovery. Folders are searched recursively for
    web.config files. Accepts the PhysicalPath property of piped objects, so only the apps piped in are read.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    Get-ProtectedConfigSection
    Lists the encrypted sections on this server and the key behind each one.

.EXAMPLE
    Get-ProtectedConfigSection -ComputerName $farm | Where-Object KeySize -lt 2048 | Set-ConfigRsaKey -KeySize 3072 -WhatIf
    Shows how the sections that use a key smaller than 2048 bits would move to a new 3072-bit key.

.EXAMPLE
    Get-IisApplication -ComputerName $farm -Site Billing | Get-ProtectedConfigSection
    Lists the encrypted sections of the Billing site on every farm member.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('Server', 'PSComputerName', 'CN')]
    [string[]]$ComputerName,

    [Parameter(ValueFromPipelineByPropertyName = $true)]
    [Alias('PhysicalPath')]
    [string[]]$Path,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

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

$OutputFormats = @{
    'WindowsAdminScripts.ProtectedConfigSection' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>WindowsAdminScripts.ProtectedConfigSection</Name>
            <ViewSelectedBy><TypeName>WindowsAdminScripts.ProtectedConfigSection</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Section</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Provider</Label></TableColumnHeader>
                    <TableColumnHeader><Label>KeySize</Label></TableColumnHeader>
                    <TableColumnHeader><Label>File</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Section</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Provider</PropertyName></TableColumnItem>
                            <TableColumnItem><ScriptBlock>if ($_.KeySize) { $_.KeySize }</ScriptBlock></TableColumnItem>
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
    # Errors for single servers follow the caller's -ErrorAction, while the script itself stops on any error.
    $callerErrorAction = $ErrorActionPreference
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $accepted = Confirm-Disclaimer -Accepted:$AcceptDisclaimer
    Register-OutputFormat -TypeName 'WindowsAdminScripts.ProtectedConfigSection'
    # Computer name -> the paths piped in for it. An empty list means automatic discovery.
    $targets = [ordered]@{}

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
    $names = if ($ComputerName) { @($ComputerName) } else { @('') }
    foreach ($c in $names) {
        if (-not $targets.Contains($c)) { $targets[$c] = New-Object -TypeName 'System.Collections.Generic.List[string]' }
        foreach ($p in @($Path)) { if ($p -and -not $targets[$c].Contains($p)) { $targets[$c].Add($p) } }
    }
}

end {
    if (-not $accepted) { return }
    $localNames = @('', '.', 'localhost', $env:COMPUTERNAME, "$env:COMPUTERNAME.$env:USERDNSDOMAIN")
    if (@($targets.Keys | Where-Object -FilterScript { $localNames -contains $_ }).Count -gt 0 -and $PSVersionTable.PSEdition -ne 'Desktop') {
        throw 'Run this from Windows PowerShell 5.1 (powershell.exe) to read this server. The RSA protected configuration provider does not work in PowerShell 7.'
    }
    # One remoting call for every group of servers that have the same paths.
    foreach ($g in @($targets.Keys | Group-Object -Property { @($targets[$_] | Sort-Object) -join '|' })) {
        $computers = @($g.Group | Where-Object -FilterScript { $_ })
        $run = Invoke-RemoteWorker -ComputerName $computers -Worker $Worker -Options @{ Mode = 'Discover'; Path = @($targets[$g.Group[0]]) } -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
        foreach ($m in $run.Missing) { Write-Error -Message "$m did not answer." -ErrorAction $callerErrorAction }
        foreach ($r in $run.Results) {
            if ($r.Error) { Write-Error -Message "$($r.ComputerName): $($r.Error)" -ErrorAction $callerErrorAction; continue }
            foreach ($w in @($r.Warnings)) { if ($w) { Write-Warning -Message "$($r.ComputerName): $w" } }
            foreach ($s in @($r.Sections | Sort-Object -Property File, Section)) {
                $note = if ($s.Action -like 'Skipped*') { $s.Action -replace '^Skipped: ', '' } else { '' }
                [pscustomobject]@{
                    PSTypeName = 'WindowsAdminScripts.ProtectedConfigSection'
                    ComputerName = $r.ComputerName; Server = $s.Server; File = $s.File; Section = $s.Section
                    Provider = $s.Provider; Type = $s.Type; Container = $s.Container; KeySize = $s.KeySize; Note = $note
                }
            }
        }
    }
}
