# This file is generated from Module/ServerGuard/Public/IIS/Update-IisBindingCertificate.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Replaces a certificate on every IIS HTTPS binding that uses it, on one or more servers.

.DESCRIPTION
    When a certificate is renewed, every HTTPS binding that uses the old one has to be moved to the new one, on
    every server in the farm. This script does that in one run.

    1. With -PfxPath, it imports the new certificate and its private key into the local machine store on each
       server first. The file is read once on the machine running the script and sent through the encrypted
       remoting session. Without -PfxPath, the new certificate must already be in the store on each server.
    2. It finds every HTTPS binding whose certificate is -OldThumbprint, in IIS and in HTTP.sys.
    3. It checks the new certificate on every server before anything changes: it must be in the store, have its
       private key, be valid now, and cover the host names of the bindings. If any server fails a check, nothing
       is changed anywhere. -Force skips the host name check.
    4. It backs up applicationHost.config to %ProgramData%\UpdateIisBindingCertificate\<date and time> and saves
       the old HTTP.sys settings there too.
    5. It points the bindings to the new certificate through the IIS management API, then checks HTTP.sys and
       updates any SSL setting there that still has the old certificate.
    6. It reads the bindings back and reports the certificate each one now uses.

    The old certificate is left in the store. Remove it once you no longer need it.

    Bindings that use the Centralized Certificate Store are not changed. Replace the .pfx file in the store
    instead.

    Bindings can also be piped in from Get-IisBindingCertificate. Only the bindings piped in are changed, on the
    servers they came from. Piped bindings that use different old certificates are all moved to the new one,
    after one check of every server and one confirmation.

.PARAMETER OldThumbprint
    Thumbprint of the certificate to replace. Accepts the Thumbprint property of piped objects.

.PARAMETER NewThumbprint
    Thumbprint of the new certificate. Not needed with -PfxPath: it is read from the file.

.PARAMETER PfxPath
    Optional. A .pfx file with the new certificate and its private key, to import on each server.

.PARAMETER PfxPassword
    The password of the .pfx file, as a SecureString. You are asked for it when -PfxPath is given without it.

.PARAMETER CertificateStore
    The local machine store for the new certificate: My (default) or WebHosting.

.PARAMETER Site
    Optional. Only change bindings of these IIS sites. Accepts the Site property of piped objects.

.PARAMETER Binding
    Optional. Only change these bindings, given as IIS binding information such as *:443:www.contoso.com.
    Accepts the Binding property of piped objects.

.PARAMETER Force
    Change the bindings even when the new certificate does not cover their host names.

.PARAMETER ComputerName
    Servers to update through PowerShell remoting. Without it the local server is updated. Accepts the
    ComputerName property of piped objects.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER LogFolder
    Folder for the CSV audit log on the machine running the script. A log is written for every run that changes
    something. Default: IisCertificateUpdateLogs in the current folder.

.PARAMETER PassThru
    With -WhatIf, also return the bindings that would change. After a change the results are always returned.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Update-IisBindingCertificate.ps1 -OldThumbprint 4850EF5E0E203308991B524D3557DA8BE60BB5AB -NewThumbprint C328D89B74A84D5584483FF1A1E89BC328465D4E -WhatIf
    Shows which bindings on this server would move to the new certificate, which is already in the store.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Update-IisBindingCertificate.ps1 -ComputerName $farm -OldThumbprint 4850EF5E0E203308991B524D3557DA8BE60BB5AB -PfxPath 'D:\Certs\www2027.pfx'
    Imports the renewed certificate on both servers and moves every binding from the old one to it. You are asked
    for the .pfx password.

.EXAMPLE
    .\Update-IisBindingCertificate.ps1 -OldThumbprint 4850EF5E0E203308991B524D3557DA8BE60BB5AB -NewThumbprint C328D89B74A84D5584483FF1A1E89BC328465D4E -Site 'Shop'
    Moves only the bindings of the Shop site.

.EXAMPLE
    Get-IisBindingCertificate -ComputerName $farm | Where-Object { $_.DaysLeft -lt 30 } | Update-IisBindingCertificate -NewThumbprint C328D89B74A84D5584483FF1A1E89BC328465D4E
    Moves every binding on the farm whose certificate expires within 30 days to the new certificate.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('Thumbprint')]
    [ValidatePattern('^[0-9A-Fa-f\s:]{40,}$')]
    [string]$OldThumbprint,

    [ValidatePattern('^[0-9A-Fa-f\s:]{40,}$')]
    [string]$NewThumbprint,

    [string]$PfxPath,

    [System.Security.SecureString]$PfxPassword,

    [ValidateSet('My', 'WebHosting')]
    [string]$CertificateStore = 'My',

    [Parameter(ValueFromPipelineByPropertyName = $true)]
    [string[]]$Site,

    [Parameter(ValueFromPipelineByPropertyName = $true)]
    [string[]]$Binding,

    [switch]$Force,

    [Parameter(ValueFromPipelineByPropertyName = $true)]
    [Alias('Server', 'PSComputerName', 'CN')]
    [string[]]$ComputerName,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [string]$LogFolder,

    [switch]$PassThru,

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
    'ServerGuard.IisBindingUpdate' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.IisBindingUpdate</Name>
            <ViewSelectedBy><TypeName>ServerGuard.IisBindingUpdate</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Site</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Binding</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Action</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Before</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Now</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Site</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Binding</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Action</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Before</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Now</PropertyName></TableColumnItem>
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
Register-OutputFormat -TypeName 'ServerGuard.IisBindingUpdate'
if (-not $accepted) { return }
# What to change: one entry per old certificate, server and filter, from the parameters or the pipeline.
$requests = New-Object -TypeName 'System.Collections.Generic.List[object]'
if ($NewThumbprint) { $NewThumbprint = ($NewThumbprint -replace '[\s:]', '').ToUpperInvariant() }

$pfxBase64 = ''
if ($PfxPath) {
    if (-not $PfxPassword) { $PfxPassword = Read-Host -Prompt "Password for $PfxPath" -AsSecureString }
    $bytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $PfxPath).ProviderPath)
    $probe = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2Collection
    try { $probe.Import($bytes, (New-Object -TypeName System.Net.NetworkCredential -ArgumentList @('', $PfxPassword)).Password, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet) }
    catch { throw "$PfxPath could not be opened. Check the password. ($($_.Exception.GetBaseException().Message.Trim()))" }
    $leaf = @($probe | Where-Object { $_.HasPrivateKey }) | Select-Object -First 1
    if (-not $leaf) { throw "$PfxPath has no certificate with a private key." }
    if ($NewThumbprint -and $NewThumbprint -ne $leaf.Thumbprint) { throw "-NewThumbprint is $NewThumbprint, but the certificate in $PfxPath is $($leaf.Thumbprint)." }
    $NewThumbprint = $leaf.Thumbprint
    $pfxBase64 = [Convert]::ToBase64String($bytes)
    $bytes = $null
    foreach ($c in $probe) { $c.Reset() }
}
if (-not $NewThumbprint) { throw 'Give the new certificate with -NewThumbprint or -PfxPath.' }

#region Worker: runs on each target server (locally or through Invoke-Command) -------------------------------
$Worker = {
    param(
        # Mode: 'Discover' or 'Apply'
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    $Mode        = [string]$Options['Mode']
    $Old         = [string]$Options['Old']
    $New         = [string]$Options['New']
    $Store       = [string]$Options['Store']
    $Sites       = [string[]]@($Options['Sites'] | Where-Object { $_ })
    $Bindings    = [string[]]@($Options['Bindings'] | Where-Object { $_ })
    $Force       = [bool]$Options['Force']
    $PfxBase64   = [string]$Options['Pfx']
    $PfxPassword = $Options['PfxPassword']
    $Stamp       = [string]$Options['Stamp']

    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; Bindings = @(); Certificate = ''; Imported = $false; Backup = ''; Warnings = @(); Error = '' }
    if (-not $isAdmin) {
        $out.Error = "Session for '$($identity.Name)' is not running with administrator rights on this server."
        return $out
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

    # ---- HTTPS bindings and their certificates ----
    function Get-HttpsBindings {
        foreach ($site in @($iis.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
            foreach ($b in @($site.SelectNodes("bindings/binding[@protocol='https']"))) {
                $info = $b.GetAttribute('bindingInformation')
                $i = $info.LastIndexOf(':')
                $hostName = $info.Substring($i + 1)
                $ipPort = $info.Substring(0, $i)
                $j = $ipPort.LastIndexOf(':')
                $flags = 0
                [void][int]::TryParse($b.GetAttribute('sslFlags'), [ref]$flags)
                [pscustomobject]@{
                    Site = $site.GetAttribute('name'); Node = $b; BindingInformation = $info; HostName = $hostName
                    Ip = $ipPort.Substring(0, $j); Port = $ipPort.Substring($j + 1)
                    Sni = [bool]($flags -band 1); Ccs = [bool]($flags -band 2)
                    ConfigHash = $b.GetAttribute('certificateHash').ToUpperInvariant(); ConfigStore = $b.GetAttribute('certificateStoreName')
                }
            }
        }
    }

    # ---- HTTP.sys certificate bindings ----
    function ConvertFrom-NetshSslCert([string[]]$Lines) {
        # Reads the output of "netsh http show sslcert". The labels are translated, so values are read by
        # position and pattern: the binding (IP and port, host name and port, or CCS port), the certificate hash,
        # the application ID, then the certificate store name. Entries are separated by blank lines.
        $blocks = New-Object -TypeName 'System.Collections.Generic.List[object]'
        $current = New-Object -TypeName 'System.Collections.Generic.List[string]'
        foreach ($line in @($Lines) + @('')) {
            if ([string]::IsNullOrWhiteSpace($line)) {
                if ($current.Count -gt 0) { $blocks.Add($current.ToArray()); $current.Clear() }
                continue
            }
            if ($line -match '^\s{2,}\S.*?:\s') { $current.Add(($line -split ':\s', 2)[1].Trim()) }
        }
        foreach ($values in $blocks) {
            $hashIndex = -1
            for ($k = 0; $k -lt $values.Count; $k++) { if ($values[$k] -match '^[0-9A-Fa-f]{40,}$') { $hashIndex = $k; break } }
            if ($hashIndex -lt 1) { continue }
            $appId = if ($values.Count -gt $hashIndex + 1 -and $values[$hashIndex + 1] -match '^\{[0-9A-Fa-f-]{36}\}$') { $values[$hashIndex + 1] } else { '' }
            $store = if ($values.Count -gt $hashIndex + 2 -and $values[$hashIndex + 2] -match '^[A-Za-z]+$') { $values[$hashIndex + 2] } else { '' }
            [pscustomobject]@{ Binding = $values[0]; Hash = $values[$hashIndex].ToUpperInvariant(); AppId = $appId; Store = $store }
        }
    }

    # ---- Certificate helpers shared by the PKI and IIS workers ----
    function Read-DerLength([byte[]]$Data, [ref]$Pos) {
        $l = [int]$Data[$Pos.Value]; $Pos.Value++
        if ($l -band 0x80) {
            $n = $l -band 0x7F; $l = 0
            for ($k = 0; $k -lt $n; $k++) { $l = ($l -shl 8) -bor $Data[$Pos.Value]; $Pos.Value++ }
        }
        return $l
    }

    function Get-DerChildren([byte[]]$Data, [int]$Start, [int]$End) {
        # Splits the content of a DER structure into its child elements.
        $list = New-Object -TypeName 'System.Collections.Generic.List[object]'
        $pos = $Start
        while ($pos -lt $End -and $pos -lt $Data.Length) {
            $tag = [int]$Data[$pos]; $pos++
            $len = Read-DerLength -Data $Data -Pos ([ref]$pos)
            $list.Add([pscustomobject]@{ Tag = $tag; Start = $pos; End = $pos + $len })
            $pos += $len
        }
        $list.ToArray()
    }

    function Get-SanName([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert, [switch]$IncludeIp) {
        # DNS names from the Subject Alternative Name extension (dNSName is [2]), and IP addresses ([7]) with -IncludeIp.
        $names = New-Object -TypeName 'System.Collections.Generic.List[string]'
        $ext = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | Select-Object -First 1
        if ($ext) {
            try {
                $d = $ext.RawData
                $outer = @(Get-DerChildren -Data $d -Start 0 -End $d.Length)
                if ($outer.Count -gt 0) {
                    foreach ($c in (Get-DerChildren -Data $d -Start $outer[0].Start -End $outer[0].End)) {
                        $len = $c.End - $c.Start
                        if ($c.Tag -eq 0x82) { $names.Add([Text.Encoding]::ASCII.GetString($d, $c.Start, $len)) }
                        elseif ($IncludeIp -and $c.Tag -eq 0x87 -and ($len -eq 4 -or $len -eq 16)) {
                            $ip = New-Object -TypeName byte[] -ArgumentList $len
                            [Array]::Copy($d, $c.Start, $ip, 0, $len)
                            $names.Add(([Net.IPAddress]$ip).ToString())
                        }
                    }
                }
            }
            catch { $null = $_ }
        }
        return , $names.ToArray()
    }

    function Get-DnsNames([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert, [switch]$IncludeIp) {
        # The Subject Alternative Names, or the DNS name in the subject when there are none.
        $names = Get-SanName -Cert $Cert -IncludeIp:$IncludeIp
        if ($names.Count -gt 0) { return , $names }
        $cn = $Cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::DnsName, $false)
        if ($cn) { return , @($cn) }
        return , @()
    }

    function Test-HostNameMatch([string]$HostName, [string[]]$Names) {
        # True when a name matches the host name, also through a wildcard for one label (*.contoso.com).
        foreach ($n in $Names) {
            if ($n -ieq $HostName) { return $true }
            if ($n -like '`*.*') {
                $suffix = $n.Substring(1)
                if ($HostName.Length -gt $suffix.Length -and $HostName.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase) -and $HostName.Substring(0, $HostName.Length - $suffix.Length) -notmatch '\.') { return $true }
            }
        }
        return $false
    }

    function Get-TemplateName([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
        # Version 2 and later templates (1.3.6.1.4.1.311.21.7). Windows shows "<label>=Name(OID), ..." when it can
        # resolve the OID. The label is translated, so it is not matched.
        $v2 = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.311.21.7' } | Select-Object -First 1
        if ($v2) {
            $text = $v2.Format($false)
            if ($text -match '^[^=]+=(.*?)\(([\d.]+)\)') {
                $name = $Matches[1].Trim()
                if ($name) { return $name } else { return $Matches[2] }
            }
            # No readable text, so decode the template OID itself (DER: SEQUENCE { OID, INTEGER, INTEGER }).
            try {
                $d = $v2.RawData
                $outer = @(Get-DerChildren -Data $d -Start 0 -End $d.Length)
                $oid = @(Get-DerChildren -Data $d -Start $outer[0].Start -End $outer[0].End)[0]
                if ($oid.Tag -eq 0x06) {
                    $parts = New-Object -TypeName 'System.Collections.Generic.List[string]'
                    $parts.Add([string][Math]::Floor($d[$oid.Start] / 40)); $parts.Add([string]($d[$oid.Start] % 40))
                    [long]$v = 0
                    for ($i = $oid.Start + 1; $i -lt $oid.End; $i++) {
                        $v = ($v -shl 7) -bor ($d[$i] -band 0x7F)
                        if (-not ($d[$i] -band 0x80)) { $parts.Add([string]$v); $v = 0 }
                    }
                    return ($parts -join '.')
                }
            }
            catch { $null = $_ }
            return ''
        }
        # Version 1 templates (1.3.6.1.4.1.311.20.2) hold the name as a BMPString or UTF8String.
        $v1 = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.311.20.2' } | Select-Object -First 1
        if ($v1) {
            try {
                $d = $v1.RawData
                $pos = 1
                $len = Read-DerLength -Data $d -Pos ([ref]$pos)
                if ($d[0] -eq 0x1E) { return [Text.Encoding]::BigEndianUnicode.GetString($d, $pos, $len) }
                return [Text.Encoding]::UTF8.GetString($d, $pos, $len)
            }
            catch { return $v1.Format($false) }
        }
        return ''
    }

    function Get-PublicKeyInfo([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
        # The key algorithm (RSA, ECDSA, DSA or the OID's name) and its size in bits, or 0 when it can't be read.
        $oid = $Cert.PublicKey.Oid
        $algorithm = switch ($oid.Value) {
            '1.2.840.113549.1.1.1' { 'RSA' }
            '1.2.840.10045.2.1' { 'ECDSA' }
            '1.2.840.10040.4.1' { 'DSA' }
            default { if ($oid.FriendlyName) { [string]$oid.FriendlyName } else { [string]$oid.Value } }
        }
        $size = 0
        $key = $null
        try {
            $key = switch ($algorithm) {
                'RSA' { [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert) }
                'ECDSA' { [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Cert) }
                'DSA' { [System.Security.Cryptography.X509Certificates.DSACertificateExtensions]::GetDSAPublicKey($Cert) }
            }
            # Some key classes hide the KeySize getter from PowerShell, so read it through the base class.
            if ($key) { $size = [int]([System.Security.Cryptography.AsymmetricAlgorithm].GetProperty('KeySize').GetValue($key)) }
        }
        catch { $size = 0 }
        finally { if ($key) { $key.Dispose() } }
        return [pscustomobject]@{ Algorithm = $algorithm; Size = $size }
    }

    # The HTTP.sys SSL settings, read once with "netsh http show sslcert" and kept by binding. Newer Windows
    # versions don't always keep these in the registry, so netsh is the reliable source.
    $httpSysTable = @{ Loaded = $false; Entries = @{} }

    function Reset-HttpSysTable {
        # Makes the next Get-HttpSysCertificate read HTTP.sys again, after a change.
        $httpSysTable.Loaded = $false
    }

    function Get-HttpSysCertificate([object]$Binding) {
        # The HTTP.sys SSL setting for an IIS binding: its key (ipport=, hostnameport= or ccs=), certificate hash,
        # store and application ID.
        if (-not $httpSysTable.Loaded) {
            $httpSysTable.Entries = @{}
            foreach ($e in @(ConvertFrom-NetshSslCert -Lines @(& netsh.exe http show sslcert 2>$null))) { $httpSysTable.Entries[$e.Binding] = $e }
            $httpSysTable.Loaded = $true
        }
        $candidates = @()
        if ($Binding.Ccs) { $candidates = @("ccs=$($Binding.Port)") }
        elseif ($Binding.Sni) { $candidates = @("hostnameport=$($Binding.HostName):$($Binding.Port)") }
        else {
            $ip = if (-not $Binding.Ip -or $Binding.Ip -eq '*') { '0.0.0.0' } else { $Binding.Ip }
            $candidates += "ipport=$($ip):$($Binding.Port)"
            if ($ip -ne '0.0.0.0' -and $ip -notlike '`[*') { $candidates += "ipport=0.0.0.0:$($Binding.Port)" }
        }
        foreach ($c in $candidates) {
            # The table is keyed by the part after "ipport=", "hostnameport=" or "ccs=".
            $e = $httpSysTable.Entries[$c.Substring($c.IndexOf('=') + 1)]
            if ($e) { return [pscustomobject]@{ Key = $c; Hash = $e.Hash; Store = $e.Store; AppId = $e.AppId } }
        }
        return [pscustomobject]@{ Key = $candidates[0]; Hash = ''; Store = ''; AppId = '' }
    }
    function Get-CertificateFromStore([string]$Thumbprint, [string]$Store) {
        $s = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Store -ArgumentList @($Store, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
        try {
            $s.Open([System.Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly, OpenExistingOnly')
            $found = $s.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, $Thumbprint, $false)
            if ($found.Count -gt 0) { return $found[0] }
            return $null
        }
        catch { return $null }
        finally { $s.Close() }
    }

    # Checks of a certificate that don't depend on the binding, kept by store and thumbprint, so a certificate
    # shared by many bindings is opened and its chain built once.
    $certCheckCache = @{}

    function Test-Certificate([string]$Thumbprint, [string]$Store, [string]$HostName, [int]$WarningDays, [object]$Certificate) {
        $key = if ($Certificate) { '' } else { "$Store\$Thumbprint\$WarningDays" }
        $check = if ($key) { $certCheckCache[$key] } else { $null }
        if (-not $check) {
            $check = Get-CertificateCheck -Thumbprint $Thumbprint -Store $Store -WarningDays $WarningDays -Certificate $Certificate
            if ($key) { $certCheckCache[$key] = $check }
        }
        $r = $check.Result.PSObject.Copy()
        if ($r.Found -and $HostName -and -not (Test-HostNameMatch -HostName $HostName -Names $r.DnsNames)) {
            $f = New-Object -TypeName 'System.Collections.Generic.List[object]' -ArgumentList @(, [object[]]$r.Findings)
            $f.Insert($check.HostIndex, @('Medium', "The host name $HostName is not in the certificate ($($r.DnsNames -join ', '))."))
            $r.Findings = $f.ToArray()
        }
        return $r
    }

    function Get-CertificateCheck([string]$Thumbprint, [string]$Store, [int]$WarningDays, [object]$Certificate) {
        # Returns the result and where a host name finding goes in its list of findings.
        $r = [pscustomobject]@{ Found = $false; Subject = ''; Issuer = ''; NotAfter = $null; DaysLeft = $null; KeyAlgorithm = ''; KeySize = 0; Signature = ''; DnsNames = @(); Findings = @() }
        $f = New-Object -TypeName 'System.Collections.Generic.List[object]'
        $cert = if ($Certificate) { $Certificate } else { Get-CertificateFromStore -Thumbprint $Thumbprint -Store $Store }
        if (-not $cert) {
            $f.Add(@('High', "The certificate $Thumbprint is not in the LocalMachine\$Store store."))
            $r.Findings = $f.ToArray()
            return @{ Result = $r; HostIndex = 0 }
        }
        $r.Found = $true
        $r.Subject = $cert.Subject
        $r.Issuer = $cert.Issuer
        $r.NotAfter = $cert.NotAfter
        $r.DaysLeft = [int][Math]::Floor(($cert.NotAfter - (Get-Date)).TotalDays)
        $r.Signature = $cert.SignatureAlgorithm.FriendlyName
        $r.DnsNames = [string[]](Get-DnsNames -Cert $cert)
        $key = Get-PublicKeyInfo -Cert $cert
        $r.KeyAlgorithm = $key.Algorithm
        $r.KeySize = $key.Size

        if ($cert.NotAfter -lt (Get-Date)) { $f.Add(@('High', "The certificate expired on $($cert.NotAfter.ToString('yyyy-MM-dd')).")) }
        elseif ($r.DaysLeft -le $WarningDays) { $f.Add(@('Medium', "The certificate expires in $($r.DaysLeft) days, on $($cert.NotAfter.ToString('yyyy-MM-dd')).")) }
        if ($cert.NotBefore -gt (Get-Date)) { $f.Add(@('High', "The certificate is not valid until $($cert.NotBefore.ToString('yyyy-MM-dd')).")) }
        if (-not $cert.HasPrivateKey) { $f.Add(@('High', 'The certificate has no private key on this server, so HTTPS fails.')) }
        $hostIndex = $f.Count
        if ($r.Signature -match '(?i)sha1|md5') { $f.Add(@('Medium', "The certificate is signed with $($r.Signature). Browsers reject SHA-1 certificates.")) }
        if ($r.KeyAlgorithm -eq 'RSA' -and $r.KeySize -lt 2048) { $f.Add(@('Medium', "The RSA key is only $($r.KeySize) bits.")) }
        if ($cert.Subject -eq $cert.Issuer) { $f.Add(@('Low', 'The certificate is self-signed, so browsers will not trust it unless it is installed on each client.')) }
        else {
            $chain = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Chain
            try {
                $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
                if (-not $chain.Build($cert)) {
                    $status = @($chain.ChainStatus | ForEach-Object { $_.Status.ToString() } | Where-Object { $_ -notin @('NotTimeValid', 'RevocationStatusUnknown', 'OfflineRevocation') } | Select-Object -Unique)
                    if ($status.Count -gt 0) { $f.Add(@('Medium', "The certificate chain is not trusted on this server ($($status -join ', ')). Install the intermediate certificates.")) }
                }
            }
            finally { $chain.Reset() }
        }
        $r.Findings = $f.ToArray()
        return @{ Result = $r; HostIndex = $hostIndex }
    }

    function Get-Targets {
        $list = New-Object -TypeName 'System.Collections.Generic.List[object]'
        foreach ($b in @(Get-HttpsBindings)) {
            if ($Sites.Count -gt 0 -and $Sites -notcontains $b.Site) { continue }
            if ($Bindings.Count -gt 0 -and $Bindings -notcontains "$($b.Site)|$($b.BindingInformation)") { continue }
            $httpSys = Get-HttpSysCertificate -Binding $b
            $usesOld = ($b.ConfigHash -eq $Old) -or ($httpSys.Hash -eq $Old)
            if (-not $usesOld) { continue }
            $list.Add([pscustomobject]@{ Server = $env:COMPUTERNAME; Site = $b.Site; Binding = $b.BindingInformation; HostName = $b.HostName; Ccs = $b.Ccs; HttpSys = $httpSys; Info = $b; Action = ''; Now = '' })
        }
        return , $list.ToArray()
    }

    try {
        if (-not $iis) { throw 'IIS is not installed on this server, or applicationHost.config could not be read.' }
        $targets = Get-Targets
        $cert = Get-CertificateFromStore -Thumbprint $New -Store $Store
        if (-not $cert -and $PfxBase64 -and $Mode -eq 'Apply') {
            $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]'MachineKeySet, PersistKeySet'
            $imported = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2Collection
            $imported.Import([Convert]::FromBase64String($PfxBase64), (New-Object -TypeName System.Net.NetworkCredential -ArgumentList @('', $PfxPassword)).Password, $flags)
            $s = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Store -ArgumentList @($Store, [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
            $ca = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Store -ArgumentList @('CA', [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
            try {
                $s.Open('ReadWrite'); $ca.Open('ReadWrite')
                foreach ($c in $imported) {
                    if ($c.HasPrivateKey) { $s.Add($c) }
                    elseif ($c.Subject -ne $c.Issuer) { $ca.Add($c) }    # intermediate certificates from the file
                }
            }
            finally { $s.Close(); $ca.Close() }
            $out.Imported = $true
            $cert = Get-CertificateFromStore -Thumbprint $New -Store $Store
        }

        $pfxCert = $null
        if (-not $cert -and $PfxBase64) {
            # Not imported yet (a check run): open the file in memory to check it.
            $mem = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2Collection
            $mem.Import([Convert]::FromBase64String($PfxBase64), (New-Object -TypeName System.Net.NetworkCredential -ArgumentList @('', $PfxPassword)).Password, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
            $pfxCert = @($mem | Where-Object { $_.HasPrivateKey }) | Select-Object -First 1
        }


        # Check the new certificate for every binding it will serve.
        $problems = New-Object -TypeName 'System.Collections.Generic.List[string]'
        if (-not $cert -and -not $PfxBase64) { $problems.Add("The new certificate $New is not in the LocalMachine\$Store store. Import it first, or use -PfxPath.") }
        $hostNames = @($targets | Where-Object { $_.HostName -and -not $_.Ccs } | ForEach-Object { $_.HostName } | Select-Object -Unique)
        if ($cert -or $pfxCert) {
            $check = Test-Certificate -Thumbprint $New -Store $Store -HostName '' -WarningDays 0 -Certificate $(if ($cert) { $cert } else { $pfxCert })
            $out.Certificate = "$($check.Subject), expires $($check.NotAfter.ToString('yyyy-MM-dd'))"
            foreach ($x in $check.Findings) { if ($x[0] -eq 'High') { $problems.Add("New certificate: $($x[1])") } elseif ($x[0] -eq 'Medium') { $warnings.Add("New certificate: $($x[1])") } }
            foreach ($h in $hostNames) {
                if (-not (Test-HostNameMatch -HostName $h -Names $check.DnsNames)) {
                    $msg = "The new certificate does not cover $h (it covers $($check.DnsNames -join ', '))."
                    if ($Force) { $warnings.Add($msg) } else { $problems.Add("$msg Use -Force to change the binding anyway.") }
                }
            }
        }
        foreach ($t in $targets) {
            $t.Action = if ($t.Ccs) { 'Skipped: uses the Centralized Certificate Store' } else { 'Will update' }
        }
        if ($targets.Count -eq 0) { $warnings.Add("No HTTPS binding uses the certificate $Old$(if ($Bindings.Count -gt 0) { ' among the bindings given' } elseif ($Sites.Count -gt 0) { " in the sites $($Sites -join ', ')" }).") }
        if ($problems.Count -gt 0) { throw ($problems -join ' ') }

        if ($Mode -eq 'Apply' -and @($targets | Where-Object { -not $_.Ccs }).Count -gt 0) {
            # Back up applicationHost.config and the HTTP.sys settings.
            $backup = Join-Path -Path $env:ProgramData -ChildPath "UpdateIisBindingCertificate\$Stamp"
            New-Item -ItemType Directory -Path $backup -Force -WhatIf:$false -Confirm:$false | Out-Null
            & icacls.exe $backup '/inheritance:r' '/grant:r' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
            Copy-Item -LiteralPath $iis.BaseURI.Replace('file:///', '').Replace('/', '\') -Destination $backup -Force -WhatIf:$false -Confirm:$false
            $targets | ForEach-Object { [pscustomobject]@{ Site = $_.Site; Binding = $_.Binding; ConfigHash = $_.Info.ConfigHash; HttpSysKey = $_.HttpSys.Key; HttpSysHash = $_.HttpSys.Hash; HttpSysStore = $_.HttpSys.Store } } |
                ConvertTo-Json | Set-Content -LiteralPath (Join-Path -Path $backup -ChildPath 'bindings.json') -Encoding UTF8 -WhatIf:$false -Confirm:$false
            $out.Backup = $backup

            # IIS configuration, through the IIS management API.
            $mwa = Join-Path -Path $env:windir -ChildPath 'System32\inetsrv\Microsoft.Web.Administration.dll'
            [void][Reflection.Assembly]::LoadFrom($mwa)
            $sm = New-Object -TypeName Microsoft.Web.Administration.ServerManager
            try {
                $newHash = [byte[]]@(for ($i = 0; $i -lt $New.Length; $i += 2) { [Convert]::ToByte($New.Substring($i, 2), 16) })
                foreach ($t in @($targets | Where-Object { -not $_.Ccs })) {
                    $siteObj = $sm.Sites[$t.Site]
                    $binding = $siteObj.Bindings | Where-Object { $_.Protocol -eq 'https' -and $_.BindingInformation -eq $t.Binding } | Select-Object -First 1
                    if (-not $binding) { $t.Action = 'Failed: binding not found by the IIS API'; continue }
                    $binding.CertificateHash = $newHash
                    $binding.CertificateStoreName = $Store
                    $t.Action = 'Updated'
                }
                $sm.CommitChanges()
            }
            finally { $sm.Dispose() }

            # HTTP.sys: update any SSL setting that still has the old certificate.
            Start-Sleep -Seconds 2
            Reset-HttpSysTable
            foreach ($t in @($targets | Where-Object { $_.Action -eq 'Updated' })) {
                $now = Get-HttpSysCertificate -Binding $t.Info
                if ($now.Hash -eq $New) { continue }
                $appId = if ($now.AppId) { $now.AppId } else { '{4dc3e181-e14b-4a21-b022-59fc669b0914}' }    # IIS
                $verb = if ($now.Hash) { 'update' } else { 'add' }
                $result = & netsh.exe http $verb sslcert $now.Key "certhash=$New" "certstorename=$Store" "appid=$appId" 2>&1
                if ($LASTEXITCODE -ne 0) { $t.Action = "Failed: netsh http $verb sslcert $($now.Key) returned: $(($result | Out-String).Trim())" }
            }
            Reset-HttpSysTable
            foreach ($t in $targets) {
                if ($t.Ccs) { continue }
                $t.Now = (Get-HttpSysCertificate -Binding $t.Info).Hash
                if ($t.Action -eq 'Updated' -and $t.Now -ne $New) { $t.Action = "Failed: HTTP.sys still uses $($t.Now)" }
            }
        }
        $out.Bindings = @($targets | Select-Object -Property Server, Site, Binding, HostName, Action, @{ Name = 'Before'; Expression = { if ($_.HttpSys.Hash) { $_.HttpSys.Hash } else { $_.Info.ConfigHash } } }, Now)
    }
    catch { $out.Error = $_.Exception.Message }
    $out.Warnings = @($warnings | Select-Object -Unique)
    return $out
}
#endregion

function Show-Results([object[]]$Results) {
    foreach ($r in $Results) {
        Write-Host -Object ''
        Write-Host -Object "=== $($r.ComputerName) certificate $($r.Old)$(if ($r.Certificate) { " to $($r.Certificate)" }) ===" -ForegroundColor Cyan
        if ($r.Error) { Write-Host -Object "Error: $($r.Error)" -ForegroundColor Red }
        if (@($r.Bindings).Count -gt 0) { $r.Bindings | Format-Table -AutoSize -Wrap -Property Site, Binding, Action, Before | Out-String -Width 220 | Write-Host }
        foreach ($w in $r.Warnings) { Write-Host -Object "  $w" -ForegroundColor DarkYellow }
    }
}

function Invoke-Batches([string]$Mode) {
    # Runs the worker for every batch. Returns the results, each with the old thumbprint, and the servers that
    # did not answer.
    $all = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $missing = New-Object -TypeName 'System.Collections.Generic.List[string]'
    foreach ($batch in $batches) {
        $options = @{ Mode = $Mode; Old = $batch.Old; New = $NewThumbprint; Store = $CertificateStore; Sites = $batch.Sites; Bindings = $batch.Bindings; Force = [bool]$Force; Stamp = $stamp; Pfx = $pfxBase64; PfxPassword = $PfxPassword }
        $run = Invoke-RemoteWorker -ComputerName $batch.Computers -Worker $Worker -Options $options -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
        foreach ($r in $run.Results) { $r | Add-Member -NotePropertyName Old -NotePropertyValue $batch.Old -Force; $all.Add($r) }
        foreach ($m in $run.Missing) { $missing.Add($m) }
    }
    return [pscustomobject]@{ Results = $all.ToArray(); Missing = @($missing | Select-Object -Unique) }
}
}

process {
    if (-not $accepted) { return }
    $old = ($OldThumbprint -replace '[\s:]', '').ToUpperInvariant()
    if ($old -eq $NewThumbprint) {
        Write-Warning -Message "$(if ($Site) { "$($Site -join ', ') " })$($Binding -join ', ') already uses the new certificate $NewThumbprint."
        return
    }
    $names = if ($ComputerName) { @($ComputerName) } else { @('') }
    $pairs = @()
    if ($Binding) {
        if (-not $Site -or @($Site).Count -ne 1) { throw '-Binding needs exactly one -Site, the site the bindings belong to.' }
        $pairs = @($Binding | ForEach-Object { "$($Site[0])|$_" })
    }
    foreach ($c in $names) { $requests.Add([pscustomobject]@{ Old = $old; Computer = $c; Sites = @($Site | Where-Object { $_ }); Bindings = $pairs }) }
}

end {
    if (-not $accepted -or $requests.Count -eq 0) { return }
    # One batch per old certificate and filter, with every server that has that filter, so a farm is one batch.
    $merged = [ordered]@{}
    foreach ($g in @($requests | Group-Object -Property Old, Computer)) {
        $first = $g.Group[0]
        $bindings = @($g.Group | ForEach-Object { $_.Bindings } | Where-Object { $_ } | Select-Object -Unique | Sort-Object)
        # A request with no binding filter covers every binding of its sites, so the filter is dropped.
        if (@($g.Group | Where-Object { @($_.Bindings).Count -eq 0 }).Count -gt 0) { $bindings = @() }
        $sites = @($g.Group | ForEach-Object { $_.Sites } | Where-Object { $_ } | Select-Object -Unique | Sort-Object)
        if (@($g.Group | Where-Object { @($_.Sites).Count -eq 0 }).Count -gt 0) { $sites = @() }
        $key = "$($first.Old)/$($sites -join ',')/$($bindings -join ',')"
        if (-not $merged.Contains($key)) { $merged[$key] = [pscustomobject]@{ Old = $first.Old; Sites = $sites; Bindings = $bindings; Computers = New-Object -TypeName 'System.Collections.Generic.List[string]' } }
        if ($first.Computer) { $merged[$key].Computers.Add($first.Computer) }
    }
    $batches = @($merged.Values)
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $servers = @($batches | ForEach-Object { $_.Computers } | Select-Object -Unique)
    $targetsText = if ($servers.Count -gt 0) { $servers -join ', ' } else { "$env:COMPUTERNAME (local)" }
    Write-Host -Object "Checking $targetsText ..." -ForegroundColor Cyan

    $discovered = Invoke-Batches -Mode 'Discover'
    Show-Results -Results $discovered.Results
    foreach ($m in $discovered.Missing) { Write-Warning -Message "$m did not answer." }
    $failed = @($discovered.Missing) + @($discovered.Results | Where-Object { $_.Error } | ForEach-Object { $_.ComputerName })
    if ($failed.Count -gt 0) { throw "Nothing was changed. Fix the problems on: $(($failed | Select-Object -Unique) -join ', ')." }
    $count = @($discovered.Results | ForEach-Object { @($_.Bindings) } | Where-Object { $_.Action -eq 'Will update' }).Count
    if ($count -eq 0) { Write-Host -Object 'Nothing to change.'; return }

    $olds = @($batches | ForEach-Object { $_.Old } | Select-Object -Unique)
    if (-not $PSCmdlet.ShouldProcess($targetsText, "Move $count HTTPS bindings from certificate $($olds -join ', ') to $NewThumbprint")) {
        if ($PassThru) {
            foreach ($r in $discovered.Results) {
                foreach ($b in @($r.Bindings)) { [pscustomobject]@{ PSTypeName = 'ServerGuard.IisBindingUpdate'; ComputerName = $r.ComputerName; Site = $b.Site; Binding = $b.Binding; HostName = $b.HostName; Action = $b.Action; Before = $b.Before; Now = $b.Now } }
            }
        }
        return
    }

    $applied = Invoke-Batches -Mode 'Apply'
    $rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
    foreach ($r in $applied.Results) {
        if ($r.Error) { Write-Host -Object "$($r.ComputerName): Error: $($r.Error)" -ForegroundColor Red }
        if ($r.Imported) { Write-Host -Object "$($r.ComputerName): the new certificate was imported." }
        if ($r.Backup) { Write-Host -Object "$($r.ComputerName): backup in $($r.Backup)" }
        foreach ($w in $r.Warnings) { Write-Host -Object "$($r.ComputerName): $w" -ForegroundColor DarkYellow }
        foreach ($b in @($r.Bindings)) { $rows.Add([pscustomobject]@{ PSTypeName = 'ServerGuard.IisBindingUpdate'; ComputerName = $r.ComputerName; Site = $b.Site; Binding = $b.Binding; HostName = $b.HostName; Action = $b.Action; Before = $b.Before; Now = $b.Now }) }
    }
    if (-not $LogFolder) { $LogFolder = Join-Path -Path (Get-Location).Path -ChildPath 'IisCertificateUpdateLogs' }
    $logFile = Write-ResultLog -Path $LogFolder -BaseName 'IisCertificateUpdate' -Stamp $stamp -Rows $rows.ToArray() -Property ComputerName, Site, Binding, HostName, Action, Before, Now
    Write-Host -Object "Log: $logFile. The old certificate is still in the store. Remove it when you no longer need it." -ForegroundColor Cyan
    $rows

    $failed = @($applied.Missing) + @($applied.Results | Where-Object { $_.Error -or @($_.Bindings | Where-Object { $_.Action -like 'Failed*' }).Count -gt 0 } | ForEach-Object { $_.ComputerName })
    if ($failed.Count -gt 0) { throw "The update did not complete on: $(($failed | Select-Object -Unique) -join ', '). The backup folder on each server has the old applicationHost.config and HTTP.sys settings." }
}
