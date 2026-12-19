# This file is generated from Module/ServerGuard/Public/DotNet/Get-DataProtectionKeyRing.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Lists the ASP.NET Core Data Protection keys on one or more servers, with their dates, how they are protected at
    rest and whether the servers of a farm share them.

.DESCRIPTION
    ASP.NET Core protects auth cookies, antiforgery tokens and TempData with Data Protection keys. They do the job
    that the machine key does in ASP.NET on .NET Framework. Anyone who can read a key can forge a login cookie, and
    a farm whose servers hold different keys logs users out when the load balancer moves them. This script finds the
    key rings, reads every key and reports what it found. It never reads or shows the secret key material, and it
    changes nothing.

    Where it looks:
      Windows  %LOCALAPPDATA%\ASP.NET\DataProtection-Keys in every user profile (including IIS app pool profiles
               and the system, network service and local service profiles), and the registry key
               HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\<SID>\DataProtection that IIS apps use when
               the app pool does not load its profile.
      Linux    ~/.aspnet/DataProtection-Keys in the home folder of every account in /etc/passwd.
      -Path    Any other folder, such as a share used with PersistKeysToFileSystem. Searched for key-*.xml files.

    What it flags:
      High    The key is stored without encryption on Windows, or on Linux in a file that every user can read.
      Medium  The key is stored without encryption on Linux. Only the file permissions protect it.
      Low     The key is protected with DPAPI, so only this server can read it. Fine for one server, but a farm needs
              a shared folder and a certificate or DPAPI-NG.
      Info    The key ring has no key that is valid now. The app makes a new one when it starts.

    With more than one server, SeenOn shows on how many of them each key was found. In a farm every server should
    have the same default key.

.PARAMETER Path
    Extra folders to search for key files on each target. Accepts pipeline input.

.PARAMETER ComputerName
    Windows machines to check through PowerShell remoting (WinRM). Accepts pipeline input by property name.

.PARAMETER HostName
    Linux, macOS or Windows machines to check through PowerShell remoting over SSH. Needs PowerShell 7.

.PARAMETER UserName
    User name for -HostName connections.

.PARAMETER KeyFilePath
    SSH private key for -HostName connections.

.PARAMETER Credential
    Account for -ComputerName connections.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional WinRM endpoint (session configuration).

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Get-DataProtectionKeyRing.ps1
    Lists the keys on this server.

.EXAMPLE
    .\Get-DataProtectionKeyRing.ps1 -ComputerName WEB01, WEB02 | Where-Object { $_.IsDefault } | Format-Table -Property ComputerName, Location, KeyId, SeenOn
    Shows the default key of every key ring on a two-server farm and whether both servers have it.

.EXAMPLE
    .\Get-DataProtectionKeyRing.ps1 -HostName app01 -UserName admin -Path /mnt/keys
    Checks a Linux server, including a shared key folder.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true)]
    [string[]]$Path,

    [Parameter(ValueFromPipelineByPropertyName = $true)]
    [Alias('CN', 'Server')]
    [string[]]$ComputerName,

    [string[]]$HostName,

    [string]$UserName,

    [string]$KeyFilePath,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [switch]$AcceptDisclaimer
)

begin {

#region Shared helpers (from Module/ServerGuard/Private)
function Add-OutputType {
    # Gives each object a type name, so PowerShell shows it with the table view for that type.
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [object]$InputObject,

        [Parameter(Mandatory = $true)]
        [string]$TypeName
    )
    process {
        $InputObject.PSObject.TypeNames.Insert(0, $TypeName)
        $InputObject
    }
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

function Get-RemotingParameter {
    # The remoting parameters a command was called with, as a splat for Invoke-RemoteWorker.
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$BoundParameters
    )
    $splat = @{}
    foreach ($name in @('Credential', 'UseSSL', 'ConfigurationName', 'HostName', 'UserName', 'KeyFilePath', 'ThrottleLimit')) {
        if ($BoundParameters.Keys -contains $name) { $splat[$name] = $BoundParameters[$name] }
    }
    return $splat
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
    'ServerGuard.DotNetDataProtectionKey' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.DotNetDataProtectionKey</Name>
            <ViewSelectedBy><TypeName>ServerGuard.DotNetDataProtectionKey</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Severity</Label></TableColumnHeader>
                    <TableColumnHeader><Label>KeyId</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Status</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Expiration</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Protection</Label></TableColumnHeader>
                    <TableColumnHeader><Label>SeenOn</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Location</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Severity</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>KeyId</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Status</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Expiration</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Protection</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>SeenOn</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Location</PropertyName></TableColumnItem>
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

    $cancelled = -not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)
    Register-OutputFormat -TypeName 'ServerGuard.DotNetDataProtectionKey'
    $remoting = Get-RemotingParameter -BoundParameters $PSBoundParameters

    $paths = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $targets = New-Object -TypeName 'System.Collections.Generic.List[string]'

    #region Worker: runs on each target (locally or through Invoke-Command) ----------------------------------------
    $Worker = {
        param([hashtable]$Options)
        Set-StrictMode -Version 2.0
        $ErrorActionPreference = 'Stop'

        $computer = [Environment]::MachineName
        $onWindows = [Environment]::OSVersion.Platform -eq 'Win32NT'
        $now = [DateTimeOffset]::UtcNow

        # Each ring: where it is, whose it is, and its key and revocation documents as XML text.
        $rings = New-Object -TypeName 'System.Collections.Generic.List[object]'
        function Add-FolderRing([string]$Folder, [string]$Owner) {
            $exists = $false
            try { $exists = Test-Path -LiteralPath $Folder -PathType Container }
            catch { Write-Warning -Message "${computer}: could not open $Folder ($($_.Exception.GetBaseException().Message)). Run the script elevated."; return }
            if (-not $exists) { return }
            foreach ($r in $rings) { if ($r.Location -eq $Folder) { return } }
            $docs = New-Object -TypeName 'System.Collections.Generic.List[object]'
            foreach ($f in @(Get-ChildItem -LiteralPath $Folder -Filter '*.xml' -File -Force -ErrorAction SilentlyContinue)) {
                if ($f.Name -notlike 'key-*' -and $f.Name -notlike 'revocation-*') { continue }
                $mode = ''
                if (-not $onWindows) {
                    try { $mode = (& stat -c '%a' $f.FullName 2>$null) } catch { }
                    if (-not $mode) { try { $mode = (& stat -f '%Lp' $f.FullName 2>$null) } catch { } }
                }
                try { $docs.Add([pscustomobject]@{ Name = $f.Name; Xml = [IO.File]::ReadAllText($f.FullName); Mode = [string]$mode }) }
                catch { Write-Warning -Message "${computer}: could not read $($f.FullName) ($($_.Exception.GetBaseException().Message))" }
            }
            $rings.Add([pscustomobject]@{ Location = $Folder; Owner = $Owner; Docs = $docs.ToArray() })
        }

        if ($onWindows) {
            $profileList = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
            foreach ($p in @(Get-ChildItem -LiteralPath $profileList -ErrorAction SilentlyContinue)) {
                $pp = (Get-ItemProperty -LiteralPath $p.PSPath -ErrorAction SilentlyContinue)
                if (-not $pp -or -not ($pp.PSObject.Properties.Name -contains 'ProfileImagePath')) { continue }
                $profilePath = [Environment]::ExpandEnvironmentVariables($pp.ProfileImagePath)
                $owner = $p.PSChildName
                try { $owner = (New-Object -TypeName System.Security.Principal.SecurityIdentifier -ArgumentList $p.PSChildName).Translate([System.Security.Principal.NTAccount]).Value } catch { }
                Add-FolderRing -Folder (Join-Path -Path $profilePath -ChildPath 'AppData\Local\ASP.NET\DataProtection-Keys') -Owner $owner
            }
            foreach ($view in @('SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys', 'SOFTWARE\WOW6432Node\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys')) {
                $base = "HKLM:\$view"
                foreach ($sidKey in @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue)) {
                    $dp = Join-Path -Path $sidKey.PSPath -ChildPath 'DataProtection'
                    if (-not (Test-Path -LiteralPath $dp)) { continue }
                    $owner = $sidKey.PSChildName
                    try { $owner = (New-Object -TypeName System.Security.Principal.SecurityIdentifier -ArgumentList $sidKey.PSChildName).Translate([System.Security.Principal.NTAccount]).Value } catch { }
                    $docs = New-Object -TypeName 'System.Collections.Generic.List[object]'
                    try {
                        $item = Get-Item -LiteralPath $dp
                        foreach ($n in $item.GetValueNames()) {
                            $v = $item.GetValue($n)
                            if ($v -is [string] -and $v -match '<(key|revocation)\b') { $docs.Add([pscustomobject]@{ Name = $n; Xml = $v; Mode = '' }) }
                        }
                    }
                    catch { Write-Warning -Message "${computer}: could not read HKLM\$view\$($sidKey.PSChildName)\DataProtection ($($_.Exception.GetBaseException().Message)). The key is readable only by the app pool account." }
                    $rings.Add([pscustomobject]@{ Location = "HKLM\$view\$($sidKey.PSChildName)\DataProtection"; Owner = $owner; Docs = $docs.ToArray() })
                }
            }
        }
        else {
            $homes = @{}
            foreach ($line in @(Get-Content -LiteralPath '/etc/passwd' -ErrorAction SilentlyContinue)) {
                $parts = $line.Split(':')
                if ($parts.Count -ge 6 -and $parts[5] -and $parts[5] -ne '/' -and -not $homes.ContainsKey($parts[5])) { $homes[$parts[5]] = $parts[0] }
            }
            if ($env:HOME -and -not $homes.ContainsKey($env:HOME)) { $homes[$env:HOME] = [Environment]::UserName }
            foreach ($h in $homes.Keys) { Add-FolderRing -Folder (Join-Path -Path $h -ChildPath '.aspnet/DataProtection-Keys') -Owner $homes[$h] }
        }

        foreach ($p in @($Options.Path)) {
            if (-not $p -or -not (Test-Path -LiteralPath $p -PathType Container)) { continue }
            $folders = @(Get-ChildItem -LiteralPath $p -Filter 'key-*.xml' -File -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.DirectoryName } | Select-Object -Unique)
            if ($folders.Count -eq 0) { $folders = @($p) }
            foreach ($f in $folders) { Add-FolderRing -Folder $f -Owner '' }
        }

        function Get-Date8601([System.Xml.XmlNode]$Node) {
            if (-not $Node) { return $null }
            $d = [DateTimeOffset]::MinValue
            if ([DateTimeOffset]::TryParse($Node.InnerText, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { return $d }
            return $null
        }

        foreach ($ring in $rings) {
            $revokedIds = @{}
            $revokeBefore = $null
            $keys = New-Object -TypeName 'System.Collections.Generic.List[object]'
            foreach ($doc in $ring.Docs) {
                $x = New-Object -TypeName System.Xml.XmlDocument
                $x.XmlResolver = $null
                try { $x.LoadXml($doc.Xml) } catch { Write-Warning -Message "${computer}: $($ring.Location)\$($doc.Name) is not valid XML."; continue }
                $root = $x.DocumentElement
                if ($root.LocalName -eq 'revocation') {
                    $rk = $root.SelectSingleNode('key')
                    $rd = Get-Date8601 -Node $root.SelectSingleNode('revocationDate')
                    if ($rk -and $rk.GetAttribute('id') -eq '*') { if ($rd -and (-not $revokeBefore -or $rd -gt $revokeBefore)) { $revokeBefore = $rd } }
                    elseif ($rk) { $revokedIds[$rk.GetAttribute('id').ToLowerInvariant()] = $true }
                    continue
                }
                if ($root.LocalName -ne 'key') { continue }

                $enc = ''
                $val = ''
                $e = $root.SelectSingleNode("descriptor/descriptor/encryption")
                if ($e) { $enc = $e.GetAttribute('algorithm'); if ($e.GetAttribute('keySize')) { $enc += "-$($e.GetAttribute('keySize'))" } }
                $v = $root.SelectSingleNode("descriptor/descriptor/validation")
                if ($v) { $val = $v.GetAttribute('algorithm') }

                $protection = 'Unknown'
                $detail = ''
                $secret = $root.SelectSingleNode("//*[local-name()='encryptedSecret']")
                $master = $root.SelectSingleNode("//*[local-name()='masterKey']")
                if ($secret) {
                    $type = $secret.GetAttribute('decryptorType')
                    $comments = (@($secret.SelectNodes('.//comment()')) | ForEach-Object { $_.Value.Trim() }) -join ' '
                    if ($type -match 'DpapiNGXmlDecryptor') { $protection = 'DPAPI-NG'; if ($comments -match 'Rule:\s*(.+?)\.?\s*$') { $detail = $Matches[1] } }
                    elseif ($type -match 'DpapiXmlDecryptor') { $protection = 'DPAPI'; $detail = $comments }
                    elseif ($type -match 'EncryptedXmlDecryptor|Certificate') {
                        $protection = 'Certificate'
                        $certNode = $secret.SelectSingleNode(".//*[local-name()='X509Certificate']")
                        if ($certNode) {
                            try {
                                $cert = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @(, [Convert]::FromBase64String($certNode.InnerText.Trim()))
                                $detail = "$($cert.Subject) Thumbprint $($cert.Thumbprint) Expires $($cert.NotAfter.ToString('yyyy-MM-dd'))"
                            }
                            catch { }
                        }
                    }
                    else { $protection = 'Custom'; $detail = $type }
                }
                elseif ($master -and $master.SelectSingleNode("*[local-name()='value']")) { $protection = 'None' }

                $id = $root.GetAttribute('id')
                $created = Get-Date8601 -Node $root.SelectSingleNode('creationDate')
                $activation = Get-Date8601 -Node $root.SelectSingleNode('activationDate')
                $expiration = Get-Date8601 -Node $root.SelectSingleNode('expirationDate')
                $status = 'Active'
                if ($revokedIds.ContainsKey($id.ToLowerInvariant()) -or ($revokeBefore -and $created -and $created -le $revokeBefore)) { $status = 'Revoked' }
                elseif ($expiration -and $expiration -le $now) { $status = 'Expired' }
                elseif ($activation -and $activation -gt $now) { $status = 'NotYetActive' }

                $severity = ''
                $finding = ''
                if ($protection -eq 'None') {
                    $worldReadable = $doc.Mode -match '[4567]$'
                    if ($onWindows -or $worldReadable) {
                        $severity = 'High'
                        $finding = if ($onWindows) { 'The key is stored without encryption.' } else { "The key is stored without encryption in a file every user can read (mode $($doc.Mode))." }
                    }
                    else { $severity = 'Medium'; $finding = "The key is stored without encryption. Only the file permissions (mode $($doc.Mode)) protect it." }
                }
                elseif ($protection -eq 'DPAPI') { $severity = 'Low'; $finding = 'DPAPI ties the key to this server. A farm needs a certificate or DPAPI-NG.' }

                $keys.Add([pscustomobject]@{
                        ComputerName = $computer
                        Location = $ring.Location
                        Owner = $ring.Owner
                        KeyId = $id
                        Created = $created
                        Activation = $activation
                        Expiration = $expiration
                        Status = $status
                        IsDefault = $false
                        Protection = $protection
                        ProtectionDetail = $detail
                        Encryption = $enc
                        Validation = $val
                        Severity = $severity
                        Finding = $finding
                        SeenOn = 1
                    })
            }

            # The default key is the active one with the latest activation date, as Data Protection picks it.
            $default = $keys | Where-Object { $_.Status -eq 'Active' } | Sort-Object -Property Activation -Descending | Select-Object -First 1
            if ($default) { $default.IsDefault = $true }
            elseif ($ring.Docs.Count -gt 0 -or $ring.Location -like 'HKLM*') {
                $keys.Add([pscustomobject]@{
                        ComputerName = $computer
                        Location = $ring.Location
                        Owner = $ring.Owner
                        KeyId = ''
                        Created = $null
                        Activation = $null
                        Expiration = $null
                        Status = 'NoValidKey'
                        IsDefault = $false
                        Protection = ''
                        ProtectionDetail = ''
                        Encryption = ''
                        Validation = ''
                        Severity = 'Info'
                        Finding = 'The key ring has no key that is valid now. The app makes a new one when it starts.'
                        SeenOn = 0
                    })
            }
            $keys.ToArray()
        }
    }
    #endregion
}

process {
    if ($cancelled) { return }
    foreach ($p in @($Path)) { if ($p) { $paths.Add($p) } }
    foreach ($c in @($ComputerName)) { if ($c) { $targets.Add($c) } }
}

end {
    if ($cancelled) { return }
    $all = @(Invoke-RemoteWorker -Worker $Worker -ComputerName $targets -Stream @remoting -Options @{ Path = @($paths) })
    $byKey = @{}
    foreach ($k in $all) {
        if (-not $k.KeyId) { continue }
        $id = $k.KeyId.ToLowerInvariant()
        if (-not $byKey.ContainsKey($id)) { $byKey[$id] = @{} }
        $byKey[$id][$k.ComputerName] = $true
    }
    foreach ($k in $all) {
        if ($k.KeyId) { $k.SeenOn = $byKey[$k.KeyId.ToLowerInvariant()].Count }
        $k | Add-OutputType -TypeName 'ServerGuard.DotNetDataProtectionKey'
    }
}
