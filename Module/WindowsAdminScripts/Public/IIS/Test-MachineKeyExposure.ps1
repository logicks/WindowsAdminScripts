<#
.SYNOPSIS
    Checks the ASP.NET machine keys on one or more IIS servers against Microsoft's list of publicly disclosed keys.

.DESCRIPTION
    Microsoft found more than 3,000 ASP.NET machine keys published in code samples, documentation and public
    repositories, and saw attackers use them for ViewState code injection. Microsoft published SHA-256 hashes of
    those keys. This script compares the keys on your servers with that list. Nothing is changed.

    1. The hash list is downloaded once, on the machine running the script, from Microsoft's GitHub repository
       (microsoft/mstic, RapidReleaseTI/MachineKeys.csv). Use -HashListPath for a copy you downloaded yourself,
       for example on a server with no internet access. The target servers don't need internet access.
    2. On each server it finds every <machineKey> element in the .NET Framework machine.config and root web.config
       files and in every web.config under the IIS sites (or under -Path), including <location> tags and files
       that a configSource attribute points to. Encrypted sections are decrypted in memory to check them.
    3. Each explicit validationKey and decryptionKey is hashed the same way Microsoft's list is (SHA-256 of the
       key in upper case) and looked up. The keys themselves are never shown or logged.

    Keys set to AutoGenerate are made by Windows for each server and can't be on the list.

    If a key is on the list, treat the server as possibly compromised. Check it for signs of compromise first, then
    replace the key with Rotate-MachineKey.ps1. Rotating the key alone does not remove a backdoor an attacker may
    already have left. See "Code injection attacks using publicly disclosed ASP.NET machine keys" on the Microsoft
    Security Blog.

.PARAMETER ComputerName
    Servers to check through PowerShell remoting. Without it the local server is checked.

.PARAMETER Path
    Optional. Files or folders to check instead of automatic discovery. Folders are searched recursively for
    web.config files.

.PARAMETER HashListPath
    A local copy of MachineKeys.csv to use instead of downloading it.

.PARAMETER HashListUri
    Where to download the hash list from. Default: Microsoft's file on GitHub.

.PARAMETER FailOnExposure
    End with an error when any disclosed key is found, so a scheduled task or pipeline can flag it.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER LogFolder
    Where the CSV log is written on the machine running the script. It holds no key values.

.PARAMETER PassThru
    Also return one object per key.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Test-MachineKeyExposure.ps1
    Checks every machine key on this server.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Test-MachineKeyExposure.ps1 -ComputerName $farm -FailOnExposure -AcceptDisclaimer
    Checks both servers and ends with an error if either uses a disclosed key.

.EXAMPLE
    .\Test-MachineKeyExposure.ps1 -HashListPath 'D:\Tools\MachineKeys.csv' -Path 'D:\Sites'
    Checks the web.config files under D:\Sites with a hash list that was copied to the server by hand.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.

.LINK
    https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/

.LINK
    https://github.com/microsoft/mstic/tree/master/RapidReleaseTI
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,

    [string[]]$Path,

    [string]$HashListPath,

    [string]$HashListUri = 'https://raw.githubusercontent.com/microsoft/mstic/master/RapidReleaseTI/MachineKeys.csv',

    [switch]$FailOnExposure,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [string]$LogFolder = (Join-Path -Path (Get-Location).Path -ChildPath 'MachineKeyExposureLogs'),

    [switch]$PassThru,

    [switch]$AcceptDisclaimer
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)) {
    return
}

$remote = [bool]$ComputerName

# ---- The hash list ----
if ($HashListPath) {
    $csvText = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $HashListPath).ProviderPath)
}
else {
    Write-Host -Object "Downloading the hash list from $HashListUri ..." -ForegroundColor Cyan
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    try { $csvText = (Invoke-WebRequest -Uri $HashListUri -UseBasicParsing).Content }
    catch { throw "The hash list could not be downloaded ($($_.Exception.Message)). Download MachineKeys.csv yourself and use -HashListPath." }
    if ($csvText -is [byte[]]) { $csvText = [Text.Encoding]::UTF8.GetString($csvText) }
}
$hashes = @([regex]::Matches($csvText, '\b[0-9A-Fa-f]{64}\b') | ForEach-Object -Process { $_.Value.ToLowerInvariant() } | Sort-Object -Unique)
if ($hashes.Count -lt 100) { throw "The hash list has only $($hashes.Count) hashes. Check that it is Microsoft's MachineKeys.csv." }
Write-Host -Object "The hash list has $($hashes.Count) key hashes."

#region Worker: runs on each target server (locally or through Invoke-Command) -------------------------------
$Worker = {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    $Path = [string[]]@($Options['Path'] | Where-Object -FilterScript { $_ })
    $disclosed = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, [string[]]$Options['Hashes'])

    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $missingPaths = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; Rows = @(); Warnings = @(); Error = '' }
    if (-not $isAdmin) {
        $out.Error = "Session for '$($identity.Name)' is not running with administrator rights on this server."
        return $out
    }
    $canDecrypt = $PSVersionTable.PSEdition -eq 'Desktop'
    if ($canDecrypt) { Add-Type -AssemblyName System.Configuration }
    $rsaTypeName = 'System.Configuration.RsaProtectedConfigurationProvider'
    $dpapiTypeName = 'System.Configuration.DpapiProtectedConfigurationProvider'

#@include framework

#@include providers

#@include iis

#@include files

#@include xml

    function Get-KeyHash([string]$Key) {
        # Same as Microsoft's list: SHA-256 of the key in upper case, as UTF-8.
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Key.ToUpperInvariant())) } finally { $sha.Dispose() }
        -join ($h | ForEach-Object -Process { $_.ToString('x2') })
    }

    $rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
    function Test-MachineKeyNode([System.Xml.XmlElement]$Node, [string]$File, [string]$Location, [bool]$Encrypted) {
        foreach ($kind in @('validationKey', 'decryptionKey')) {
            $raw = $Node.GetAttribute($kind)
            $key = ($raw -split ',')[0].Trim()
            $row = [pscustomobject]@{ Server = $env:COMPUTERNAME; File = $File; Location = $Location; KeyType = $kind; Encrypted = $Encrypted; KeyId = ''; Result = '' }
            if (-not $key -or $key -like 'AutoGenerate*') { $row.Result = 'AutoGenerate (not on the list)' }
            elseif ($key -notmatch '^[0-9A-Fa-f]+$') { $row.Result = 'Not a hex key, not checked' }
            else {
                $h = Get-KeyHash -Key $key
                $row.KeyId = $h.Substring(0, 12)
                $row.Result = if ($disclosed.Contains($h)) { 'DISCLOSED' } else { 'Not on the list' }
            }
            $rows.Add($row)
        }
    }

    try {
        $queue = New-Object -TypeName 'System.Collections.Generic.Queue[string]'
        $queued = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, [StringComparer]::OrdinalIgnoreCase)
        foreach ($f in @(Get-ConfigFiles)) { if ($queued.Add($f)) { $queue.Enqueue($f) } }
        if ($missingPaths.Count -gt 0) { throw "These -Path entries were not found on this server: $($missingPaths -join ', ')." }
        while ($queue.Count -gt 0) {
            $file = $queue.Dequeue()
            $doc = New-Object -TypeName System.Xml.XmlDocument
            try { $doc.Load($file) }
            catch { $warnings.Add("$file is not valid XML and was skipped ($($_.Exception.GetBaseException().Message))."); continue }
            foreach ($node in @($doc.SelectNodes("//*[local-name()='machineKey']"))) {
                $location = Get-SectionName -Node $node
                if ($node.HasAttribute('configSource')) {
                    $target = Join-Path -Path (Split-Path -Path $file -Parent) -ChildPath $node.GetAttribute('configSource')
                    if ((Test-Path -LiteralPath $target -PathType Leaf) -and $queued.Add($target)) { $queue.Enqueue($target) }
                    elseif (-not (Test-Path -LiteralPath $target -PathType Leaf)) { $warnings.Add("$file points to $target with configSource, but that file was not found.") }
                    continue
                }
                $providerName = $node.GetAttribute('configProtectionProvider')
                if (-not $providerName) { Test-MachineKeyNode -Node $node -File $file -Location $location -Encrypted $false; continue }
                if (-not $canDecrypt) {
                    $rows.Add([pscustomobject]@{ Server = $env:COMPUTERNAME; File = $file; Location = $location; KeyType = ''; Encrypted = $true; KeyId = ''; Result = 'Encrypted, not checked: needs Windows PowerShell 5.1' })
                    continue
                }
                try {
                    $settings = Find-ProviderSettings -Name $providerName -Doc $doc
                    if (-not $settings) { throw "the provider '$providerName' is not defined" }
                    $encryptedData = $node.SelectSingleNode("*[local-name()='EncryptedData']")
                    $plain = (New-Provider -Name $providerName -Settings $settings).Decrypt($encryptedData)
                    $plainDoc = New-Object -TypeName System.Xml.XmlDocument
                    $plainDoc.LoadXml($plain.OuterXml)
                    Test-MachineKeyNode -Node $plainDoc.DocumentElement -File $file -Location $location -Encrypted $true
                }
                catch {
                    $rows.Add([pscustomobject]@{ Server = $env:COMPUTERNAME; File = $file; Location = $location; KeyType = ''; Encrypted = $true; KeyId = ''; Result = "Encrypted, not checked: $($_.Exception.GetBaseException().Message)" })
                }
            }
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

$targetsText = if ($remote) { $ComputerName -join ', ' } else { "$env:COMPUTERNAME (local)" }
Write-Host -Object "Checking $targetsText ..." -ForegroundColor Cyan
$results = Invoke-OnTargets -Options @{ Path = $Path; Hashes = $hashes }

$rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
foreach ($r in $results) {
    Write-Host -Object ''
    Write-Host -Object "=== $($r.Server) ===" -ForegroundColor Cyan
    if ($r.Error) { Write-Host -Object "Error: $($r.Error)" -ForegroundColor Red }
    $found = @($r.Rows)
    if ($found.Count -gt 0) { $found | Sort-Object -Property File, Location, KeyType | Format-Table -AutoSize -Wrap -Property Result, KeyType, Location, Encrypted, KeyId, File | Out-String -Width 220 | Write-Host }
    elseif (-not $r.Error) { Write-Host -Object 'No <machineKey> elements found.' }
    foreach ($d in @($found | Where-Object -FilterScript { $_.Result -eq 'DISCLOSED' })) {
        Write-Host -Object "  DISCLOSED: the $($d.KeyType) in $($d.File) ($($d.Location)) is on Microsoft's list of public keys." -ForegroundColor Red
    }
    foreach ($w in $r.Warnings) { Write-Host -Object "  $w" -ForegroundColor DarkYellow }
    foreach ($x in $found) { $rows.Add($x) }
}
$missing = @(Get-MissingTargets -Results $results)
foreach ($m in $missing) { Write-Warning -Message "$m did not answer." }

if (-not (Test-Path -LiteralPath $LogFolder)) { New-Item -ItemType Directory -Path $LogFolder -Force | Out-Null }
$logFile = Join-Path -Path $LogFolder -ChildPath "MachineKeyExposure-$(Get-Date -Format 'yyyyMMdd-HHmmss').csv"
$rows | Select-Object -Property Server, File, Location, KeyType, Encrypted, KeyId, Result | Export-Csv -LiteralPath $logFile -NoTypeInformation
$exposed = @($rows | Where-Object -FilterScript { $_.Result -eq 'DISCLOSED' })
Write-Host -Object ''
if ($exposed.Count -gt 0) {
    Write-Host -Object "$($exposed.Count) disclosed keys found. Check those servers for signs of compromise, then replace the keys with Rotate-MachineKey.ps1." -ForegroundColor Red
}
else { Write-Host -Object 'No disclosed keys found.' -ForegroundColor Green }
Write-Host -Object "Log: $logFile" -ForegroundColor Cyan
if ($PassThru) { $rows | Select-Object -Property Server, File, Location, KeyType, Encrypted, KeyId, Result }

$failedServers = @($missing) + @($results | Where-Object -FilterScript { $_.Error } | ForEach-Object -Process { $_.Server })
if ($failedServers.Count -gt 0) { throw "The check did not finish on: $($failedServers -join ', ')." }
if ($FailOnExposure -and $exposed.Count -gt 0) { throw "$($exposed.Count) publicly disclosed machine keys were found." }
#endregion
