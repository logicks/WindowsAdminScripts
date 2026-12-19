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

    It returns one object per <machineKey> element, with Disclosed set when either key is on the list. Elements
    from Get-MachineKey can be piped in instead of server names. They are then checked on the machine running
    the script, without reading the servers again. The objects can be piped on to Rotate-MachineKey.

    If a key is on the list, treat the server as possibly compromised. Check it for signs of compromise first, then
    replace the key with Rotate-MachineKey.ps1. Rotating the key alone does not remove a backdoor an attacker may
    already have left. See "Code injection attacks using publicly disclosed ASP.NET machine keys" on the Microsoft
    Security Blog.

.PARAMETER InputObject
    Elements from Get-MachineKey, or server names. Takes pipeline input.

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

.EXAMPLE
    Get-MachineKey -ComputerName $farm | Test-MachineKeyExposure | Where-Object { $_.Disclosed } | Rotate-MachineKey -WebFarm
    Replaces every disclosed key on the farm, with the same new key on every member.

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
    [Parameter(ValueFromPipeline = $true)]
    [object]$InputObject,

    [string[]]$ComputerName,

    [string[]]$Path,

    [string]$HashListPath,

    [string]$HashListUri = 'https://raw.githubusercontent.com/microsoft/mstic/master/RapidReleaseTI/MachineKeys.csv',

    [switch]$FailOnExposure,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [switch]$AcceptDisclaimer
)

begin {
    # Errors for single servers follow the caller's -ErrorAction, while the script itself stops on any error.
    $callerErrorAction = $ErrorActionPreference
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $accepted = Confirm-Disclaimer -Accepted:$AcceptDisclaimer
    Register-OutputFormat -TypeName 'WindowsAdminScripts.MachineKeyExposure'
    $elements = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $computers = New-Object -TypeName 'System.Collections.Generic.List[string]'
    foreach ($c in @($ComputerName)) { if ($c) { $computers.Add($c) } }
    $failedServers = New-Object -TypeName 'System.Collections.Generic.List[string]'

#@include machinekeyworker
}

process {
    if (-not $accepted -or $null -eq $InputObject) { return }
    if ($InputObject -is [string]) { $computers.Add($InputObject); return }
    $p = $InputObject.PSObject.Properties
    if ($p['ValidationKeyHash'] -and $p['DecryptionKeyHash']) { $elements.Add($InputObject); return }
    if ($p['ComputerName'] -and $InputObject.ComputerName) { $computers.Add([string]$InputObject.ComputerName); return }
    throw "Test-MachineKeyExposure can't use the piped object: it is not an element from Get-MachineKey or a server name."
}

end {
    if (-not $accepted) { return }

    # Read the servers when no elements were piped in.
    if ($elements.Count -eq 0 -and -not ($MyInvocation.ExpectingInput -and $computers.Count -eq 0)) {
        $options = @{ Mode = 'Discover'; KeyMap = @{}; SkipIds = @(); GenerateMissing = $false; Path = $Path; IncludeAutoGenerate = $true; Stamp = ''; RestartIIS = $false }
        $run = Invoke-RemoteWorker -ComputerName @($computers | Select-Object -Unique) -Worker $Worker -Options $options -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
        foreach ($m in $run.Missing) { Write-Error -Message "$m did not answer." -ErrorAction $callerErrorAction; $failedServers.Add($m) }
        foreach ($r in $run.Results) {
            if ($r.Error) { Write-Error -Message "$($r.ComputerName): $($r.Error)" -ErrorAction $callerErrorAction; $failedServers.Add($r.ComputerName); continue }
            foreach ($w in @($r.Warnings)) { if ($w) { Write-Warning -Message "$($r.ComputerName): $w" } }
            foreach ($e in @($r.Elements | Sort-Object -Property File, Location)) {
                $note = if ($e.Action -eq 'Will rotate') { '' } else { $e.Action -replace '^(Skipped|Not changed): ', '' }
                $elements.Add([pscustomobject]@{
                    ComputerName = $r.ComputerName; Server = $e.Server; File = $e.File; Location = $e.Location; KeyType = $e.KeyType
                    Encrypted = $e.Encrypted; KeyId = $e.KeyId; ValidationKeyHash = $e.ValidationKeyHash; DecryptionKeyHash = $e.DecryptionKeyHash; Note = $note
                })
            }
        }
    }
    if ($elements.Count -eq 0) {
        if ($failedServers.Count -gt 0) { throw "The check did not finish on: $(($failedServers | Select-Object -Unique) -join ', ')." }
        return
    }

    # ---- The hash list ----
    if ($HashListPath) {
        $csvText = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $HashListPath).ProviderPath)
    }
    else {
        Write-Verbose -Message "Downloading the hash list from $HashListUri"
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        try { $csvText = (Invoke-WebRequest -Uri $HashListUri -UseBasicParsing).Content }
        catch { throw "The hash list could not be downloaded ($($_.Exception.Message)). Download MachineKeys.csv yourself and use -HashListPath." }
        if ($csvText -is [byte[]]) { $csvText = [Text.Encoding]::UTF8.GetString($csvText) }
    }
    $hashes = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, [string[]]@([regex]::Matches($csvText, '\b[0-9A-Fa-f]{64}\b') | ForEach-Object -Process { $_.Value.ToLowerInvariant() }))
    if ($hashes.Count -lt 100) { throw "The hash list has only $($hashes.Count) hashes. Check that it is Microsoft's MachineKeys.csv." }
    Write-Verbose -Message "The hash list has $($hashes.Count) key hashes."

    $exposed = 0
    foreach ($e in $elements) {
        $which = @()
        if ($e.ValidationKeyHash -and $hashes.Contains(([string]$e.ValidationKeyHash).ToLowerInvariant())) { $which += 'validationKey' }
        if ($e.DecryptionKeyHash -and $hashes.Contains(([string]$e.DecryptionKeyHash).ToLowerInvariant())) { $which += 'decryptionKey' }
        $checked = [bool]($e.ValidationKeyHash -or $e.DecryptionKeyHash)
        $result = if ($which.Count -gt 0) { 'DISCLOSED' } elseif ($checked) { 'Not on the list' } elseif ($e.KeyType -eq 'AutoGenerate') { 'AutoGenerate (not on the list)' } else { "Not checked$(if ($e.Note) { ": $($e.Note)" })" }
        if ($which.Count -gt 0) {
            $exposed++
            Write-Warning -Message "$($e.ComputerName): the $($which -join ' and ') in $($e.File) ($($e.Location)) is on Microsoft's list of public keys."
        }
        $o = [pscustomobject]@{
            PSTypeName = 'WindowsAdminScripts.MachineKeyExposure'
            ComputerName = $e.ComputerName; Server = $e.Server; File = $e.File; Location = $e.Location; KeyType = $e.KeyType; Encrypted = $e.Encrypted
            KeyId = $e.KeyId; ValidationKeyHash = $e.ValidationKeyHash; DecryptionKeyHash = $e.DecryptionKeyHash; Note = $e.Note
            Disclosed = ($which.Count -gt 0); DisclosedKeys = @($which); Result = $result
        }
        $o
    }
    if ($exposed -gt 0) { Write-Warning -Message "$exposed elements use a disclosed key. Check those servers for signs of compromise, then replace the keys with Rotate-MachineKey." }
    if ($failedServers.Count -gt 0) { throw "The check did not finish on: $(($failedServers | Select-Object -Unique) -join ', ')." }
    if ($FailOnExposure -and $exposed -gt 0) { throw "$exposed elements use a publicly disclosed machine key." }
}