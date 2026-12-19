<#
.SYNOPSIS
    Finds and rotates explicit ASP.NET <machineKey> values on one or more IIS servers.

.DESCRIPTION
    Replaces the machine keys used by ASP.NET apps, for example as part of regular secret rotation, when a
    server is decommissioned, or when keys may have been exposed. After a security update such as the one for
    CVE-2026-105519, install the update first and then rotate the keys if they may have been read. See
    "Code injection attacks using publicly disclosed ASP.NET machine keys" (Microsoft Security Blog, Feb 6 2025).

    On each server the script:
      1. Finds configuration files: the .NET Framework machine.config and root web.config files, plus every
         web.config under each IIS site / application / virtual directory physical path (or under -Path).
      2. Finds every <machineKey> element (including ones inside <location> tags).
      3. Replaces explicit validationKey / decryptionKey values with new, cryptographically random values of
         the same length. Algorithm attributes (validation=, decryption=) are unchanged. The rest of the file
         keeps its content, encoding and line endings. Spacing and quote style inside a tag may be tidied.
      4. Backs up each file before changing it (%ProgramData%\MachineKeyRotation\<timestamp> on that server,
         readable by Administrators and SYSTEM only). The backups contain the old keys. A manifest.json in the
         same folder records the original path of each backup and hashes of the file before and after the
         change, so Restore-MachineKeyBackup can put the files back later.
      5. Writes each changed file to a temporary file first, reads it back to check it, and then swaps it in.
         If a write fails or is interrupted, the original file is left as it was.

    Elements that share the same old key get the same new key, so applications that share a key today
    keep sharing one after rotation. Elements with different keys get different new keys.

    PIPELINE
      Elements can be piped in from Get-MachineKey or Test-MachineKeyExposure. Only those elements are rotated,
      on the servers they came from. Server names can be piped in too. For example, rotate only the keys that
      are on Microsoft's list of disclosed keys:
        Get-MachineKey -ComputerName $farm | Test-MachineKeyExposure | Where-Object { $_.Disclosed } | Rotate-MachineKey -WebFarm
      The objects of the rotated elements are returned, with the run name that Get-MachineKeyBackup and
      Restore-MachineKeyBackup use.

    HOW IT RUNS
      * No -ComputerName: runs on the local server (elevated prompt required).
      * -ComputerName: runs on each listed server through PowerShell remoting (Invoke-Command).
      * -WebFarm (requires -ComputerName with ALL farm members): runs in two phases.
          Phase 1 (read-only) inventories every server and verifies permissions.
          The new keys are then generated ONCE, in memory, on the machine running the script.
          Phase 2 sends the same new keys to every server and applies them.
        No key file is written. Keys exist only in memory and in the target servers' config files.
        If phase 2 fails on some members, fix the cause and run the same command again for all members from
        the same folder (or with the same -LogFolder). The script keeps a small links file there (hashes only,
        no keys) that tells it which members already have the new key, so every member ends up with the same key.
      * -WebFarm -KeyFile (fallback when PowerShell remoting is not available): run the script locally on each
        farm member, one after another. The first run generates the new keys and saves them to the key file.
        Copy the key file securely to the next server and run the same command there; it applies the same new
        keys. Re-running on a server that is already rotated makes no changes. Delete the key file from every
        server when you are done: it contains the new keys.
      * Without -WebFarm, each server generates its own new keys locally; keys never leave that server.
        The script warns when servers in -ComputerName share a key today, because they would stop sharing it.

    REMOTING REQUIREMENTS (-ComputerName)
      * The target servers must be domain-joined and you must sign in with a domain account (Kerberos).
        Remoting from a device that is only Microsoft Entra ID-joined, or with a cloud-only account, fails
        with error 0x8009030e ("A specified logon session does not exist"). Run the script from a
        domain-joined admin server or jump host instead, or use -WebFarm -KeyFile.
      * WinRM must be enabled on each target (Enable-PSRemoting), and TCP 5985 (HTTP) or 5986 (HTTPS with
        -UseSSL) must be reachable from the machine running the script.
      * Do not add servers to TrustedHosts or enable CredSSP to work around authentication errors.

    PERMISSIONS / SAFETY CHECKS
      * Phase 1 runs on every server before anything is changed. If any server is unreachable, or the remote
        session on any server is not running with administrator rights, the script stops and changes nothing.
      * Use a DOMAIN account that is a member of the local Administrators group on each server (or pass
        -Credential). Remote sessions for domain admins get a full administrator token. Local accounts other
        than the built-in Administrator get a filtered (non-admin) token remotely because of UAC remote
        restrictions; the script detects this and stops. Do not weaken UAC remote restrictions to work around it.
      * Default authentication is Kerberos (Negotiate). WinRM encrypts the session payload with Kerberos/NTLM
        even over HTTP; use -UseSSL if your environment requires an HTTPS listener. CredSSP is not used and is not
        needed (all work is done locally on each target, so there is no second hop).
      * Key values are passed to the remote servers as arguments, not embedded in the script text. If your
        organization uses PowerShell transcription or module logging, review those policies before running.
      * The confirmation prompt (ConfirmImpact High) lists the servers before anything is changed.
        Use -WhatIf to preview only.

    Elements set to AutoGenerate (or with no key attributes) are reported but NOT changed unless
    -IncludeAutoGenerate is used. With -IncludeAutoGenerate, explicit keys are written into those elements,
    which take precedence over the keys Windows generated. Files with no <machineKey> element are never changed.

    The ",IsolateApps" and ",IsolateByAppId" modifiers after a key value are kept. Only the key in front of them
    is replaced. A <machineKey configSource="..."> element is left alone, and the file it points to is checked
    and rotated instead.

    WHAT IS REPORTED AS A PROBLEM
      * A -Path entry that does not exist on a server stops the run in phase 1, before anything is changed.
      * Folders that could not be searched (access denied, content on a file share that the remote session
        cannot reach, IIS shared configuration that cannot be read) are listed as warnings before the
        confirmation prompt. Read them: keys in those places are NOT rotated.
      * If phase 2 does not complete on every server, the script ends with an error after writing the log.

    Encrypted <machineKey> sections (protected configuration, RSA or DPAPI provider) are decrypted in memory,
    given new keys and encrypted again with the same provider, so the keys are never written to disk in plain
    text. The account running the script needs access to the provider's key on each server (for the default
    RSA provider, the NetFrameworkConfigurationKey container). If a section can't be decrypted it is skipped.
    Sections protected with the RSA provider need Windows PowerShell 5.1: that provider does not work in
    PowerShell 7. (Servers reached with -ComputerName use Windows PowerShell 5.1 by default.)

    Changing a key signs users out and invalidates existing ViewState / forms-authentication tickets.
    Install the latest Windows and .NET Framework security updates BEFORE rotating keys.
    Key rotation does not remove an attacker who already has access to the server.

.PARAMETER InputObject
    Elements from Get-MachineKey or Test-MachineKeyExposure to rotate, or server names. Takes pipeline input.

.PARAMETER ComputerName
    Servers to run on through PowerShell remoting. With -WebFarm, list every member of the farm.

.PARAMETER WebFarm
    Use the same new keys on every server in -ComputerName.

.PARAMETER KeyFile
    Fallback for -WebFarm when remoting is not available. Runs on the local server only. Created on the first
    server if it does not exist; reused on the other servers. Can be a local path (copy the file to each server) or a UNC
    path on an admin-only, SMB-encrypted share (no copying needed). A local key file is restricted to
    Administrators and SYSTEM before any key is written to it. A key file on a share keeps the permissions of
    its folder, so limit that folder to the farm administrators. It contains secrets: transfer it securely and
    delete it from all servers when you are done.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER Path
    Optional. Files or folders to scan on each server instead of automatic discovery. Folders are searched
    recursively for web.config files.

.PARAMETER IncludeAutoGenerate
    Also write explicit new keys into <machineKey> elements currently set to AutoGenerate.

.PARAMETER RestartIIS
    Run "iisreset /restart" on each changed server. (web.config changes already restart the affected
    applications; a restart is recommended when machine.config or the root web.config changed.)

.PARAMETER LogFolder
    Where the CSV audit log is written on the machine running the script (contains no key values).
    With -WebFarm and -ComputerName the links file used to resume an unfinished rotation is kept here too.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Rotate-MachineKey.ps1 -WhatIf
    Preview on the local server. Nothing is changed.

.EXAMPLE
    .\Rotate-MachineKey.ps1
    Standalone server: rotate every explicit key on this server.

.EXAMPLE
    $servers = @('WEB01.contoso.com', 'WEB02.contoso.com', 'WEB03.contoso.com')
    .\Rotate-MachineKey.ps1 -ComputerName $servers -WhatIf
    Preview on three servers, each treated as a standalone server.

.EXAMPLE
    $farmMembers = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Rotate-MachineKey.ps1 -ComputerName $farmMembers -WebFarm
    Web farm: inventory both servers, then apply the same new keys to both.

.EXAMPLE
    $farmMembers = @('WEB01.contoso.com', 'WEB02.contoso.com')
    $scanPaths   = @("$env:SystemDrive\inetpub\wwwroot\MyApp")
    $adminCred   = Get-Credential -Message 'Domain account with local admin rights on the web servers'
    .\Rotate-MachineKey.ps1 -ComputerName $farmMembers -WebFarm -Credential $adminCred -Path $scanPaths -WhatIf
    Preview a web farm rotation limited to one application folder, using a specific admin account.

.EXAMPLE
    $keyFile = Join-Path -Path $env:ProgramData -ChildPath 'MachineKeyRotation\farmkeys.json'
    .\Rotate-MachineKey.ps1 -WebFarm -KeyFile $keyFile -WhatIf
    Web farm without remoting: run on the first member (creates the key file), copy the key file to the same
    path on each other member, then run the same command there. Delete the key file everywhere afterwards.

.EXAMPLE
    $keyFile = '\\FILESERVER\MachineKeyRotation$\farmkeys.json'
    .\Rotate-MachineKey.ps1 -WebFarm -KeyFile $keyFile -WhatIf
    Web farm without remoting, using an admin-only file share (share and NTFS permissions limited to farm
    administrators, SMB encryption enabled): run the same command on each member; nothing needs to be copied.
    Delete the key file from the share when every member is done.

.EXAMPLE
    Get-MachineKey -ComputerName $farmMembers | Test-MachineKeyExposure | Where-Object { $_.Disclosed } | Rotate-MachineKey -WebFarm -WhatIf
    Shows which of the farm's keys are on Microsoft's list of disclosed keys and would be rotated, with the same
    new keys on every member.

.EXAMPLE
    Get-MachineKey -ComputerName WEB01.contoso.com | Where-Object { $_.File -like 'D:\Sites\Shop\*' } | Rotate-MachineKey
    Rotates only the keys in the Shop site's configuration files on WEB01.
.NOTES
    Requires Windows PowerShell 5.1 or PowerShell 7 on the machine running the script, and WinRM enabled on
    the targets when -ComputerName is used. Provided as a sample, as is and without warranty. It is not
    supported by Microsoft. Use it at your own risk and test it thoroughly in a non-production environment
    first. If a product manages its own configuration and copies it between servers, check the vendor's
    supported procedure first: that copy may overwrite changes made directly on other members.

.LINK
    https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_remote_requirements

.LINK
    https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/enable-psremoting

.LINK
    https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_remote_troubleshooting
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(ValueFromPipeline = $true)]
    [object]$InputObject,

    [string[]]$ComputerName,

    [switch]$WebFarm,

    [string]$KeyFile,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [string[]]$Path,

    [switch]$IncludeAutoGenerate,

    [switch]$RestartIIS,

    [string]$LogFolder = (Join-Path -Path (Get-Location).Path -ChildPath 'MachineKeyRotationLogs'),

    [switch]$AcceptDisclaimer
)

begin {
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if ($KeyFile -and -not $WebFarm) { throw '-KeyFile is for a web farm without remoting. Add -WebFarm.' }
if ($KeyFile -and $ComputerName) { throw '-KeyFile runs on this server only, so it cannot be used with -ComputerName.' }
$accepted = Confirm-Disclaimer -Accepted:$AcceptDisclaimer
Register-OutputFormat -TypeName 'WindowsAdminScripts.MachineKeyRotation'
$computers = New-Object -TypeName 'System.Collections.Generic.List[string]'
$only = New-Object -TypeName 'System.Collections.Generic.List[string]'
foreach ($c in @($ComputerName)) { if ($c) { $computers.Add($c) } }

#@include machinekeyworker

#region Controller -----------------------------------------------------------------------------------------

function New-HexKey([int]$ByteCount) {
    $bytes = New-Object -TypeName 'byte[]' -ArgumentList $ByteCount
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    -join ($bytes | ForEach-Object -Process { $_.ToString('X2') })
}

function Get-Sha256Hex([string]$Text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)) } finally { $sha.Dispose() }
    -join ($h | ForEach-Object -Process { $_.ToString('x2') })
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$useKeyFile = [bool]$KeyFile
$LogFolder = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LogFolder)

# Key links (web farm through remoting). After each run the script saves which old key id became which new key
# id, as hashes only. If a run stops half way, some farm members have the new key and some still have the old
# one. The next run reads these links, sees that both ids are the same farm key, and gives every member the
# same new key again.
$keyRoot = @{}
function Get-KeyRoot([string]$Id) {
    while ($keyRoot.ContainsKey($Id)) { $Id = $keyRoot[$Id] }
    return $Id
}
function Import-KeyLinks {
    if (-not (Test-Path -LiteralPath $LogFolder -PathType Container)) { return }
    foreach ($f in @(Get-ChildItem -LiteralPath $LogFolder -Filter 'MachineKeyRotation-*.links.json' -File | Sort-Object -Property Name)) {
        try { $links = Get-Content -LiteralPath $f.FullName -Raw | ConvertFrom-Json }
        catch { Write-Warning -Message "Could not read $($f.FullName): $($_.Exception.Message)"; continue }
        foreach ($link in @($links)) {
            if (-not $link.OldId -or -not $link.NewId) { continue }
            $old = Get-KeyRoot -Id ([string]$link.OldId)
            $new = Get-KeyRoot -Id ([string]$link.NewId)
            if ($old -ne $new) { $keyRoot[$new] = $old }
        }
    }
}
$resultProperties = @('ComputerName', 'Server', 'File', 'Location', 'KeyType', 'Encrypted', 'Action', 'KeyId', 'Run')

function Get-Plural([int]$Count, [string]$Singular, [string]$Plural) {
    if ($Count -eq 1) { "$Count $Singular" } else { "$Count $Plural" }
}

function Get-ElementStatus($Element) {
    # Turns an element's Action into a short status for the console, a color, a summary label,
    # an optional hint (printed once below the report) and optional per-row detail.
    $a = [string]$Element.Action
    $detail = ''
    if ($a -match '\((.+)\)$' -and ($a -like 'Error*' -or $a -like 'Skipped: file is not valid XML*' -or $a -like 'Skipped: encrypted*' -or $a -like '*configSource file*')) { $detail = $Matches[1] }
    switch -Wildcard ($a) {
        'Will rotate'           { return @{ Text = 'Will rotate';     Color = 'Yellow';   Summary = 'to rotate';             Hint = '';         Detail = '' } }
        'Rotated'               { return @{ Text = 'Rotated';         Color = 'Green';    Summary = 'rotated';               Hint = '';         Detail = '' } }
        'No change*'            { return @{ Text = 'Already rotated'; Color = 'DarkGray'; Summary = 'already rotated';       Hint = '';         Detail = '' } }
        'Not changed: keys are in*' { return @{ Text = 'configSource'; Color = 'DarkGray'; Summary = 'configSource pointer';  Hint = 'Source';   Detail = $detail } }
        'Skipped: configSource*' { return @{ Text = 'Source missing'; Color = 'Red';     Summary = 'configSource file missing'; Hint = '';      Detail = $detail } }
        'Skipped: encrypted section needs*' { return @{ Text = 'Needs PS 5.1'; Color = 'Red'; Summary = 'need Windows PowerShell 5.1'; Hint = 'PS51'; Detail = '' } }
        'Not changed*'          { return @{ Text = 'AutoGenerate';    Color = 'DarkGray'; Summary = 'AutoGenerate';          Hint = 'AutoGen';  Detail = '' } }
        'Skipped: encrypted*'   { return @{ Text = 'Cannot decrypt';  Color = 'Red';      Summary = 'could not be decrypted'; Hint = 'Decrypt';  Detail = $detail } }
        'Skipped: file is not*' { return @{ Text = 'Not valid XML';   Color = 'Red';      Summary = 'not valid XML';         Hint = 'BadXml';   Detail = $detail } }
        'Skipped: key was not*' { return @{ Text = 'Not inventoried'; Color = 'Red';      Summary = 'not in the inventory';  Hint = 'Rerun';    Detail = '' } }
        'Error*'                { return @{ Text = 'Not saved';       Color = 'Red';      Summary = 'not saved';             Hint = '';         Detail = $detail } }
        default                 { return @{ Text = $a;                Color = 'Red';      Summary = $a;                      Hint = '';         Detail = '' } }
    }
}

$hintText = [ordered]@{
    AutoGen   = 'AutoGenerate: the app uses keys that Windows generates. Add -IncludeAutoGenerate to replace them with explicit keys.'
    Decrypt   = 'Cannot decrypt: the account running the script needs read access to the provider key. For the default RSA provider, grant it with aspnet_regiis -pa "NetFrameworkConfigurationKey" "DOMAIN\account".'
    BadXml    = 'Not valid XML: the file could not be read, so it was left alone. Fix the file and run the script again.'
    Rerun     = 'Not inventoried: the key was not seen in phase 1. Run the script again.'
    Source    = 'configSource: the element points to a separate file that holds the keys. That file is listed on its own line.'
    PS51      = 'Needs PS 5.1: RSA protected configuration does not work in PowerShell 7. Run the script in Windows PowerShell 5.1 (powershell.exe) on that server.'
}

function Write-Report {
    # Console report grouped by server and then by file, so long paths are printed once.
    # -ChangesOnly shows just the rows that changed or failed (used after phase 2).
    param([object[]]$Elements, [string]$Title, [switch]$ChangesOnly)

    $rows = foreach ($e in $Elements) {
        $st = Get-ElementStatus -Element $e
        [pscustomobject]@{ Element = $e; Status = $st }
    }
    if ($ChangesOnly) { $rows = @($rows | Where-Object -FilterScript { $_.Status.Text -in @('Rotated', 'Not saved', 'Not inventoried') }) }
    $rows = @($rows)

    Write-Host -Object ''
    Write-Host -Object $Title -ForegroundColor Cyan
    if ($rows.Count -eq 0) {
        Write-Host -Object '  Nothing to show.' -ForegroundColor DarkGray
        Write-Host -Object ''
        return
    }
    $width = ($rows | ForEach-Object -Process { $_.Status.Text.Length } | Measure-Object -Maximum).Maximum
    $hints = New-Object -TypeName 'System.Collections.Generic.List[string]'

    foreach ($serverGroup in ($rows | Group-Object -Property { $_.Element.Server } | Sort-Object -Property Name)) {
        Write-Host -Object ''
        Write-Host -Object "  $($serverGroup.Name)" -ForegroundColor White
        foreach ($fileGroup in ($serverGroup.Group | Group-Object -Property { $_.Element.File } | Sort-Object -Property Name)) {
            Write-Host -Object "    $($fileGroup.Name)" -ForegroundColor Gray
            foreach ($row in $fileGroup.Group) {
                $e = $row.Element
                $st = $row.Status
                $keyText = if ($e.KeyId) { "key $($e.KeyId)" } else { '' }
                $where = if ($e.Location -and $e.Location -ne '(file root)') { $e.Location } else { '' }
                if ($e.KeyType -eq 'Partly explicit') { $where = ($where + ' (only one key is explicit)').Trim() }
                if ($e.PSObject.Properties['Encrypted'] -and $e.Encrypted) { $where = ($where + ' (encrypted)').Trim() }
                $line = ('      {0}  {1,-16}  {2}' -f $st.Text.PadRight($width), $keyText, $where).TrimEnd()
                Write-Host -Object $line -ForegroundColor $st.Color
                if ($st.Detail) { Write-Host -Object "        $($st.Detail)" -ForegroundColor DarkGray }
                if ($st.Hint -and -not $hints.Contains($st.Hint)) { $hints.Add($st.Hint) }
            }
        }
    }

    # One summary line per server, from all elements (not only the rows shown)
    Write-Host -Object ''
    foreach ($serverGroup in ($Elements | Group-Object -Property Server | Sort-Object -Property Name)) {
        $parts = foreach ($g in ($serverGroup.Group | Group-Object -Property { (Get-ElementStatus -Element $_).Summary } | Sort-Object -Property Count -Descending)) {
            $encryptedCount = @($g.Group | Where-Object -FilterScript { $_.PSObject.Properties['Encrypted'] -and $_.Encrypted }).Count
            if ($encryptedCount -gt 0 -and $g.Name -ne 'could not be decrypted') { "$($g.Count) $($g.Name) ($encryptedCount encrypted)" }
            else { "$($g.Count) $($g.Name)" }
        }
        Write-Host -Object ("  {0}: {1}" -f $serverGroup.Name, ($parts -join ', ')) -ForegroundColor Cyan
    }

    if ($hints.Count -gt 0) {
        Write-Host -Object ''
        foreach ($k in $hintText.Keys) { if ($hints.Contains($k)) { Write-Host -Object "  $($hintText[$k])" -ForegroundColor DarkGray } }
    }
    Write-Host -Object ''
}

function Get-ResultObjects([object[]]$Elements) {
    foreach ($e in @($Elements | Sort-Object -Property @('ComputerName', 'File') | Select-Object -Property $resultProperties)) {
        $e.PSObject.TypeNames.Insert(0, 'WindowsAdminScripts.MachineKeyRotation')
        $e
    }
}
function Invoke-OnTargets([hashtable]$Options) {
    $run = Invoke-RemoteWorker -ComputerName $ComputerName -Worker $Worker -Options $Options -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
    $script:lastMissing = @($run.Missing)
    # Each element gets the server name the caller used, for the output and the next command in a pipeline.
    foreach ($r in $run.Results) { foreach ($e in @($r.Elements)) { $e | Add-Member -NotePropertyName ComputerName -NotePropertyValue $r.ComputerName -Force } }
    return , @($run.Results)
}

function Get-MissingTargets([object[]]$Results) {
    # The servers that did not answer the last Invoke-OnTargets call.
    return @($script:lastMissing)
}
}

process {
    if (-not $accepted -or $null -eq $InputObject) { return }
    if ($InputObject -is [string]) { $computers.Add($InputObject); return }
    $p = $InputObject.PSObject.Properties
    if ($p['KeyId'] -and $p['File'] -and $p['Server']) {
        # An element from Get-MachineKey or Test-MachineKeyExposure.
        if (-not $InputObject.KeyId) { Write-Warning -Message "$($InputObject.File) ($($InputObject.Location)) has no key of its own and was skipped."; return }
        $only.Add("$($InputObject.Server)|$($InputObject.File)|$($InputObject.KeyId)")
        $name = if ($p['ComputerName'] -and $InputObject.ComputerName) { $InputObject.ComputerName } else { $InputObject.Server }
        $computers.Add([string]$name)
        return
    }
    if ($p['ComputerName'] -and $InputObject.ComputerName) { $computers.Add([string]$InputObject.ComputerName); return }
    throw "Rotate-MachineKey can't use the piped object: it is not an element from Get-MachineKey or a server name."
}

end {
if (-not $accepted) { return }
if ($MyInvocation.ExpectingInput -and $only.Count -eq 0 -and $computers.Count -eq 0) { Write-Host -Object 'Nothing was piped in. Nothing was changed.'; return }
$ComputerName = @($computers | Select-Object -Unique)
if ($useKeyFile -and $ComputerName.Count -gt 0) {
    $localNames = @('.', 'localhost', $env:COMPUTERNAME, "$env:COMPUTERNAME.$env:USERDNSDOMAIN")
    if (@($ComputerName | Where-Object -FilterScript { $localNames -notcontains $_ }).Count -gt 0) { throw '-KeyFile runs on this server only. Pipe in only elements from this server.' }
    $ComputerName = @()
}
if ($WebFarm -and -not $useKeyFile -and $ComputerName.Count -eq 0) { throw '-WebFarm needs the farm members, in -ComputerName or piped in.' }
$remote = $ComputerName.Count -gt 0
$targetsText = if ($remote) { $ComputerName -join ', ' } else { "$env:COMPUTERNAME (local)" }
# ---- Key file mode: load the key file (if this is not the first server) ----
$keyMap = @{}
$skipIds = @()
$keyFileExisted = $false
$keyFileChanged = $false
$keyFileIsUnc = $false
if ($useKeyFile) {
    # Resolve a relative path against the current PowerShell location. .NET methods and icacls.exe would
    # otherwise resolve it against the process working folder, which can be a different place.
    $KeyFile = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($KeyFile)
    $keyFileIsUnc = $KeyFile.StartsWith('\\')    # \\server\share\...
    if ($keyFileIsUnc) {
        # Check the share is reachable now, before the inventory, so a typo or a missing share fails fast.
        $keyFileDir = Split-Path -Path $KeyFile -Parent
        if (-not (Test-Path -LiteralPath $keyFileDir -PathType Container)) {
            throw "The key file folder '$keyFileDir' cannot be reached. Check the share name, that the folder exists, and that '$([Security.Principal.WindowsIdentity]::GetCurrent().Name)' has access to it."
        }
    }
    if (Test-Path -LiteralPath $KeyFile) {
        $json = Get-Content -LiteralPath $KeyFile -Raw | ConvertFrom-Json
        foreach ($p in $json.Keys.PSObject.Properties) {
            $keyMap[$p.Name] = @{ ValidationKey = [string]$p.Value.ValidationKey; DecryptionKey = [string]$p.Value.DecryptionKey }
        }
        $keyFileExisted = $true
        # Ids of elements whose CURRENT key is already one of the new keys (lets re-runs be no-ops)
        # Elements where only one key is explicit keep the other attribute (e.g. AutoGenerate), so match those too.
        $skipIds = @($keyMap.Values | ForEach-Object -Process {
            $v = $_.ValidationKey.ToUpperInvariant()
            $d = $_.DecryptionKey.ToUpperInvariant()
            foreach ($pair in @("$v|$d", "$v|*", "*|$d")) { 'EXPLICIT|' + (Get-Sha256Hex -Text $pair) }
        })
        Write-Host -Object "Loaded $(Get-Plural -Count $keyMap.Count -Singular 'key pair' -Plural 'key pairs') from $KeyFile (created on $($json.CreatedOn))." -ForegroundColor Cyan
    }
    else {
        Write-Host -Object "Key file $KeyFile does not exist; this server will create it." -ForegroundColor Cyan
    }
}

# ---- Phase 1: read-only inventory and permission check on every server ----
Write-Host -Object "Phase 1: checking permissions and inventorying <machineKey> elements on $targetsText ..." -ForegroundColor Cyan

$discover = Invoke-OnTargets -Options @{
    Mode                = 'Discover'
    KeyMap              = @{}
    SkipIds             = $skipIds
    GenerateMissing     = $false
    Only                = $only.ToArray()
    Path                = $Path
    IncludeAutoGenerate = [bool]$IncludeAutoGenerate
    Stamp               = $stamp
    RestartIIS          = $false
}

$problems = New-Object -TypeName 'System.Collections.Generic.List[string]'
foreach ($m in (Get-MissingTargets -Results $discover)) { $problems.Add("${m}: no response (check WinRM, DNS, firewall and credentials)") }
foreach ($r in $discover) {
    if (-not $r.IsAdmin) {
        $problems.Add("$($r.Server): $($r.Error) Use a domain account in the local Administrators group (local accounts other than the built-in Administrator are filtered by UAC remote restrictions).")
    }
    elseif ($r.Error) { $problems.Add("$($r.Server): $($r.Error)") }
}

$allElements = @($discover | ForEach-Object -Process { $_.Elements } | Where-Object -FilterScript { $_.Action -ne 'Not selected' })
if ($allElements.Count -gt 0) {
    Write-Report -Elements $allElements -Title 'Phase 1 inventory (nothing changed yet). Elements with the same key id share a key.'
}
else {
    Write-Host -Object 'No <machineKey> elements found. Applications use automatically generated keys.' -ForegroundColor Green
}

$shownWarnings = New-Object -TypeName 'System.Collections.Generic.HashSet[string]'
foreach ($r in $discover) {
    foreach ($w in @($r.Warnings)) { if ($w -and $shownWarnings.Add("$($r.Server): $w")) { Write-Warning -Message "$($r.Server): $w" } }
}

if ($problems.Count -gt 0) {
    $problems | ForEach-Object -Process { Write-Warning -Message $_ }
    throw 'Phase 1 failed on one or more servers. Nothing was changed.'
}

$toRotate = @($allElements | Where-Object -FilterScript { $_.Action -eq 'Will rotate' })
if ($toRotate.Count -eq 0) {
    Write-Host -Object 'Nothing to rotate. Nothing was changed.' -ForegroundColor Green
    return
}

# ---- Web farm (key file): reuse keys from the file, generate any that are missing ----
if ($useKeyFile) {
    foreach ($g in ($toRotate | Group-Object -Property Id)) {
        if ($keyMap.ContainsKey($g.Name)) { continue }
        $first = $g.Group[0]
        $keyMap[$g.Name] = @{ ValidationKey = (New-HexKey -ByteCount $first.ValBytes); DecryptionKey = (New-HexKey -ByteCount $first.DecBytes) }
        $keyFileChanged = $true
        if ($keyFileExisted) {
            Write-Warning -Message ("Key $($first.KeyId) on this server is not in the key file. A new key will be generated and added. " +
                                    'Servers that were already processed did not have this key; review whether the farm members match.')
        }
    }
}
# ---- Web farm (remoting): generate the new keys once, in memory, and check that members match ----
elseif ($WebFarm) {
    $serverCount = @($discover).Count
    Import-KeyLinks
    # Ids that an earlier, unfinished run linked together count as one farm key and get one new key.
    $groups = @($toRotate | Group-Object -Property { Get-KeyRoot -Id $_.Id })
    foreach ($g in $groups) {
        $first = $g.Group[0]
        $pair = @{ ValidationKey = (New-HexKey -ByteCount $first.ValBytes); DecryptionKey = (New-HexKey -ByteCount $first.DecBytes) }
        $ids = @($g.Group | Select-Object -ExpandProperty Id -Unique)
        foreach ($id in $ids) { $keyMap[$id] = $pair }
        $keyIds = @($g.Group | Select-Object -ExpandProperty KeyId -Unique)
        $servers = @($g.Group | Select-Object -ExpandProperty Server -Unique)
        if ($ids.Count -gt 1) {
            Write-Host -Object ("Resuming an earlier rotation that did not finish: keys $($keyIds -join ' and ') are the same farm key " +
                                '(some members were rotated, some were not). All of them get the same new key now.') -ForegroundColor Yellow
        }
        if ($servers.Count -lt $serverCount) {
            Write-Warning -Message ("Key $($keyIds -join ', ') exists only on $($servers -join ', '). Farm members do not have matching " +
                           'keys today; review this before continuing (the same new key will be applied wherever the old one exists).')
        }
    }
    Write-Host -Object "Generated $(Get-Plural -Count $groups.Count -Singular 'new key pair' -Plural 'new key pairs') in memory for $(Get-Plural -Count $serverCount -Singular 'server' -Plural 'servers')." -ForegroundColor Cyan
}
# ---- Several servers without -WebFarm: warn when they share a key today ----
elseif ($remote) {
    foreach ($g in ($toRotate | Where-Object -FilterScript { $_.Id -like 'EXPLICIT|*' } | Group-Object -Property Id)) {
        $servers = @($g.Group | Select-Object -ExpandProperty Server -Unique)
        if ($servers.Count -gt 1) {
            Write-Warning -Message ("Key $($g.Group[0].KeyId) is used on $($servers -join ', '). Without -WebFarm each server gets a DIFFERENT new key. " +
                           'If these servers are behind the same load balancer, answer No and run again with -WebFarm.')
        }
    }
}

# ---- Phase 2: apply ----
$action = if ($useKeyFile) { "Apply the web farm keys from $KeyFile on this server" }
          elseif ($WebFarm) { 'Apply the SAME new machine keys to all servers' }
          else { 'Generate and apply new machine keys on each server' }
if (-not $PSCmdlet.ShouldProcess($targetsText, "$action ($(Get-Plural -Count $toRotate.Count -Singular 'element' -Plural 'elements'), users will be signed out)")) {
    Write-Host -Object 'Preview only. Nothing was changed.' -ForegroundColor Yellow
    return
}

if ($useKeyFile -and $keyFileChanged) {
    # Written BEFORE the configs change, so a failed run can be repeated with the same keys.
    $keyFileDir = Split-Path -Path $KeyFile -Parent
    if (-not (Test-Path -LiteralPath $keyFileDir)) { New-Item -ItemType Directory -Path $keyFileDir -Force -WhatIf:$false -Confirm:$false | Out-Null }
    $created = if ($keyFileExisted) { [string]$json.CreatedOn } else { $env:COMPUTERNAME }
    if (-not $keyFileIsUnc) {
        # Local file: create it empty and restrict it to Administrators and SYSTEM BEFORE any key is written to it.
        # If that fails, stop. Nothing has been changed yet at this point.
        $createdNow = $false
        if (-not (Test-Path -LiteralPath $KeyFile)) {
            New-Item -ItemType File -Path $KeyFile -WhatIf:$false -Confirm:$false | Out-Null
            $createdNow = $true
        }
        & icacls.exe $KeyFile '/inheritance:r' '/grant:r' '*S-1-5-32-544:F' '*S-1-5-18:F' | Out-Null
        if ($LASTEXITCODE -ne 0) {
            $code = $LASTEXITCODE
            if ($createdNow) { Remove-Item -LiteralPath $KeyFile -Force -WhatIf:$false -Confirm:$false -ErrorAction SilentlyContinue }
            throw "Could not restrict permissions on $KeyFile (icacls exit code $code). No keys were written and nothing was changed."
        }
    }
    [ordered]@{ Version = 1; CreatedOn = $created; Updated = (Get-Date).ToString('o'); Keys = $keyMap } |
        ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $KeyFile -Encoding ASCII -WhatIf:$false -Confirm:$false
    Write-Host -Object "Key file saved: $KeyFile" -ForegroundColor Yellow
    if ($keyFileIsUnc) {
        # On a share the file keeps the permissions of its folder. Limiting it to the file server's own
        # Administrators group would lock out the administrators of the other farm members.
        Write-Host -Object 'The key file is on a share and has the permissions of its folder. Make sure only the farm administrators can read that folder.' -ForegroundColor Yellow
    }
}
elseif ($useKeyFile -and $keyFileExisted -and -not $keyFileIsUnc) {
    # A key file that was copied to this server has the permissions of the folder it was copied into. Restrict it now.
    & icacls.exe $KeyFile '/inheritance:r' '/grant:r' '*S-1-5-32-544:F' '*S-1-5-18:F' | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Warning -Message "Could not restrict permissions on $KeyFile (icacls exit code $LASTEXITCODE). It contains the new keys, so make sure only administrators can read it."
    }
}

Write-Host -Object 'Phase 2: applying ...' -ForegroundColor Cyan
$apply = Invoke-OnTargets -Options @{
    Mode                = 'Apply'
    KeyMap              = $keyMap
    SkipIds             = $skipIds
    GenerateMissing     = (-not $WebFarm)
    Only                = $only.ToArray()
    Path                = $Path
    IncludeAutoGenerate = [bool]$IncludeAutoGenerate
    Stamp               = $stamp
    RestartIIS          = [bool]$RestartIIS
}
$keyMap.Clear()   # drop key material from this session

$applied = @($apply | ForEach-Object -Process { $_.Elements } | Where-Object -FilterScript { $_.Action -ne 'Not selected' })
# The run name is the backup folder name on each server. Get-MachineKeyBackup shows it and Restore-MachineKeyBackup takes it.
foreach ($e in $applied) { Add-Member -InputObject $e -NotePropertyName Run -NotePropertyValue $stamp -Force }


foreach ($r in $apply) {
    $backupText = if ($r.BackupFolder) { ". Backups are in $($r.BackupFolder)" } else { '' }
    Write-Host -Object ("{0}: {1} changed{2}" -f $r.Server, (Get-Plural -Count $r.FilesChanged -Singular 'file' -Plural 'files'), $backupText) -ForegroundColor Cyan
    foreach ($w in @($r.Warnings)) { if ($w -and $shownWarnings.Add("$($r.Server): $w")) { Write-Warning -Message "$($r.Server): $w" } }
    if ($r.Error) { Write-Warning -Message "$($r.Server): $($r.Error)" }
}
$failed = @(Get-MissingTargets -Results $apply) +
          @($apply | Where-Object -FilterScript { $_.Error } | ForEach-Object -Process { $_.Server }) +
          @($applied | Where-Object -FilterScript { $_.Action -like 'Error*' -or $_.Action -like 'Skipped: key was not*' } | Select-Object -ExpandProperty Server -Unique)
$failed = @($failed | Sort-Object -Unique)
$failureText = ''
if ($failed.Count -gt 0) {
    $failureText = "Phase 2 did not complete on: $($failed -join ', '). " +
                   $(if ($useKeyFile) { 'Fix the cause and re-run the same command on this server; it reuses the keys in the key file.' }
                     elseif ($WebFarm) { "Farm members may now have DIFFERENT keys. Fix the cause and run the same command again for ALL members, with the same -LogFolder ($LogFolder). The script recognises the members that were already rotated and gives every member the same new key." }
                     else { 'Fix the cause and re-run for those servers.' })
    Write-Warning -Message $failureText
    $failureText = "The rotation did not complete on: $($failed -join ', '). See the warnings above."
}

# Combined log on this machine (no key values)
if (-not (Test-Path -LiteralPath $LogFolder)) { New-Item -ItemType Directory -Path $LogFolder -Force -WhatIf:$false -Confirm:$false | Out-Null }
$logFile = Join-Path -Path $LogFolder -ChildPath "MachineKeyRotation-$stamp.csv"
$csvParams = @{ LiteralPath = $logFile }
if ($PSVersionTable.PSVersion.Major -lt 6) { $csvParams.NoTypeInformation = $true }   # PowerShell 6+ omits type info by default (parameter is obsolete there)
Get-ResultObjects -Elements $applied | Export-Csv @csvParams
Write-Host -Object "Log: $logFile" -ForegroundColor Cyan
if ($WebFarm -and -not $useKeyFile) {
    # Key links for a later run (see Import-KeyLinks). Hashes only, no key values.
    $pairs = @($applied | Where-Object -FilterScript { $_.Action -eq 'Rotated' -and $_.NewId -and $_.NewId -ne $_.Id } |
        ForEach-Object -Process { [pscustomobject]@{ OldId = [string]$_.Id; NewId = [string]$_.NewId } } |
        Sort-Object -Property OldId, NewId -Unique)
    if ($pairs.Count -gt 0) {
        ConvertTo-Json -InputObject $pairs | Set-Content -LiteralPath (Join-Path -Path $LogFolder -ChildPath "MachineKeyRotation-$stamp.links.json") -Encoding UTF8 -WhatIf:$false -Confirm:$false
    }
}
if ($useKeyFile) {
    Write-Host -Object ''
    if ($keyFileIsUnc) {
        Write-Host -Object 'Next: run the same command on the next farm member. It will read the key file from the share.' -ForegroundColor Yellow
        Write-Host -Object "When every member is done, delete $KeyFile from the share: it contains the new keys." -ForegroundColor Yellow
    }
    else {
        Write-Host -Object "Next: copy $KeyFile securely to the same path on the next farm member and run the same command there." -ForegroundColor Yellow
        Write-Host -Object 'When every member is done, delete the key file from all servers: it contains the new keys.' -ForegroundColor Yellow
    }
}
if (@($apply | Where-Object -FilterScript { $_.FilesChanged -gt 0 }).Count -gt 0) {
    $undo = if ($remote) { "-ComputerName $($ComputerName -join ', ') -Run $stamp" } else { "-Run $stamp" }
    Write-Host -Object "To undo this run, put the backups back with: Restore-MachineKeyBackup $undo" -ForegroundColor DarkGray
}
Get-ResultObjects -Elements $applied
if ($failureText) {
    # Ends the script with an error, so a scheduled task or pipeline can tell that the rotation is not complete.
    throw $failureText
}
#endregion
}
