# This file is generated from Module/ServerGuard/Public/IIS/Rotate-MachineKey.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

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

function Get-Plural {
    # "1 file", "2 files": the count with the right form of the word.
    param(
        [Parameter(Mandatory = $true)]
        [int]$Count,

        [Parameter(Mandatory = $true)]
        [string]$Singular,

        [Parameter(Mandatory = $true)]
        [string]$Plural
    )
    if ($Count -eq 1) { "$Count $Singular" } else { "$Count $Plural" }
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
    'ServerGuard.MachineKeyRotation' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.MachineKeyRotation</Name>
            <ViewSelectedBy><TypeName>ServerGuard.MachineKeyRotation</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Action</Label></TableColumnHeader>
                    <TableColumnHeader><Label>KeyId</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Location</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Run</Label></TableColumnHeader>
                    <TableColumnHeader><Label>File</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Action</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>KeyId</PropertyName></TableColumnItem>
                            <TableColumnItem><ScriptBlock>$l = $_.Location; if ($l -eq &apos;(file root)&apos;) { $l = &apos;&apos; }; if ($_.Encrypted) { ($l + &apos; (encrypted)&apos;).Trim() } else { $l }</ScriptBlock></TableColumnItem>
                            <TableColumnItem><PropertyName>Run</PropertyName></TableColumnItem>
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

if ($KeyFile -and -not $WebFarm) { throw '-KeyFile is for a web farm without remoting. Add -WebFarm.' }
if ($KeyFile -and $ComputerName) { throw '-KeyFile runs on this server only, so it cannot be used with -ComputerName.' }
$accepted = Confirm-Disclaimer -Accepted:$AcceptDisclaimer
Register-OutputFormat -TypeName 'ServerGuard.MachineKeyRotation'
$computers = New-Object -TypeName 'System.Collections.Generic.List[string]'
$only = New-Object -TypeName 'System.Collections.Generic.List[string]'
foreach ($c in @($ComputerName)) { if ($c) { $computers.Add($c) } }

#region Worker: runs on each target server (locally or through Invoke-Command) -------------------------------
$Worker = {
    param(
        # Mode                'Discover' (read-only) or 'Apply'
        # KeyMap              Id -> @{ ValidationKey; DecryptionKey }  (web farm: generated centrally)
        # GenerateMissing     standalone: generate keys for ids not in KeyMap
        # Path, IncludeAutoGenerate, Stamp, RestartIIS
        # Only                elements to work on, as "SERVER|file|KeyId" (piped in). Other elements are left alone.
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    $Mode                = [string]$Options['Mode']
    $KeyMap              = $Options['KeyMap']
    $GenerateMissing     = [bool]$Options['GenerateMissing']
    $Path                = [string[]]$Options['Path']
    $IncludeAutoGenerate = [bool]$Options['IncludeAutoGenerate']
    $Stamp               = [string]$Options['Stamp']
    $RestartIIS          = [bool]$Options['RestartIIS']
    $SkipIds             = @($Options['SkipIds'] | Where-Object { $_ })    # current keys that are already the new keys (key file mode)
    $Only                = @($Options['Only'] | Where-Object { $_ })

    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    # Things the operator should know about but that do not stop the run (for example a folder that could not be searched).
    $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
    # -Path entries that do not exist on this server. These stop the run in phase 1.
    $missingPaths = New-Object -TypeName 'System.Collections.Generic.List[string]'

    function New-HexKey([int]$ByteCount) {
        $bytes = New-Object -TypeName 'byte[]' -ArgumentList $ByteCount
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
        -join ($bytes | ForEach-Object { $_.ToString('X2') })
    }

    function Split-KeyValue([string]$Value) {
        # ASP.NET accepts ",IsolateApps" and ",IsolateByAppId" after a key value, for explicit keys as well as
        # AutoGenerate. The modifiers are kept as they are and only the key in front of them is replaced.
        $suffix = ''
        $m = [regex]::Match($Value, '(?i)(\s*,\s*(IsolateApps|IsolateByAppId))+\s*$')
        if ($m.Success) { $suffix = $m.Value; $Value = $Value.Substring(0, $m.Index) }
        return @{ Key = $Value; Suffix = $suffix }
    }

    function Get-Sha256Hex([string]$Text) {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)) } finally { $sha.Dispose() }
        -join ($h | ForEach-Object { $_.ToString('x2') })
    }

    function Test-ExplicitKey([string]$Value) {
        return ($Value -match '^[0-9A-Fa-f]+$') -and ($Value.Length % 2 -eq 0)
    }

    function Get-DefaultByteCount([string]$Kind, [string]$Algorithm) {
        if ($Kind -eq 'decryption') {
            switch -Regex ($Algorithm) { '^DES$' { return 8 } '^3DES$' { return 24 } default { return 32 } }
        }
        switch -Regex ($Algorithm) { '^HMACSHA(384|512)$' { return 128 } default { return 64 } }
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

    function Get-IisPhysicalPaths {
        # Reads applicationHost.config directly. This works the same in Windows PowerShell 5.1 and PowerShell 7,
        # where loading Microsoft.Web.Administration.dll is not reliable. Sysnative covers a 32-bit host process.
        $fallback = @("$env:SystemDrive\inetpub")
        $doc = Get-IisConfig
        if (-not $doc) {
            $warnings.Add("The IIS site list could not be read. Only $($fallback -join ', ') was searched. Use -Path if sites live elsewhere.")
            return $fallback
        }
        $paths = @($doc.SelectNodes('/configuration/system.applicationHost/sites/site/application/virtualDirectory/@physicalPath') |
            ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Value) } |
            Where-Object { $_ })
        if ($paths.Count -eq 0) {
            $warnings.Add("No sites were found in applicationHost.config. Only $($fallback -join ', ') was searched.")
            return $fallback
        }
        return $paths
    }

    function Get-ConfigFiles {
        $files = New-Object -TypeName 'System.Collections.Generic.List[string]'
        $folders = New-Object -TypeName 'System.Collections.Generic.List[string]'
        if ($Only.Count -gt 0) {
            # Only the files of the elements piped in for this server.
            foreach ($o in $Only) {
                $parts = $o.Split('|')
                if ($parts[0] -ne $env:COMPUTERNAME) { continue }
                if (Test-Path -LiteralPath $parts[1] -PathType Leaf) { $files.Add($parts[1]) } else { $missingPaths.Add($parts[1]) }
            }
        }
        elseif ($Path) {
            foreach ($p in $Path) {
                if (Test-Path -LiteralPath $p -PathType Leaf) { $files.Add((Resolve-Path -LiteralPath $p).ProviderPath) }
                elseif (Test-Path -LiteralPath $p -PathType Container) { $folders.Add((Resolve-Path -LiteralPath $p).ProviderPath) }
                else { $missingPaths.Add($p) }
            }
        }
        else {
            foreach ($f in @(Get-FrameworkConfigFiles -Names @('machine.config', 'web.config'))) { $files.Add($f) }
            foreach ($p in (Get-IisPhysicalPaths | Sort-Object -Unique)) {
                if (Test-Path -LiteralPath $p -PathType Container) { $folders.Add($p) }
                else { $warnings.Add("The IIS folder $p can't be reached from this session, so it was not searched. (Content on a file share is not reachable through PowerShell remoting. Run the script on the server itself for that content.)") }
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

    function Get-ElementLocation([System.Xml.XmlElement]$Node) {
        $loc = $Node.SelectSingleNode("ancestor::*[local-name()='location'][1]")
        if ($loc -and $loc.Attributes['path']) { return "location path='" + $loc.Attributes['path'].Value + "'" }
        return '(file root)'
    }

    $providerCache = @{}
    function Get-ProtectionProvider([string]$Name, [System.Xml.XmlDocument]$Doc) {
        # Finds the protected configuration provider by name (in the file itself, the root web.config or
        # machine.config) and returns an initialized provider. Decryption and encryption happen in memory.
        if ($providerCache.ContainsKey($Name)) { return $providerCache[$Name] }
        $settings = $null
        $fromMachine = $false
        $xpath = "/configuration/configProtectedData/providers/add"
        foreach ($n in @($Doc.SelectNodes($xpath))) { if ($n.GetAttribute('name') -eq $Name) { $settings = $n; break } }
        if (-not $settings) {
            foreach ($fw in @('Framework64', 'Framework')) {
                foreach ($cfg in @('web.config', 'machine.config')) {
                    $f = Join-Path -Path $env:windir -ChildPath "Microsoft.NET\$fw\v4.0.30319\Config\$cfg"
                    if (-not $settings -and (Test-Path -LiteralPath $f -PathType Leaf)) {
                        $x = New-Object -TypeName System.Xml.XmlDocument
                        $x.Load($f)
                        foreach ($n in @($x.SelectNodes($xpath))) { if ($n.GetAttribute('name') -eq $Name) { $settings = $n; $fromMachine = $true; break } }
                    }
                }
            }
        }
        if (-not $settings) { throw "the protection provider '$Name' is not defined on this server" }

        $type = $settings.GetAttribute('type')
        $typeName = if ($type -like '*RsaProtectedConfigurationProvider*') { 'System.Configuration.RsaProtectedConfigurationProvider' }
                    elseif ($type -like '*DpapiProtectedConfigurationProvider*') { 'System.Configuration.DpapiProtectedConfigurationProvider' }
                    else { throw "the protection provider type '$type' is not supported" }
        if (-not ($typeName -as [type])) {
            foreach ($asm in @('System.Configuration', 'System.Configuration.ConfigurationManager')) {
                try { Add-Type -AssemblyName $asm -ErrorAction Stop } catch { }
                if ($typeName -as [type]) { break }
            }
        }
        if (-not ($typeName -as [type])) { throw "the type $typeName could not be loaded in this PowerShell version" }

        $provider = New-Object -TypeName $typeName
        $nvc = New-Object -TypeName System.Collections.Specialized.NameValueCollection
        foreach ($attr in @($settings.Attributes)) { if (@('name', 'type') -notcontains $attr.Name) { $nvc.Add($attr.Name, $attr.Value) } }
        $provider.Initialize($Name, $nvc)
        if ($fromMachine) { $providerCache[$Name] = $provider }
        return $provider
    }

    # ---- Permission check (runs before anything else) ----
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out = [pscustomobject]@{
        Server       = $env:COMPUTERNAME
        User         = $identity.Name
        IsAdmin      = $isAdmin
        PSVersion    = $PSVersionTable.PSVersion.ToString()
        Elements     = @()
        FilesChanged = 0
        BackupFolder = ''
        Warnings     = @()
        Error        = ''
    }
    if (-not $isAdmin) {
        $out.Error = "Session for '$($identity.Name)' is not running with administrator rights on this server."
        return $out
    }
    if (-not $KeyMap) { $KeyMap = @{} }

    # ---- Backups: -ListBackups and -Revert ----
    # Every rotation run writes manifest.json next to its backups. For each changed file it records the original
    # path, the backup file name, a hash of the backup (the file before rotation) and a hash of the file the
    # script wrote. A revert uses those hashes to check that the backup is intact and that the file on disk is
    # still the one the rotation wrote.
    function Get-FileSha256([string]$File) {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $fs = [IO.File]::OpenRead($File)
        try { $h = $sha.ComputeHash($fs) } finally { $fs.Dispose(); $sha.Dispose() }
        -join ($h | ForEach-Object { $_.ToString('x2') })
    }

    function Read-BackupManifest([string]$Folder) {
        $m = Join-Path -Path $Folder -ChildPath 'manifest.json'
        if (-not (Test-Path -LiteralPath $m -PathType Leaf)) { return $null }
        $json = Get-Content -LiteralPath $m -Raw | ConvertFrom-Json
        # The comma keeps a list of one file as a list, so .Count works on it.
        return , @($json.Files)
    }

    function Test-InScope([string]$File) {
        # With -Path, a revert only restores files that match a -Path entry or sit under a -Path folder.
        if (-not $Path) { return $true }
        foreach ($p in $Path) {
            $full = [IO.Path]::GetFullPath($p).TrimEnd('\', '/')
            if ($File.Equals($full, [StringComparison]::OrdinalIgnoreCase)) { return $true }
            if ($File.StartsWith($full + '\', [StringComparison]::OrdinalIgnoreCase) -or $File.StartsWith($full + '/', [StringComparison]::OrdinalIgnoreCase)) { return $true }
        }
        return $false
    }

    function Get-BackupFileState($Entry, [string]$Folder) {
        # Compares the backup and the file on disk with the hashes in the manifest.
        $bak = Join-Path -Path $Folder -ChildPath ([string]$Entry.Backup)
        if (-not (Test-Path -LiteralPath $bak -PathType Leaf)) { return 'Backup missing' }
        if ((Get-FileSha256 -File $bak) -ne [string]$Entry.BackupHash) { return 'Backup damaged' }
        if (-not (Test-Path -LiteralPath ([string]$Entry.File) -PathType Leaf)) { return 'File missing' }
        $current = Get-FileSha256 -File ([string]$Entry.File)
        if ($current -eq [string]$Entry.BackupHash) { return 'Already restored' }
        if ($current -eq [string]$Entry.RotatedHash) { return 'Will restore' }
        return 'Changed since rotation'
    }

    $backupRoot = Join-Path -Path $env:ProgramData -ChildPath 'MachineKeyRotation'
    $RevertStamp = [string]$Options['RevertStamp']
    $Force = [bool]$Options['Force']

    if ($Mode -eq 'ListBackups') {
        $runs = New-Object -TypeName 'System.Collections.Generic.List[object]'
        try {
            if (Test-Path -LiteralPath $backupRoot -PathType Container) {
                foreach ($dir in @(Get-ChildItem -LiteralPath $backupRoot -Directory | Where-Object { $_.Name -match '^\d{8}-\d{6}$' } | Sort-Object -Property Name)) {
                    $run = [pscustomobject]@{ Server = $env:COMPUTERNAME; Run = $dir.Name; Files = 0; Status = ''; Folder = $dir.FullName }
                    try {
                        $entries = Read-BackupManifest -Folder $dir.FullName
                        if ($null -eq $entries) {
                            $run.Files = @(Get-ChildItem -LiteralPath $dir.FullName -Filter '*.bak' -File).Count
                            $run.Status = 'No manifest (made by an older version of the script). Restore by hand.'
                        }
                        else {
                            $run.Files = $entries.Count
                            $states = @($entries | ForEach-Object { Get-BackupFileState -Entry $_ -Folder $dir.FullName })
                            $counts = foreach ($g in ($states | Group-Object | Sort-Object -Property Name)) {
                                $label = switch ($g.Name) {
                                    'Will restore'           { 'still rotated' }
                                    'Already restored'       { 'already restored' }
                                    'Changed since rotation' { 'changed since rotation' }
                                    default                  { $g.Name.ToLowerInvariant() }
                                }
                                "$($g.Count) $label"
                            }
                            $run.Status = $counts -join ', '
                        }
                    }
                    catch { $run.Status = "Could not read the manifest ($($_.Exception.GetBaseException().Message))" }
                    $runs.Add($run)
                }
            }
        }
        catch { $out.Error = $_.Exception.Message }
        $out.Elements = $runs.ToArray()
        $out.Warnings = $warnings.ToArray()
        return $out
    }

    if ($Mode -eq 'RevertCheck' -or $Mode -eq 'Revert') {
        $rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
        $folder = Join-Path -Path $backupRoot -ChildPath $RevertStamp
        $frameworkConfigChanged = $false
        try {
            if (-not (Test-Path -LiteralPath $folder -PathType Container)) {
                $warnings.Add("There are no backups from run $RevertStamp on this server. Nothing will be restored here.")
            }
            else {
                $entries = Read-BackupManifest -Folder $folder
                if ($null -eq $entries) {
                    throw "The backups from run $RevertStamp have no manifest.json (they were made by an older version of the script), so the original paths are not known. Restore them by hand from $folder."
                }
                $inScope = @($entries | Where-Object { Test-InScope -File ([string]$_.File) })
                if ($Path -and $inScope.Count -eq 0) { $warnings.Add("None of the backups from run $RevertStamp match -Path.") }
                foreach ($entry in $inScope) {
                    $file = [string]$entry.File
                    $state = Get-BackupFileState -Entry $entry -Folder $folder
                    $row = [pscustomobject]@{ Server = $env:COMPUTERNAME; Run = $RevertStamp; File = $file; State = $state; Action = '' }
                    $restore = ($state -eq 'Will restore') -or ($Force -and ($state -eq 'Changed since rotation' -or $state -eq 'File missing'))
                    if ($Mode -eq 'RevertCheck' -or -not $restore) {
                        $row.Action = if ($restore) { 'Will restore' } else { $state }
                        $rows.Add($row)
                        continue
                    }
                    # Copy the backup next to the file, check it, then swap it in, the same way a rotation saves a file.
                    $temp = "$file.mkrevert.tmp"
                    try {
                        Copy-Item -LiteralPath (Join-Path -Path $folder -ChildPath ([string]$entry.Backup)) -Destination $temp -Force -WhatIf:$false -Confirm:$false
                        if ((Get-FileSha256 -File $temp) -ne [string]$entry.BackupHash) { throw 'the copy of the backup did not match its hash' }
                        if (Test-Path -LiteralPath $file -PathType Leaf) { [IO.File]::Replace($temp, $file, [NullString]::Value) }
                        else { Move-Item -LiteralPath $temp -Destination $file -WhatIf:$false -Confirm:$false }
                        $row.Action = 'Restored'
                        $out.FilesChanged++
                        if ($file -like "$env:windir\Microsoft.NET\*") { $frameworkConfigChanged = $true }
                    }
                    catch { $row.Action = "Error: not restored ($($_.Exception.GetBaseException().Message))" }
                    finally {
                        if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force -WhatIf:$false -Confirm:$false -ErrorAction SilentlyContinue }
                    }
                    $rows.Add($row)
                }
                if ($Mode -eq 'Revert' -and $out.FilesChanged -gt 0) {
                    if ($RestartIIS) {
                        & iisreset.exe '/restart' | Out-Null
                        if ($LASTEXITCODE -ne 0) { $warnings.Add("iisreset /restart failed (exit code $LASTEXITCODE). Restart IIS on this server yourself.") }
                    }
                    elseif ($frameworkConfigChanged) { $warnings.Add('machine.config or root web.config was restored: run "iisreset /restart" (or use -RestartIIS).') }
                }
            }
        }
        catch { $out.Error = $_.Exception.Message }
        $out.Elements = $rows.ToArray()
        $out.Warnings = $warnings.ToArray()
        return $out
    }

    $backupFolder = Join-Path -Path $env:ProgramData -ChildPath "MachineKeyRotation\$Stamp"
    $manifest = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $elements = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $frameworkConfigChanged = $false

    try {
        # A queue, because a <machineKey configSource="..."> element adds the file it points to.
        $queue = New-Object -TypeName 'System.Collections.Generic.Queue[string]'
        $queued = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, [StringComparer]::OrdinalIgnoreCase)
        foreach ($f in @(Get-ConfigFiles)) { if ($queued.Add($f)) { $queue.Enqueue($f) } }
        if ($missingPaths.Count -gt 0) {
            throw "These files or -Path entries were not found on this server: $($missingPaths -join ', ')."
        }
        while ($queue.Count -gt 0) {
            $file = $queue.Dequeue()
            try {
                $doc = New-Object -TypeName System.Xml.XmlDocument
                $doc.PreserveWhitespace = $true
                $doc.Load($file)
            }
            catch {
                $elements.Add([pscustomobject]@{ Server = $env:COMPUTERNAME; File = $file; Location = ''; KeyType = ''; Encrypted = $false; Id = ''; KeyId = ''; NewId = ''; ValBytes = 0; DecBytes = 0; Action = "Skipped: file is not valid XML ($($_.Exception.GetBaseException().Message))" })
                continue
            }

            $nodes = @($doc.SelectNodes("//*[local-name()='machineKey']"))
            $pending = $false
            $index = 0
            foreach ($node in $nodes) {
                $index++
                $row = [pscustomobject]@{ Server = $env:COMPUTERNAME; File = $file; Location = (Get-ElementLocation -Node $node); KeyType = ''; Encrypted = $false; Id = ''; KeyId = ''; NewId = ''; ValBytes = 0; DecBytes = 0; ValidationKeyHash = ''; DecryptionKeyHash = ''; Action = '' }
                $elements.Add($row)

                # Encrypted sections (protected configuration) are decrypted in memory. The new keys are written to the
                # decrypted copy, which is then encrypted again with the same provider. Plain text never reaches the disk.
                # configSource: the keys are in a separate file. Queue that file and leave this element alone.
                # (ASP.NET does not allow other attributes next to configSource, so nothing may be written here.)
                if ($node.HasAttribute('configSource')) {
                    $source = $node.GetAttribute('configSource')
                    $sourcePath = Join-Path -Path (Split-Path -Path $file -Parent) -ChildPath $source
                    $row.KeyType = 'External'
                    if (Test-Path -LiteralPath $sourcePath -PathType Leaf) {
                        $sourcePath = (Resolve-Path -LiteralPath $sourcePath).ProviderPath
                        if ($queued.Add($sourcePath)) { $queue.Enqueue($sourcePath) }
                        $row.Action = "Not changed: keys are in the configSource file ($source)"
                    }
                    else { $row.Action = "Skipped: configSource file not found ($sourcePath)" }
                    continue
                }

                $keyNode = $node
                $provider = $null
                $encryptedData = $node.SelectSingleNode("*[local-name()='EncryptedData']")
                if ($node.HasAttribute('configProtectionProvider') -or $encryptedData) {
                    $row.Encrypted = $true
                    try {
                        if (-not $encryptedData) { throw 'the section has no EncryptedData element' }
                        $provider = Get-ProtectionProvider -Name $node.GetAttribute('configProtectionProvider') -Doc $doc
                        $keyNode = $provider.Decrypt($encryptedData)
                        if (-not ($keyNode -is [System.Xml.XmlElement]) -or $keyNode.LocalName -ne 'machineKey') { throw 'the decrypted section is not a machineKey element' }
                    }
                    catch {
                        $row.KeyType = 'Encrypted'
                        if ($_.Exception.GetBaseException() -is [System.PlatformNotSupportedException]) {
                            $row.Action = 'Skipped: encrypted section needs Windows PowerShell 5.1 (this protection provider does not work in PowerShell 7)'
                        }
                        else { $row.Action = "Skipped: encrypted section could not be decrypted ($($_.Exception.GetBaseException().Message))" }
                        continue
                    }
                }

                $vSplit = Split-KeyValue -Value $keyNode.GetAttribute('validationKey')
                $dSplit = Split-KeyValue -Value $keyNode.GetAttribute('decryptionKey')
                $vk = $vSplit.Key
                $dk = $dSplit.Key
                $vExplicit = Test-ExplicitKey -Value $vk
                $dExplicit = Test-ExplicitKey -Value $dk
                $row.KeyType = if ($vExplicit -and $dExplicit) { 'Explicit' } elseif ($vExplicit -or $dExplicit) { 'Partly explicit' } else { 'AutoGenerate' }
                # Hashes of each key the way Microsoft's list of disclosed keys has them (SHA-256 of the key in upper
                # case), for Test-MachineKeyExposure. A hash of a random key does not reveal the key.
                if ($vExplicit) { $row.ValidationKeyHash = Get-Sha256Hex -Text $vk.ToUpperInvariant() }
                if ($dExplicit) { $row.DecryptionKeyHash = Get-Sha256Hex -Text $dk.ToUpperInvariant() }

                # Identity of the OLD key: identical on every farm member that shares it. No key material is returned.
                if ($vExplicit -or $dExplicit) { $row.Id = 'EXPLICIT|' + (Get-Sha256Hex -Text ($vk.ToUpperInvariant() + '|' + $dk.ToUpperInvariant())) }
                else { $row.Id = 'AUTOGEN|' + $file.ToLowerInvariant() + '|' + $index }
                $row.KeyId = (Get-Sha256Hex -Text $row.Id).Substring(0, 12)

                if ($Only.Count -gt 0 -and $Only -notcontains "$env:COMPUTERNAME|$file|$($row.KeyId)") {
                    $row.Action = 'Not selected'
                    continue
                }
                if (-not ($vExplicit -or $dExplicit) -and -not $IncludeAutoGenerate) {
                    $row.Action = 'Not changed: AutoGenerate (use -IncludeAutoGenerate to replace with explicit keys)'
                    continue
                }
                # Key file mode: skip elements whose explicit key values already match a key in the file.
                # Parts that are not explicit (e.g. decryptionKey="AutoGenerate") are compared as '*'.
                $vPart = if ($vExplicit) { $vk.ToUpperInvariant() } else { '*' }
                $dPart = if ($dExplicit) { $dk.ToUpperInvariant() } else { '*' }
                if ($SkipIds.Count -gt 0 -and $SkipIds -contains ('EXPLICIT|' + (Get-Sha256Hex -Text ($vPart + '|' + $dPart)))) {
                    $row.Action = 'No change: already rotated (matches the key file)'
                    continue
                }
                $row.ValBytes = if ($vExplicit) { [int]($vk.Length / 2) } else { Get-DefaultByteCount -Kind 'validation' -Algorithm $keyNode.GetAttribute('validation') }
                $row.DecBytes = if ($dExplicit) { [int]($dk.Length / 2) } else { Get-DefaultByteCount -Kind 'decryption' -Algorithm $keyNode.GetAttribute('decryption') }

                if ($Mode -eq 'Discover') { $row.Action = 'Will rotate'; continue }

                if (-not $KeyMap.ContainsKey($row.Id)) {
                    if (-not $GenerateMissing) { $row.Action = 'Skipped: key was not in the phase 1 inventory (re-run the script)'; continue }
                    $KeyMap[$row.Id] = @{ ValidationKey = (New-HexKey -ByteCount $row.ValBytes); DecryptionKey = (New-HexKey -ByteCount $row.DecBytes) }
                }
                $pair = $KeyMap[$row.Id]
                $newV = $vk
                $newD = $dk
                if ($vExplicit -or $IncludeAutoGenerate) { $newV = $pair.ValidationKey; $keyNode.SetAttribute('validationKey', $newV + $vSplit.Suffix) }
                if ($dExplicit -or $IncludeAutoGenerate) { $newD = $pair.DecryptionKey; $keyNode.SetAttribute('decryptionKey', $newD + $dSplit.Suffix) }
                # Identity of the NEW key, worked out the same way as Id. It lets a later run recognise this element
                # as already rotated when a web farm rotation has to be resumed. No key material is returned.
                $row.NewId = 'EXPLICIT|' + (Get-Sha256Hex -Text ($newV.ToUpperInvariant() + '|' + $newD.ToUpperInvariant()))
                if ($row.Encrypted) {
                    try {
                        $newEncrypted = $doc.ImportNode($provider.Encrypt($keyNode), $true)
                        [void]$node.ReplaceChild($newEncrypted, $encryptedData)
                    }
                    catch {
                        $row.Action = "Error: could not encrypt the section again, so it was left unchanged ($($_.Exception.GetBaseException().Message))"
                        continue
                    }
                }
                $row.Action = 'Rotated'
                $pending = $true
            }

            if ($pending) {
                try {
                    if (-not (Test-Path -LiteralPath $backupFolder)) {
                        New-Item -ItemType Directory -Path $backupFolder -Force -WhatIf:$false -Confirm:$false | Out-Null
                        # The backups hold the old keys: Administrators and SYSTEM only.
                        & icacls.exe $backupFolder '/inheritance:r' '/grant:r' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
                        if ($LASTEXITCODE -ne 0) { $warnings.Add("Could not restrict permissions on $backupFolder (icacls exit code $LASTEXITCODE). It holds the old keys, so make sure only administrators can read it.") }
                    }
                    # Two different paths can give the same backup name (C:\a_b\web.config and C:\a\b\web.config),
                    # so add a number when the name is taken. manifest.json records which backup belongs to which file.
                    $bakName = ($file -replace '[:\\/]', '_') + '.bak'
                    $n = 1
                    while (Test-Path -LiteralPath (Join-Path -Path $backupFolder -ChildPath $bakName)) { $n++; $bakName = ($file -replace '[:\\/]', '_') + ".$n.bak" }
                    $bakPath = Join-Path -Path $backupFolder -ChildPath $bakName
                    Copy-Item -LiteralPath $file -Destination $bakPath -Force -WhatIf:$false -Confirm:$false
                    $backupHash = Get-FileSha256 -File $bakPath
                    Save-XmlPreservingFormat -Doc $doc -File $file -Encoding (Get-FileEncoding -File $file -Doc $doc)
                    $out.FilesChanged++
                    $out.BackupFolder = $backupFolder
                    if ($file -like "$env:windir\Microsoft.NET\*") { $frameworkConfigChanged = $true }
                    # Written after every file, so a run that stops half way still has a complete manifest for what it changed.
                    $manifest.Add([pscustomobject]@{ File = $file; Backup = $bakName; BackupHash = $backupHash; RotatedHash = (Get-FileSha256 -File $file) })
                    try {
                        ConvertTo-Json -InputObject ([ordered]@{ Version = 1; Run = $Stamp; Server = $env:COMPUTERNAME; Files = $manifest.ToArray() }) -Depth 4 |
                            Set-Content -LiteralPath (Join-Path -Path $backupFolder -ChildPath 'manifest.json') -Encoding UTF8 -WhatIf:$false -Confirm:$false
                    }
                    catch { $warnings.Add("Could not write the backup manifest in $backupFolder ($($_.Exception.GetBaseException().Message)). -Revert won't work for this run. The .bak files are still there.") }
                }
                catch {
                    $msg = $_.Exception.GetBaseException().Message
                    foreach ($r in $elements) { if ($r.File -eq $file -and $r.Action -eq 'Rotated') { $r.Action = "Error: file not saved ($msg)" } }
                }
            }
        }

        if ($Mode -eq 'Apply' -and $out.FilesChanged -gt 0) {
            if ($RestartIIS) {
                & iisreset.exe '/restart' | Out-Null
                if ($LASTEXITCODE -ne 0) { $warnings.Add("iisreset /restart failed (exit code $LASTEXITCODE). Restart IIS on this server yourself.") }
            }
            elseif ($frameworkConfigChanged) { $warnings.Add('machine.config or root web.config changed: run "iisreset /restart" (or use -RestartIIS).') }
        }
    }
    catch {
        $out.Error = $_.Exception.Message
    }

    $out.Warnings = $warnings.ToArray()
    $out.Elements = $elements.ToArray()
    return $out
}
#endregion

#region Controller -----------------------------------------------------------------------------------------

function New-HexKey([int]$ByteCount) {
    $bytes = New-Object -TypeName 'byte[]' -ArgumentList $ByteCount
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    -join ($bytes | ForEach-Object { $_.ToString('X2') })
}

function Get-Sha256Hex([string]$Text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)) } finally { $sha.Dispose() }
    -join ($h | ForEach-Object { $_.ToString('x2') })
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
    if ($ChangesOnly) { $rows = @($rows | Where-Object { $_.Status.Text -in @('Rotated', 'Not saved', 'Not inventoried') }) }
    $rows = @($rows)

    Write-Host -Object ''
    Write-Host -Object $Title -ForegroundColor Cyan
    if ($rows.Count -eq 0) {
        Write-Host -Object '  Nothing to show.' -ForegroundColor DarkGray
        Write-Host -Object ''
        return
    }
    $width = ($rows | ForEach-Object { $_.Status.Text.Length } | Measure-Object -Maximum).Maximum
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
            $encryptedCount = @($g.Group | Where-Object { $_.PSObject.Properties['Encrypted'] -and $_.Encrypted }).Count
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
    $Elements | Sort-Object -Property @('ComputerName', 'File') | Select-Object -Property $resultProperties | Add-OutputType -TypeName 'ServerGuard.MachineKeyRotation'
}
function Invoke-OnTargets([hashtable]$Options) {
    # Returns Results (one per server that answered) and Missing (the servers that did not).
    $run = Invoke-RemoteWorker -ComputerName $ComputerName -Worker $Worker -Options $Options -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
    # Each element gets the server name the caller used, for the output and the next command in a pipeline.
    foreach ($r in $run.Results) { foreach ($e in @($r.Elements)) { $e | Add-Member -NotePropertyName ComputerName -NotePropertyValue $r.ComputerName -Force } }
    return $run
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
    if (@($ComputerName | Where-Object { -not (Test-LocalComputer -Name $_) }).Count -gt 0) { throw '-KeyFile runs on this server only. Pipe in only elements from this server.' }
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
        $skipIds = @($keyMap.Values | ForEach-Object {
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

$discoverRun = Invoke-OnTargets -Options @{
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
$discover = $discoverRun.Results
foreach ($m in $discoverRun.Missing) { $problems.Add("${m}: no response (check WinRM, DNS, firewall and credentials)") }
foreach ($r in $discover) {
    if (-not $r.IsAdmin) {
        $problems.Add("$($r.Server): $($r.Error) Use a domain account in the local Administrators group (local accounts other than the built-in Administrator are filtered by UAC remote restrictions).")
    }
    elseif ($r.Error) { $problems.Add("$($r.Server): $($r.Error)") }
}

$allElements = @($discover | ForEach-Object { $_.Elements } | Where-Object { $_.Action -ne 'Not selected' })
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
    $problems | ForEach-Object { Write-Warning -Message $_ }
    throw 'Phase 1 failed on one or more servers. Nothing was changed.'
}

$toRotate = @($allElements | Where-Object { $_.Action -eq 'Will rotate' })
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
    foreach ($g in ($toRotate | Where-Object { $_.Id -like 'EXPLICIT|*' } | Group-Object -Property Id)) {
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
$applyRun = Invoke-OnTargets -Options @{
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

$apply = $applyRun.Results
$applied = @($apply | ForEach-Object { $_.Elements } | Where-Object { $_.Action -ne 'Not selected' })
# The run name is the backup folder name on each server. Get-MachineKeyBackup shows it and Restore-MachineKeyBackup takes it.
foreach ($e in $applied) { Add-Member -InputObject $e -NotePropertyName Run -NotePropertyValue $stamp -Force }


foreach ($r in $apply) {
    $backupText = if ($r.BackupFolder) { ". Backups are in $($r.BackupFolder)" } else { '' }
    Write-Host -Object ("{0}: {1} changed{2}" -f $r.Server, (Get-Plural -Count $r.FilesChanged -Singular 'file' -Plural 'files'), $backupText) -ForegroundColor Cyan
    foreach ($w in @($r.Warnings)) { if ($w -and $shownWarnings.Add("$($r.Server): $w")) { Write-Warning -Message "$($r.Server): $w" } }
    if ($r.Error) { Write-Warning -Message "$($r.Server): $($r.Error)" }
}
$failed = @($applyRun.Missing) +
          @($apply | Where-Object { $_.Error } | ForEach-Object { $_.Server }) +
          @($applied | Where-Object { $_.Action -like 'Error*' -or $_.Action -like 'Skipped: key was not*' } | Select-Object -ExpandProperty Server -Unique)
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
$logFile = Write-ResultLog -Path $LogFolder -BaseName 'MachineKeyRotation' -Stamp $stamp -Rows @($applied | Sort-Object -Property ComputerName, File) -Property $resultProperties
Write-Host -Object "Log: $logFile" -ForegroundColor Cyan
if ($WebFarm -and -not $useKeyFile) {
    # Key links for a later run (see Import-KeyLinks). Hashes only, no key values.
    $pairs = @($applied | Where-Object { $_.Action -eq 'Rotated' -and $_.NewId -and $_.NewId -ne $_.Id } |
        ForEach-Object { [pscustomobject]@{ OldId = [string]$_.Id; NewId = [string]$_.NewId } } |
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
if (@($apply | Where-Object { $_.FilesChanged -gt 0 }).Count -gt 0) {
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
