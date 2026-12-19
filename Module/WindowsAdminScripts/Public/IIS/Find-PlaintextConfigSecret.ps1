<#
.SYNOPSIS
    Finds passwords, keys and other secrets stored in plain text in ASP.NET configuration on one or more IIS servers.

.DESCRIPTION
    Searches the configuration that IIS apps read for secrets that are not encrypted, and reports where each one is.
    It never shows the secret itself, only where it is and how long it is. Nothing is changed.

    What it looks at on each server:
      * the .NET Framework machine.config and root web.config files
      * every web.config under the IIS sites (or under -Path)
      * files that a section points to with configSource, and appSettings file="..."
      * appsettings*.json files of ASP.NET Core apps under the same folders

    What it reports:
      * connection strings with a password, account key, shared access key or client secret
      * appSettings, applicationSettings and JSON settings whose name looks like a secret (password, secret, token,
        API key, client secret, credential and so on) and that have a value
      * <machineKey> elements with explicit keys
      * <identity impersonate="true"> with a user name and password
      * sessionState connection strings with a password
      * any other attribute named password, pwd or clientSecret, for example SMTP or membership settings

    Sections encrypted with protected configuration are skipped, because they are not plain text. Values that look
    like a placeholder for a deployment tool, such as #{Password}, $(Password), __Password__ or {{Password}}, are
    skipped too.

    It returns one object per finding, with the server, the file, the configuration section that holds it and
    whether Protect-ConfigSection can encrypt that section. Pipe the findings to Protect-ConfigSection to encrypt
    exactly those sections. Secrets in JSON files and in sections that IIS reads itself can't be encrypted that
    way: move them to a secret store, environment variables or user secrets.

.PARAMETER ComputerName
    Servers to search through PowerShell remoting. Without it the local server is searched. Accepts pipeline
    input, including objects with a ComputerName property such as the output of Get-IisApplication.

.PARAMETER Path
    Optional. Files or folders to search instead of automatic discovery. Folders are searched recursively.
    Accepts the PhysicalPath property of piped objects, so only the apps piped in are searched.

.PARAMETER ExcludeJson
    Don't search appsettings*.json files.

.PARAMETER FailOnFinding
    End with an error when anything is found, so a scheduled task or pipeline can flag it.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.


.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Find-PlaintextConfigSecret.ps1
    Searches this server and shows what it finds.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Find-PlaintextConfigSecret.ps1 -ComputerName $farm | Export-Csv .\plaintext-secrets.csv -NoTypeInformation
    Searches both servers and saves the findings to a CSV file. The file holds no secret values.

.EXAMPLE
    Find-PlaintextConfigSecret -ComputerName $farm | Where-Object { $_.CanProtect } | Protect-ConfigSection -GrantAppPoolAccess -WhatIf
    Shows which sections would be encrypted to cover every secret that can be protected that way.

.EXAMPLE
    Get-IisApplication -ComputerName $farm -Site Billing | Find-PlaintextConfigSecret
    Searches only the Billing site on both servers.

.EXAMPLE
    .\Find-PlaintextConfigSecret.ps1 -Path 'D:\Sites\Billing' -ExcludeJson
    Searches only the web.config files under one app folder.

.EXAMPLE
    .\Find-PlaintextConfigSecret.ps1 -ComputerName $farm -AcceptDisclaimer -FailOnFinding
    Unattended check that ends with an error when any server has a plain text secret.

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

    [switch]$ExcludeJson,

    [switch]$FailOnFinding,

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
Register-OutputFormat -TypeName 'WindowsAdminScripts.ConfigSecret'
# Computer name -> the paths piped in for it. An empty list means automatic discovery.
$targets = [ordered]@{}
#region Worker: runs on each target server (locally or through Invoke-Command) -------------------------------
$Worker = {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    $Path        = [string[]]@($Options['Path'] | Where-Object -FilterScript { $_ })
    $ExcludeJson = [bool]$Options['ExcludeJson']

    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $missingPaths = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; Findings = @(); FilesSearched = 0; Warnings = @(); Error = '' }
    if (-not $isAdmin) {
        $out.Error = "Session for '$($identity.Name)' is not running with administrator rights on this server."
        return $out
    }

#@include framework

#@include iis

#@include files

#@include xml

    function Get-ConfigSection([System.Xml.XmlElement]$Node) {
        # The configuration section that holds the node, as Protect-ConfigSection names it: system.web/identity,
        # system.net/mailSettings/smtp, connectionStrings and so on. Section groups are walked through.
        $parts = @(((Get-SectionName -Node $Node) -replace ' \(location .*\)$', '') -split '/' | Where-Object -FilterScript { $_ })
        if ($parts.Count -eq 0) { return '' }
        $groups = @('system.web', 'system.net', 'system.net/mailSettings', 'applicationSettings', 'userSettings', 'system.serviceModel', 'system.webServer', 'system.webServer/security')
        $i = 0
        while ($i -lt $parts.Count - 1 -and $groups -contains ($parts[0..$i] -join '/')) { $i++ }
        return ($parts[0..$i] -join '/')
    }

    function Test-CanProtect([string]$Section) {
        if (-not $Section) { return $false }
        foreach ($b in @('system.webServer', 'configProtectedData', 'configSections', 'system.web/processModel', 'system.web/runtime', 'startup', 'runtime')) {
            if ($Section -ieq $b -or $Section.StartsWith("$b/", [StringComparison]::OrdinalIgnoreCase)) { return $false }
        }
        return $true
    }

    # Names that usually hold a secret. Plain "key" is left out because it matches too many harmless settings.
    $secretName = '(?i)(passw(or)?d|pwd|secret|api[_.-]?key|access[_.-]?key|private[_.-]?key|account[_.-]?key|auth[_.-]?key|signing[_.-]?key|encryption[_.-]?key|token|credential|connection[_.-]?string|sas[_.-]?key)'
    $secretInConnection = '(?i)(^|;)\s*(password|pwd|accountkey|sharedaccesskey|sharedaccesssignature|clientsecret)\s*=\s*([^;]*)'
    $findings = New-Object -TypeName 'System.Collections.Generic.List[object]'

    function Test-Placeholder([string]$Value) {
        $v = $Value.Trim()
        if (-not $v) { return $true }
        if ($v -match '^(#\{.*\}|\$\(.*\)|__.*__|\{\{.*\}\}|%.*%|<.*>|\*+|\[enc:.*\])$') { return $true }
        if ($v -match '^(?i)(true|false|null|none|\d+)$') { return $true }
        return $false
    }

    function Add-Finding([string]$File, [string]$Where, [string]$Kind, [string]$Severity, [string]$Value, [System.Xml.XmlElement]$Node) {
        # JSON findings have no node: they can't be encrypted with protected configuration.
        $section = if ($Node) { Get-ConfigSection -Node $Node } else { '' }
        $findings.Add([pscustomobject]@{
            Server     = $env:COMPUTERNAME
            File       = $File
            Section    = $section
            CanProtect = (Test-CanProtect -Section $section)
            Where      = $Where
            Kind     = $Kind
            Severity = $Severity
            Length   = $Value.Length
        })
    }

    function Test-ConnectionString([string]$File, [string]$Where, [string]$Value, [System.Xml.XmlElement]$Node) {
        foreach ($m in [regex]::Matches($Value, $secretInConnection)) {
            $secret = $m.Groups[3].Value
            if (-not (Test-Placeholder -Value $secret)) {
                Add-Finding -File $File -Where $Where -Kind "Connection string with $($m.Groups[2].Value)" -Severity 'High' -Value $secret -Node $Node
                return $true
            }
        }
        return $false
    }

    function Test-Encrypted([System.Xml.XmlNode]$Node) {
        # True when the node or one of its parents is encrypted with protected configuration.
        $n = $Node
        while ($n -and $n -is [System.Xml.XmlElement]) {
            if ($n.HasAttribute('configProtectionProvider')) { return $true }
            $n = $n.ParentNode
        }
        return $false
    }

    function Search-XmlFile([string]$File, [string]$SectionHint) {
        $doc = New-Object -TypeName System.Xml.XmlDocument
        try { $doc.Load($File) }
        catch { $warnings.Add("$File is not valid XML and was skipped ($($_.Exception.GetBaseException().Message))."); return }
        $out.FilesSearched++
        $folder = Split-Path -Path $File -Parent
        $handled = New-Object -TypeName 'System.Collections.Generic.HashSet[object]'

        # Sections kept in another file (configSource, or appSettings file="...").
        foreach ($n in @($doc.SelectNodes('//*[@configSource or (local-name()=''appSettings'' and @file)]'))) {
            $ref = if ($n.HasAttribute('configSource')) { $n.GetAttribute('configSource') } else { $n.GetAttribute('file') }
            $target = Join-Path -Path $folder -ChildPath $ref
            if (Test-Path -LiteralPath $target -PathType Leaf) { $extraFiles.Add([pscustomobject]@{ File = (Resolve-Path -LiteralPath $target).ProviderPath; Section = (Get-SectionName -Node $n) }) }
            elseif ($n.HasAttribute('configSource')) { $warnings.Add("$File points to $ref with configSource, but that file was not found.") }
        }

        foreach ($n in @($doc.SelectNodes("//*[local-name()='connectionStrings']/*[local-name()='add']"))) {
            if (Test-Encrypted -Node $n) { continue }
            [void]$handled.Add($n)
            $where = "$(Get-SectionName -Node $n.ParentNode) name='$($n.GetAttribute('name'))'"
            [void](Test-ConnectionString -File $File -Where $where -Value $n.GetAttribute('connectionString') -Node $n)
        }
        foreach ($n in @($doc.SelectNodes("//*[local-name()='appSettings']/*[local-name()='add']"))) {
            if (Test-Encrypted -Node $n) { continue }
            [void]$handled.Add($n)
            $key = $n.GetAttribute('key')
            $value = $n.GetAttribute('value')
            $where = "$(Get-SectionName -Node $n.ParentNode) key='$key'"
            if (Test-ConnectionString -File $File -Where $where -Value $value -Node $n) { continue }
            if ($key -match $secretName -and -not (Test-Placeholder -Value $value)) { Add-Finding -File $File -Where $where -Kind 'Setting that looks like a secret' -Severity 'Medium' -Value $value -Node $n }
        }
        foreach ($n in @($doc.SelectNodes("//*[local-name()='applicationSettings']//*[local-name()='setting']"))) {
            if (Test-Encrypted -Node $n) { continue }
            $value = [string]$n.InnerText
            $where = "$(Get-SectionName -Node $n.ParentNode) name='$($n.GetAttribute('name'))'"
            if (Test-ConnectionString -File $File -Where $where -Value $value -Node $n) { continue }
            if ($n.GetAttribute('name') -match $secretName -and -not (Test-Placeholder -Value $value)) { Add-Finding -File $File -Where $where -Kind 'Setting that looks like a secret' -Severity 'Medium' -Value $value -Node $n }
        }
        foreach ($n in @($doc.SelectNodes("//*[local-name()='machineKey']"))) {
            if (Test-Encrypted -Node $n) { continue }
            [void]$handled.Add($n)
            foreach ($attr in @('validationKey', 'decryptionKey')) {
                $v = ($n.GetAttribute($attr) -split ',')[0].Trim()
                if ($v -match '^[0-9A-Fa-f]{16,}$') { Add-Finding -File $File -Where "$(Get-SectionName -Node $n) $attr" -Kind 'Explicit machine key' -Severity 'High' -Value $v -Node $n }
            }
        }
        foreach ($n in @($doc.SelectNodes("//*[local-name()='sessionState']"))) {
            if (Test-Encrypted -Node $n) { continue }
            [void]$handled.Add($n)
            foreach ($attr in @('sqlConnectionString', 'stateConnectionString')) {
                if ($n.HasAttribute($attr)) { [void](Test-ConnectionString -File $File -Where "$(Get-SectionName -Node $n) $attr" -Value $n.GetAttribute($attr) -Node $n) }
            }
        }
        # Any other attribute that holds a password or client secret (identity, SMTP, membership providers and so on).
        foreach ($attr in @($doc.SelectNodes('//@*'))) {
            $owner = $attr.OwnerElement
            if ($handled.Contains($owner) -or (Test-Encrypted -Node $owner)) { continue }
            if ($attr.LocalName -match '^(?i)(password|pwd|clientSecret|secret|apiKey)$' -and -not (Test-Placeholder -Value $attr.Value)) {
                $kind = if ($owner.LocalName -eq 'identity') { 'Impersonation password' } else { 'Password attribute' }
                Add-Finding -File $File -Where "$(Get-SectionName -Node $owner) $($attr.LocalName)" -Kind $kind -Severity 'High' -Value $attr.Value -Node $owner
            }
            elseif ($attr.LocalName -match '(?i)connectionString$') {
                [void](Test-ConnectionString -File $File -Where "$(Get-SectionName -Node $owner) $($attr.LocalName)" -Value $attr.Value -Node $owner)
            }
        }
    }

    function Search-Json($Node, [string]$Prefix, [string]$File) {
        if ($null -eq $Node) { return }
        if ($Node -is [System.Management.Automation.PSCustomObject]) {
            foreach ($p in $Node.PSObject.Properties) {
                $name = if ($Prefix) { "$Prefix`:$($p.Name)" } else { $p.Name }
                if ($p.Value -is [string]) {
                    if (Test-ConnectionString -File $File -Where $name -Value $p.Value) { continue }
                    if ($p.Name -match $secretName -and -not (Test-Placeholder -Value $p.Value)) { Add-Finding -File $File -Where $name -Kind 'JSON setting that looks like a secret' -Severity 'Medium' -Value $p.Value }
                }
                else { Search-Json -Node $p.Value -Prefix $name -File $File }
            }
        }
        elseif ($Node -is [array]) {
            $i = 0
            foreach ($item in $Node) { Search-Json -Node $item -Prefix "$Prefix`:$i" -File $File; $i++ }
        }
    }

    try {
        $extraFiles = New-Object -TypeName 'System.Collections.Generic.List[object]'
        $files = @(Get-ConfigFiles)
        if ($missingPaths.Count -gt 0) { throw "These -Path entries were not found on this server: $($missingPaths -join ', ')." }
        $seen = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, [StringComparer]::OrdinalIgnoreCase)
        foreach ($f in $files) { if ($seen.Add($f)) { Search-XmlFile -File $f -SectionHint '' } }
        for ($i = 0; $i -lt $extraFiles.Count; $i++) {
            $x = $extraFiles[$i]
            if ($seen.Add($x.File)) { Search-XmlFile -File $x.File -SectionHint $x.Section }
        }

        if (-not $ExcludeJson) {
            $roots = if ($Path) { @($Path | Where-Object -FilterScript { Test-Path -LiteralPath $_ -PathType Container }) } else { @($apps | ForEach-Object -Process { $_.Path } | Where-Object -FilterScript { Test-Path -LiteralPath $_ -PathType Container }) }
            foreach ($folder in (Get-TopLevelFolders -Folders $roots)) {
                foreach ($j in @(Get-ChildItem -LiteralPath $folder -Filter 'appsettings*.json' -Recurse -File -Force -ErrorAction SilentlyContinue)) {
                    if (-not $seen.Add($j.FullName)) { continue }
                    try {
                        # appsettings files may have // comments, which ConvertFrom-Json in Windows PowerShell does not accept.
                        $text = [IO.File]::ReadAllText($j.FullName)
                        $text = [regex]::Replace($text, '(?m)^\s*//.*$', '')
                        $text = [regex]::Replace($text, '/\*.*?\*/', '', [Text.RegularExpressions.RegexOptions]::Singleline)
                        $json = ConvertFrom-Json -InputObject $text
                        $out.FilesSearched++
                        Search-Json -Node $json -Prefix '' -File $j.FullName
                    }
                    catch { $warnings.Add("$($j.FullName) could not be read as JSON ($($_.Exception.GetBaseException().Message)).") }
                }
            }
        }
    }
    catch { $out.Error = $_.Exception.Message }
    $out.Findings = $findings.ToArray()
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
    $found = 0
    $failed = New-Object -TypeName 'System.Collections.Generic.List[string]'
    # One remoting call for every group of servers that have the same paths.
    $groups = @($targets.Keys | Group-Object -Property { @($targets[$_] | Sort-Object) -join '|' })
    foreach ($g in $groups) {
        $computers = @($g.Group | Where-Object -FilterScript { $_ })
        $options = @{ Path = @($targets[$g.Group[0]]); ExcludeJson = [bool]$ExcludeJson }
        $run = Invoke-RemoteWorker -ComputerName $computers -Worker $Worker -Options $options -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
        foreach ($m in $run.Missing) { $failed.Add($m); Write-Error -Message "$m did not answer." -ErrorAction $callerErrorAction }
        foreach ($r in $run.Results) {
            foreach ($w in @($r.Warnings)) { if ($w) { Write-Warning -Message "$($r.ComputerName): $w" } }
            if ($r.Error) { $failed.Add($r.ComputerName); Write-Error -Message "$($r.ComputerName): $($r.Error)" -ErrorAction $callerErrorAction; continue }
            Write-Verbose -Message "$($r.ComputerName): $($r.FilesSearched) files searched."
            foreach ($x in @($r.Findings | Sort-Object -Property @{ Expression = { if ($_.Severity -eq 'High') { 0 } else { 1 } } }, File, Where)) {
                $found++
                [pscustomobject]@{
                    PSTypeName = 'WindowsAdminScripts.ConfigSecret'
                    ComputerName = $r.ComputerName; Server = $x.Server; File = $x.File; Section = $x.Section; CanProtect = $x.CanProtect
                    Where = $x.Where; Kind = $x.Kind; Severity = $x.Severity; Length = $x.Length
                }
            }
        }
    }
    if ($FailOnFinding -and $failed.Count -gt 0) { throw "The search did not finish on: $(@($failed | Select-Object -Unique) -join ', ')." }
    if ($FailOnFinding -and $found -gt 0) { throw "$found plain text secrets were found." }
}
