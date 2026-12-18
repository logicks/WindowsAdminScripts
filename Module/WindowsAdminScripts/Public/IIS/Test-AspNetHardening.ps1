<#
.SYNOPSIS
    Checks ASP.NET and IIS configuration on one or more servers for settings that weaken security.

.DESCRIPTION
    Reads the configuration that ASP.NET and IIS use and reports settings that make an app easier to attack or
    leak more than it should. Nothing is changed.

    It reads the .NET Framework machine.config and root web.config files, IIS applicationHost.config, and every
    web.config under the IIS sites (or under -Path). Each finding names the file and section where the setting is.

    What it checks:
      High
        * ViewState MAC turned off (pages enableViewStateMac="false")
        * aspnet:AllowInsecureDeserialization turned on
        * trace enabled and readable from other machines (trace localOnly="false")
      Medium
        * debug compilation (compilation debug="true")
        * tracing turned on
        * custom errors off (customErrors mode="Off"), or IIS detailed errors (httpErrors errorMode="Detailed")
        * weak machineKey algorithms (validation SHA1, MD5 or 3DES, decryption DES or 3DES) or a legacy
          compatibilityMode
        * request validation turned off (pages validateRequest="false")
        * session IDs or forms tickets in the URL (cookieless)
        * forms authentication without requireSSL, or with protection other than All
        * directory browsing turned on
        * legacy encryption switches (aspnet:UseLegacyEncryption, aspnet:UseLegacyMachineKeyEncryption)
      Low
        * cookies without HttpOnly or Secure (httpCookies)
        * the X-AspNet-Version header (httpRuntime enableVersionHeader), the X-Powered-By header and the IIS
          Server header (requestFiltering removeServerHeader)
        * ViewState encryption turned off (viewStateEncryptionMode="Never")
        * request validation in 2.0 mode
        * Basic authentication turned on

    Some settings are unsafe by default when nobody sets them, for example HttpOnly cookies and the version
    headers. Those are reported once per server with "(not set)" when no file sets the safer value.

    When machine.config has <deployment retail="true">, ASP.NET ignores debug, trace and customErrors settings in
    the apps. Findings for those are then reported as Info.

    Sections encrypted with protected configuration can't be read here and are listed as skipped.

.PARAMETER ComputerName
    Servers to check through PowerShell remoting. Without it the local server is checked.

.PARAMETER Path
    Optional. Files or folders to check instead of automatic discovery. The server-wide files are still read for
    the default checks.

.PARAMETER MinimumSeverity
    Only report findings of this severity or higher: Low (default), Medium or High.

.PARAMETER FailOnSeverity
    End with an error when a finding of this severity or higher is found: High, Medium or Low.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER LogFolder
    Where the CSV log is written on the machine running the script.

.PARAMETER PassThru
    Also return one object per finding.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Test-AspNetHardening.ps1
    Checks this server.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Test-AspNetHardening.ps1 -ComputerName $farm -MinimumSeverity Medium -PassThru | Export-Csv .\hardening.csv -NoTypeInformation
    Checks both servers and saves the Medium and High findings to a CSV file.

.EXAMPLE
    .\Test-AspNetHardening.ps1 -Path 'D:\Sites\Billing' -FailOnSeverity High -AcceptDisclaimer
    Checks one app and ends with an error if there is a High finding, for example in a release pipeline.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,

    [string[]]$Path,

    [ValidateSet('Low', 'Medium', 'High')]
    [string]$MinimumSeverity = 'Low',

    [ValidateSet('Low', 'Medium', 'High')]
    [string]$FailOnSeverity,

    [System.Management.Automation.PSCredential]$Credential,

    [switch]$UseSSL,

    [string]$ConfigurationName,

    [string]$LogFolder = (Join-Path -Path (Get-Location).Path -ChildPath 'AspNetHardeningLogs'),

    [switch]$PassThru,

    [switch]$AcceptDisclaimer
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)) {
    return
}

$remote = [bool]$ComputerName
$severityRank = @{ Info = 0; Low = 1; Medium = 2; High = 3 }

#region Worker: runs on each target server (locally or through Invoke-Command) -------------------------------
$Worker = {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    $Path = [string[]]@($Options['Path'] | Where-Object -FilterScript { $_ })

    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $missingPaths = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; Findings = @(); FilesChecked = 0; Warnings = @(); Error = '' }
    if (-not $isAdmin) {
        $out.Error = "Session for '$($identity.Name)' is not running with administrator rights on this server."
        return $out
    }

#@include framework

#@include iis

#@include files

#@include xml

    # Each rule: the element (path under configuration), the attribute, a test for a bad value, severity, title and fix.
    # Retail marks the settings that <deployment retail="true"> overrides.
    $rules = @(
        @{ Element = 'system.web/pages'; Attribute = 'enableViewStateMac'; Bad = { param($v) $v -ieq 'false' }; Severity = 'High'; Title = 'ViewState MAC is turned off'; Fix = 'Remove enableViewStateMac="false". Without the MAC, a forged ViewState can run code on the server.' }
        @{ Element = 'system.web/trace'; Attribute = 'localOnly'; Bad = { param($v) $v -ieq 'false' }; Severity = 'High'; Retail = $true; Title = 'Trace output is readable from other machines'; Fix = 'Set trace enabled="false", or at least localOnly="true".'; Also = { param($n) $n.GetAttribute('enabled') -ieq 'true' } }
        @{ Element = 'system.web/compilation'; Attribute = 'debug'; Bad = { param($v) $v -ieq 'true' }; Severity = 'Medium'; Retail = $true; Title = 'Debug compilation is on'; Fix = 'Set compilation debug="false" in production.' }
        @{ Element = 'system.web/trace'; Attribute = 'enabled'; Bad = { param($v) $v -ieq 'true' }; Severity = 'Medium'; Retail = $true; Title = 'Tracing is on'; Fix = 'Set trace enabled="false" in production.' }
        @{ Element = 'system.web/customErrors'; Attribute = 'mode'; Bad = { param($v) $v -ieq 'Off' }; Severity = 'Medium'; Retail = $true; Title = 'Custom errors are off, so remote users see error details'; Fix = 'Set customErrors mode="RemoteOnly" or "On".' }
        @{ Element = 'system.webServer/httpErrors'; Attribute = 'errorMode'; Bad = { param($v) $v -ieq 'Detailed' }; Severity = 'Medium'; Title = 'IIS shows detailed errors to remote users'; Fix = 'Set httpErrors errorMode="DetailedLocalOnly" or "Custom".' }
        @{ Element = 'system.web/machineKey'; Attribute = 'validation'; Bad = { param($v) $v -match '^(?i)(SHA1|MD5|3DES|AES)$' }; Severity = 'Medium'; Title = 'Weak machineKey validation algorithm'; Fix = 'Use validation="HMACSHA256" or stronger, then rotate the keys.' }
        @{ Element = 'system.web/machineKey'; Attribute = 'decryption'; Bad = { param($v) $v -match '^(?i)(DES|3DES)$' }; Severity = 'Medium'; Title = 'Weak machineKey decryption algorithm'; Fix = 'Use decryption="AES".' }
        @{ Element = 'system.web/machineKey'; Attribute = 'compatibilityMode'; Bad = { param($v) $v -match '^(?i)Framework20' }; Severity = 'Medium'; Title = 'machineKey uses legacy .NET 2.0 cryptography'; Fix = 'Set compatibilityMode="Framework45" once every app that shares the key runs .NET 4.5 or later.' }
        @{ Element = 'system.web/pages'; Attribute = 'validateRequest'; Bad = { param($v) $v -ieq 'false' }; Severity = 'Medium'; Title = 'Request validation is off'; Fix = 'Remove validateRequest="false" unless the app encodes all output itself.' }
        @{ Element = 'system.web/sessionState'; Attribute = 'cookieless'; Bad = { param($v) $v -match '^(?i)(true|UseUri|AutoDetect|UseDeviceProfile)$' }; Severity = 'Medium'; Title = 'Session IDs can be put in the URL'; Fix = 'Set sessionState cookieless="UseCookies".' }
        @{ Element = 'system.web/authentication/forms'; Attribute = 'cookieless'; Bad = { param($v) $v -match '^(?i)(UseUri|AutoDetect|UseDeviceProfile)$' }; Severity = 'Medium'; Title = 'Forms authentication tickets can be put in the URL'; Fix = 'Set forms cookieless="UseCookies".' }
        @{ Element = 'system.web/authentication/forms'; Attribute = 'requireSSL'; Bad = { param($v) $v -ine 'true' }; Severity = 'Medium'; Title = 'Forms authentication cookie can be sent over HTTP'; Fix = 'Set forms requireSSL="true".'; Missing = $true }
        @{ Element = 'system.web/authentication/forms'; Attribute = 'protection'; Bad = { param($v) $v -and $v -ine 'All' }; Severity = 'Medium'; Title = 'Forms authentication ticket is not both encrypted and validated'; Fix = 'Set forms protection="All".' }
        @{ Element = 'system.webServer/directoryBrowse'; Attribute = 'enabled'; Bad = { param($v) $v -ieq 'true' }; Severity = 'Medium'; Title = 'Directory browsing is on'; Fix = 'Set directoryBrowse enabled="false".' }
        @{ Element = 'system.web/httpCookies'; Attribute = 'httpOnlyCookies'; Bad = { param($v) $v -ine 'true' }; Severity = 'Low'; Title = 'Cookies are readable from script'; Fix = 'Set httpCookies httpOnlyCookies="true".'; Default = 'false' }
        @{ Element = 'system.web/httpCookies'; Attribute = 'requireSSL'; Bad = { param($v) $v -ine 'true' }; Severity = 'Low'; Title = 'Cookies can be sent over HTTP'; Fix = 'Set httpCookies requireSSL="true" for sites that only use HTTPS.'; Default = 'false' }
        @{ Element = 'system.web/httpRuntime'; Attribute = 'enableVersionHeader'; Bad = { param($v) $v -ine 'false' }; Severity = 'Low'; Title = 'The X-AspNet-Version header is sent'; Fix = 'Set httpRuntime enableVersionHeader="false".'; Default = 'true' }
        @{ Element = 'system.webServer/security/requestFiltering'; Attribute = 'removeServerHeader'; Bad = { param($v) $v -ine 'true' }; Severity = 'Low'; Title = 'The IIS Server header is sent'; Fix = 'Set requestFiltering removeServerHeader="true" (IIS 10 and later).'; Default = 'false' }
        @{ Element = 'system.web/pages'; Attribute = 'viewStateEncryptionMode'; Bad = { param($v) $v -ieq 'Never' }; Severity = 'Low'; Title = 'ViewState is never encrypted'; Fix = 'Remove viewStateEncryptionMode="Never", or use "Always" if ViewState holds anything sensitive.' }
        @{ Element = 'system.web/httpRuntime'; Attribute = 'requestValidationMode'; Bad = { param($v) $v -eq '2.0' }; Severity = 'Low'; Title = 'Request validation runs in .NET 2.0 mode'; Fix = 'Remove requestValidationMode="2.0" unless the app needs it.' }
        @{ Element = 'system.webServer/security/authentication/basicAuthentication'; Attribute = 'enabled'; Bad = { param($v) $v -ieq 'true' }; Severity = 'Low'; Title = 'Basic authentication is on'; Fix = 'Make sure the site only accepts HTTPS, or use Windows authentication.' }
    )
    $settingRules = @(
        @{ Key = 'aspnet:AllowInsecureDeserialization'; Bad = { param($v) $v -ieq 'true' }; Severity = 'High'; Title = 'Insecure ViewState deserialization is allowed'; Fix = 'Remove aspnet:AllowInsecureDeserialization.' }
        @{ Key = 'aspnet:UseLegacyEncryption'; Bad = { param($v) $v -ieq 'true' }; Severity = 'Medium'; Title = 'Legacy encryption is turned on'; Fix = 'Remove aspnet:UseLegacyEncryption.' }
        @{ Key = 'aspnet:UseLegacyMachineKeyEncryption'; Bad = { param($v) $v -ieq 'true' }; Severity = 'Medium'; Title = 'Legacy machine key encryption is turned on'; Fix = 'Remove aspnet:UseLegacyMachineKeyEncryption.' }
    )

    $findings = New-Object -TypeName 'System.Collections.Generic.List[object]'
    function Add-Finding([string]$Severity, [string]$Title, [string]$File, [string]$Where, [string]$Value, [string]$Fix) {
        $findings.Add([pscustomobject]@{ Server = $env:COMPUTERNAME; Severity = $Severity; Finding = $Title; File = $File; Where = $Where; Value = $Value; Fix = $Fix })
    }
    function Get-XPath([string]$Element) {
        '//' + ((($Element -split '/') | ForEach-Object -Process { "*[local-name()='$_']" }) -join '/')
    }

    try {
        $files = New-Object -TypeName 'System.Collections.Generic.List[string]'
        $serverFiles = @(Get-FrameworkConfigFiles -Names @('machine.config', 'web.config'))
        $appHost = Join-Path -Path $env:windir -ChildPath 'System32\inetsrv\config\applicationHost.config'
        if (Test-Path -LiteralPath $appHost -PathType Leaf) { $serverFiles += $appHost }
        foreach ($f in $serverFiles) { $files.Add($f) }
        foreach ($f in @(Get-ConfigFiles)) { if (-not $files.Contains($f)) { $files.Add($f) } }
        if ($missingPaths.Count -gt 0) { throw "These -Path entries were not found on this server: $($missingPaths -join ', ')." }

        # deployment retail="true" in machine.config overrides debug, trace and customErrors for every app.
        $retail = $false
        foreach ($m in @(Get-FrameworkConfigFiles -Names @('machine.config') | Where-Object -FilterScript { $_ -like '*\v4.0.30319\*' })) {
            $x = New-Object -TypeName System.Xml.XmlDocument
            $x.Load($m)
            $d = $x.SelectSingleNode("/configuration/*[local-name()='system.web']/*[local-name()='deployment']")
            if ($d -and $d.GetAttribute('retail') -ieq 'true') { $retail = $true }
        }

        $explicit = @{}    # rule key -> list of values set anywhere, for the default checks
        foreach ($file in $files) {
            $doc = New-Object -TypeName System.Xml.XmlDocument
            try { $doc.Load($file) }
            catch { $warnings.Add("$file is not valid XML and was skipped ($($_.Exception.GetBaseException().Message))."); continue }
            $out.FilesChecked++
            foreach ($enc in @($doc.SelectNodes("//*[@configProtectionProvider]"))) {
                $name = Get-SectionName -Node $enc
                if ($name -match '^system\.(web|webServer)/') { $warnings.Add("$file $name is encrypted, so it was not checked.") }
            }
            foreach ($rule in $rules) {
                $key = "$($rule.Element)|$($rule.Attribute)"
                if (-not $explicit.ContainsKey($key)) { $explicit[$key] = New-Object -TypeName 'System.Collections.Generic.List[string]' }
                foreach ($n in @($doc.SelectNodes((Get-XPath -Element $rule.Element)))) {
                    if (-not $n.HasAttribute($rule.Attribute)) {
                        if ($rule.ContainsKey('Missing')) { Add-Finding -Severity $rule.Severity -Title $rule.Title -File $file -Where (Get-SectionName -Node $n) -Value '(not set)' -Fix $rule.Fix }
                        continue
                    }
                    $v = $n.GetAttribute($rule.Attribute)
                    $explicit[$key].Add($v)
                    if (-not (& $rule.Bad $v)) { continue }
                    if ($rule.ContainsKey('Also') -and -not (& $rule.Also $n)) { continue }
                    $severity = if ($retail -and $rule.ContainsKey('Retail') -and $file -notlike '*\inetsrv\config\*') { 'Info' } else { $rule.Severity }
                    $title = if ($severity -eq 'Info') { "$($rule.Title) (ignored: deployment retail=""true"")" } else { $rule.Title }
                    Add-Finding -Severity $severity -Title $title -File $file -Where "$(Get-SectionName -Node $n) $($rule.Attribute)" -Value $v -Fix $rule.Fix
                }
            }
            foreach ($rule in $settingRules) {
                foreach ($n in @($doc.SelectNodes("//*[local-name()='appSettings']/*[local-name()='add']"))) {
                    if ($n.GetAttribute('key') -ieq $rule.Key -and (& $rule.Bad $n.GetAttribute('value'))) {
                        Add-Finding -Severity $rule.Severity -Title $rule.Title -File $file -Where "appSettings key='$($rule.Key)'" -Value $n.GetAttribute('value') -Fix $rule.Fix
                    }
                }
            }
            # X-Powered-By is added in applicationHost.config by default and can be removed per site.
            foreach ($n in @($doc.SelectNodes("//*[local-name()='httpProtocol']/*[local-name()='customHeaders']/*[local-name()='add']"))) {
                if ($n.GetAttribute('name') -ieq 'X-Powered-By') {
                    Add-Finding -Severity 'Low' -Title 'The X-Powered-By header is sent' -File $file -Where (Get-SectionName -Node $n.ParentNode) -Value $n.GetAttribute('value') -Fix 'Remove the X-Powered-By custom header in IIS.'
                }
            }
        }

        # Settings that are unsafe when nobody sets them.
        foreach ($rule in @($rules | Where-Object -FilterScript { $_.ContainsKey('Default') })) {
            $key = "$($rule.Element)|$($rule.Attribute)"
            # When some file sets a bad value it is already reported above. Report the default only when nobody sets it.
            if ($explicit[$key].Count -eq 0) { Add-Finding -Severity $rule.Severity -Title $rule.Title -File '(not set)' -Where "$($rule.Element) $($rule.Attribute)" -Value "default: $($rule.Default)" -Fix $rule.Fix }
        }
        $out.Warnings = @($warnings | Select-Object -Unique)
    }
    catch { $out.Error = $_.Exception.Message }
    $out.Findings = $findings.ToArray()
    $out.Warnings = @($warnings | Select-Object -Unique)
    return $out
}
#endregion

#region Main --------------------------------------------------------------------------------------------------
#@include remoting

$targetsText = if ($remote) { $ComputerName -join ', ' } else { "$env:COMPUTERNAME (local)" }
Write-Host -Object "Checking $targetsText ..." -ForegroundColor Cyan
$results = Invoke-OnTargets -Options @{ Path = $Path }

$rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
foreach ($r in $results) {
    Write-Host -Object ''
    Write-Host -Object "=== $($r.Server) ($($r.FilesChecked) files checked) ===" -ForegroundColor Cyan
    if ($r.Error) { Write-Host -Object "Error: $($r.Error)" -ForegroundColor Red }
    $f = @($r.Findings | Where-Object -FilterScript { $severityRank[$_.Severity] -ge $severityRank[$MinimumSeverity] -or ($_.Severity -eq 'Info' -and $MinimumSeverity -eq 'Low') })
    if ($f.Count -gt 0) {
        $f | Sort-Object -Property @{ Expression = { -$severityRank[$_.Severity] } }, Finding, File |
            Format-Table -AutoSize -Wrap -Property Severity, Finding, Value, Where, File | Out-String -Width 240 | Write-Host
    }
    elseif (-not $r.Error) { Write-Host -Object 'No findings.' -ForegroundColor Green }
    foreach ($w in $r.Warnings) { Write-Host -Object "  $w" -ForegroundColor DarkYellow }
    foreach ($x in $f) { $rows.Add($x) }
}
$missing = @(Get-MissingTargets -Results $results)
foreach ($m in $missing) { Write-Warning -Message "$m did not answer." }

if (-not (Test-Path -LiteralPath $LogFolder)) { New-Item -ItemType Directory -Path $LogFolder -Force | Out-Null }
$logFile = Join-Path -Path $LogFolder -ChildPath "AspNetHardening-$(Get-Date -Format 'yyyyMMdd-HHmmss').csv"
$rows | Select-Object -Property Server, Severity, Finding, File, Where, Value, Fix | Export-Csv -LiteralPath $logFile -NoTypeInformation
$counts = ($rows | Group-Object -Property Severity | Sort-Object -Property @{ Expression = { -$severityRank[$_.Name] } } | ForEach-Object -Process { "$($_.Count) $($_.Name)" }) -join ', '
Write-Host -Object ''
Write-Host -Object "Findings: $(if ($counts) { $counts } else { 'none' }). The Fix column in the log says what to change. Log: $logFile" -ForegroundColor Cyan
if ($PassThru) { $rows | Select-Object -Property Server, Severity, Finding, File, Where, Value, Fix }

$failedServers = @($missing) + @($results | Where-Object -FilterScript { $_.Error } | ForEach-Object -Process { $_.Server })
if ($failedServers.Count -gt 0) { throw "The check did not finish on: $($failedServers -join ', ')." }
if ($FailOnSeverity) {
    $bad = @($rows | Where-Object -FilterScript { $severityRank[$_.Severity] -ge $severityRank[$FailOnSeverity] })
    if ($bad.Count -gt 0) { throw "$($bad.Count) findings of severity $FailOnSeverity or higher were found." }
}
#endregion
