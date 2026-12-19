<#
.SYNOPSIS
    Checks the TLS settings that IIS and .NET Framework apps use on one or more servers.

.DESCRIPTION
    IIS uses the Windows TLS stack (SCHANNEL), so the protocols and cipher suites a site accepts are set for the
    whole server in the registry, not in IIS. .NET Framework apps have their own registry switches that decide
    which TLS versions they use when they call other services. This script reads those settings and reports
    weak ones. Nothing is changed.

    What it checks:
      * Server protocols. SSL 2.0, SSL 3.0, TLS 1.0 and TLS 1.1 should be turned off and TLS 1.2 on. TLS 1.3 is
        reported when Windows supports it (Windows Server 2022 and later). A protocol with no registry value uses
        the Windows default, which depends on the Windows version, and is shown as "not set".
      * .NET Framework. SchUseStrongCrypto and SystemDefaultTlsVersions for .NET 4 and .NET 2, in both the
        64-bit and 32-bit registry. Without them, older apps can fall back to TLS 1.0 or weak ciphers.
      * Cipher suites. The enabled list (from Get-TlsCipherSuite, or the registry and Group Policy on older
        Windows) is checked for RC4, 3DES, DES, NULL, EXPORT and MD5 suites. Suites without forward secrecy
        (TLS_RSA_WITH_...) are reported as Low.
      * SCHANNEL ciphers and hashes turned on by hand in the registry, such as RC4 or MD5.
      * The smallest Diffie-Hellman key the server accepts.
      * HTTPS sites in IIS without HTTP Strict Transport Security (HSTS), on IIS 10 version 1709 and later.

    Changes to SCHANNEL settings need a restart to take effect. The script says when a value was changed in the
    registry after Windows last started.

    It returns one object per setting checked, with its severity. Filter with Where-Object, for example on
    Severity, and pipe to Export-Csv to keep a report. It writes no files of its own.

.PARAMETER ComputerName
    Servers to check through PowerShell remoting. Without it the local server is checked. Accepts pipeline
    input, including objects with a ComputerName property such as the output of Get-IisApplication.

.PARAMETER FailOnSeverity
    End with an error when a finding of this severity or higher is found: High, Medium or Low.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Test-IisTlsConfig.ps1
    Checks this server.

.EXAMPLE
    $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
    .\Test-IisTlsConfig.ps1 -ComputerName $farm -FailOnSeverity Medium -AcceptDisclaimer
    Checks both servers and ends with an error if either has a Medium or High finding.

.EXAMPLE
    Test-IisTlsConfig -ComputerName $farm | Where-Object { $_.Severity -in 'High', 'Medium' }
    Shows only the settings that need attention on every farm member.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.

.LINK
    https://learn.microsoft.com/windows-server/security/tls/tls-registry-settings

.LINK
    https://learn.microsoft.com/dotnet/framework/network-programming/tls
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('Server', 'PSComputerName', 'CN')]
    [string[]]$ComputerName,

    [ValidateSet('Low', 'Medium', 'High')]
    [string]$FailOnSeverity,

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
Register-OutputFormat -TypeName 'WindowsAdminScripts.IisTlsSetting'
# Computer name -> the paths piped in for it. An empty list means automatic discovery.
$targets = [ordered]@{}
$severityRank = @{ OK = 0; Info = 1; Low = 2; Medium = 3; High = 4 }

#region Worker: runs on each target server (locally or through Invoke-Command) -------------------------------
$Worker = {
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Options
    )
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'

    $warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; OS = ''; Rows = @(); Warnings = @(); Error = '' }
    if (-not $isAdmin) {
        $out.Error = "Session for '$($identity.Name)' is not running with administrator rights on this server."
        return $out
    }

#@include iis

    $rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
    function Add-Row([string]$Area, [string]$Item, [string]$Setting, [string]$Severity, [string]$Note) {
        $rows.Add([pscustomobject]@{ Server = $env:COMPUTERNAME; Area = $Area; Item = $Item; Setting = $Setting; Severity = $Severity; Note = $Note })
    }
    function Get-RegValue([string]$Key, [string]$Name) {
        if (-not (Test-Path -LiteralPath $Key)) { return $null }
        $v = (Get-ItemProperty -LiteralPath $Key -ErrorAction SilentlyContinue)
        if ($v -and $v.PSObject.Properties[$Name]) { return $v.$Name }
        return $null
    }

    # Registry key write times, to spot changes made since Windows started.
    if (-not ('RegTime' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class RegTime {
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int RegQueryInfoKey(SafeRegistryHandle hKey, IntPtr c, IntPtr cc, IntPtr r, IntPtr sk, IntPtr msk, IntPtr mc, IntPtr v, IntPtr mvn, IntPtr mvl, IntPtr sd, out long ft);
    public static DateTime Get(Microsoft.Win32.RegistryKey key) {
        long ft;
        if (RegQueryInfoKey(key.Handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out ft) != 0) { return DateTime.MinValue; }
        return DateTime.FromFileTime(ft);
    }
}
'@
    }
    $bootTime = (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime
    $changedKeys = New-Object -TypeName 'System.Collections.Generic.List[string]'
    function Test-ChangedSinceBoot([string]$Key) {
        $sub = $Key -replace '^HKLM:\\', ''
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($sub)
        if (-not $k) { return }
        try { if ([RegTime]::Get($k) -gt $bootTime) { $changedKeys.Add($Key) } } finally { $k.Close() }
    }

    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem
        $build = [int]$os.BuildNumber
        $out.OS = "$($os.Caption) (build $build)"
        $schannel = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'

        # ---- Protocols ----
        $protocols = @(
            @{ Name = 'SSL 2.0'; Want = $false; Bad = 'High' }
            @{ Name = 'SSL 3.0'; Want = $false; Bad = 'High' }
            @{ Name = 'TLS 1.0'; Want = $false; Bad = 'Medium' }
            @{ Name = 'TLS 1.1'; Want = $false; Bad = 'Medium' }
            @{ Name = 'TLS 1.2'; Want = $true;  Bad = 'High' }
            @{ Name = 'TLS 1.3'; Want = $true;  Bad = 'Low' }
        )
        foreach ($p in $protocols) {
            if ($p.Name -eq 'TLS 1.3' -and $build -lt 20348) { Add-Row -Area 'Protocol' -Item $p.Name -Setting 'Not supported' -Severity 'Info' -Note 'TLS 1.3 needs Windows Server 2022 or later.'; continue }
            $key = "$schannel\Protocols\$($p.Name)\Server"
            Test-ChangedSinceBoot -Key $key
            $enabled = Get-RegValue -Key $key -Name 'Enabled'
            $dbd = Get-RegValue -Key $key -Name 'DisabledByDefault'
            if ($null -eq $enabled -and $null -eq $dbd) {
                $sev = if ($p.Name -in @('TLS 1.0', 'TLS 1.1')) { 'Low' } else { 'OK' }
                $note = if ($p.Want) { 'Uses the Windows default, which turns it on.' } elseif ($p.Name -like 'SSL*') { 'Uses the Windows default, which turns it off on supported Windows versions.' } else { 'Uses the Windows default, which depends on the Windows version. Set Enabled=0 to be sure it is off.' }
                Add-Row -Area 'Protocol' -Item $p.Name -Setting 'Not set (Windows default)' -Severity $sev -Note $note
                continue
            }
            $isOn = ($null -eq $enabled -or [int64]$enabled -ne 0) -and ($null -eq $dbd -or [int64]$dbd -eq 0)
            $setting = "Enabled=$(if ($null -eq $enabled) { 'not set' } else { $enabled }), DisabledByDefault=$(if ($null -eq $dbd) { 'not set' } else { $dbd })"
            if ($isOn -eq $p.Want) { Add-Row -Area 'Protocol' -Item $p.Name -Setting $setting -Severity 'OK' -Note $(if ($p.Want) { 'On.' } else { 'Off.' }) }
            elseif ($p.Want) { Add-Row -Area 'Protocol' -Item $p.Name -Setting $setting -Severity $p.Bad -Note "$($p.Name) is turned off. Set Enabled=1 and DisabledByDefault=0." }
            else { Add-Row -Area 'Protocol' -Item $p.Name -Setting $setting -Severity $p.Bad -Note "$($p.Name) is turned on. Set Enabled=0 and DisabledByDefault=1." }
        }

        # ---- .NET Framework ----
        $netKeys = @(
            @{ Item = '.NET 4 (64-bit)'; Key = 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319' }
            @{ Item = '.NET 4 (32-bit)'; Key = 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v4.0.30319' }
            @{ Item = '.NET 2 (64-bit)'; Key = 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v2.0.50727' }
            @{ Item = '.NET 2 (32-bit)'; Key = 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v2.0.50727' }
        )
        foreach ($n in $netKeys) {
            if (-not (Test-Path -LiteralPath $n.Key)) { continue }
            $strong = Get-RegValue -Key $n.Key -Name 'SchUseStrongCrypto'
            $system = Get-RegValue -Key $n.Key -Name 'SystemDefaultTlsVersions'
            $setting = "SchUseStrongCrypto=$(if ($null -eq $strong) { 'not set' } else { $strong }), SystemDefaultTlsVersions=$(if ($null -eq $system) { 'not set' } else { $system })"
            $ok = ($null -ne $strong -and [int64]$strong -eq 1) -and ($null -ne $system -and [int64]$system -eq 1)
            if ($ok) { Add-Row -Area '.NET Framework' -Item $n.Item -Setting $setting -Severity 'OK' -Note 'Apps use the TLS versions Windows allows.' }
            else {
                $sev = if ($n.Item -like '.NET 4*') { 'Medium' } else { 'Low' }
                Add-Row -Area '.NET Framework' -Item $n.Item -Setting $setting -Severity $sev -Note 'Apps built for older .NET versions may use TLS 1.0 or weak ciphers for outgoing calls. Set both values to 1.'
            }
        }

        # ---- Cipher suites ----
        $weakPattern = '(RC4|3DES|_DES_|DES40|EXPORT|_MD5)'
        $suites = @()
        $suiteSource = ''
        $policy = Get-RegValue -Key 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002' -Name 'Functions'
        if ($policy) {
            $suites = @($policy -split ',' | ForEach-Object -Process { $_.Trim() } | Where-Object -FilterScript { $_ })
            $suiteSource = 'Group Policy'
        }
        elseif (Get-Command -Name Get-TlsCipherSuite -ErrorAction SilentlyContinue) {
            $suites = @(Get-TlsCipherSuite | ForEach-Object -Process { $_.Name })
            $suiteSource = 'Get-TlsCipherSuite'
        }
        else {
            $local = Get-RegValue -Key 'HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002' -Name 'Functions'
            $suites = @($local | Where-Object -FilterScript { $_ })
            $suiteSource = 'registry'
        }
        if ($suites.Count -eq 0) { $warnings.Add('The list of enabled cipher suites could not be read.') }
        foreach ($s in $suites) {
            if ($s -match $weakPattern) { Add-Row -Area 'Cipher suite' -Item $s -Setting "Enabled ($suiteSource)" -Severity 'High' -Note 'Weak cipher suite. Remove it from the cipher suite order.' }
            elseif ($s -match '_NULL_') { Add-Row -Area 'Cipher suite' -Item $s -Setting "Enabled ($suiteSource)" -Severity 'Low' -Note 'No encryption. Windows only uses NULL suites when an app asks for them, but removing them from the list is safer.' }
            elseif ($s -match '^TLS_RSA_WITH_') { Add-Row -Area 'Cipher suite' -Item $s -Setting "Enabled ($suiteSource)" -Severity 'Low' -Note 'No forward secrecy. Remove it once every client supports ECDHE suites.' }
        }
        if ($suites.Count -gt 0 -and -not @($rows | Where-Object -FilterScript { $_.Area -eq 'Cipher suite' })) {
            Add-Row -Area 'Cipher suite' -Item "$($suites.Count) suites" -Setting "Enabled ($suiteSource)" -Severity 'OK' -Note 'No weak suites found.'
        }

        # ---- SCHANNEL ciphers and hashes turned on by hand ----
        foreach ($group in @('Ciphers', 'Hashes')) {
            $root = "$schannel\$group"
            if (-not (Test-Path -LiteralPath $root)) { continue }
            foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
                $name = $k.PSChildName
                if ($name -notmatch '^(RC4|RC2|DES|Triple DES|NULL|MD5)') { continue }
                $en = Get-RegValue -Key $k.PSPath -Name 'Enabled'
                if ($null -ne $en -and [int64]$en -ne 0) { Add-Row -Area "SCHANNEL $group" -Item $name -Setting "Enabled=$en" -Severity 'High' -Note "$name is turned on in the registry. Set Enabled=0." }
            }
        }

        # ---- Diffie-Hellman ----
        $dhKey = "$schannel\KeyExchangeAlgorithms\Diffie-Hellman"
        $dh = Get-RegValue -Key $dhKey -Name 'ServerMinKeyBitLength'
        if ($null -eq $dh) { Add-Row -Area 'Key exchange' -Item 'Diffie-Hellman minimum key' -Setting 'Not set (Windows default)' -Severity 'Info' -Note 'Older Windows versions accept 1024-bit keys by default. Set ServerMinKeyBitLength to 2048 (0x800) to be sure.' }
        elseif ([int64]$dh -lt 2048) { Add-Row -Area 'Key exchange' -Item 'Diffie-Hellman minimum key' -Setting "$dh bits" -Severity 'Medium' -Note 'Set ServerMinKeyBitLength to 2048 (0x800) or more.' }
        else { Add-Row -Area 'Key exchange' -Item 'Diffie-Hellman minimum key' -Setting "$dh bits" -Severity 'OK' -Note '' }

        # ---- HSTS on HTTPS sites ----
        if ($iis) {
            $iisVersion = Get-RegValue -Key 'HKLM:\SOFTWARE\Microsoft\InetStp' -Name 'VersionString'
            $hstsSupported = $build -ge 16299
            foreach ($site in @($iis.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
                $https = @($site.SelectNodes("bindings/binding[@protocol='https']"))
                if ($https.Count -eq 0) { continue }
                $hsts = $site.SelectSingleNode('hsts')
                $name = $site.GetAttribute('name')
                if ($hsts -and $hsts.GetAttribute('enabled') -eq 'true') {
                    $age = [int64]$(if ($hsts.GetAttribute('max-age')) { $hsts.GetAttribute('max-age') } else { 0 })
                    if ($age -lt 15552000) { Add-Row -Area 'HSTS' -Item $name -Setting "max-age=$age" -Severity 'Low' -Note 'Use a max-age of at least 15552000 (180 days).' }
                    else { Add-Row -Area 'HSTS' -Item $name -Setting "max-age=$age" -Severity 'OK' -Note '' }
                }
                elseif ($hstsSupported) { Add-Row -Area 'HSTS' -Item $name -Setting 'Off' -Severity 'Low' -Note 'The site accepts HTTPS but does not send Strict-Transport-Security. Turn on HSTS for the site, unless a custom header already sends it.' }
                else { Add-Row -Area 'HSTS' -Item $name -Setting 'Off' -Severity 'Info' -Note "IIS $iisVersion has no built-in HSTS setting. Send the header with a custom header or URL Rewrite." }
            }
        }
        if ($changedKeys.Count -gt 0) { $warnings.Add("Some SCHANNEL settings changed after Windows last started ($($bootTime.ToString('yyyy-MM-dd HH:mm'))). Restart the server for them to take effect: $(($changedKeys | ForEach-Object -Process { ($_ -split '\\Protocols\\')[-1] }) -join ', ').") }
    }
    catch { $out.Error = $_.Exception.Message }
    $out.Rows = $rows.ToArray()
    $out.Warnings = @($warnings | Select-Object -Unique)
    return $out
}
#endregion

}

process {
    $names = if ($ComputerName) { @($ComputerName) } else { @('') }
    foreach ($c in $names) {
        if (-not $targets.Contains($c)) { $targets[$c] = New-Object -TypeName 'System.Collections.Generic.List[string]' }
        foreach ($p in @()) { if ($p -and -not $targets[$c].Contains($p)) { $targets[$c].Add($p) } }
    }
}

end {
    if (-not $accepted) { return }
    $output = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $failed = New-Object -TypeName 'System.Collections.Generic.List[string]'
    # One remoting call for every group of servers that have the same paths.
    foreach ($g in @($targets.Keys | Group-Object -Property { @($targets[$_] | Sort-Object) -join '|' })) {
        $run = Invoke-RemoteWorker -ComputerName @($g.Group | Where-Object -FilterScript { $_ }) -Worker $Worker -Options @{ Path = @($targets[$g.Group[0]]) } -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
        foreach ($m in $run.Missing) { $failed.Add($m); Write-Error -Message "$m did not answer." -ErrorAction $callerErrorAction }
        foreach ($r in $run.Results) {
            foreach ($w in @($r.Warnings)) { if ($w) { Write-Warning -Message "$($r.ComputerName): $w" } }
            if ($r.Error) { $failed.Add($r.ComputerName); Write-Error -Message "$($r.ComputerName): $($r.Error)" -ErrorAction $callerErrorAction; continue }
            foreach ($x in @($r.Rows)) {
                $output.Add([pscustomobject]@{
                    PSTypeName = 'WindowsAdminScripts.IisTlsSetting'
                    ComputerName = $r.ComputerName; Server = $x.Server; Area = $x.Area; Item = $x.Item; Setting = $x.Setting; Severity = $x.Severity; Note = $x.Note
                })
            }
        }
    }
    foreach ($x in $output) { $x }
    if ($FailOnSeverity) {
        if ($failed.Count -gt 0) { throw "The check did not finish on: $(@($failed | Select-Object -Unique) -join ', ')." }
        $bad = @($output | Where-Object -FilterScript { $severityRank[$_.Severity] -ge $severityRank[$FailOnSeverity] })
        if ($bad.Count -gt 0) { throw "$($bad.Count) findings of severity $FailOnSeverity or higher were found." }
    }
}