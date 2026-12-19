<#
.SYNOPSIS
    Lists the IIS sites and applications on one or more servers, with their folders, app pools and web.config files.

.DESCRIPTION
    Returns one object for each application in IIS: the root of each site and every application under it. Each
    object has the server, site, application path, physical folder, app pool, the account the pool runs as, and
    the web.config file of the application when it has one. Nothing is changed.

    The objects can be piped to the other IIS commands, which then work only on those applications, for example
    Find-PlaintextConfigSecret, Test-AspNetHardening, Get-MachineKey, Protect-ConfigSection and
    Get-IisBindingCertificate.

    It reads IIS applicationHost.config directly, or the shared configuration when that is turned on, so the
    WebAdministration module is not needed.

.PARAMETER ComputerName
    Servers to read through PowerShell remoting. Without it the local server is read. Accepts pipeline input,
    including objects with a ComputerName property.

.PARAMETER Site
    Only return applications of these sites. Wildcards are allowed.

.PARAMETER Credential
    Optional. Domain account with local administrator rights on every target server.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Get-IisApplication.ps1
    Lists the applications on this server.

.EXAMPLE
    'WEB01.contoso.com', 'WEB02.contoso.com' | .\Get-IisApplication.ps1 -Site 'Shop*'
    Lists the applications of the Shop sites on two servers.

.EXAMPLE
    Get-IisApplication -ComputerName $farm | Where-Object { $_.AppPoolAccount -notlike 'IIS APPPOOL\*' } | Test-AspNetHardening
    Checks the configuration of every application whose pool does not run as its own pool identity.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('Server', 'PSComputerName', 'CN')]
    [string[]]$ComputerName,

    [SupportsWildcards()]
    [string[]]$Site,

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
    Register-OutputFormat -TypeName 'WindowsAdminScripts.IisApplication'
    $computers = New-Object -TypeName 'System.Collections.Generic.List[string]'

    #region Worker: runs on each target server (locally or through Invoke-Command) ---------------------------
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
        $out = [pscustomobject]@{ Server = $env:COMPUTERNAME; Applications = @(); Warnings = @(); Error = '' }
        if (-not $isAdmin) {
            $out.Error = "Session for '$($identity.Name)' is not running with administrator rights on this server."
            return $out
        }

#@include iis

        try {
            if (-not $iis) { throw 'IIS is not installed on this server, or applicationHost.config could not be read.' }
            $list = New-Object -TypeName 'System.Collections.Generic.List[object]'
            $globalPool = 'DefaultAppPool'
            $gd = $iis.SelectSingleNode('/configuration/system.applicationHost/sites/applicationDefaults')
            if ($gd -and $gd.GetAttribute('applicationPool')) { $globalPool = $gd.GetAttribute('applicationPool') }
            foreach ($s in @($iis.SelectNodes('/configuration/system.applicationHost/sites/site'))) {
                $sitePool = $globalPool
                $sd = $s.SelectSingleNode('applicationDefaults')
                if ($sd -and $sd.GetAttribute('applicationPool')) { $sitePool = $sd.GetAttribute('applicationPool') }
                $bindings = @($s.SelectNodes('bindings/binding') | ForEach-Object -Process { "$($_.GetAttribute('protocol')) $($_.GetAttribute('bindingInformation'))" })
                foreach ($app in @($s.SelectNodes('application'))) {
                    $pool = if ($app.GetAttribute('applicationPool')) { $app.GetAttribute('applicationPool') } else { $sitePool }
                    $root = $app.SelectSingleNode("virtualDirectory[@path='/']")
                    $physical = if ($root) { [Environment]::ExpandEnvironmentVariables($root.GetAttribute('physicalPath')).TrimEnd('\') } else { '' }
                    $webConfig = if ($physical) { Join-Path -Path $physical -ChildPath 'web.config' } else { '' }
                    if ($webConfig -and -not (Test-Path -LiteralPath $webConfig -PathType Leaf)) { $webConfig = '' }
                    $list.Add([pscustomobject]@{
                        Site = $s.GetAttribute('name'); SiteId = [int]$s.GetAttribute('id'); Application = $app.GetAttribute('path')
                        PhysicalPath = $physical; WebConfig = $webConfig; AppPool = $pool
                        AppPoolAccount = $(if ($poolAccounts.ContainsKey($pool)) { $poolAccounts[$pool] } else { '' })
                        Bindings = $bindings
                    })
                }
            }
            $out.Applications = $list.ToArray()
        }
        catch { $out.Error = $_.Exception.Message }
        $out.Warnings = @($warnings | Select-Object -Unique)
        return $out
    }
    #endregion
}

process {
    foreach ($c in @($ComputerName)) { if ($c) { $computers.Add($c) } }
}

end {
    if (-not $accepted) { return }
    $run = Invoke-RemoteWorker -ComputerName $computers -Worker $Worker -Options @{} -Credential $Credential -UseSSL:$UseSSL -ConfigurationName $ConfigurationName
    foreach ($m in $run.Missing) { Write-Error -Message "$m did not answer." -ErrorAction $callerErrorAction }
    foreach ($r in $run.Results) {
        if ($r.Error) { Write-Error -Message "$($r.ComputerName): $($r.Error)" -ErrorAction $callerErrorAction; continue }
        foreach ($w in $r.Warnings) { Write-Warning -Message "$($r.ComputerName): $w" }
        foreach ($a in @($r.Applications)) {
            if ($Site -and -not @($Site | Where-Object -FilterScript { $a.Site -like $_ }).Count) { continue }
            [pscustomobject]@{
                PSTypeName = 'WindowsAdminScripts.IisApplication'
                ComputerName = $r.ComputerName; Site = $a.Site; SiteId = $a.SiteId; Application = $a.Application
                PhysicalPath = $a.PhysicalPath; WebConfig = $a.WebConfig; AppPool = $a.AppPool; AppPoolAccount = $a.AppPoolAccount
                Bindings = @($a.Bindings)
            }
        }
    }
}
