# This file is generated from Module/ServerGuard/Public/DotNet/Test-WcfEndpointSecurity.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Checks the WCF settings in web.config and app.config files for endpoints and behaviors that weaken security.

.DESCRIPTION
    Reads the system.serviceModel section of every web.config and *.exe.config file under the folders you give, or
    under the IIS sites when you give no folders. It works out the security mode of every service and client
    endpoint, including the defaults that apply when a binding has no security element, and reports what it found.
    Nothing is changed.

    What it flags:
      High    A service endpoint uses security mode None, so messages are neither signed nor encrypted. This
              includes basicHttpBinding and webHttpBinding with no security settings, and custom bindings with
              plain httpTransport and no security element.
      High    TransportCredentialOnly with Basic authentication sends passwords over plain HTTP.
      High    certificateValidationMode is None, so any certificate is trusted.
      Medium  TransportCredentialOnly with another credential type. Clients are known but messages are not
              encrypted.
      Medium  includeExceptionDetailInFaults is true, so callers see exception details and stack traces.
      Medium  A client endpoint calls a service over plain HTTP with no message security.
      Medium  The app has .svc files but no services in config, so WCF adds default endpoints. Over HTTP they use
              basicHttpBinding with no security.
      Low     Metadata is published (httpGetEnabled, httpsGetEnabled or a mex endpoint).
      Low     revocationMode is NoCheck, so revoked certificates are accepted.
      Low     Message size or reader quotas are set to their maximum, which helps denial of service attacks.

    The script reads the files only. It can run on Linux against a copy of the files, but it finds the IIS sites
    only on Windows.

.PARAMETER Path
    Folders to search. Accepts pipeline input. Default: the physical folders of every IIS site and app.

.PARAMETER Exclude
    Folder names to skip anywhere in the tree. Default: .git, node_modules, obj.

.PARAMETER ComputerName
    Windows machines to check through PowerShell remoting (WinRM). The paths are paths on those machines.

.PARAMETER Credential
    Account for -ComputerName connections.

.PARAMETER UseSSL
    Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
    Optional WinRM endpoint (session configuration).

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Test-WcfEndpointSecurity.ps1
    Checks the WCF settings of every IIS site on this server.

.EXAMPLE
    .\Test-WcfEndpointSecurity.ps1 -ComputerName APP01, APP02 -Path 'D:\Services' | Where-Object { $_.Severity -in 'High', 'Medium' }
    Checks the services under D:\Services on two servers and shows the more serious findings.

.EXAMPLE
    .\Get-IisApplication.ps1 -ComputerName WEB01, WEB02 | .\Test-WcfEndpointSecurity.ps1
    Checks the WCF settings of every IIS app on two servers.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
    [Alias('FullName', 'PhysicalPath', 'Folder')]
    [string[]]$Path,

    [string[]]$Exclude = @('.git', 'node_modules', 'obj'),

    [Parameter(ValueFromPipelineByPropertyName = $true)]
    [string[]]$ComputerName,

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

function Add-PathGroup {
    # Keeps piped paths per set of servers ("WEB01,WEB02", or "" for this computer), so piped apps and services
    # are scanned on the server they came from. Used in a process block, with Invoke-PathGroup in the end block.
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Groups,

        [string[]]$ComputerName,

        [string[]]$Path
    )
    $key = @($ComputerName | Where-Object { $_ }) -join ','
    if (-not $Groups.Contains($key)) { $Groups[$key] = New-Object -TypeName 'System.Collections.Generic.List[string]' }
    foreach ($p in @($Path)) { if ($p) { $Groups[$key].Add($p) } }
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

function Invoke-PathGroup {
    # Runs the worker for the groups Add-PathGroup made, with -Stream. Servers that have the same paths share
    # one Invoke-Command call, so they are scanned at the same time. The worker gets $Options with Path set.
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Groups,

        [Parameter(Mandatory = $true)]
        [scriptblock]$Worker,

        [hashtable]$Options = @{},

        [hashtable]$Remoting = @{}
    )
    $byPaths = [ordered]@{}
    foreach ($key in $Groups.Keys) {
        $paths = @($Groups[$key] | Select-Object -Unique)
        $pathKey = $paths -join '|'
        if (-not $byPaths.Contains($pathKey)) {
            $byPaths[$pathKey] = @{ Paths = $paths; Computers = (New-Object -TypeName 'System.Collections.Generic.List[string]') }
        }
        # No server means this computer.
        $computers = @($key -split ',' | Where-Object { $_ })
        if ($computers.Count -eq 0) { $computers = @('.') }
        foreach ($c in $computers) { if (-not $byPaths[$pathKey].Computers.Contains($c)) { $byPaths[$pathKey].Computers.Add($c) } }
    }
    foreach ($group in $byPaths.Values) {
        $groupOptions = $Options.Clone()
        $groupOptions.Path = $group.Paths
        Invoke-RemoteWorker -Worker $Worker -Options $groupOptions -ComputerName $group.Computers.ToArray() -Stream @Remoting
    }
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
    'ServerGuard.WcfEndpointFinding' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.WcfEndpointFinding</Name>
            <ViewSelectedBy><TypeName>ServerGuard.WcfEndpointFinding</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Severity</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Finding</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Binding</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Address</Label></TableColumnHeader>
                    <TableColumnHeader><Label>File</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Severity</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Finding</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Binding</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Address</PropertyName></TableColumnItem>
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

    $cancelled = -not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)
    Register-OutputFormat -TypeName 'ServerGuard.WcfEndpointFinding'
    $remoting = Get-RemotingParameter -BoundParameters $PSBoundParameters

    $groups = [ordered]@{}

    #region Worker: runs on each target (locally or through Invoke-Command) ----------------------------------------
    $Worker = {
        param([hashtable]$Options)
        Set-StrictMode -Version 2.0
        $ErrorActionPreference = 'Stop'

        $computer = [Environment]::MachineName
        $onWindows = [Environment]::OSVersion.Platform -eq 'Win32NT'
        $exclude = @($Options.Exclude)
        $roots = @($Options.Path)
        if ($roots.Count -eq 0 -and $onWindows) {
            $ahc = Join-Path -Path $env:windir -ChildPath 'System32\inetsrv\config\applicationHost.config'
            $hasIis = $false
            try { $hasIis = Test-Path -LiteralPath $ahc -PathType Leaf }
            catch { throw "${computer}: could not read the IIS configuration ($($_.Exception.GetBaseException().Message)). Run the script elevated, or give -Path." }
            if ($hasIis) {
                $x = New-Object -TypeName System.Xml.XmlDocument
                try { $x.Load($ahc) }
                catch { throw "${computer}: could not read the IIS configuration ($($_.Exception.GetBaseException().Message)). Run the script elevated, or give -Path." }
                $roots = @($x.SelectNodes('/configuration/system.applicationHost/sites/site/application/virtualDirectory') | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.GetAttribute('physicalPath')) } | Select-Object -Unique)
            }
            else { Write-Warning -Message "${computer}: IIS is not installed. Give -Path to search other folders." }
        }
        $roots = @($roots | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) })

        # Security mode a binding type uses when its config has no security element.
        $defaultMode = @{
            basicHttpBinding = 'None'
            basicHttpsBinding = 'Transport'
            wsHttpBinding = 'Message'
            ws2007HttpBinding = 'Message'
            wsDualHttpBinding = 'Message'
            wsFederationHttpBinding = 'Message'
            ws2007FederationHttpBinding = 'Message'
            netTcpBinding = 'Transport'
            netNamedPipeBinding = 'Transport'
            netMsmqBinding = 'Transport'
            webHttpBinding = 'None'
            netHttpBinding = 'None'
            netHttpsBinding = 'Transport'
            mexHttpBinding = 'None'
            mexHttpsBinding = 'Transport'
            mexTcpBinding = 'None'
            mexNamedPipeBinding = 'None'
        }

        function Get-BindingInfo([System.Xml.XmlNode]$Sm, [string]$Type, [string]$Name) {
            $info = [pscustomobject]@{ Mode = ''; Transport = ''; Message = ''; Node = $null }
            if ($defaultMode.ContainsKey($Type)) { $info.Mode = $defaultMode[$Type] }
            $node = $null
            if ($Sm) {
                $section = $Sm.SelectSingleNode("bindings/$Type")
                if ($section) {
                    foreach ($b in @($section.SelectNodes('binding'))) {
                        if ($b.GetAttribute('name') -eq $Name) { $node = $b; break }
                    }
                }
            }
            $info.Node = $node
            if ($Type -eq 'customBinding') {
                $info.Mode = 'Custom'
                if ($node) {
                    $hasSecurity = [bool]$node.SelectSingleNode('security')
                    if ($node.SelectSingleNode('httpTransport') -and -not $hasSecurity) { $info.Mode = 'None' }
                    elseif ($node.SelectSingleNode('httpsTransport') -or $node.SelectSingleNode('sslStreamSecurity') -or $node.SelectSingleNode('windowsStreamSecurity') -or $hasSecurity) { $info.Mode = 'Secured' }
                }
                return $info
            }
            if ($node) {
                $s = $node.SelectSingleNode('security')
                if ($s) {
                    if ($s.GetAttribute('mode')) { $info.Mode = $s.GetAttribute('mode') }
                    $t = $s.SelectSingleNode('transport'); if ($t) { $info.Transport = $t.GetAttribute('clientCredentialType') }
                    $m = $s.SelectSingleNode('message'); if ($m) { $info.Message = $m.GetAttribute('clientCredentialType') }
                }
            }
            return $info
        }

        function Test-Config([IO.FileInfo]$File) {
            $x = New-Object -TypeName System.Xml.XmlDocument
            $x.XmlResolver = $null
            try { $x.Load($File.FullName) }
            catch { Write-Warning -Message "${computer}: could not read $($File.FullName) ($($_.Exception.GetBaseException().Message))"; return }
            $sm = $x.SelectSingleNode('/configuration/system.serviceModel | /configuration/location/system.serviceModel')

            function Out-Finding([string]$Severity, [string]$Element, [string]$Address, [string]$Binding, [string]$Mode, [string]$Finding, [string]$Fix) {
                [pscustomobject]@{
                    ComputerName = $computer
                    File = $File.FullName
                    Element = $Element
                    Address = $Address
                    Binding = $Binding
                    SecurityMode = $Mode
                    Severity = $Severity
                    Finding = $Finding
                    Fix = $Fix
                }
            }

            $svcFiles = @()
            if ($File.Name -eq 'web.config') { $svcFiles = @(Get-ChildItem -LiteralPath $File.DirectoryName -Filter '*.svc' -File -ErrorAction SilentlyContinue) }
            $services = @()
            if ($sm) { $services = @($sm.SelectNodes('services/service')) }
            if ($svcFiles.Count -gt 0 -and $services.Count -eq 0) {
                Out-Finding -Severity 'Medium' -Element ($svcFiles[0].Name) -Address '' -Binding 'basicHttpBinding' -Mode 'None' -Finding 'The app has .svc files but no services in config. WCF adds default endpoints, which use basicHttpBinding with no security over HTTP.' -Fix 'Define the services and endpoints in config with transport security, or map http to a secure binding in protocolMapping.'
            }
            if (-not $sm) { return }

            foreach ($svc in $services) {
                $svcName = $svc.GetAttribute('name')
                foreach ($ep in @($svc.SelectNodes('endpoint'))) {
                    $type = $ep.GetAttribute('binding')
                    $addr = $ep.GetAttribute('address')
                    $contract = $ep.GetAttribute('contract')
                    $b = Get-BindingInfo -Sm $sm -Type $type -Name $ep.GetAttribute('bindingConfiguration')
                    $element = "$svcName ($contract)"
                    if ($contract -eq 'IMetadataExchange' -or $type -like 'mex*') {
                        Out-Finding -Severity 'Low' -Element $element -Address $addr -Binding $type -Mode $b.Mode -Finding 'A metadata (mex) endpoint publishes the service description.' -Fix 'Remove the mex endpoint in production unless clients need it.'
                        continue
                    }
                    if ($b.Mode -eq 'None' -and $type -ne 'netNamedPipeBinding') {
                        Out-Finding -Severity 'High' -Element $element -Address $addr -Binding $type -Mode $b.Mode -Finding 'Messages are neither signed nor encrypted, and callers are not authenticated by WCF.' -Fix 'Use security mode Transport (HTTPS) or Message, or a secure binding such as basicHttpsBinding.'
                    }
                    elseif ($b.Mode -eq 'TransportCredentialOnly') {
                        if ($b.Transport -eq 'Basic') { Out-Finding -Severity 'High' -Element $element -Address $addr -Binding $type -Mode $b.Mode -Finding 'TransportCredentialOnly with Basic authentication sends user names and passwords over plain HTTP.' -Fix 'Use security mode Transport so the connection uses HTTPS.' }
                        else { Out-Finding -Severity 'Medium' -Element $element -Address $addr -Binding $type -Mode $b.Mode -Finding 'TransportCredentialOnly authenticates callers but does not encrypt messages.' -Fix 'Use security mode Transport so the connection uses HTTPS.' }
                    }
                    if ($b.Node) {
                        $max = $b.Node.GetAttribute('maxReceivedMessageSize')
                        $rq = $b.Node.SelectSingleNode('readerQuotas')
                        $big = ($max -and [double]$max -ge 2147483647)
                        if ($rq) { foreach ($a in @('maxStringContentLength', 'maxArrayLength', 'maxBytesPerRead', 'maxDepth', 'maxNameTableCharCount')) { if ($rq.GetAttribute($a) -and [double]$rq.GetAttribute($a) -ge 2147483647) { $big = $true } } }
                        if ($big) { Out-Finding -Severity 'Low' -Element $element -Address $addr -Binding $type -Mode $b.Mode -Finding 'Message size or reader quotas are set to the maximum. Large messages can use up memory.' -Fix 'Set the limits to what the service really needs.' }
                    }
                }
            }

            foreach ($beh in @($sm.SelectNodes('behaviors/serviceBehaviors/behavior'))) {
                $name = "serviceBehavior '$($beh.GetAttribute('name'))'"
                $dbg = $beh.SelectSingleNode('serviceDebug')
                if ($dbg -and $dbg.GetAttribute('includeExceptionDetailInFaults') -eq 'true') {
                    Out-Finding -Severity 'Medium' -Element $name -Address '' -Binding '' -Mode '' -Finding 'includeExceptionDetailInFaults is true. Callers see exception details and stack traces.' -Fix 'Set it to false in production.'
                }
                $meta = $beh.SelectSingleNode('serviceMetadata')
                if ($meta -and ($meta.GetAttribute('httpGetEnabled') -eq 'true' -or $meta.GetAttribute('httpsGetEnabled') -eq 'true')) {
                    $how = if ($meta.GetAttribute('httpGetEnabled') -eq 'true') { 'over HTTP' } else { 'over HTTPS' }
                    Out-Finding -Severity 'Low' -Element $name -Address '' -Binding '' -Mode '' -Finding "The service description (WSDL) is published $how." -Fix 'Turn off httpGetEnabled and httpsGetEnabled in production unless clients need it.'
                }
            }
            foreach ($auth in @($sm.SelectNodes('behaviors/*/behavior//authentication'))) {
                $beh = $auth.ParentNode
                while ($beh -and $beh.LocalName -ne 'behavior') { $beh = $beh.ParentNode }
                $name = "behavior '$(if ($beh) { $beh.GetAttribute('name') })' $($auth.ParentNode.LocalName)"
                if ($auth.GetAttribute('certificateValidationMode') -eq 'None') {
                    Out-Finding -Severity 'High' -Element $name -Address '' -Binding '' -Mode '' -Finding 'certificateValidationMode is None, so any certificate is trusted.' -Fix 'Use ChainTrust or PeerOrChainTrust.'
                }
                if ($auth.GetAttribute('revocationMode') -eq 'NoCheck') {
                    Out-Finding -Severity 'Low' -Element $name -Address '' -Binding '' -Mode '' -Finding 'revocationMode is NoCheck, so revoked certificates are accepted.' -Fix 'Use Online or Offline.'
                }
            }

            foreach ($ep in @($sm.SelectNodes('client/endpoint'))) {
                $type = $ep.GetAttribute('binding')
                $addr = $ep.GetAttribute('address')
                $b = Get-BindingInfo -Sm $sm -Type $type -Name $ep.GetAttribute('bindingConfiguration')
                if ($addr -match '^http://' -and $b.Mode -in @('None', 'TransportCredentialOnly')) {
                    Out-Finding -Severity 'Medium' -Element "client $($ep.GetAttribute('name')) ($($ep.GetAttribute('contract')))" -Address $addr -Binding $type -Mode $b.Mode -Finding 'The client calls a service over plain HTTP with no message security.' -Fix 'Call the service over HTTPS.'
                }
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

        foreach ($file in @(Get-FolderFile -Root $roots -Exclude $exclude)) {
            if ($file.Name -eq 'web.config' -or $file.Name -like '*.exe.config') { Test-Config -File $file }
        }
    }
    #endregion
}

process {
    if ($cancelled) { return }
    # Paths are kept per server, so piped apps and services are scanned where they are.
    Add-PathGroup -Groups $groups -ComputerName $ComputerName -Path $Path
}

end {
    if ($cancelled) { return }
    Invoke-PathGroup -Groups $groups -Worker $Worker -Remoting $remoting -Options @{ Exclude = $Exclude } | Add-OutputType -TypeName 'ServerGuard.WcfEndpointFinding'
}
