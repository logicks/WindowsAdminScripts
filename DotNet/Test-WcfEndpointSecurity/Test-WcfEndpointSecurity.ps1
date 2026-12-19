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

function Invoke-TargetScript {
    # Runs a script block on this machine, or on other machines through WinRM (-ComputerName) or SSH (-HostName).
    # The script block gets $Options as its only argument. Remote results lose the properties that remoting adds,
    # so they look the same as local results. Without -ComputerName and -HostName the script block runs here.
    param(
        [Parameter(Mandatory = $true)]
        [scriptblock]$ScriptBlock,

        [hashtable]$Options = @{},

        [string[]]$ComputerName,

        [System.Management.Automation.PSCredential]$Credential,

        [switch]$UseSSL,

        [string]$ConfigurationName,

        [string[]]$HostName,

        [string]$UserName,

        [string]$KeyFilePath
    )
    $remoteProperties = 'PSComputerName', 'RunspaceId', 'PSShowComputerName'
    # This machine runs the script block itself, without remoting, also when it was named, for example by objects
    # that a local Get-IisApplication run returned.
    $thisMachine = [Environment]::MachineName
    $isLocal = { param($Name) $Name -in '.', 'localhost', $thisMachine -or $Name -like "$thisMachine.*" }
    $named = @($ComputerName | Where-Object { $_ } | Select-Object -Unique)
    $ComputerName = @($named | Where-Object { -not (& $isLocal $_) })
    $runHere = $named.Count -gt $ComputerName.Count
    $HostName = @($HostName | Where-Object { $_ } | Select-Object -Unique)
    if ($ComputerName.Count -gt 0) {
        $p = @{ ComputerName = $ComputerName; ScriptBlock = $ScriptBlock; ArgumentList = @($Options); ErrorAction = 'Continue' }
        if ($Credential) { $p.Credential = $Credential }
        if ($UseSSL) { $p.UseSSL = $true }
        if ($ConfigurationName) { $p.ConfigurationName = $ConfigurationName }
        Invoke-Command @p | Select-Object -Property * -ExcludeProperty $remoteProperties
    }
    if ($HostName.Count -gt 0) {
        if ($PSVersionTable.PSVersion.Major -lt 7) { throw '-HostName needs PowerShell 7 or later.' }
        $p = @{ HostName = $HostName; ScriptBlock = $ScriptBlock; ArgumentList = @($Options); ErrorAction = 'Continue' }
        if ($UserName) { $p.UserName = $UserName }
        if ($KeyFilePath) { $p.KeyFilePath = $KeyFilePath }
        Invoke-Command @p | Select-Object -Property * -ExcludeProperty $remoteProperties
    }
    if ($runHere -or ($ComputerName.Count -eq 0 -and $HostName.Count -eq 0)) { & $ScriptBlock $Options }
}

function Register-OutputFormat {
    # Makes sure PowerShell knows the table view for an output type. The module loads its views from the Formats
    # folder when it is imported, so this does nothing there. A standalone script carries the views it needs in
    # $OutputFormats (added by Module/build.ps1) and loads them for the current session.
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$TypeName
    )
    $formats = Get-Variable -Name OutputFormats -ValueOnly -ErrorAction SilentlyContinue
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

        foreach ($file in @(Get-FolderFile -Root $roots -Exclude $exclude)) {
            if ($file.Name -eq 'web.config' -or $file.Name -like '*.exe.config') { Test-Config -File $file }
        }
    }
    #endregion
}

process {
    if ($cancelled) { return }
    # Paths are kept per server, so piped apps and services are scanned where they are.
    $key = @($ComputerName | Where-Object { $_ }) -join ','
    if (-not $groups.Contains($key)) { $groups[$key] = New-Object -TypeName 'System.Collections.Generic.List[string]' }
    foreach ($p in @($Path)) { if ($p) { $groups[$key].Add($p) } }
}

end {
    if ($cancelled) { return }
    # Runs the worker once for each set of servers, with the paths that were piped in for those servers.
    foreach ($key in $groups.Keys) {
        $remoting = @{ ComputerName = @($key -split ',' | Where-Object { $_ }); Credential = $Credential; UseSSL = $UseSSL; ConfigurationName = $ConfigurationName }
        $options = @{ Path = @($groups[$key] | Select-Object -Unique); Exclude = $Exclude }
        Invoke-TargetScript -ScriptBlock $Worker -Options $options @remoting | Add-OutputType -TypeName 'ServerGuard.WcfEndpointFinding'
    }
}
