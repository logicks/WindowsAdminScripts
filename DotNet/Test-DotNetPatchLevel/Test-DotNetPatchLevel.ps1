# This file is generated from Module/ServerGuard/Public/DotNet/Test-DotNetPatchLevel.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Checks .NET runtime and SDK versions against the latest patch in their channel and lists the CVEs fixed in the
    patches that are missing.

.DESCRIPTION
    Takes .NET versions from the pipeline, usually from Get-DotNetInstall.ps1 or Find-SelfContainedApp.ps1, or from
    -Version. For each one it reads the release notes data that Microsoft publishes for that .NET channel and works
    out which newer patches exist, which of them were security releases and which CVEs they fixed. Nothing is
    changed.

    Status values:
      Current           The version is the latest patch in its channel, or the latest in its SDK feature band.
      Behind            Newer patches exist, but none of them fix security issues.
      SecurityMissing   At least one newer patch fixes security issues.
      OutOfSupport      The channel gets no more patches. MissingCves still lists what the last patches fixed.
      Unknown           The version or its channel is not in the release data, or the product is .NET Framework.

    .NET Framework is patched through Windows Update, so it is returned as Unknown with a note.

    The release data is read on the machine that runs the script. Use -ReleaseIndex with a saved copy of
    releases-index.json, and the releases.json files it points to, for machines with no internet access.

.PARAMETER Product
    Microsoft.NETCore.App, Microsoft.AspNetCore.App, Microsoft.WindowsDesktop.App or SDK. Default:
    Microsoft.NETCore.App. Accepts pipeline input by property name.

.PARAMETER Version
    The installed version, such as 8.0.10. Accepts pipeline input by property name.

.PARAMETER ComputerName
    Only passed through to the output, so you can see which machine a version came from.

.PARAMETER Path
    Only passed through to the output.

.PARAMETER ReleaseIndex
    URL or file path of the .NET releases-index.json. When it is a file, the channel files are read from the same
    folder as <channel>/releases.json or <channel>-releases.json.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Get-DotNetInstall.ps1 | .\Test-DotNetPatchLevel.ps1
    Checks every runtime and SDK on this machine.

.EXAMPLE
    .\Test-DotNetPatchLevel.ps1 -Version 8.0.10
    Lists the patches and CVEs that 8.0.10 is missing.

.EXAMPLE
    .\Get-DotNetInstall.ps1 -HostName web01 | .\Test-DotNetPatchLevel.ps1 | Where-Object { $_.Status -eq 'SecurityMissing' }
    Shows only the runtimes on a Linux server that are missing security fixes.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
    and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
    [Parameter(ValueFromPipelineByPropertyName = $true)]
    [string]$Product = 'Microsoft.NETCore.App',

    [Parameter(Mandatory = $true, ValueFromPipelineByPropertyName = $true)]
    [AllowEmptyString()]
    [Alias('RuntimeVersion')]
    [string]$Version,

    [Parameter(ValueFromPipelineByPropertyName = $true)]
    [string]$ComputerName = [Environment]::MachineName,

    [Parameter(ValueFromPipelineByPropertyName = $true)]
    [string]$Path,

    [string]$ReleaseIndex = 'https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json',

    [switch]$AcceptDisclaimer
)

begin {

#region Shared helpers (from Module/ServerGuard/Private)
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

function Read-JsonSource {
    # Reads JSON from a URL or a file path, such as the .NET release index or a saved copy of it.
    param(
        [Parameter(Mandatory = $true)]
        [string]$Source
    )
    if ($Source -match '^https?://') {
        if ($PSVersionTable.PSVersion.Major -lt 6) {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        }
        return Invoke-RestMethod -Uri $Source -UseBasicParsing
    }
    return (Get-Content -LiteralPath $Source -Raw | ConvertFrom-Json)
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

$OutputFormats = @{
    'ServerGuard.DotNetPatchLevel' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.DotNetPatchLevel</Name>
            <ViewSelectedBy><TypeName>ServerGuard.DotNetPatchLevel</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Product</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Version</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Status</Label></TableColumnHeader>
                    <TableColumnHeader><Label>LatestVersion</Label></TableColumnHeader>
                    <TableColumnHeader><Label>PatchesBehind</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Path</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Product</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Version</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Status</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>LatestVersion</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>PatchesBehind</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Path</PropertyName></TableColumnItem>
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
    Register-OutputFormat -TypeName 'ServerGuard.DotNetPatchLevel'

    # Compares two .NET versions such as 8.0.10 and 9.0.0-rc.1.24431.7. Returns -1, 0 or 1.
    function Compare-DotNetVersion([string]$Left, [string]$Right) {
        $pa = @($Left -split '-', 2)
        $pb = @($Right -split '-', 2)
        $va = [version]($pa[0] -replace '^(\d+\.\d+)$', '$1.0')
        $vb = [version]($pb[0] -replace '^(\d+\.\d+)$', '$1.0')
        $c = $va.CompareTo($vb)
        if ($c -ne 0) { return [math]::Sign($c) }
        if ($pa.Count -eq 1 -and $pb.Count -eq 1) { return 0 }
        if ($pa.Count -eq 1) { return 1 }
        if ($pb.Count -eq 1) { return -1 }
        $sa = $pa[1].Split('.')
        $sb = $pb[1].Split('.')
        for ($i = 0; $i -lt [math]::Max($sa.Count, $sb.Count); $i++) {
            if ($i -ge $sa.Count) { return -1 }
            if ($i -ge $sb.Count) { return 1 }
            $na = 0
            $nb = 0
            $ia = [int]::TryParse($sa[$i], [ref]$na)
            $ib = [int]::TryParse($sb[$i], [ref]$nb)
            if ($ia -and $ib) { if ($na -ne $nb) { return [math]::Sign($na - $nb) } }
            else {
                $s = [string]::CompareOrdinal($sa[$i], $sb[$i])
                if ($s -ne 0) { return [math]::Sign($s) }
            }
        }
        return 0
    }

    $index = $null
    $channelData = @{}
    $indexError = ''

    function Get-Channel([string]$Channel) {
        if ($channelData.ContainsKey($Channel)) { return $channelData[$Channel] }
        $entry = $null
        foreach ($c in @($script:index.'releases-index')) { if ([string]$c.'channel-version' -eq $Channel) { $entry = $c; break } }
        $data = $null
        if ($entry) {
            $source = [string]$entry.'releases.json'
            if ($ReleaseIndex -notmatch '^https?://') {
                $folder = Split-Path -Path $ReleaseIndex -Parent
                $candidates = @((Join-Path -Path $folder -ChildPath "$Channel/releases.json"), (Join-Path -Path $folder -ChildPath "$Channel-releases.json"))
                $source = $null
                foreach ($c in $candidates) { if (Test-Path -LiteralPath $c -PathType Leaf) { $source = $c; break } }
            }
            if ($source) {
                try { $data = [pscustomobject]@{ Entry = $entry; Releases = @((Read-JsonSource -Source $source).releases) } }
                catch { Write-Warning -Message "The release data for .NET $Channel could not be read ($($_.Exception.Message))." }
            }
            else { Write-Warning -Message "No releases.json file was found for .NET $Channel next to $ReleaseIndex." }
        }
        $channelData[$Channel] = $data
        return $data
    }

    function Get-ProductVersions($Release, [string]$Name) {
        $prop = switch ($Name) {
            'Microsoft.NETCore.App'        { 'runtime' }
            'Microsoft.AspNetCore.App'     { 'aspnetcore-runtime' }
            'Microsoft.WindowsDesktop.App' { 'windowsdesktop' }
            default                        { 'sdk' }
        }
        $list = New-Object -TypeName 'System.Collections.Generic.List[string]'
        if ($prop -eq 'sdk') {
            if ($Release.PSObject.Properties.Name -contains 'sdks') { foreach ($s in @($Release.sdks)) { if ($s -and $s.version) { $list.Add([string]$s.version) } } }
            if ($Release.PSObject.Properties.Name -contains 'sdk' -and $Release.sdk -and $Release.sdk.version) { $list.Add([string]$Release.sdk.version) }
        }
        elseif ($Release.PSObject.Properties.Name -contains $prop -and $Release.$prop -and $Release.$prop.version) {
            $list.Add([string]$Release.$prop.version)
        }
        return @($list | Select-Object -Unique)
    }

    function Get-SdkBand([string]$Version) { return [math]::Floor([int](($Version -split '[.-]')[2]) / 100) }
}

process {
    if ($cancelled) { return }

    if ($null -eq $index -and -not $indexError) {
        try { $script:index = Read-JsonSource -Source $ReleaseIndex }
        catch { $script:indexError = "The .NET release index could not be read from $ReleaseIndex ($($_.Exception.Message))."; Write-Warning -Message $indexError }
    }

    $out = [ordered]@{
        PSTypeName       = 'ServerGuard.DotNetPatchLevel'
        ComputerName     = $ComputerName
        Product          = $Product
        Version          = $Version
        Channel          = ''
        LatestVersion    = ''
        Status           = 'Unknown'
        PatchesBehind    = $null
        SecurityReleases = $null
        MissingCves      = @()
        LatestRelease    = $null
        ReleaseNotes     = ''
        Path             = $Path
        Note             = ''
    }

    if ($Product -match 'Framework') {
        $out.Note = '.NET Framework is patched through Windows Update. Check the installed cumulative updates instead.'
        return [pscustomobject]$out
    }
    if ($Version -notmatch '^\d+\.\d+\.\d+') {
        $out.Note = 'The version could not be read.'
        return [pscustomobject]$out
    }
    $parts = $Version.Split('.')
    $out.Channel = "$($parts[0]).$($parts[1])"
    if ($indexError) { $out.Note = $indexError; return [pscustomobject]$out }

    $ch = Get-Channel -Channel $out.Channel
    if (-not $ch) {
        $out.Note = "The .NET $($out.Channel) channel is not in the release data."
        return [pscustomobject]$out
    }

    $isSdk = $Product -notmatch '\.App$'
    $releases = @($ch.Releases)
    $band = if ($isSdk) { Get-SdkBand -Version $Version } else { 0 }

    # Find the release that shipped this version, then every later release that ships a newer one.
    $own = $null
    foreach ($r in $releases) {
        if (@(Get-ProductVersions -Release $r -Name $Product) -contains $Version) { $own = $r; break }
    }
    if (-not $own) {
        $out.Note = 'This version is not in the release data for its channel.'
        return [pscustomobject]$out
    }
    $ownDate = [datetime]::ParseExact([string]$own.'release-date', 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)

    $newer = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $latest = $Version
    foreach ($r in $releases) {
        $date = [datetime]::ParseExact([string]$r.'release-date', 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
        if ($date -le $ownDate) { continue }
        $candidates = @(Get-ProductVersions -Release $r -Name $Product)
        if ($isSdk) { $candidates = @($candidates | Where-Object { (Get-SdkBand -Version $_) -eq $band }) }
        $better = @($candidates | Where-Object { (Compare-DotNetVersion -Left $_ -Right $Version) -gt 0 })
        if ($better.Count -eq 0) { continue }
        $newer.Add($r)
        foreach ($b in $better) { if ((Compare-DotNetVersion -Left $b -Right $latest) -gt 0) { $latest = $b } }
    }

    $cves = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $security = 0
    foreach ($r in $newer) {
        if ($r.PSObject.Properties.Name -contains 'security' -and $r.security) { $security++ }
        if ($r.PSObject.Properties.Name -contains 'cve-list') {
            foreach ($c in @($r.'cve-list')) { if ($c -and $c.'cve-id' -and -not $cves.Contains([string]$c.'cve-id')) { $cves.Add([string]$c.'cve-id') } }
        }
    }

    $out.LatestVersion = $latest
    $out.PatchesBehind = $newer.Count
    $out.SecurityReleases = $security
    $out.MissingCves = $cves.ToArray()
    if ($newer.Count -gt 0) {
        $top = $newer[0]
        $out.LatestRelease = [datetime]::ParseExact([string]$top.'release-date', 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
        if ($top.PSObject.Properties.Name -contains 'release-notes') { $out.ReleaseNotes = [string]$top.'release-notes' }
    }

    $phase = [string]$ch.Entry.'support-phase'
    if ($phase -eq 'eol') {
        $out.Status = 'OutOfSupport'
        $out.Note = ".NET $($out.Channel) is out of support and gets no more security fixes. Move to a supported version."
    }
    elseif ($security -gt 0) { $out.Status = 'SecurityMissing' }
    elseif ($newer.Count -gt 0) { $out.Status = 'Behind' }
    else { $out.Status = 'Current' }

    [pscustomobject]$out
}
