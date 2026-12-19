# This file is generated from Module/WindowsAdminScripts/Public/PKI/Get-IssuedCertificate.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Lists certificates from the database of one or more ADCS Certificate Authorities, filtered by template,
    requester, common name or expiry window.

.DESCRIPTION
    Queries the database of one or more Active Directory Certificate Services (ADCS) CAs and returns one object
    per certificate. Use it to find the certificates that are about to expire, everything a template has issued,
    or everything one account has requested. Nothing is changed.

    By default only issued certificates that haven't expired are returned. Add -IncludeExpired for expired
    certificates and -IncludeRevoked for revoked ones.

    The template, disposition and date filters run on the CA, so only matching rows come back. -Requester and
    -CommonName accept wildcards and are checked on the machine running the script, after the rows come back.
    Combine them with -Template or -ExpiresWithinDays on a large CA so less data has to be read.

    The CA database is read in pages, and each page opens a new view. This keeps every view short, so large
    databases don't run into the CA's view timeout.

    Template names are looked up in Active Directory, so -Template accepts the template name, its display name
    or its OID. If AD can't be read, -Template must match the value the CA stores: the OID for version 2 and later
    templates, and the name for version 1 templates. Certificates issued without a template, for example by a
    standalone CA, show a TemplateName of <NoTemplate>. Certificates from a template that was deleted from AD show
    a TemplateDisplayName of <DELETED>.

    Pipeline input: the script binds CAConfig (or ConfigString), Template (or TemplateName) and OID by property
    name. The rows from Get-CATemplateDetails.ps1 carry the CA, its computer name and the template, so they can
    be piped in to list the certificates behind each row.

    Output properties:
        CertificationAuthority, ComputerName, ConfigString, RequestID, SerialNumber, Thumbprint, CommonName,
        RequesterName, TemplateName, TemplateDisplayName, TemplateOID, NotBefore, NotAfter, DaysLeft, Status,
        RevokedWhen, RevocationReason, PublicKeyLength
    With -IncludeCertificate also:
        DnsNames, SignatureAlgorithm, Certificate

    Status is Valid, Expired or Revoked. DaysLeft is negative for expired certificates.

.PARAMETER CAConfig
    Which CA or CAs to query. Give a config string such as "CA01.contoso.com\Contoso Issuing CA", or one of
    these values:

        Default     - The default CA for this machine (the default).
        Local       - The CA on this machine, even if its service is stopped.
        LocalActive - The CA on this machine, only if its service is running.
        All         - Every enterprise CA registered in AD.

.PARAMETER Template
    Only certificates from these templates. Accepts the template name, display name or OID. No wildcards.

.PARAMETER Requester
    Only certificates requested by these accounts, for example CONTOSO\WEB01$. Wildcards are allowed.

.PARAMETER CommonName
    Only certificates whose subject common name matches. Wildcards are allowed, for example *.contoso.com.

.PARAMETER ExpiresWithinDays
    Only certificates that expire within this many days from now.

.PARAMETER IssuedAfter
    Only certificates whose NotBefore date is on or after this date.

.PARAMETER IncludeExpired
    Also return certificates that have already expired. With -ExpiresWithinDays this returns everything that
    expires before that point, expired or not.

.PARAMETER IncludeRevoked
    Also return revoked certificates.

.PARAMETER IncludeCertificate
    Also read the certificate itself from the CA. Adds the DNS names from the subject alternative name, the
    signature algorithm and the X509Certificate2 object. This reads much more data, so filter as much as you can.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Get-IssuedCertificate.ps1 -ExpiresWithinDays 30
    Lists the certificates on the default CA that expire in the next 30 days.

.EXAMPLE
    .\Get-IssuedCertificate.ps1 -CAConfig All -Template WebServer -ExpiresWithinDays 60 |
        Sort-Object -Property NotAfter |
        Export-Csv -Path C:\Reports\expiring-web.csv -NoTypeInformation
    Exports the web server certificates on every enterprise CA that expire in the next 60 days.

.EXAMPLE
    .\Get-IssuedCertificate.ps1 -CAConfig 'CA01.contoso.com\Contoso Issuing CA' -Requester 'CONTOSO\svc-*'
    Lists the valid certificates that service accounts requested from one CA.

.EXAMPLE
    .\Get-IssuedCertificate.ps1 -CAConfig All -CommonName '*.contoso.com' -IncludeCertificate |
        Format-List -Property CommonName, DnsNames, NotAfter, CertificationAuthority
    Finds wildcard certificates and shows the DNS names in each one.

.EXAMPLE
    .\Get-CATemplateDetails.ps1 -CAConfig All | Where-Object { $_.ExportKey } |
        .\Get-IssuedCertificate.ps1 -ExpiresWithinDays 90
    Lists the certificates that expire in the next 90 days from templates that allow private key export.

.EXAMPLE
    .\Get-IssuedCertificate.ps1 -CAConfig All -IncludeExpired -IssuedAfter (Get-Date).AddYears(-1) |
        Group-Object -Property TemplateDisplayName | Sort-Object -Property Count -Descending
    Counts the certificates issued in the last year by template, including ones that have since expired.

.NOTES
    Requires the Read or Issue and Manage Certificates permission on each CA. Provided as a sample, as is and
    without warranty. It is not supported by Microsoft. Use it at your own risk and test it thoroughly in a
    non-production environment first.

    ICertView.SetRestriction() (CA database queries)
        https://learn.microsoft.com/en-us/windows/win32/api/certview/nf-certview-icertview-setrestriction

    ICertConfig.GetConfig() constants (CA selection)
        https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertconfig-getconfig
#>
#Requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter(ValueFromPipelineByPropertyName = $true)]
    [Alias('ConfigString')]
    [string[]]$CAConfig = 'Default',

    [Parameter(ValueFromPipelineByPropertyName = $true)]
    [Alias('TemplateName')]
    [string[]]$Template,

    [Parameter()]
    [string[]]$Requester,

    [Parameter()]
    [string[]]$CommonName,

    [Parameter()]
    [ValidateRange(0, 36500)]
    [int]$ExpiresWithinDays,

    [Parameter()]
    [datetime]$IssuedAfter,

    [Parameter()]
    [switch]$IncludeExpired,

    [Parameter()]
    [switch]$IncludeRevoked,

    [Parameter()]
    [switch]$IncludeCertificate,

    [Parameter()]
    [switch]$AcceptDisclaimer,

    # Bound from Get-CATemplateDetails rows, which carry the CA name and computer name separately
    [Parameter(ValueFromPipelineByPropertyName = $true, DontShow = $true)]
    [Alias('CertificationAuthority')]
    [string]$PipelineCAName,

    [Parameter(ValueFromPipelineByPropertyName = $true, DontShow = $true)]
    [Alias('ComputerName')]
    [string]$PipelineComputerName,

    [Parameter(ValueFromPipelineByPropertyName = $true, DontShow = $true)]
    [Alias('OID', 'TemplateOID')]
    [string]$PipelineTemplateOID
)

begin {

#region Shared helpers (from Module/WindowsAdminScripts/Private)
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
    Write-Host $disclaimer -ForegroundColor Yellow
    $response = Read-Host "Do you accept the disclaimer and wish to continue? (Y/N)"
    if ($response -notin @('Y', 'Yes')) {
        Write-Host "Script execution cancelled." -ForegroundColor Red
        return $false
    }
    $script:DisclaimerAccepted = $true
    return $true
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
        try { $hash = -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($formats[$t]))[0..7] | ForEach-Object -Process { $_.ToString('x2') }) }
        finally { $sha.Dispose() }
        $folder = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath 'WindowsAdminScripts'
        if (-not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder -Force -WhatIf:$false -Confirm:$false | Out-Null }
        $file = Join-Path -Path $folder -ChildPath "$t.$hash.Format.ps1xml"
        if (-not (Test-Path -LiteralPath $file)) { [IO.File]::WriteAllText($file, $formats[$t]) }
        Update-FormatData -PrependPath $file
    }
}

$OutputFormats = @{
    'WindowsAdminScripts.IssuedCertificate' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>WindowsAdminScripts.IssuedCertificate</Name>
            <ViewSelectedBy><TypeName>WindowsAdminScripts.IssuedCertificate</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>CommonName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>TemplateDisplayName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>NotAfter</Label></TableColumnHeader>
                    <TableColumnHeader><Label>DaysLeft</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Status</Label></TableColumnHeader>
                    <TableColumnHeader><Label>CertificationAuthority</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>CommonName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>TemplateDisplayName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>NotAfter</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>DaysLeft</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Status</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>CertificationAuthority</PropertyName></TableColumnItem>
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
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    $script:Cancelled = -not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)
    if ($script:Cancelled) { return }
    Register-OutputFormat -TypeName 'WindowsAdminScripts.IssuedCertificate'

    #region --- Constants ---

    $CAConfigMap = @{
        Local       = 3   # CC_LOCALCONFIG
        LocalActive = 4   # CC_LOCALACTIVECONFIG
        Default     = 0   # CC_DEFAULTCONFIG
    }

    # Rows read per view. Each page opens a new view. Pages are smaller when the certificate itself is read.
    $PageSize = if ($IncludeCertificate) { 2000 } else { 10000 }

    # ICertView constants
    $CV_OUT_BASE64     = 1
    $CVR_SEEK_EQ       = 0x1
    $CVR_SEEK_LE       = 0x4
    $CVR_SEEK_GE       = 0x8
    $CVR_SEEK_GT       = 0x10
    $CVR_SORT_NONE     = 0
    $CVR_SORT_ASCEND   = 1
    $DB_DISP_ISSUED    = 20
    $DB_DISP_REVOKED   = 21

    $OutputTypeName = 'WindowsAdminScripts.IssuedCertificate'
    $NoTemplateKey  = '<NoTemplate>'
    $DeletedLabel   = '<DELETED>'

    # CRL reason codes, as stored in Request.RevokedReason
    $RevocationReasons = @{
        0 = 'Unspecified'; 1 = 'KeyCompromise'; 2 = 'CACompromise'; 3 = 'AffiliationChanged'
        4 = 'Superseded'; 5 = 'CessationOfOperation'; 6 = 'CertificateHold'; 8 = 'RemoveFromCRL'
        9 = 'PrivilegeWithdrawn'; 10 = 'AACompromise'
    }

    # Result columns in the order they are set on the view. Rows are read back by position in this order.
    # Each entry lists the names to try, because some CA versions only accept the qualified name.
    $ResultColumns = [System.Collections.Generic.List[object]]::new()
    foreach ($entry in @(
            @{ Key = 'RequestID';       Names = @('RequestID', 'Request.RequestID') }
            @{ Key = 'Disposition';     Names = @('Request.Disposition', 'Disposition') }
            @{ Key = 'RequesterName';   Names = @('Request.RequesterName', 'RequesterName') }
            @{ Key = 'CommonName';      Names = @('CommonName') }
            @{ Key = 'Template';        Names = @('CertificateTemplate') }
            @{ Key = 'NotBefore';       Names = @('NotBefore') }
            @{ Key = 'NotAfter';        Names = @('NotAfter') }
            @{ Key = 'SerialNumber';    Names = @('SerialNumber') }
            @{ Key = 'Hash';            Names = @('CertificateHash') }
            @{ Key = 'RevokedWhen';     Names = @('Request.RevokedWhen', 'RevokedWhen') }
            @{ Key = 'RevokedReason';   Names = @('Request.RevokedReason', 'RevokedReason') }
            @{ Key = 'PublicKeyLength'; Names = @('PublicKeyLength') }
        )) { $ResultColumns.Add($entry) }
    if ($IncludeCertificate) {
        $ResultColumns.Add(@{ Key = 'RawCertificate'; Names = @('RawCertificate') })
    }

    #endregion

    #region --- Helpers ---

    function Remove-ComObject {
        param($Object)
        if ($null -ne $Object -and [System.Runtime.InteropServices.Marshal]::IsComObject($Object)) {
            $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($Object)
        }
    }

    function Test-IsOid {
        param([string]$Value)
        return $Value -match '^[0-2](\.\d+)+$'
    }

    function Get-TemplateDirectory {
        <#
        .SYNOPSIS
            Reads name, display name and OID of every certificate template from AD. Returns a hashtable with
            ByName, ByDisplayName and ByOid lookups, or $null when AD can't be read.
        #>
        try {
            # Off a domain, RootDSE binds but its Properties are null, so check before indexing
            $rootDse = [adsi]'LDAP://RootDSE'
            $naming = $null
            if ($null -ne $rootDse.Properties) { $naming = $rootDse.Properties['configurationNamingContext'] }
            if ($null -eq $naming -or $naming.Count -eq 0) {
                throw 'This computer is not in a domain, or no domain controller could be reached.'
            }
            $configContext = $naming[0]
            $path = "LDAP://CN=Certificate Templates,CN=Public Key Services,CN=Services,$configContext"
            $searcher = [System.DirectoryServices.DirectorySearcher]::new([adsi]$path, '(objectClass=pKICertificateTemplate)')
            $searcher.SearchScope = [System.DirectoryServices.SearchScope]::OneLevel
            $searcher.PageSize = 1000
            $searcher.PropertiesToLoad.AddRange([string[]]@('name', 'displayName', 'msPKI-Cert-Template-OID'))

            $list = [System.Collections.Generic.List[object]]::new()
            $results = $searcher.FindAll()
            try {
                foreach ($result in $results) {
                    $p = $result.Properties
                    $first = { param($n) if ($p[$n].Count -gt 0) { [string]$p[$n][0] } else { $null } }
                    $list.Add([PSCustomObject]@{
                        Name        = & $first 'name'
                        DisplayName = & $first 'displayname'
                        OID         = & $first 'mspki-cert-template-oid'
                    })
                }
            }
            finally {
                $results.Dispose()
                $searcher.Dispose()
            }
            return New-TemplateDirectory -Templates $list
        }
        catch {
            Write-Warning -Message ("Could not read certificate templates from AD, so template display names are not shown and -Template must match the value the CA stores. {0}" -f $_.Exception.Message)
            return $null
        }
    }

    function New-TemplateDirectory {
        param([object[]]$Templates)
        $directory = @{
            ByName        = @{}
            ByDisplayName = @{}
            ByOid         = @{}
        }
        foreach ($t in $Templates) {
            if ($t.Name)        { $directory.ByName[$t.Name] = $t }
            if ($t.DisplayName) { $directory.ByDisplayName[$t.DisplayName] = $t }
            if ($t.OID)         { $directory.ByOid[$t.OID] = $t }
        }
        return $directory
    }

    function Resolve-TemplateFilter {
        <#
        .SYNOPSIS
            Turns a template name, display name or OID into the values the CA database may store for it.
            Version 2 and later templates are stored by OID and version 1 templates by name, so both are
            returned when AD knows the template.
        #>
        param([string]$Value, [string]$Oid, $Directory)

        $keys = [System.Collections.Generic.List[string]]::new()
        $match = $null
        if ($null -ne $Directory) {
            if ($Oid -and $Directory.ByOid.ContainsKey($Oid))             { $match = $Directory.ByOid[$Oid] }
            elseif ($Directory.ByName.ContainsKey($Value))                { $match = $Directory.ByName[$Value] }
            elseif ($Directory.ByOid.ContainsKey($Value))                 { $match = $Directory.ByOid[$Value] }
            elseif ($Directory.ByDisplayName.ContainsKey($Value))         { $match = $Directory.ByDisplayName[$Value] }
        }
        if ($null -ne $match) {
            if ($match.OID)  { $keys.Add($match.OID) }
            if ($match.Name -and -not $keys.Contains($match.Name)) { $keys.Add($match.Name) }
        }
        else {
            if ($Oid) { $keys.Add($Oid) }
            if ($Value -and -not $keys.Contains($Value)) { $keys.Add($Value) }
        }
        # <NoTemplate> means rows with an empty template column. That can't be a seek value, so it is matched
        # on the way back instead.
        return , $keys.ToArray()
    }

    function Resolve-TemplateDisplay {
        # Returns name, display name and OID for the value stored in a certificate's template column.
        param([string]$Stored, $Directory)

        if ([string]::IsNullOrEmpty($Stored)) {
            return [PSCustomObject]@{ Name = $NoTemplateKey; DisplayName = $NoTemplateKey; OID = $null }
        }
        $isOid = Test-IsOid -Value $Stored
        if ($null -ne $Directory) {
            $t = $null
            if ($isOid -and $Directory.ByOid.ContainsKey($Stored))        { $t = $Directory.ByOid[$Stored] }
            elseif (-not $isOid -and $Directory.ByName.ContainsKey($Stored)) { $t = $Directory.ByName[$Stored] }
            if ($null -ne $t) { return [PSCustomObject]@{ Name = $t.Name; DisplayName = $t.DisplayName; OID = $t.OID } }
            return [PSCustomObject]@{
                Name        = if ($isOid) { $null } else { $Stored }
                DisplayName = $DeletedLabel
                OID         = if ($isOid) { $Stored } else { $null }
            }
        }
        return [PSCustomObject]@{
            Name        = if ($isOid) { $null } else { $Stored }
            DisplayName = $null
            OID         = if ($isOid) { $Stored } else { $null }
        }
    }

    function Resolve-CAConfigString {
        # Turns a CAConfig value into one or more "host\CA name" config strings.
        param([string]$Value)

        if ($Value -eq 'All') {
            $certConfig = New-Object -ComObject CertificateAuthority.Config
            try {
                $configs = [System.Collections.Generic.List[string]]::new()
                $null = $certConfig.Reset(0)
                while ($certConfig.Next() -ne -1) { $configs.Add($certConfig.GetField('Config')) }
                if ($configs.Count -eq 0) { throw 'No enterprise CAs were found in AD.' }
                return , $configs.ToArray()
            }
            finally {
                Remove-ComObject -Object $certConfig
            }
        }
        if ($CAConfigMap.ContainsKey($Value)) {
            $certConfig = New-Object -ComObject CertificateAuthority.Config
            try {
                return , @([string]$certConfig.GetConfig($CAConfigMap[$Value]))
            }
            finally {
                Remove-ComObject -Object $certConfig
            }
        }
        if ($Value -notmatch '^[^\\]+\\.+$') {
            throw "'$Value' is not a CA config string. Use the form 'server\CA name', or Default, Local, LocalActive or All."
        }
        return , @($Value)
    }

    function Get-ColumnIndex {
        # Returns the view's index for the first column name the CA accepts.
        param($View, [string[]]$Names)
        foreach ($name in $Names) {
            try { return [int]$View.GetColumnIndex(0, $name) }
            catch { $lastError = $_ }
        }
        throw ("The CA does not know the column {0}. {1}" -f ($Names -join ' or '), $lastError.Exception.Message)
    }

    function Invoke-CertificatePage {
        <#
        .SYNOPSIS
            Reads up to PageSize rows with a RequestID above RequestCursor that match the filter, and returns
            them with the number of rows read and the highest RequestID seen.
        #>
        param(
            [string]$ConfigString,
            [int]$RequestCursor,
            [string]$TemplateKey,
            [hashtable]$Filter
        )

        $rows          = [System.Collections.Generic.List[object]]::new()
        $lastRequestId = $RequestCursor

        $caView = New-Object -ComObject CertificateAuthority.View
        try {
            $caView.OpenConnection($ConfigString)

            # RequestID comes first and is sorted ascending, so each page carries on from the last RequestID
            # of the page before.
            $col = Get-ColumnIndex -View $caView -Names @('RequestID', 'Request.RequestID')
            $caView.SetRestriction($col, $CVR_SEEK_GT, $CVR_SORT_ASCEND, $RequestCursor)

            $col = Get-ColumnIndex -View $caView -Names @('Request.Disposition', 'Disposition')
            if ($Filter.IncludeRevoked) {
                $caView.SetRestriction($col, $CVR_SEEK_GE, $CVR_SORT_NONE, $DB_DISP_ISSUED)
                $caView.SetRestriction($col, $CVR_SEEK_LE, $CVR_SORT_NONE, $DB_DISP_REVOKED)
            }
            else {
                $caView.SetRestriction($col, $CVR_SEEK_EQ, $CVR_SORT_NONE, $DB_DISP_ISSUED)
            }

            $col = Get-ColumnIndex -View $caView -Names @('NotAfter')
            if ($null -ne $Filter.NotAfterMin) { $caView.SetRestriction($col, $CVR_SEEK_GE, $CVR_SORT_NONE, $Filter.NotAfterMin) }
            if ($null -ne $Filter.NotAfterMax) { $caView.SetRestriction($col, $CVR_SEEK_LE, $CVR_SORT_NONE, $Filter.NotAfterMax) }

            if ($null -ne $Filter.NotBeforeMin) {
                $col = Get-ColumnIndex -View $caView -Names @('NotBefore')
                $caView.SetRestriction($col, $CVR_SEEK_GE, $CVR_SORT_NONE, $Filter.NotBeforeMin)
            }

            if ($TemplateKey) {
                $col = Get-ColumnIndex -View $caView -Names @('CertificateTemplate')
                $caView.SetRestriction($col, $CVR_SEEK_EQ, $CVR_SORT_NONE, $TemplateKey)
            }

            $caView.SetResultColumnCount($ResultColumns.Count)
            foreach ($rc in $ResultColumns) {
                $caView.SetResultColumn((Get-ColumnIndex -View $caView -Names $rc.Names))
            }

            $row = $caView.OpenView()
            try {
                while ($rows.Count -lt $PageSize -and $row.Next() -ne -1) {
                    $values = @{}
                    $column = $row.EnumCertViewColumn()
                    try {
                        foreach ($rc in $ResultColumns) {
                            $null = $column.Next()
                            try   { $values[$rc.Key] = $column.GetValue($CV_OUT_BASE64) }
                            catch { $values[$rc.Key] = $null }
                        }
                    }
                    finally {
                        Remove-ComObject -Object $column
                    }

                    $requestId = [int]$values['RequestID']
                    if ($requestId -gt $lastRequestId) { $lastRequestId = $requestId }
                    $rows.Add($values)
                }
            }
            finally {
                Remove-ComObject -Object $row
            }
        }
        finally {
            Remove-ComObject -Object $caView
        }

        [PSCustomObject]@{
            Rows          = $rows
            LastRequestId = $lastRequestId
        }
    }

    function Test-WildcardMatch {
        # True when no patterns are given, or the value matches any of them.
        param([string]$Value, [string[]]$Patterns)
        if ($null -eq $Patterns -or $Patterns.Count -eq 0) { return $true }
        foreach ($pattern in $Patterns) {
            if ($Value -like $pattern) { return $true }
        }
        return $false
    }

    function ConvertTo-IssuedCertificate {
        param([hashtable]$Values, [string]$ConfigString, $Directory, [datetime]$Now)

        $parts    = $ConfigString.Split('\')
        $template = Resolve-TemplateDisplay -Stored ([string]$Values['Template']) -Directory $Directory

        $notAfter = $Values['NotAfter']
        $daysLeft = $null
        if ($notAfter -is [datetime]) { $daysLeft = [int][math]::Floor(($notAfter - $Now).TotalDays) }

        $disposition = $Values['Disposition']
        $status = if ($null -ne $disposition -and [int]$disposition -eq $DB_DISP_REVOKED) { 'Revoked' }
                  elseif ($notAfter -is [datetime] -and $notAfter -lt $Now) { 'Expired' }
                  else { 'Valid' }

        $reason = $null
        if ($status -eq 'Revoked' -and $null -ne $Values['RevokedReason']) {
            $code = [int]$Values['RevokedReason']
            $reason = if ($RevocationReasons.ContainsKey($code)) { $RevocationReasons[$code] } else { "Reason $code" }
        }

        $thumbprint = $null
        if ($Values['Hash']) { $thumbprint = ([string]$Values['Hash'] -replace '\s', '').ToUpperInvariant() }

        $result = [ordered]@{
            PSTypeName             = $OutputTypeName
            CertificationAuthority = if ($parts.Count -gt 1) { $parts[1] } else { $ConfigString }
            ComputerName           = $parts[0]
            ConfigString           = $ConfigString
            RequestID              = [int]$Values['RequestID']
            SerialNumber           = if ($Values['SerialNumber']) { ([string]$Values['SerialNumber']).ToUpperInvariant() } else { $null }
            Thumbprint             = $thumbprint
            CommonName             = [string]$Values['CommonName']
            RequesterName          = [string]$Values['RequesterName']
            TemplateName           = $template.Name
            TemplateDisplayName    = $template.DisplayName
            TemplateOID            = $template.OID
            NotBefore              = $Values['NotBefore']
            NotAfter               = $notAfter
            DaysLeft               = $daysLeft
            Status                 = $status
            RevokedWhen            = if ($status -eq 'Revoked') { $Values['RevokedWhen'] } else { $null }
            RevocationReason       = $reason
            PublicKeyLength        = if ($null -ne $Values['PublicKeyLength']) { [int]$Values['PublicKeyLength'] } else { $null }
        }

        if ($IncludeCertificate) {
            $cert = $null
            $dnsNames = $null
            $signature = $null
            if ($Values['RawCertificate']) {
                try {
                    $bytes = [Convert]::FromBase64String(([string]$Values['RawCertificate'] -replace '-----[^-]+-----', '' -replace '\s', ''))
                    $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$bytes)
                    $signature = $cert.SignatureAlgorithm.FriendlyName
                    $san = $cert.Extensions | Where-Object -FilterScript { $_.Oid.Value -eq '2.5.29.17' } | Select-Object -First 1
                    if ($null -ne $san) {
                        # Format(false) gives "DNS Name=a, DNS Name=b" on English Windows. Only DNS entries are kept.
                        $dnsNames = @(([string]$san.Format($false)) -split ',\s*' |
                            Where-Object -FilterScript { $_ -match '^\s*DNS[^=:]*[=:]\s*(.+)$' } |
                            ForEach-Object -Process { $Matches[1].Trim() })
                    }
                }
                catch {
                    Write-Warning -Message ("Could not read the certificate for request {0} on {1}: {2}" -f $result.RequestID, $ConfigString, $_.Exception.Message)
                }
            }
            $result['DnsNames']           = $dnsNames
            $result['SignatureAlgorithm'] = $signature
            $result['Certificate']        = $cert
        }

        return [PSCustomObject]$result
    }

    #endregion

    # Short default table in the console. Every property is still there for Select-Object and Format-List *.
    Update-TypeData -TypeName $OutputTypeName -DefaultDisplayPropertySet CommonName, TemplateDisplayName, NotAfter, DaysLeft, Status, CertificationAuthority -Force

    $now = [datetime]::Now
    $filter = @{
        IncludeRevoked = [bool]$IncludeRevoked
        NotAfterMin    = if ($IncludeExpired) { $null } else { $now }
        NotAfterMax    = if ($PSBoundParameters.ContainsKey('ExpiresWithinDays')) { $now.AddDays($ExpiresWithinDays) } else { $null }
        NotBeforeMin   = if ($PSBoundParameters.ContainsKey('IssuedAfter')) { $IssuedAfter } else { $null }
    }

    # The CA view object comes from certadm.dll, which is only on CA servers and machines with the RSAT
    # Certification Authority Tools. Without it the error is a bare "class not registered", so check up front.
    try {
        $probe = New-Object -ComObject CertificateAuthority.View
        Remove-ComObject -Object $probe
    }
    catch {
        throw ("The CertificateAuthority.View COM class is not available on this computer, so the CA database can't be read. Run the script on a CA, or install the Certification Authority Tools from RSAT (on a server: Install-WindowsFeature RSAT-ADCS-Mgmt, on Windows 10 or 11: Add-WindowsCapability -Online -Name Rsat.CertificateServices.Tools~~~~0.0.1.0). {0}" -f $_.Exception.Message)
    }

    # Template names are only needed from AD when there is something to resolve, but display names are always
    # shown, so the directory is read once up front.
    Write-Verbose -Message 'Loading certificate template names from Active Directory...'
    $templateDirectory = Get-TemplateDirectory

    $failedCAs   = [System.Collections.Generic.List[string]]::new()
    # RequestIDs already returned per CA, so a certificate that matches two template keys is only returned once
    $seenByCA    = @{}
    $resultCount = 0
}

process {
    if ($script:Cancelled) { return }

    # A Get-CATemplateDetails row names the CA by name and computer, not by config string
    $caValues = @($CAConfig)
    if ($PipelineCAName -and $PipelineComputerName -and -not $PSBoundParameters.ContainsKey('CAConfig')) {
        $caValues = @("$PipelineComputerName\$PipelineCAName")
    }

    # Work out the template keys to seek. An empty key means no template filter.
    $templateKeys = [System.Collections.Generic.List[string]]::new()
    $wantNoTemplate = $false
    $templateValues = @($Template | Where-Object -FilterScript { $_ })
    if ($templateValues.Count -eq 0 -and $PipelineTemplateOID) { $templateValues = @($PipelineTemplateOID) }
    foreach ($value in $templateValues) {
        if ($value -eq $NoTemplateKey) { $wantNoTemplate = $true; continue }
        if ($value -eq $DeletedLabel -and $PipelineTemplateOID) { $value = $PipelineTemplateOID }
        $oid = if ($PipelineTemplateOID -and $templateValues.Count -eq 1) { $PipelineTemplateOID } else { $null }
        foreach ($key in (Resolve-TemplateFilter -Value $value -Oid $oid -Directory $templateDirectory)) {
            if (-not $templateKeys.Contains($key)) { $templateKeys.Add($key) }
        }
    }
    $seekKeys = if ($templateValues.Count -eq 0) { @('') }
                elseif ($wantNoTemplate) { @('') }   # empty template values can't be sought, so read all and match below
                else { $templateKeys.ToArray() }
    $allowedTemplates = $null
    if ($wantNoTemplate) {
        $allowedTemplates = [System.Collections.Generic.HashSet[string]]::new([string[]]$templateKeys, [System.StringComparer]::OrdinalIgnoreCase)
    }

    $configStrings = [System.Collections.Generic.List[string]]::new()
    foreach ($value in $caValues) {
        try {
            foreach ($cs in (Resolve-CAConfigString -Value $value)) {
                if (-not $configStrings.Contains($cs)) { $configStrings.Add($cs) }
            }
        }
        catch {
            Write-Warning -Message ("Skipping CA {0}: {1}" -f $value, $_.Exception.Message)
            if (-not $failedCAs.Contains($value)) { $failedCAs.Add($value) }
        }
    }

    foreach ($configString in $configStrings) {
        if (-not $seenByCA.ContainsKey($configString)) {
            $seenByCA[$configString] = [System.Collections.Generic.HashSet[int]]::new()
        }
        $seen = $seenByCA[$configString]

        try {
            foreach ($key in $seekKeys) {
                $cursor = 0
                $read   = 0
                do {
                    $label = if ($key) { "template $key" } else { 'all templates' }
                    Write-Progress -Id 1 -Activity "Querying $configString ($label)" -Status "$read rows read"
                    Write-Verbose -Message ("{0}: reading {1} after RequestID {2}" -f $configString, $label, $cursor)

                    $page = Invoke-CertificatePage -ConfigString $configString -RequestCursor $cursor -TemplateKey $key -Filter $filter
                    $read += $page.Rows.Count

                    foreach ($values in $page.Rows) {
                        $requestId = [int]$values['RequestID']
                        if (-not $seen.Add($requestId)) { continue }
                        if ($null -ne $allowedTemplates) {
                            $stored = [string]$values['Template']
                            if (-not ([string]::IsNullOrEmpty($stored) -or $allowedTemplates.Contains($stored))) { continue }
                        }
                        if (-not (Test-WildcardMatch -Value ([string]$values['RequesterName']) -Patterns $Requester)) { continue }
                        if (-not (Test-WildcardMatch -Value ([string]$values['CommonName']) -Patterns $CommonName)) { continue }

                        $resultCount++
                        ConvertTo-IssuedCertificate -Values $values -ConfigString $configString -Directory $templateDirectory -Now $now
                    }

                    # Stop if the view didn't move forward, so a bad page can't loop forever
                    if ($page.Rows.Count -gt 0 -and $page.LastRequestId -le $cursor) { break }
                    $cursor = $page.LastRequestId
                } while ($page.Rows.Count -eq $PageSize)
                Write-Verbose -Message ("{0}: {1} rows read for {2}" -f $configString, $read, $label)
            }
        }
        catch {
            Write-Warning -Message ("Skipping CA {0}: {1}" -f $configString, $_.Exception.Message)
            if (-not $failedCAs.Contains($configString)) { $failedCAs.Add($configString) }
        }
    }
}

end {
    if ($script:Cancelled) { return }
    Write-Progress -Id 1 -Activity 'Querying CAs' -Completed

    if ($failedCAs.Count -gt 0) {
        Write-Warning -Message ("{0} CA(s) could not be queried: {1}" -f $failedCAs.Count, ($failedCAs -join ', '))
    }
    if ($resultCount -eq 0) {
        Write-Warning -Message 'No matching certificates were found.'
    }
}
