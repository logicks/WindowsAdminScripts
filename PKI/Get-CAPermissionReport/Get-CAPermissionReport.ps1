# This file is generated from Module/ServerGuard/Public/PKI/Get-CAPermissionReport.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
    Reports who can manage an ADCS CA, approve certificate requests or edit certificate templates.

.DESCRIPTION
    Reads the permissions that control an Active Directory Certificate Services (ADCS) PKI and
    returns one object per principal and right. It covers three kinds of object:

        CertificationAuthority
            The CA's own security settings: Manage CA, Issue and Manage Certificates, and the
            Auditor and Operator entries if any are set. Members of the local Administrators
            group on the CA host are listed too, because a local administrator can take full
            control of the CA. The note on Issue and Manage Certificates rows says when
            certificate manager restrictions are turned on.

        CertificateTemplate
            Every certificate template in Active Directory. Lists the owner and anyone who can
            take full control, change permissions, take ownership, write properties or delete
            the template. PublishedOn lists the CAs that issue from the template.

        PKIObject
            The containers and objects under CN=Public Key Services that control the PKI as a
            whole: Public Key Services itself, Certificate Templates, Enrollment Services and
            each CA's enrollment service object, Certification Authorities, AIA, CDP, KRA,
            NTAuthCertificates and the OID container. Someone who can write to these can, for
            example, publish templates on a CA or add a CA to the NTAuth store.

    Read rights are left out. Add -IncludeEnroll to also list Read and Enroll on the CA and
    Enroll and AutoEnroll on templates.

    Each row has a PrincipalCategory of Privileged, BroadGroup or Other. Privileged covers
    SYSTEM, Administrators, Domain Admins, Enterprise Admins, Schema Admins, domain controllers
    and Cert Publishers. BroadGroup covers Everyone, Authenticated Users, Users, Domain Users,
    Domain Computers, guests and anonymous logons. A row is marked Risky when a broad group holds
    a right other than Read, Enroll or AutoEnroll. Rows in the Other category are the ones to
    review, because they are rights that someone granted on purpose.

    The script only reads. It changes nothing on the CA or in Active Directory.

    Output properties:
        ObjectType, ObjectName, CertificationAuthority, ComputerName, DistinguishedName,
        Principal, PrincipalSid, PrincipalCategory, AccessType, Right, AppliesTo, IsInherited,
        Risky, PublishedOn, Note

    Right is one of:
        CA:           ManageCA, ManageCertificates, Auditor, Operator, LocalAdministrator,
                      Read and Enroll (with -IncludeEnroll)
        AD objects:   Owner, FullControl, WriteDacl, WriteOwner, WriteProperty, Delete,
                      CreateChild, DeleteChild, and with -IncludeEnroll Enroll, AutoEnroll
                      and AllExtendedRights
    AppliesTo names the attribute or object class for WriteProperty, CreateChild and
    DeleteChild, or "All" when the right covers all of them.

.PARAMETER CAConfig
    Which CA or CAs to report on. Accepts CA config strings in the form host\CA name, CA host
    names, or one of these words:

        Default     - The default CA for this machine (the default)
        Local       - The CA on this machine, even if its service is stopped
        LocalActive - The CA on this machine, only if its service is running
        All         - Every enterprise CA registered in Active Directory

    Strings can also come from the pipeline.

.PARAMETER ComputerName
    The CA host or hosts to report on. Every CA registered on the host is included unless
    -CAName names one. Binds from the pipeline by property name, so the output of
    Get-CATemplateDetails.ps1 can be piped in.

.PARAMETER CAName
    The name of the CA on -ComputerName. Also binds from a CertificationAuthority property on
    pipeline input.

.PARAMETER Target
    Which kinds of object to report on: CA, Template and PKIObject. All three by default.

.PARAMETER TemplateName
    Only report on templates whose name or display name matches one of these wildcard patterns.

.PARAMETER IncludeEnroll
    Also lists Read and Enroll on the CA, and Enroll, AutoEnroll and AllExtendedRights on AD
    objects.

.PARAMETER ExcludePrivileged
    Leaves out rows for privileged built-in principals, so the report shows only rights that
    were delegated to other accounts and groups.

.PARAMETER Server
    The domain controller to read Active Directory from. By default the script uses any domain
    controller in the current domain.

.PARAMETER AcceptDisclaimer
    Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
    .\Get-CAPermissionReport.ps1
    Reports on the default CA, every template and the PKI containers.

.EXAMPLE
    .\Get-CAPermissionReport.ps1 -CAConfig All -ExcludePrivileged
    Shows every right that was delegated beyond the built-in admin groups, across all CAs.

.EXAMPLE
    .\Get-CAPermissionReport.ps1 -CAConfig All | Where-Object { $_.Risky }
    Shows broad groups such as Authenticated Users that hold a management right.

.EXAMPLE
    .\Get-CAPermissionReport.ps1 -ComputerName CA01 -Target CA
    Shows who can manage CA01 and who can approve its requests.

.EXAMPLE
    .\Get-CATemplateDetails.ps1 -CAConfig All | .\Get-CAPermissionReport.ps1 -Target CA
    Reports on every CA that Get-CATemplateDetails returned.

.EXAMPLE
    .\Get-CAPermissionReport.ps1 -Target Template -TemplateName WebServer*, *VPN* -IncludeEnroll
    Shows who can edit or enroll in the matching templates.

.EXAMPLE
    .\Get-CAPermissionReport.ps1 -CAConfig All | Export-Csv -Path C:\Reports\ca-permissions.csv -NoTypeInformation
    Saves the full report to a CSV file.

.NOTES
    Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it
    at your own risk and test it thoroughly in a non-production environment first.

    Members of the local Administrators group are listed as they appear in the group. Nested
    groups are not expanded.

    CA permission bits
        https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-csra/509360cf-9797-491e-9dd1-795f63cb1538

    ICertAdmin2.GetConfigEntry
        https://learn.microsoft.com/en-us/windows/win32/api/certadm/nf-certadm-icertadmin2-getconfigentry

    Security descriptor and ACE layout
        https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/7d4dac05-9cef-4563-a058-f108abecce1d
#>
#Requires -Version 5.1

[CmdletBinding(DefaultParameterSetName = 'Config')]
param(
    [Parameter(ParameterSetName = 'Config', Position = 0, ValueFromPipeline = $true)]
    [string[]]$CAConfig = 'Default',

    [Parameter(ParameterSetName = 'Computer', Mandatory = $true, ValueFromPipelineByPropertyName = $true)]
    [string[]]$ComputerName,

    [Parameter(ParameterSetName = 'Computer', ValueFromPipelineByPropertyName = $true)]
    [Alias('CertificationAuthority')]
    [string]$CAName,

    [ValidateSet('CA', 'Template', 'PKIObject')]
    [string[]]$Target = @('CA', 'Template', 'PKIObject'),

    [string[]]$TemplateName = '*',

    [switch]$IncludeEnroll,

    [switch]$ExcludePrivileged,

    [string]$Server,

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

function Get-EnterpriseCAConfigStrings {
    # The config strings ("server\CA name") of every enterprise CA in Active Directory. Empty when there are none.
    $certConfig = New-Object -ComObject CertificateAuthority.Config
    $configs = New-Object -TypeName 'System.Collections.Generic.List[string]'
    try {
        $null = $certConfig.Reset(0)
        while ($certConfig.Next() -ne -1) { $configs.Add([string]$certConfig.GetField('Config')) }
    }
    finally { $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($certConfig) }
    return , $configs.ToArray()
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

function Resolve-SidName {
    # The account name for a SID. A well-known name, or the SID itself, when it can't be translated. Names are
    # cached in $script:SidNameCache, which a command can reset at the start of a run.
    param([string]$Sid)
    # GetValue returns $null for a missing variable, also under Set-StrictMode.
    $cache = $ExecutionContext.SessionState.PSVariable.GetValue('SidNameCache')
    if ($null -eq $cache) { $cache = @{}; $script:SidNameCache = $cache }
    if (-not $cache.ContainsKey($Sid)) {
        try { $name = ([System.Security.Principal.SecurityIdentifier]$Sid).Translate([System.Security.Principal.NTAccount]).Value }
        catch {
            $wellKnown = @{
                'S-1-1-0'      = 'Everyone'
                'S-1-3-0'      = 'CREATOR OWNER'
                'S-1-5-7'      = 'NT AUTHORITY\ANONYMOUS LOGON'
                'S-1-5-9'      = 'NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS'
                'S-1-5-10'     = 'NT AUTHORITY\SELF'
                'S-1-5-11'     = 'NT AUTHORITY\Authenticated Users'
                'S-1-5-18'     = 'NT AUTHORITY\SYSTEM'
                'S-1-5-32-544' = 'BUILTIN\Administrators'
                'S-1-5-32-545' = 'BUILTIN\Users'
            }
            $name = if ($wellKnown.ContainsKey($Sid)) { $wellKnown[$Sid] } else { $Sid }
        }
        $cache[$Sid] = $name
    }
    return $cache[$Sid]
}

$OutputFormats = @{
    'ServerGuard.CAPermission' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.CAPermission</Name>
            <ViewSelectedBy><TypeName>ServerGuard.CAPermission</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ObjectName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Principal</Label></TableColumnHeader>
                    <TableColumnHeader><Label>AccessType</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Right</Label></TableColumnHeader>
                    <TableColumnHeader><Label>AppliesTo</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ObjectName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Principal</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>AccessType</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Right</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>AppliesTo</PropertyName></TableColumnItem>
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
    Register-OutputFormat -TypeName 'ServerGuard.CAPermission'

    #region --- Constants ---

    $script:CAConfigMap = @{
        Default     = 0   # CC_DEFAULTCONFIG
        Local       = 3   # CC_LOCALCONFIG
        LocalActive = 4   # CC_LOCALACTIVECONFIG
    }

    $script:OutputTypeName = 'ServerGuard.CAPermission'

    # CA access mask bits (MS-CSRA 3.1.1.7)
    $script:CARights = [ordered]@{
        ManageCA           = [uint32]0x1
        ManageCertificates = [uint32]0x2
        Auditor            = [uint32]0x4
        Operator           = [uint32]0x8
        Read               = [uint32]0x100
        Enroll             = [uint32]0x200
    }

    # Active Directory access mask bits
    $script:AD_CREATE_CHILD   = [uint32]0x1
    $script:AD_DELETE_CHILD   = [uint32]0x2
    $script:AD_WRITE_PROP     = [uint32]0x20
    $script:AD_DELETE_TREE    = [uint32]0x40
    $script:AD_EXTENDED_RIGHT = [uint32]0x100
    $script:AD_DELETE         = [uint32]0x10000
    $script:AD_WRITE_DAC      = [uint32]0x40000
    $script:AD_WRITE_OWNER    = [uint32]0x80000
    $script:AD_GENERIC_ALL    = [uint32]0xF01FF
    # Unmapped generic bits, as stored when a DACL is written with GA or GW.
    # Decimal, because PowerShell reads 0x80000000 and up as a negative Int32.
    $script:GENERIC_ALL_BIT   = [uint32]268435456    # 0x10000000
    $script:GENERIC_WRITE_BIT = [uint32]1073741824   # 0x40000000

    # Extended rights that matter on templates
    $script:EnrollGuid     = [guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
    $script:AutoEnrollGuid = [guid]'a05b8cc2-17bc-4802-a710-e7c15ab866a2'

    # Principal categories, matched against the SID
    $script:PrivilegedSidPatterns = @(
        '^S-1-5-18$'                            # SYSTEM
        '^S-1-5-9$'                             # Enterprise Domain Controllers
        '^S-1-5-32-544$'                        # BUILTIN\Administrators
        '^S-1-5-21-\d+-\d+-\d+-(512|516|517|518|519)$'  # Domain Admins, Domain Controllers, Cert Publishers, Schema Admins, Enterprise Admins
    )
    $script:BroadSidPatterns = @(
        '^S-1-1-0$'                             # Everyone
        '^S-1-5-7$'                             # Anonymous Logon
        '^S-1-5-11$'                            # Authenticated Users
        '^S-1-5-4$'                             # Interactive
        '^S-1-5-32-545$'                        # BUILTIN\Users
        '^S-1-5-32-546$'                        # BUILTIN\Guests
        '^S-1-5-21-\d+-\d+-\d+-(513|514|515)$'  # Domain Users, Domain Guests, Domain Computers
    )


    $script:SidNameCache  = @{}
    $script:GuidNameCache = @{}

    # Containers under CN=Public Key Services that control the PKI as a whole
    $script:PkiContainers = @(
        ''
        'CN=Certificate Templates,'
        'CN=Enrollment Services,'
        'CN=Certification Authorities,'
        'CN=AIA,'
        'CN=CDP,'
        'CN=KRA,'
        'CN=NTAuthCertificates,'
        'CN=OID,'
    )

    #endregion

    #region --- Security descriptor parsing ---

    function ConvertFrom-SidBytes {
        # Converts a binary SID at Offset to its S-1-... string form.
        param([byte[]]$Bytes, [int]$Offset)
        $subCount = $Bytes[$Offset + 1]
        [uint64]$authority = 0
        for ($i = 2; $i -le 7; $i++) { $authority = ($authority -shl 8) + $Bytes[$Offset + $i] }
        $parts = [System.Collections.Generic.List[string]]::new()
        $parts.Add("S-$($Bytes[$Offset])-$authority")
        for ($i = 0; $i -lt $subCount; $i++) {
            $parts.Add([string][System.BitConverter]::ToUInt32($Bytes, $Offset + 8 + 4 * $i))
        }
        return $parts -join '-'
    }

    function ConvertFrom-SecurityDescriptorBytes {
        <#
        .SYNOPSIS
            Parses a self-relative security descriptor into its owner and DACL entries.
            Parsed by hand so it works the same in every PowerShell version.
        #>
        param([byte[]]$Bytes)

        if ($null -eq $Bytes -or $Bytes.Length -lt 20) { throw 'The security descriptor is empty or too short.' }
        $control     = [System.BitConverter]::ToUInt16($Bytes, 2)
        $ownerOffset = [System.BitConverter]::ToUInt32($Bytes, 4)
        $daclOffset  = [System.BitConverter]::ToUInt32($Bytes, 16)
        if (-not ($control -band 0x8000)) { throw 'The security descriptor is not in self-relative form.' }

        $owner = $null
        if ($ownerOffset -gt 0) { $owner = ConvertFrom-SidBytes -Bytes $Bytes -Offset $ownerOffset }

        $aces = [System.Collections.Generic.List[object]]::new()
        $daclPresent = [bool]($control -band 0x4)
        if ($daclPresent -and $daclOffset -eq 0) {
            # A NULL DACL grants everyone full access
            $aces.Add([PSCustomObject]@{
                AccessType = 'Allow'; Mask = [uint32]::MaxValue; ObjectType = $null
                IsInherited = $false; InheritOnly = $false; Sid = 'S-1-1-0'; IsNullDacl = $true
            })
        }
        elseif ($daclPresent) {
            $aceCount = [System.BitConverter]::ToUInt16($Bytes, $daclOffset + 4)
            $pos = $daclOffset + 8
            for ($n = 0; $n -lt $aceCount; $n++) {
                $aceType  = $Bytes[$pos]
                $aceFlags = $Bytes[$pos + 1]
                $aceSize  = [System.BitConverter]::ToUInt16($Bytes, $pos + 2)
                if ($aceSize -lt 8) { throw 'The security descriptor has a malformed ACE.' }

                # 0 allow, 1 deny, 5 allow object, 6 deny object, 9 and 10 callback, 11 and 12 callback object
                $isObject = $aceType -in 5, 6, 11, 12
                $isAllow  = $aceType -in 0, 5, 9, 11
                if ($aceType -in 0, 1, 5, 6, 9, 10, 11, 12) {
                    $mask = [System.BitConverter]::ToUInt32($Bytes, $pos + 4)
                    $sidPos = $pos + 8
                    $objectType = $null
                    if ($isObject) {
                        $objFlags = [System.BitConverter]::ToUInt32($Bytes, $pos + 8)
                        $sidPos = $pos + 12
                        if ($objFlags -band 1) {
                            $objectType = [guid]::new([byte[]]$Bytes[$sidPos..($sidPos + 15)])
                            $sidPos += 16
                        }
                        if ($objFlags -band 2) { $sidPos += 16 }
                    }
                    $aces.Add([PSCustomObject]@{
                        AccessType  = if ($isAllow) { 'Allow' } else { 'Deny' }
                        Mask        = $mask
                        ObjectType  = $objectType
                        IsInherited = [bool]($aceFlags -band 0x10)
                        InheritOnly = [bool]($aceFlags -band 0x08)
                        Sid         = ConvertFrom-SidBytes -Bytes $Bytes -Offset $sidPos
                        IsNullDacl  = $false
                    })
                }
                $pos += $aceSize
            }
        }

        [PSCustomObject]@{
            Owner = $owner
            Aces  = $aces.ToArray()
        }
    }

    function Get-PrincipalCategory {
        param([string]$Sid)
        foreach ($p in $script:PrivilegedSidPatterns) { if ($Sid -match $p) { return 'Privileged' } }
        foreach ($p in $script:BroadSidPatterns) { if ($Sid -match $p) { return 'BroadGroup' } }
        return 'Other'
    }

    function ConvertTo-CARightList {
        # Returns the CA role names an ACE grants.
        param([uint32]$Mask, [switch]$IncludeEnroll)
        foreach ($name in $script:CARights.Keys) {
            if ($name -in 'Read', 'Enroll' -and -not $IncludeEnroll) { continue }
            if ($Mask -band $script:CARights[$name]) { $name }
        }
    }

    function ConvertTo-AdRightList {
        # Returns one entry per management right an AD ACE grants, with what it applies to.
        param([object]$Ace, [switch]$IncludeEnroll)

        $mask = [uint32]$Ace.Mask
        $appliesTo = 'All'
        if ($null -ne $Ace.ObjectType) { $appliesTo = Resolve-AdGuidName -Guid $Ace.ObjectType }

        if (($mask -band $script:GENERIC_ALL_BIT) -or (($mask -band $script:AD_GENERIC_ALL) -eq $script:AD_GENERIC_ALL)) {
            return , @([PSCustomObject]@{ Right = 'FullControl'; AppliesTo = $appliesTo })
        }

        $list = [System.Collections.Generic.List[object]]::new()
        if ($mask -band $script:AD_WRITE_DAC)   { $list.Add([PSCustomObject]@{ Right = 'WriteDacl';  AppliesTo = 'All' }) }
        if ($mask -band $script:AD_WRITE_OWNER) { $list.Add([PSCustomObject]@{ Right = 'WriteOwner'; AppliesTo = 'All' }) }
        if ($mask -band ($script:AD_DELETE -bor $script:AD_DELETE_TREE)) {
            $list.Add([PSCustomObject]@{ Right = 'Delete'; AppliesTo = 'All' })
        }
        if ($mask -band $script:GENERIC_WRITE_BIT) {
            $list.Add([PSCustomObject]@{ Right = 'WriteProperty'; AppliesTo = 'All' })
        }
        elseif ($mask -band $script:AD_WRITE_PROP) {
            $list.Add([PSCustomObject]@{ Right = 'WriteProperty'; AppliesTo = $appliesTo })
        }
        if ($mask -band $script:AD_CREATE_CHILD) { $list.Add([PSCustomObject]@{ Right = 'CreateChild'; AppliesTo = $appliesTo }) }
        if ($mask -band $script:AD_DELETE_CHILD) { $list.Add([PSCustomObject]@{ Right = 'DeleteChild'; AppliesTo = $appliesTo }) }

        if ($IncludeEnroll -and ($mask -band $script:AD_EXTENDED_RIGHT)) {
            if ($null -eq $Ace.ObjectType) {
                $list.Add([PSCustomObject]@{ Right = 'AllExtendedRights'; AppliesTo = 'All' })
            }
            elseif ($Ace.ObjectType -eq $script:EnrollGuid) {
                $list.Add([PSCustomObject]@{ Right = 'Enroll'; AppliesTo = 'All' })
            }
            elseif ($Ace.ObjectType -eq $script:AutoEnrollGuid) {
                $list.Add([PSCustomObject]@{ Right = 'AutoEnroll'; AppliesTo = 'All' })
            }
        }
        return , $list.ToArray()
    }

    function Test-RiskyRight {
        param([string]$Category, [string]$Right)
        return ($Category -eq 'BroadGroup' -and $Right -notin 'Read', 'Enroll', 'AutoEnroll')
    }

    function New-PermissionRow {
        param(
            [string]$ObjectType, [string]$ObjectName, [string]$CertificationAuthority,
            [string]$ComputerName, [string]$DistinguishedName, [string]$Sid, [string]$PrincipalName,
            [string]$AccessType, [string]$Right, [string]$AppliesTo, [bool]$IsInherited,
            [string]$PublishedOn, [string]$Note
        )
        $category = Get-PrincipalCategory -Sid $Sid
        if (-not $PrincipalName) { $PrincipalName = Resolve-SidName -Sid $Sid }
        [PSCustomObject]@{
            PSTypeName             = $script:OutputTypeName
            ObjectType             = $ObjectType
            ObjectName             = $ObjectName
            CertificationAuthority = $CertificationAuthority
            ComputerName           = $ComputerName
            DistinguishedName      = $DistinguishedName
            Principal              = $PrincipalName
            PrincipalSid           = $Sid
            PrincipalCategory      = $category
            AccessType             = $AccessType
            Right                  = $Right
            AppliesTo              = $AppliesTo
            IsInherited            = $IsInherited
            Risky                  = ($AccessType -eq 'Allow' -and (Test-RiskyRight -Category $category -Right $Right))
            PublishedOn            = $PublishedOn
            Note                   = $Note
        }
    }

    function ConvertTo-AdPermissionRow {
        <#
        .SYNOPSIS
            Turns an AD object's security descriptor into output rows: the owner, then one row
            per principal, access type and right. A right granted by several ACEs is reported
            once, and counts as inherited only if every ACE that grants it is inherited.
        #>
        param(
            [object]$AdObject, [string]$ObjectType, [string]$ObjectName,
            [string]$CertificationAuthority, [string]$ComputerName, [string]$PublishedOn
        )

        $sd = ConvertFrom-SecurityDescriptorBytes -Bytes $AdObject.SecurityDescriptor
        $common = @{
            ObjectType = $ObjectType; ObjectName = $ObjectName; CertificationAuthority = $CertificationAuthority
            ComputerName = $ComputerName; DistinguishedName = $AdObject.DistinguishedName; PublishedOn = $PublishedOn
        }

        if ($sd.Owner) {
            New-PermissionRow @common -Sid $sd.Owner -AccessType 'Allow' -Right 'Owner' -AppliesTo 'All' -IsInherited $false
        }

        $rows = [ordered]@{}
        foreach ($ace in $sd.Aces) {
            # Inherit-only entries apply to child objects, not this one
            if ($ace.InheritOnly) { continue }
            foreach ($r in (ConvertTo-AdRightList -Ace $ace -IncludeEnroll:$IncludeEnroll)) {
                $key = '{0}|{1}|{2}|{3}' -f $ace.Sid, $ace.AccessType, $r.Right, $r.AppliesTo
                if ($rows.Contains($key)) {
                    if (-not $ace.IsInherited) { $rows[$key].IsInherited = $false }
                    continue
                }
                $note = if ($ace.IsNullDacl) { 'The object has no DACL, so everyone has full access.' } else { $null }
                $rows[$key] = @{ Sid = $ace.Sid; AccessType = $ace.AccessType; Right = $r.Right; AppliesTo = $r.AppliesTo; IsInherited = $ace.IsInherited; Note = $note }
            }
        }
        foreach ($r in $rows.Values) {
            New-PermissionRow @common -Sid $r.Sid -AccessType $r.AccessType -Right $r.Right -AppliesTo $r.AppliesTo -IsInherited $r.IsInherited -Note $r.Note
        }
    }

    function ConvertTo-CAPermissionRow {
        # Turns the CA's own security descriptor into one row per principal, access type and role.
        param([byte[]]$SecurityDescriptor, [string]$CAName, [string]$ComputerName, [string]$Config, [bool]$OfficerRestricted)

        $sd = ConvertFrom-SecurityDescriptorBytes -Bytes $SecurityDescriptor
        $seen = @{}
        foreach ($ace in $sd.Aces) {
            if ($ace.InheritOnly) { continue }
            foreach ($right in (ConvertTo-CARightList -Mask $ace.Mask -IncludeEnroll:$IncludeEnroll)) {
                $key = '{0}|{1}|{2}' -f $ace.Sid, $ace.AccessType, $right
                if ($seen.ContainsKey($key)) { continue }
                $seen[$key] = $true
                $note = $null
                if ($right -eq 'ManageCertificates' -and $ace.AccessType -eq 'Allow') {
                    $note = if ($OfficerRestricted) { 'Certificate manager restrictions are on.' } else { 'Can approve, deny and revoke for every template.' }
                }
                if ($ace.IsNullDacl) { $note = 'The CA has no DACL, so everyone has full access.' }
                New-PermissionRow -ObjectType 'CertificationAuthority' -ObjectName $CAName -CertificationAuthority $CAName `
                    -ComputerName $ComputerName -DistinguishedName $Config -Sid $ace.Sid -AccessType $ace.AccessType `
                    -Right $right -AppliesTo 'All' -IsInherited $ace.IsInherited -Note $note
            }
        }
    }

    #endregion

    #region --- Lookups and data access ---

    function Get-LdapPath {
        param([string]$DistinguishedName)
        if ($Server) { return "LDAP://$Server/$DistinguishedName" }
        return "LDAP://$DistinguishedName"
    }

    function Get-ConfigurationNamingContext {
        $root = [adsi](Get-LdapPath -DistinguishedName 'RootDSE')
        return [string]$root.Properties['configurationNamingContext'][0]
    }

    function Get-SchemaNamingContext {
        $root = [adsi](Get-LdapPath -DistinguishedName 'RootDSE')
        return [string]$root.Properties['schemaNamingContext'][0]
    }

    function Find-AdObject {
        <#
        .SYNOPSIS
            Searches AD and returns each object's DN, name, owner and DACL, plus any extra
            attributes as a hashtable of string arrays.
        #>
        param(
            [string]$SearchBase,
            [ValidateSet('Base', 'OneLevel')][string]$Scope,
            [string]$Filter = '(objectClass=*)',
            [string[]]$ExtraProperties = @()
        )

        $searcher = [System.DirectoryServices.DirectorySearcher]::new([adsi](Get-LdapPath -DistinguishedName $SearchBase), $Filter)
        $searcher.SearchScope   = [System.DirectoryServices.SearchScope]::$Scope
        $searcher.PageSize      = 1000
        $searcher.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Owner -bor [System.DirectoryServices.SecurityMasks]::Dacl
        $searcher.PropertiesToLoad.AddRange([string[]](@('distinguishedName', 'name', 'nTSecurityDescriptor') + $ExtraProperties))

        $results = $searcher.FindAll()
        try {
            foreach ($result in $results) {
                $p = $result.Properties
                $extra = @{}
                foreach ($name in $ExtraProperties) {
                    $col = $p[$name]
                    $extra[$name] = if ($null -eq $col) { [string[]]@() } else { [string[]]@($col | ForEach-Object { [string]$_ }) }
                }
                $sdCol = $p['nTSecurityDescriptor']
                [PSCustomObject]@{
                    DistinguishedName  = [string]$p['distinguishedName'][0]
                    Name               = [string]$p['name'][0]
                    SecurityDescriptor = if ($sdCol -and $sdCol.Count -gt 0) { [byte[]]$sdCol[0] } else { $null }
                    Properties         = $extra
                }
            }
        }
        finally {
            $results.Dispose()
            $searcher.Dispose()
        }
    }

    function Resolve-AdGuidName {
        # Names an attribute, class, property set or extended right GUID from the schema.
        param([guid]$Guid)
        $key = $Guid.ToString()
        if ($script:GuidNameCache.ContainsKey($key)) { return $script:GuidNameCache[$key] }

        $name = $key
        try {
            $escaped = -join ($Guid.ToByteArray() | ForEach-Object { '\{0:x2}' -f $_ })
            $schema = Find-AdObject -SearchBase (Get-SchemaNamingContext) -Scope OneLevel `
                -Filter "(schemaIDGUID=$escaped)" -ExtraProperties 'lDAPDisplayName'
            $hit = @($schema | Select-Object -First 1)
            if ($hit.Count -gt 0 -and $hit[0].Properties['lDAPDisplayName'].Count -gt 0) {
                $name = $hit[0].Properties['lDAPDisplayName'][0]
            }
            else {
                $rights = Find-AdObject -SearchBase "CN=Extended-Rights,$(Get-ConfigurationNamingContext)" -Scope OneLevel `
                    -Filter "(rightsGuid=$key)" -ExtraProperties 'displayName'
                $hit = @($rights | Select-Object -First 1)
                if ($hit.Count -gt 0 -and $hit[0].Properties['displayName'].Count -gt 0) {
                    $name = $hit[0].Properties['displayName'][0]
                }
            }
        }
        catch {
            Write-Verbose -Message "Could not look up GUID ${key}: $($_.Exception.Message)"
        }
        $script:GuidNameCache[$key] = $name
        return $name
    }

    function Get-CAConfigString {
        param([int]$Constant)
        $certConfig = New-Object -ComObject CertificateAuthority.Config
        try { return [string]$certConfig.GetConfig($Constant) }
        finally { $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($certConfig) }
    }

    function ConvertTo-ByteArray {
        param($Value)
        if ($null -eq $Value) { return $null }
        if ($Value -is [byte[]]) { return , $Value }
        return , [byte[]]@($Value)
    }

    function Get-CASecurityData {
        <#
        .SYNOPSIS
            Reads the CA's Security value and checks whether OfficerRights is set. Uses the CA's
            admin interface first and the remote registry if the CA refuses.
        #>
        param([string]$Config, [string]$ComputerName)

        $security = $null
        $officer  = $false
        $admin = New-Object -ComObject CertificateAuthority.Admin
        try {
            try {
                $security = ConvertTo-ByteArray -Value ($admin.GetConfigEntry($Config, '', 'Security'))
                try {
                    $officer = $null -ne $admin.GetConfigEntry($Config, '', 'OfficerRights')
                }
                catch { $officer = $false }
            }
            catch {
                Write-Verbose -Message "The CA admin interface refused the read on ${Config}: $($_.Exception.Message). Trying the remote registry."
            }
        }
        finally { $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($admin) }

        if ($null -eq $security) {
            $base = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $ComputerName)
            try {
                $cfg = $base.OpenSubKey('SYSTEM\CurrentControlSet\Services\CertSvc\Configuration')
                if ($null -eq $cfg) { throw "No CA configuration found in the registry on $ComputerName." }
                $active = [string]$cfg.GetValue('Active')
                $caKey = $cfg.OpenSubKey($active)
                if ($null -eq $caKey) { throw "The CA configuration key '$active' was not found on $ComputerName." }
                $security = ConvertTo-ByteArray -Value ($caKey.GetValue('Security'))
                $officer  = $null -ne $caKey.GetValue('OfficerRights')
                $caKey.Close()
                $cfg.Close()
            }
            finally { $base.Close() }
        }
        if ($null -eq $security) { throw "The CA on $ComputerName has no Security value." }

        [PSCustomObject]@{ Security = $security; OfficerRestricted = $officer }
    }

    function Get-LocalAdministratorMember {
        # Lists the direct members of the local Administrators group on a computer, with SIDs.
        param([string]$ComputerName)
        # The group name is localized, so look it up from its well-known SID
        $groupName = ([System.Security.Principal.SecurityIdentifier]'S-1-5-32-544').Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
        $group = [adsi]"WinNT://$ComputerName/$groupName,group"
        foreach ($member in @($group.Invoke('Members'))) {
            $entry = [adsi]$member
            $sidBytes = [byte[]]$entry.Properties['objectSid'].Value
            $sid = ConvertFrom-SidBytes -Bytes $sidBytes -Offset 0
            # WinNT://DOMAIN/name or WinNT://DOMAIN/COMPUTER/name
            $path = ([string]$entry.Path) -replace '^WinNT://', ''
            $parts = $path.Split('/')
            $name = if ($parts.Count -ge 2) { "$($parts[-2])\$($parts[-1])" } else { $path }
            [PSCustomObject]@{ Sid = $sid; Name = $name }
        }
    }

    #endregion

    #region --- CA list ---

    $script:CARequests = [System.Collections.Generic.List[object]]::new()

    function Split-CAConfig {
        param([string]$Config)
        $i = $Config.IndexOf('\')
        if ($i -lt 1) { throw "'$Config' is not a CA config string. Use the form host\CA name." }
        [PSCustomObject]@{ Config = $Config; ComputerName = $Config.Substring(0, $i); CAName = $Config.Substring($i + 1) }
    }

    function Resolve-CARequest {
        <#
        .SYNOPSIS
            Turns the CA keywords, config strings and computer names that were passed in into
            a unique list of CAs.
        #>
        param([object[]]$Requests)

        $enterprise = $null
        $out = [ordered]@{}
        foreach ($req in $Requests) {
            $configs = @()
            try {
                if ($req.Kind -eq 'Config') {
                    $value = $req.Value
                    if ($value -eq 'All') {
                        if ($null -eq $enterprise) { $enterprise = Get-EnterpriseCAConfigStrings }
                        $configs = $enterprise
                        if ($configs.Count -eq 0) { Write-Warning -Message 'No enterprise CAs were found in Active Directory.' }
                    }
                    elseif ($script:CAConfigMap.ContainsKey($value)) {
                        $configs = @(Get-CAConfigString -Constant $script:CAConfigMap[$value])
                    }
                    elseif ($value.Contains('\')) {
                        $configs = @($value)
                    }
                    else {
                        # A bare name is taken as the CA host
                        $req = [PSCustomObject]@{ Kind = 'Computer'; ComputerName = $value; CAName = $null; Value = $null }
                    }
                }
                if ($req.Kind -eq 'Computer') {
                    if ($req.CAName) {
                        $configs = @("$($req.ComputerName)\$($req.CAName)")
                    }
                    else {
                        if ($null -eq $enterprise) { $enterprise = Get-EnterpriseCAConfigStrings }
                        $short = $req.ComputerName.Split('.')[0]
                        $configs = @($enterprise | Where-Object {
                            $h = $_.Split('\')[0]
                            $h -eq $req.ComputerName -or $h.Split('.')[0] -eq $short
                        })
                        if ($configs.Count -eq 0) {
                            Write-Warning -Message "No enterprise CA was found on $($req.ComputerName). Add -CAName to name it."
                            $script:Skipped.Add([string]$req.ComputerName)
                        }
                    }
                }
            }
            catch {
                Write-Warning -Message "Could not find the CA for '$($req.Value)$($req.ComputerName)': $($_.Exception.Message)"
                $script:Skipped.Add("$($req.Value)$($req.ComputerName)")
                continue
            }

            foreach ($c in $configs) {
                $ca = Split-CAConfig -Config $c
                $key = $ca.Config.ToLowerInvariant()
                if (-not $out.Contains($key)) { $out[$key] = $ca }
            }
        }
        return , @($out.Values)
    }

    $script:Skipped = [System.Collections.Generic.List[string]]::new()

    #endregion
}

process {
    if ($script:Cancelled) { return }
    if ($PSCmdlet.ParameterSetName -eq 'Computer') {
        foreach ($c in $ComputerName) {
            if ($c) { $script:CARequests.Add([PSCustomObject]@{ Kind = 'Computer'; ComputerName = $c; CAName = $CAName; Value = $null }) }
        }
    }
    else {
        foreach ($c in $CAConfig) {
            if ($c) { $script:CARequests.Add([PSCustomObject]@{ Kind = 'Config'; Value = $c; ComputerName = $null; CAName = $null }) }
        }
    }
}

end {
    if ($script:Cancelled) { return }

    #region --- Main ---

    # Short default table in the console. Every property is still on the objects.
    Update-TypeData -TypeName $script:OutputTypeName -DefaultDisplayPropertySet ObjectName, Principal, AccessType, Right, AppliesTo -Force

    $emit = {
        param($Row)
        if ($ExcludePrivileged -and $Row.PrincipalCategory -eq 'Privileged') { return }
        $Row
    }

    $configContext = $null
    $enrollmentServices = @()
    if ($Target -contains 'Template' -or $Target -contains 'PKIObject') {
        try {
            $configContext = Get-ConfigurationNamingContext
            $pkiBase = "CN=Public Key Services,CN=Services,$configContext"
            $enrollmentServices = @(Find-AdObject -SearchBase "CN=Enrollment Services,$pkiBase" -Scope OneLevel `
                -Filter '(objectClass=pKIEnrollmentService)' -ExtraProperties 'displayName', 'dNSHostName', 'certificateTemplates')
        }
        catch {
            Write-Warning -Message "Could not read Active Directory, so templates and PKI objects are left out: $($_.Exception.Message)"
            $script:Skipped.Add('Active Directory')
            $configContext = $null
        }
    }

    # Step 1: the CA's own permissions and local administrators
    if ($Target -contains 'CA') {
        $cas = Resolve-CARequest -Requests $script:CARequests.ToArray()
        foreach ($ca in $cas) {
            Write-Verbose -Message "Reading permissions on $($ca.Config)..."
            try {
                $data = Get-CASecurityData -Config $ca.Config -ComputerName $ca.ComputerName
                foreach ($row in (ConvertTo-CAPermissionRow -SecurityDescriptor $data.Security -CAName $ca.CAName `
                            -ComputerName $ca.ComputerName -Config $ca.Config -OfficerRestricted $data.OfficerRestricted)) {
                    & $emit $row
                }
            }
            catch {
                Write-Warning -Message "Could not read the permissions on $($ca.Config): $($_.Exception.Message)"
                $script:Skipped.Add($ca.Config)
                continue
            }

            try {
                foreach ($m in @(Get-LocalAdministratorMember -ComputerName $ca.ComputerName)) {
                    $row = New-PermissionRow -ObjectType 'CertificationAuthority' -ObjectName $ca.CAName `
                        -CertificationAuthority $ca.CAName -ComputerName $ca.ComputerName -DistinguishedName $ca.Config `
                        -Sid $m.Sid -PrincipalName $m.Name -AccessType 'Allow' -Right 'LocalAdministrator' -AppliesTo 'All' `
                        -IsInherited $false -Note 'Local administrators on the CA host can take full control of the CA.'
                    & $emit $row
                }
            }
            catch {
                Write-Warning -Message "Could not list the local Administrators group on $($ca.ComputerName): $($_.Exception.Message)"
            }
        }
    }

    if ($null -ne $configContext) {
        $pkiBase = "CN=Public Key Services,CN=Services,$configContext"

        # Step 2: containers and objects that control the PKI as a whole
        if ($Target -contains 'PKIObject') {
            foreach ($prefix in $script:PkiContainers) {
                $dn = "$prefix$pkiBase"
                try {
                    $obj = @(Find-AdObject -SearchBase $dn -Scope Base)
                }
                catch {
                    Write-Verbose -Message "Skipping ${dn}: $($_.Exception.Message)"
                    continue
                }
                foreach ($o in $obj) {
                    foreach ($row in (ConvertTo-AdPermissionRow -AdObject $o -ObjectType 'PKIObject' -ObjectName $o.Name)) { & $emit $row }
                }
            }
            foreach ($svc in $enrollmentServices) {
                $caName = if ($svc.Properties['displayName'].Count -gt 0) { $svc.Properties['displayName'][0] } else { $svc.Name }
                $host_ = if ($svc.Properties['dNSHostName'].Count -gt 0) { $svc.Properties['dNSHostName'][0] } else { $null }
                foreach ($row in (ConvertTo-AdPermissionRow -AdObject $svc -ObjectType 'PKIObject' -ObjectName $svc.Name `
                            -CertificationAuthority $caName -ComputerName $host_)) { & $emit $row }
            }
        }

        # Step 3: certificate templates
        if ($Target -contains 'Template') {
            $publishedOn = @{}
            foreach ($svc in $enrollmentServices) {
                $caName = if ($svc.Properties['displayName'].Count -gt 0) { $svc.Properties['displayName'][0] } else { $svc.Name }
                foreach ($t in $svc.Properties['certificateTemplates']) {
                    if (-not $publishedOn.ContainsKey($t)) { $publishedOn[$t] = [System.Collections.Generic.List[string]]::new() }
                    $publishedOn[$t].Add($caName)
                }
            }

            $templates = @(Find-AdObject -SearchBase "CN=Certificate Templates,$pkiBase" -Scope OneLevel `
                -Filter '(objectClass=pKICertificateTemplate)' -ExtraProperties 'displayName')
            foreach ($t in ($templates | Sort-Object -Property Name)) {
                $display = if ($t.Properties['displayName'].Count -gt 0) { $t.Properties['displayName'][0] } else { $t.Name }
                $match = $false
                foreach ($pattern in $TemplateName) {
                    if ($t.Name -like $pattern -or $display -like $pattern) { $match = $true; break }
                }
                if (-not $match) { continue }
                if ($null -eq $t.SecurityDescriptor) {
                    Write-Warning -Message "Could not read the permissions on template $($t.Name)."
                    continue
                }
                $pub = if ($publishedOn.ContainsKey($t.Name)) { $publishedOn[$t.Name] -join ', ' } else { '' }
                foreach ($row in (ConvertTo-AdPermissionRow -AdObject $t -ObjectType 'CertificateTemplate' -ObjectName $display -PublishedOn $pub)) {
                    & $emit $row
                }
            }
        }
    }

    if ($script:Skipped.Count -gt 0) {
        Write-Warning -Message "Skipped: $(($script:Skipped | Select-Object -Unique) -join ', ')"
    }

    #endregion
}
