# This file is generated from Module/ServerGuard/Public/PKI/Get-CATemplateDetails.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

<#
.SYNOPSIS
	Lists the certificate templates each Certificate Authority publishes, with their settings and the number of
	valid certificates issued from each one.

.DESCRIPTION
	Connects to one or more Active Directory Certificate Services (ADCS) Certificate Authorities,
	reads which templates each CA publishes, queries the CA database for all issued, non-expired
	certificates, and counts them by certificate template. Template details (display name, name, OID, flags, permissions) are
	read from Active Directory. Templates that no longer exist in AD are shown with a
	TemplateDisplayName of <DELETED>. Certificates issued without a template, such as those from
	a standalone CA, are grouped under a TemplateName of <NoTemplate>.

	Each CA gets a row for every template it publishes, also when it has no valid certificates
	(Issued is 0), and a row for every other template it has valid certificates from. Published
	shows which is which. A template that was unpublished or deleted after it issued certificates
	has Published set to False. Use -IncludeUnpublished to also list the templates in AD that the
	CA doesn't publish, such as new custom templates, and -IssuedOnly to list only templates with
	valid certificates.

	One output object is emitted per template per CA, so the results can be filtered, sorted
	or formatted by the caller. The console shows a short table by default. Pipe to
	Format-List * or Select-Object * to see every property. Results can also be exported to
	CSV or JSON.

	If a CA can't be queried, for example because its service is stopped, the script warns and carries on with
	the rest. The templates that CA publishes are still listed, because they come from Active Directory, but
	Issued is empty for them. Templates it no longer publishes can't be listed, and -IssuedOnly lists nothing
	for it.

	The CA database is read in pages of 50,000 rows, and each page opens a new view. This keeps
	every view short, so large databases don't run into the CA's view timeout.

	Templates with the DoNotPersistInDB flag never reach the CA database, so their certificates
	are never counted.

	Output properties:
		TemplateDisplayName, TemplateName, OID, CertificationAuthority, ComputerName,
		Published, CAManagerApprovalRequired, Issued, EKU, ValidityPeriod, ValidityPeriodRaw,
		RenewalPeriod, RenewalPeriodRaw, TemplateSchemaVersion, TemplateVersion (major.minor),
		PublishAD, ReEnroll, ArchiveKey, ExportKey, SubjectName, NoRevoInCert, Supersedes,
		Permissions

	EKU lists the application policies for schema version 2 and later templates, and the
	extended key usages for version 1 templates. A template with no EKU at all shows
	"None (any purpose)", because a certificate without an EKU extension is valid for any
	purpose.

	Permissions lists each security principal with the rights it is allowed (Read, Write,
	FullControl, Enroll, AutoEnroll). Deny entries are listed separately and start with "Deny".

.PARAMETER CAConfig
	Specifies which CA(s) to query. Give a config string such as "CA01.contoso.com\Contoso Issuing CA", or one of
	these values:

		Default     - Default CA configured for the environment (CC_DEFAULTCONFIG = 0; default)
		Local       - Local CA, succeeds even if the CA service is stopped (CC_LOCALCONFIG = 3)
		LocalActive - Local CA only if the CA service is currently running (CC_LOCALACTIVECONFIG = 4)
		Prompt      - Shows an Out-GridView dialog to pick one or more CAs. Needs a desktop
					  session, so it doesn't work on Server Core.
		All         - Queries every CA registered in AD

.PARAMETER ExportPath
	Optional file path to export results. The file extension sets the format. Use a csv
	extension for a CSV file with one row per template per CA, or a json extension for a
	JSON array.
	Both are written as UTF-8 with a byte order mark, in Windows PowerShell 5.1 and in
	PowerShell 7, so Excel opens them correctly.

.PARAMETER NotAfterMax
	Optional upper bound for certificate expiration. When specified, only certificates with
	NotAfter <= this value are included. The lower bound (NotAfter >= now) always applies,
	so only currently valid certificates are ever counted.

.PARAMETER PassThru
	When ExportPath is specified, also emits output objects to the pipeline in addition to
	writing the export file.

.PARAMETER ExcludeDeleted
	Leaves out templates that no longer exist in Active Directory (rows whose
	TemplateDisplayName is <DELETED>).

.PARAMETER IssuedOnly
	Lists only the templates that have valid certificates in the CA's database, and leaves out
	published templates with none.

.PARAMETER IncludeUnpublished
	Also lists the templates in AD that the CA doesn't publish and has no valid certificates
	from. With this every template in AD has a row for each CA. Can't be used with -IssuedOnly.

.PARAMETER FailOnIncomplete
	End with an error when a CA could not be queried, or when the permissions on a listed template could not be
	read. Without it the script warns and carries on. The export file is still written, and the rows are still
	returned, before the error.

.PARAMETER AcceptDisclaimer
	Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
	.\Get-CATemplateDetails.ps1
	Lists the templates the default CA publishes and how many valid certificates each one has.

.EXAMPLE
	.\Get-CATemplateDetails.ps1 -CAConfig All -IncludeUnpublished | Where-Object { -not $_.Published }
	Lists templates that exist in AD but aren't published on a CA.

.EXAMPLE
	.\Get-CATemplateDetails.ps1 -CAConfig All
	Queries all enterprise CAs and outputs one row per template per CA.

.EXAMPLE
	.\Get-CATemplateDetails.ps1 -CAConfig 'CA01.contoso.com\Contoso Issuing CA'
	Queries one CA by name.

.EXAMPLE
	.\Get-CATemplateDetails.ps1 -CAConfig All -ExportPath C:\Reports\ca-templates.csv
	Queries all enterprise CAs and exports results to a CSV file.

.EXAMPLE
	.\Get-CATemplateDetails.ps1 -CAConfig Prompt -ExportPath C:\Reports\ca-templates.csv -PassThru
	Prompts for CA selection, exports to CSV, and also returns objects to the pipeline.

.EXAMPLE
	.\Get-CATemplateDetails.ps1 -NotAfterMax (Get-Date).AddDays(90) -IssuedOnly
	Counts only certificates that are currently valid and expire within the next 90 days.

.EXAMPLE
	.\Get-CATemplateDetails.ps1 -CAConfig All -ExcludeDeleted |
		Sort-Object -Property Issued -Descending |
		Select-Object -First 20
	Queries all CAs, excludes deleted templates, and shows the 20 most-issued templates.

.EXAMPLE
	.\Get-CATemplateDetails.ps1 -CAConfig All | Where-Object { $_.Published -and $_.Issued -eq 0 }
	Lists templates that are published on a CA but have no valid certificates.

.EXAMPLE
	.\Get-CATemplateDetails.ps1 -CAConfig All | Sort-Object -Property ValidityPeriodRaw -Descending
	Sorts templates by validity period longest-first using the raw [TimeSpan] property.

.EXAMPLE
	.\Get-CATemplateDetails.ps1 -CAConfig All | Format-Table -Property TemplateName, Permissions -Wrap
	Shows which security principals have access to each template and their AD rights.

.EXAMPLE
	.\Get-CATemplateDetails.ps1 -CAConfig All | Where-Object { $_.Published -and $null -eq $_.Issued }
	Lists the published templates of CAs that could not be queried. Their count is not known.

.EXAMPLE
	.\Get-CATemplateDetails.ps1 -CAConfig All -ExportPath C:\Reports\ca-templates.csv -FailOnIncomplete -AcceptDisclaimer
	Exports the report and ends with an error if anything could not be read, for use in a scheduled task.

.NOTES
	Requires read access to the CA database and the Active Directory Certificate Templates
	container. Provided as a sample, as is and without warranty. It is not supported by
	Microsoft. Use it at your own risk and test it thoroughly in a non-production environment
	first.

	flags attribute and general enrollment flags
		https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/6cc7eb79-3e84-477a-b398-b0ff2b68a6c0

	pKIExpirationPeriod and pKIOverlapPeriod (FILETIME-style encoding)
		https://learn.microsoft.com/en-us/windows/win32/adschema/a-pkiexpirationperiod
		https://learn.microsoft.com/en-us/windows/win32/adschema/a-pkioverlapperiod

	Certificate Template AD schema (full attribute list)
		https://learn.microsoft.com/en-us/windows/win32/adschema/c-pkicertificatetemplate

	ICertConfig.GetConfig() constants (CA selection)
		https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertconfig-getconfig

	ICertView.SetRestriction() (CA database queries)
		https://learn.microsoft.com/en-us/windows/win32/api/certview/nf-certview-icertview-setrestriction
#>
#Requires -Version 5.1

[CmdletBinding()]
param(
	[Parameter()]
	[ArgumentCompleter({
			param($CommandName, $ParameterName, $WordToComplete)
			@('Default', 'Local', 'LocalActive', 'Prompt', 'All') | Where-Object { $_ -like "$WordToComplete*" }
		})]
	[ValidateScript({
			if ($_ -notin 'Default', 'Local', 'LocalActive', 'Prompt', 'All' -and $_ -notmatch '^[^\\]+\\[^\\]+$')
			{
				throw "'$_' is not a CA config string. Use the form 'server\CA name', or Default, Local, LocalActive, Prompt or All."
			}
			$true
		})]
	[string]$CAConfig = 'Default',

	[Parameter()]
	[ValidateScript({
			$ext = [System.IO.Path]::GetExtension($_).ToLower()
			if ($ext -notin '.csv', '.json')
			{
				throw "ExportPath must have a .csv or .json extension."
			}
			$true
		})]
	[string]$ExportPath,

	[Parameter()]
	[datetime]$NotAfterMax,

	[Parameter()]
	[switch]$PassThru,

	[Parameter()]
	[switch]$ExcludeDeleted,

	[Parameter()]
	[switch]$IssuedOnly,

	[Parameter()]
	[switch]$IncludeUnpublished,

	[Parameter()]
	[switch]$FailOnIncomplete,

	[Parameter()]
	[switch]$AcceptDisclaimer
)

#region Shared helpers (from Module/ServerGuard/Private)
function Confirm-Disclaimer
{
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
	$response = Read-Host -Prompt 'Do you accept the disclaimer and wish to continue? (Y/N)'
	if ($response -notin @('Y', 'Yes'))
	{
		Write-Host 'Script execution cancelled.' -ForegroundColor Red
		return $false
	}
	$script:DisclaimerAccepted = $true
	return $true
}

function Get-AdInt
{
	# A single-valued integer attribute, or 0 when it isn't set.
	param($Properties, [string]$Name)
	$v = Get-AdValue -Properties $Properties -Name $Name
	if ($null -eq $v) { return 0 }
	return [int]$v
}

function Get-AdValue
{
	# The first value of an attribute in a search result's Properties, or $null.
	param($Properties, [string]$Name)
	$col = $Properties[$Name]
	if ($null -eq $col -or $col.Count -eq 0) { return $null }
	# The comma keeps a byte[] value in one piece instead of sending each byte down the pipeline.
	return , $col[0]
}

function Get-AdValues
{
	# Every value of a multi-valued attribute as a string array.
	param($Properties, [string]$Name)
	$col = $Properties[$Name]
	if ($null -eq $col -or $col.Count -eq 0) { return , [string[]]@() }
	$values = New-Object -TypeName 'string[]' -ArgumentList $col.Count
	for ($i = 0; $i -lt $col.Count; $i++) { $values[$i] = [string]$col[$i] }
	return , $values
}

function Get-EnterpriseCAConfigStrings
{
	# The config strings ("server\CA name") of every enterprise CA in Active Directory. Empty when there are none.
	$certConfig = New-Object -ComObject CertificateAuthority.Config
	$configs = New-Object -TypeName 'System.Collections.Generic.List[string]'
	try
	{
		$null = $certConfig.Reset(0)
		while ($certConfig.Next() -ne -1) { $configs.Add([string]$certConfig.GetField('Config')) }
	}
	finally { $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($certConfig) }
	return , $configs.ToArray()
}

function Get-SingleCAConfigString
{
	# The config string of one CA, picked with a CertificateAuthority.Config constant (0 default, 1 prompt, 3 local,
	# 4 local with its service running).
	param([int]$Constant)
	if ($Constant -eq 4)
	{
		# GetConfig only says "No more data is available" when the service is stopped, so check it here.
		$service = $null
		try { $service = Get-Service -Name CertSvc -ErrorAction Stop }
		catch
		{
			if ($_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName*')
			{
				throw 'The CertSvc service is not installed on this computer, so it has no local CA'
			}
			Write-Verbose "Could not check the CertSvc service: $($_.Exception.Message)"
		}
		if ($null -ne $service -and [string]$service.Status -ne 'Running')
		{
			throw "The CertSvc service on this computer is not running. Its status is $($service.Status)"
		}
	}
	$certConfig = New-Object -ComObject CertificateAuthority.Config
	try { return [string]$certConfig.GetConfig($Constant) }
	finally { $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($certConfig) }
}

function New-AdSearcher
{
	# A one-level paged search under an Active Directory container. -SecurityMasks Dacl (or 'Dacl, Owner') loads
	# nTSecurityDescriptor for those parts.
	param(
		[string]$Path,
		[string]$Filter,
		[string[]]$Properties,
		[System.DirectoryServices.SecurityMasks]$SecurityMasks = [System.DirectoryServices.SecurityMasks]::None
	)
	$searcher = New-Object -TypeName System.DirectoryServices.DirectorySearcher -ArgumentList @([adsi]$Path, $Filter)
	$searcher.SearchScope = [System.DirectoryServices.SearchScope]::OneLevel
	$searcher.PageSize = 1000
	$searcher.PropertiesToLoad.AddRange($Properties)
	if ($SecurityMasks -ne [System.DirectoryServices.SecurityMasks]::None) { $searcher.SecurityMasks = $SecurityMasks }
	return $searcher
}

function Resolve-SidName
{
	# The account name for a SID. A well-known name, or the SID itself, when it can't be translated. Names are
	# cached in $script:SidNameCache, which a command can reset at the start of a run.
	param([string]$Sid)
	# GetValue returns $null for a missing variable, also under Set-StrictMode.
	$cache = $ExecutionContext.SessionState.PSVariable.GetValue('SidNameCache')
	if ($null -eq $cache) { $cache = @{}; $script:SidNameCache = $cache }
	if (-not $cache.ContainsKey($Sid))
	{
		try { $name = ([System.Security.Principal.SecurityIdentifier]$Sid).Translate([System.Security.Principal.NTAccount]).Value }
		catch
		{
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
#endregion

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($IssuedOnly -and $IncludeUnpublished)
{
	throw '-IssuedOnly and -IncludeUnpublished ask for opposite things. Use one of them.'
}

if (-not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer))
{
	return
}

#region --- Constants ---

$CAConfigMap = @{
	Local       = 3   # CC_LOCALCONFIG
	LocalActive = 4   # CC_LOCALACTIVECONFIG
	Default     = 0   # CC_DEFAULTCONFIG
}

# Rows read from the CA database per view. Each page opens a new view.
$PageSize = 50000

# ICertView constants
$CV_OUT_BASE64 = 1
$CVR_SEEK_EQ   = 0x1
$CVR_SEEK_LE   = 0x4
$CVR_SEEK_GE   = 0x8
$CVR_SEEK_GT   = 0x10
$CVR_SORT_NONE   = 0
$CVR_SORT_ASCEND = 1
$DB_DISP_ISSUED  = 20

# Type name used for the default console view
$OutputTypeName = 'ServerGuard.CATemplateDetail'

# Placeholder keys for certificates without a template, and for deleted templates
$NoTemplateKey = '<NoTemplate>'
$DeletedLabel  = '<DELETED>'

#endregion

#region --- Decoding helpers ---

# Maps well-known EKU and application policy OIDs to friendly names
$script:EkuFriendlyNames = @{
	'1.3.6.1.5.5.7.3.1'       = 'Server Authentication'
	'1.3.6.1.5.5.7.3.2'       = 'Client Authentication'
	'1.3.6.1.5.5.7.3.3'       = 'Code Signing'
	'1.3.6.1.5.5.7.3.4'       = 'Secure Email'
	'1.3.6.1.5.5.7.3.8'       = 'Time Stamping'
	'1.3.6.1.5.5.7.3.9'       = 'OCSP Signing'
	'1.3.6.1.4.1.311.10.3.4'  = 'Encrypting File System'
	'1.3.6.1.4.1.311.20.2.2'  = 'Smart Card Logon'
	'1.3.6.1.4.1.311.20.2.1'  = 'Enrollment Agent'
	'1.3.6.1.4.1.311.21.6'    = 'Key Recovery Agent'
	'1.3.6.1.4.1.311.10.3.11' = 'Key Recovery'
	'1.3.6.1.5.2.3.5'         = 'KDC Authentication'
	'1.3.6.1.4.1.311.20.2.3'  = 'User Principal Name'
	'2.5.29.37.0'             = 'Any Purpose'
}

# Flag bitmask maps, defined once at script scope and passed into ConvertFrom-FlagBitmask
$script:EnrollmentFlagMap = [ordered]@{
	1      = 'IncludeSymmetricAlgorithms'
	2      = 'CAManagerApproval'
	4      = 'KraPublish'
	8      = 'DsPublish'
	16     = 'AutoenrollmentCheckDsCert'
	32     = 'Autoenrollment'
	64     = 'ReenrollExistingCert'
	256    = 'RequireUserInteraction'
	1024   = 'RemoveInvalidFromStore'
	2048   = 'AllowEnrollOnBehalfOf'
	4096   = 'IncludeOcspRevNoCheck'
	8192   = 'ReuseKeyTokenFull'
	16384  = 'NoRevocationInformation'
	32768  = 'BasicConstraintsInEndEntityCerts'
	65536  = 'IgnoreEnrollOnReenrollment'
	131072 = 'IssuancePoliciesFromRequest'
	262144 = 'SkipAutoRenewal'
	524288 = 'DoNotIncludeSidExtension'
}

# https://www.pkisolutions.com/apidocs/pki/html/T_PKI_CertificateTemplates_CertificateTemplateNameFlags.htm
$script:NameFlagMap = [ordered]@{
	1            = 'EnrolleeSuppliesSubject'
	8            = 'OldCertSuppliesSubjectAndAltName'
	65536        = 'EnrolleeSuppliesAltSubject'
	4194304      = 'AltSubjectRequireDomainDNS'
	8388608      = 'AltSubjectRequireSPN'
	16777216     = 'AltSubjectRequireDirectoryGUID'
	33554432     = 'AltSubjectRequireUPN'
	67108864     = 'AltSubjectRequireEmail'
	134217728    = 'AltSubjectRequireDNS'
	268435456    = 'SubjectRequireDNSasCN'
	536870912    = 'SubjectRequireEmail'
	1073741824   = 'SubjectRequireCommonName'
	-2147483648  = 'SubjectRequireDirectoryPath'
}

# Single-bit private key flags.
# https://www.pkisolutions.com/apidocs/pki/html/T_PKI_CertificateTemplates_PrivateKeyFlags.htm
$script:PrivateKeyFlagMap = [ordered]@{
	1       = 'RequireKeyArchival'
	16      = 'AllowKeyExport'
	32      = 'RequireStrongProtection'
	64      = 'RequireAlternateSignatureAlgorithm'
	128     = 'ReuseKeysRenewal'
	256     = 'UseLegacyProvider'
	512     = 'TrustOnUse'
	1024    = 'ValidateCert'
	2048    = 'ValidateKey'
	4096    = 'AttestationPreferred'
	8192    = 'AttestationRequired'
	16384   = 'AttestationWithoutPolicy'
	2097152 = 'HelloLogonKey'
}

# msPKI-Private-Key-Flag also holds two small numbers rather than bits: the minimum CA
# version in bits 16 to 19, and the minimum client version in bits 24 to 27.
$script:MinimumServerMap = @{
	1 = 'Server2003'; 2 = 'Server2008'; 3 = 'Server2008R2'
	4 = 'Server2012'; 5 = 'Server2012R2'; 6 = 'Server2016'
}
$script:MinimumClientMap = @{
	1 = 'Client2003'; 2 = 'Client2008'; 3 = 'Client2008R2'
	4 = 'Client2012'; 5 = 'Client2012R2'; 6 = 'Client2016'
}

# https://www.pkisolutions.com/apidocs/pki/html/T_PKI_CertificateTemplates_CertificateTemplateFlags.htm
$script:TemplateFlagMap = [ordered]@{
	1      = 'Reserved'
	2      = 'AddEmail'
	4      = 'AddObjectIdentifier'
	8      = 'DsPublish'
	16     = 'AllowKeyExport'
	32     = 'Autoenrollment'
	64     = 'MachineType'
	128    = 'IsCA'
	256    = 'AddDirectoryPath'
	512    = 'AddTemplateName'
	1024   = 'AddSubjectDirectoryPath'
	2048   = 'IsCrossCA'
	4096   = 'DoNotPersistInDB'
	65536  = 'IsDefault'
	131072 = 'IsModified'
	262144 = 'IsDeleted'
	524288 = 'PolicyMismatch'
}

# https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/990fb975-ab31-4bc1-8b75-5da132cd4584
$script:CertTemplateExtendedRights = [ordered]@{
	'0e10c968-78fb-11d2-90d4-00c04f79dc55' = 'Enroll'      # Certificate-Enrollment
	'a05b8cc2-17bc-4802-a710-e7c15ab866a2' = 'AutoEnroll'  # Certificate-AutoEnrollment
}

# Friendly permission labels and the ActiveDirectoryRights flags that grant each one.
# A label is granted if ANY of its flags is present. This matches what the Certificate
# Templates console shows on its Security tab.
# https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights
$script:CertTemplateAdRights = [ordered]@{
	FullControl = @('GenericAll')
	Read        = @('GenericRead', 'ReadProperty', 'ListObject', 'ListChildren', 'ReadControl')
	Write       = @('GenericWrite', 'WriteProperty', 'WriteDacl')
}

# Unmapped generic access bits, as stored when a DACL is written with GA/GR/GW.
# Decimal, because PowerShell reads 0x80000000 as a negative Int32.
$script:CertTemplateGenericBits = @{
	FullControl = [uint32]268435456    # 0x10000000 GENERIC_ALL
	Read        = [uint32]2147483648   # 0x80000000 GENERIC_READ
	Write       = [uint32]1073741824   # 0x40000000 GENERIC_WRITE
}

# SID to account name cache, so each SID is looked up only once
$script:SidNameCache = @{}

function ConvertFrom-TemplatePermissions
{
	param([byte[]]$SecurityDescriptor)

	if ($null -eq $SecurityDescriptor) { return $null }
	$objectSecurity = [System.DirectoryServices.ActiveDirectorySecurity]::new()
	$objectSecurity.SetSecurityDescriptorBinaryForm($SecurityDescriptor)

	$rules = $objectSecurity.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
	$extendedRight = [System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight

	# Allow entries first, then Deny entries, each grouped by principal
	$parts = [System.Collections.Generic.List[string]]::new()
	foreach ($type in 'Allow', 'Deny')
	{
		$typed = @($rules | Where-Object { $_.AccessControlType -eq $type })
		foreach ($group in ($typed | Group-Object -Property { $_.IdentityReference.Value }))
		{
			$identity = Resolve-SidName -Sid $group.Name
			$rights = [System.Collections.Generic.List[string]]::new()

			foreach ($rule in $group.Group)
			{
				# Unsigned copy of the access mask, so the high generic bits compare cleanly
				$mask = [System.BitConverter]::ToUInt32([System.BitConverter]::GetBytes([int]$rule.ActiveDirectoryRights), 0)
				foreach ($label in $script:CertTemplateAdRights.Keys)
				{
					if ($rights.Contains($label)) { continue }
					# A raw GENERIC_ALL/READ/WRITE bit in the ACE (as in SDDL "GA") counts as the whole right
					if ($mask -band $script:CertTemplateGenericBits[$label]) { $rights.Add($label); continue }
					foreach ($flagName in $script:CertTemplateAdRights[$label])
					{
						# Every bit of the flag must be present: GenericAll and GenericRead are combinations,
						# and a partial match would report a read-only ACE as FullControl
						$flag = [uint32][int][System.DirectoryServices.ActiveDirectoryRights]::$flagName
						if (($mask -band $flag) -eq $flag)
						{
							$rights.Add($label)
							break
						}
					}
				}

				if ($rule.ActiveDirectoryRights -band $extendedRight)
				{
					if ($rule.ObjectType -eq [guid]::Empty)
					{
						# An extended right with no object type grants every extended right
						$granted = @($script:CertTemplateExtendedRights.Values)
					}
					else
					{
						$guidStr = $rule.ObjectType.ToString().ToLower()
						$granted = @()
						if ($script:CertTemplateExtendedRights.Contains($guidStr))
						{
							$granted = @($script:CertTemplateExtendedRights[$guidStr])
						}
					}
					foreach ($friendlyName in $granted)
					{
						if (-not $rights.Contains($friendlyName)) { $rights.Add($friendlyName) }
					}
				}
			}

			if ($rights.Count -eq 0) { continue }
			$prefix = if ($type -eq 'Deny') { 'Deny ' } else { '' }
			if ($rights.Contains('FullControl'))
			{
				$parts.Add("${prefix}${identity}: FullControl")
			}
			else
			{
				$parts.Add("${prefix}${identity}: $($rights -join ',')")
			}
		}
	}

	return $parts -join '; '
}

function ConvertFrom-PkiPeriod
{
	<#
			.SYNOPSIS
				Converts an AD pKIExpirationPeriod/pKIOverlapPeriod byte array to a [TimeSpan].
				The attribute is stored as a little-endian 64-bit negative value in 100-nanosecond intervals.
				Returns $null for invalid or missing values.
			#>
	param([byte[]]$Value)
	if ($null -eq $Value -or $Value.Count -ne 8) { return $null }
	try
	{
		$ticks = -[System.BitConverter]::ToInt64($Value, 0)
		if ($ticks -le 0) { return $null }
		return [TimeSpan]::FromTicks($ticks)
	}
	catch { return $null }
}

function Format-TimeSpan
{
	<#
			.SYNOPSIS
				Formats a [TimeSpan] into a human-readable period string (e.g. "1 Year", "6 Months").
				Returns $null for a $null input.
			#>
	param([Nullable[TimeSpan]]$Value)
	if ($null -eq $Value) { return $null }
	$totalDays  = $Value.TotalDays
	$totalHours = $Value.TotalHours
	switch ($true)
	{
		($totalDays -ge 1 -and $Value.Hours -eq 0 -and $Value.Minutes -eq 0 -and $Value.Seconds -eq 0)
		{
			if ($totalDays % 365 -eq 0) { $n = [int]($totalDays / 365); return "$n $(if ($n -eq 1) { 'Year'   } else { 'Years'   })" }
			if ($totalDays % 30  -eq 0) { $n = [int]($totalDays / 30);  return "$n $(if ($n -eq 1) { 'Month'  } else { 'Months'  })" }
			if ($totalDays % 7   -eq 0) { $n = [int]($totalDays / 7);   return "$n $(if ($n -eq 1) { 'Week'   } else { 'Weeks'   })" }
			$n = [int]$totalDays;                                               return "$n $(if ($n -eq 1) { 'Day'    } else { 'Days'    })"
		}
		($totalHours -ge 1 -and $Value.Minutes -eq 0 -and $Value.Seconds -eq 0)
		{
			$n = [int]$totalHours;                                              return "$n $(if ($n -eq 1) { 'Hour'   } else { 'Hours'   })"
		}
		default { return $Value.ToString() }
	}
}

function ConvertFrom-FlagBitmask
{
	<#
			.SYNOPSIS
				Decodes an integer bitmask against a provided ordered map of bit -> name,
				returning the matching flag names as a string array.
			#>
	param([long]$Value, [System.Collections.Specialized.OrderedDictionary]$Map)
	$names = [System.Collections.Generic.List[string]]::new()
	foreach ($bit in $Map.Keys)
	{
		if ($Value -band $bit) { $names.Add($Map[[object]$bit]) }
	}
	return , $names.ToArray()
}

function Join-FlagNames
{
	param([string[]]$Names)
	if ($null -eq $Names -or $Names.Count -eq 0) { return 'None' }
	return $Names -join '; '
}

function ConvertFrom-PrivateKeyFlag
{
	param([int]$Value)
	$names = [System.Collections.Generic.List[string]]::new()
	$names.AddRange([string[]](ConvertFrom-FlagBitmask -Value $Value -Map $script:PrivateKeyFlagMap))
	$server = ($Value -shr 16) -band 0xF
	$client = ($Value -shr 24) -band 0xF
	if ($script:MinimumServerMap.ContainsKey($server)) { $names.Add($script:MinimumServerMap[$server]) }
	if ($script:MinimumClientMap.ContainsKey($client)) { $names.Add($script:MinimumClientMap[$client]) }
	return , $names.ToArray()
}

function ConvertFrom-EkuList
{
	<#
			.SYNOPSIS
				Converts a list of EKU OIDs to a semicolon-separated string of friendly names,
				falling back to the raw OID for any unrecognised entries. An empty list means the
				certificate has no EKU extension, which makes it valid for any purpose.
			#>
	param([string[]]$OidList)
	if ($null -eq $OidList -or $OidList.Count -eq 0) { return 'None (any purpose)' }
	$names = foreach ($oid in $OidList)
	{
		if ($script:EkuFriendlyNames.ContainsKey($oid)) { $script:EkuFriendlyNames[$oid] } else { $oid }
	}
	return $names -join '; '
}

#endregion

#region --- AD and CA functions ---

function Get-ConfigurationNamingContext
{
	return ([adsi]'LDAP://RootDSE').Properties['configurationNamingContext'][0]
}

function Get-CertificateTemplatesFromAD
{
	# Reads every template with one paged LDAP search, including its DACL.
	param([string]$ConfigContext)

	$attributes = @(
		'name', 'displayName', 'msPKI-Cert-Template-OID', 'msPKI-Template-Schema-Version',
		'revision', 'msPKI-Template-Minor-Revision', 'pKIExpirationPeriod', 'pKIOverlapPeriod',
		'msPKI-RA-Signature', 'pKIExtendedKeyUsage', 'msPKI-Certificate-Application-Policy',
		'msPKI-Enrollment-Flag', 'msPKI-Private-Key-Flag', 'msPKI-Certificate-Name-Flag',
		'flags', 'msPKI-Supersede-Templates', 'nTSecurityDescriptor'
	)
	$adSearcherParams = @{
		Path          = "LDAP://CN=Certificate Templates,CN=Public Key Services,CN=Services,$ConfigContext"
		Filter        = '(objectClass=pKICertificateTemplate)'
		Properties    = $attributes
		SecurityMasks = 'Dacl'
	}
	$searcher = New-AdSearcher @adSearcherParams

	$oidLookup = @{}
	$cnLookup  = @{}

	$results = $searcher.FindAll()
	try
	{
		foreach ($result in $results)
		{
			$props = $result.Properties
			$schemaVersion = Get-AdInt -Properties $props -Name 'msPKI-Template-Schema-Version'

			# Schema version 2 and later templates use application policies. Version 1
			# templates, and newer ones without application policies, use pKIExtendedKeyUsage.
			$ekuOids = Get-AdValues -Properties $props -Name 'pKIExtendedKeyUsage'
			if ($schemaVersion -ge 2)
			{
				$appPolicies = Get-AdValues -Properties $props -Name 'msPKI-Certificate-Application-Policy'
				if ($appPolicies.Count -gt 0) { $ekuOids = $appPolicies }
			}

			$enrollmentFlags = ConvertFrom-FlagBitmask -Value (Get-AdInt -Properties $props -Name 'msPKI-Enrollment-Flag') -Map $script:EnrollmentFlagMap
			$privateKeyFlags = ConvertFrom-PrivateKeyFlag -Value (Get-AdInt -Properties $props -Name 'msPKI-Private-Key-Flag')
			$nameFlags       = ConvertFrom-FlagBitmask -Value (Get-AdInt -Properties $props -Name 'msPKI-Certificate-Name-Flag') -Map $script:NameFlagMap
			$generalFlags    = ConvertFrom-FlagBitmask -Value (Get-AdInt -Properties $props -Name 'flags') -Map $script:TemplateFlagMap

			# Permissions stays $null when they can't be read. A template that grants no listed right has an empty string.
			$permissions = $null
			try
			{
				$permissions = ConvertFrom-TemplatePermissions -SecurityDescriptor (Get-AdValue -Properties $props -Name 'nTSecurityDescriptor')
			}
			catch
			{
				Write-Verbose ("Could not read the permissions on template {0}: {1}" -f (Get-AdValue -Properties $props -Name 'name'), $_.Exception.Message)
			}

			$template = [PSCustomObject]@{
				IsDeleted                  = $false
				Name                       = [string](Get-AdValue -Properties $props -Name 'name')
				DisplayName                = [string](Get-AdValue -Properties $props -Name 'displayName')
				OID                        = [string](Get-AdValue -Properties $props -Name 'msPKI-Cert-Template-OID')
				SchemaVersion              = $schemaVersion
				TemplateVersion            = Get-AdInt -Properties $props -Name 'revision'
				TemplateMinorRevision      = Get-AdInt -Properties $props -Name 'msPKI-Template-Minor-Revision'
				ValidityPeriodRaw          = ConvertFrom-PkiPeriod -Value (Get-AdValue -Properties $props -Name 'pKIExpirationPeriod')
				RenewalOverlapRaw          = ConvertFrom-PkiPeriod -Value (Get-AdValue -Properties $props -Name 'pKIOverlapPeriod')
				IssuanceSignaturesRequired = Get-AdInt -Properties $props -Name 'msPKI-RA-Signature'
				EKUs                       = ConvertFrom-EkuList -OidList $ekuOids
				EnrollmentFlagList         = $enrollmentFlags
				PrivateKeyFlagList         = $privateKeyFlags
				EnrollmentFlags            = Join-FlagNames -Names $enrollmentFlags
				NameFlags                  = Join-FlagNames -Names $nameFlags
				PrivateKeyFlags            = Join-FlagNames -Names $privateKeyFlags
				GeneralFlags               = Join-FlagNames -Names $generalFlags
				Supersedes                 = (Get-AdValues -Properties $props -Name 'msPKI-Supersede-Templates') -join '; '
				Permissions                = $permissions
			}
			if ($template.OID) { $oidLookup[$template.OID] = $template }
			$cnLookup[$template.Name] = $template
		}
	}
	finally
	{
		$results.Dispose()
		$searcher.Dispose()
	}

	return $oidLookup, $cnLookup
}

function Get-EnrollmentServicesFromAD
{
	# Returns one object per enterprise CA with its host name, CA name, cn and published templates.
	param([string]$ConfigContext)

	$adSearcherParams2 = @{
		Path       = "LDAP://CN=Enrollment Services,CN=Public Key Services,CN=Services,$ConfigContext"
		Filter     = '(objectClass=pKIEnrollmentService)'
		Properties = @('cn', 'displayName', 'dNSHostName', 'certificateTemplates')
	}
	$searcher = New-AdSearcher @adSearcherParams2

	$results = $searcher.FindAll()
	try
	{
		foreach ($result in $results)
		{
			$props = $result.Properties
			[PSCustomObject]@{
				Cn          = [string](Get-AdValue -Properties $props -Name 'cn')
				DisplayName = [string](Get-AdValue -Properties $props -Name 'displayName')
				DnsHostName = [string](Get-AdValue -Properties $props -Name 'dNSHostName')
				Templates   = Get-AdValues -Properties $props -Name 'certificateTemplates'
			}
		}
	}
	finally
	{
		$results.Dispose()
		$searcher.Dispose()
	}
}

function Find-EnrollmentService
{
	<#
			.SYNOPSIS
				Finds the enrollment service object for a CA config string. AD can change some
				characters in the object's cn, so the match goes by host name and the CA's display
				name first, then display name alone, then cn. The only CA on the host is the last
				resort, but not with ExactName, because the CA name could be mistyped.
			#>
	param([object[]]$Services, [string]$ComputerName, [string]$CAName, [switch]$ExactName)

	$shortHost = $ComputerName.Split('.')[0]
	$sameHost = @($Services | Where-Object {
			$_.DnsHostName -and ($_.DnsHostName -eq $ComputerName -or $_.DnsHostName.Split('.')[0] -eq $shortHost)
		})

	foreach ($candidates in @($sameHost, $Services))
	{
		$match = @($candidates | Where-Object { $_.DisplayName -eq $CAName })
		if ($match.Count -eq 1) { return $match[0] }
	}
	$match = @($sameHost | Where-Object { $_.Cn -eq $CAName })
	if ($match.Count -eq 1) { return $match[0] }
	if ($sameHost.Count -eq 1 -and -not $ExactName) { return $sameHost[0] }
	return $null
}

function Invoke-CaViewPage
{
	<#
			.SYNOPSIS
				Reads up to PageSize issued, unexpired certificates with a RequestID above
				RequestCursor, adds them to CountTable, and returns the number of rows read and the
				highest RequestID seen.
			#>
	param(
		[string]$ConfigString,
		[hashtable]$CountTable,
		[int]$RequestCursor,
		[int]$PageSize,
		[Nullable[datetime]]$NotAfterMax
	)

	$rowsRead      = 0
	$lastRequestId = $RequestCursor

	$caView = New-Object -ComObject CertificateAuthority.View
	try
	{
		$caView.OpenConnection($ConfigString)

		# RequestID comes first and is sorted ascending, so each page carries on from the
		# last RequestID of the page before.
		$col = $caView.GetColumnIndex(0, 'RequestID')
		$caView.SetRestriction($col, $CVR_SEEK_GT, $CVR_SORT_ASCEND, $RequestCursor)

		$col = $caView.GetColumnIndex(0, 'Disposition')
		$caView.SetRestriction($col, $CVR_SEEK_EQ, $CVR_SORT_NONE, $DB_DISP_ISSUED)

		$col = $caView.GetColumnIndex(0, 'NotAfter')
		$caView.SetRestriction($col, $CVR_SEEK_GE, $CVR_SORT_NONE, [datetime]::Now)
		if ($null -ne $NotAfterMax)
		{
			$caView.SetRestriction($col, $CVR_SEEK_LE, $CVR_SORT_NONE, $NotAfterMax)
		}

		$caView.SetResultColumnCount(2)
		foreach ($colName in 'RequestID', 'CertificateTemplate')
		{
			$caView.SetResultColumn($caView.GetColumnIndex(0, $colName))
		}

		$row = $caView.OpenView()
		try
		{
			while ($rowsRead -lt $PageSize -and $row.Next() -ne -1)
			{
				# Result columns come back in the order they were set: RequestID, then
				# CertificateTemplate. Reading them by position skips a GetName call per column.
				$column = $row.EnumCertViewColumn()
				try
				{
					$null        = $column.Next()
					$requestId   = [int]$column.GetValue($CV_OUT_BASE64)
					$null        = $column.Next()
					$templateKey = $column.GetValue($CV_OUT_BASE64)
				}
				finally
				{
					$null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($column)
				}

				# Certificates issued without a template (standalone CA, manual requests)
				if ([string]::IsNullOrEmpty($templateKey)) { $templateKey = $NoTemplateKey }

				if ($CountTable.ContainsKey($templateKey))
				{
					$CountTable[$templateKey]++
				}
				else
				{
					$CountTable[$templateKey] = 1
				}

				if ($requestId -gt $lastRequestId) { $lastRequestId = $requestId }
				$rowsRead++
			}
		}
		finally
		{
			$null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($row)
		}
	}
	finally
	{
		$null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($caView)
	}

	[PSCustomObject]@{
		RowsRead      = $rowsRead
		LastRequestId = $lastRequestId
	}
}

function Resolve-TemplateIdentifier
{
	param(
		[string]$Identifier,
		[hashtable]$OidLookup,
		[hashtable]$CnLookup
	)

	if ($Identifier -match '^[0-2](\.\d+)+$')
	{
		if ($OidLookup.ContainsKey($Identifier)) { return $OidLookup[$Identifier] }
		$name = $DeletedLabel
		$oid  = $Identifier
	}
	else
	{
		if ($CnLookup.ContainsKey($Identifier)) { return $CnLookup[$Identifier] }
		$name = $Identifier
		$oid  = $null
	}

	# Certificates without a template aren't a deleted template
	$isNoTemplate = $Identifier -eq $NoTemplateKey

	[PSCustomObject]@{
		IsDeleted                  = -not $isNoTemplate
		Name                       = $name
		DisplayName                = if ($isNoTemplate) { $NoTemplateKey } else { $DeletedLabel }
		OID                        = $oid
		SchemaVersion              = $null
		TemplateVersion            = $null
		TemplateMinorRevision      = $null
		ValidityPeriodRaw          = $null
		RenewalOverlapRaw          = $null
		IssuanceSignaturesRequired = $null
		EKUs                       = $null
		EnrollmentFlagList         = $null
		PrivateKeyFlagList         = $null
		EnrollmentFlags            = $null
		NameFlags                  = $null
		PrivateKeyFlags            = $null
		GeneralFlags               = $null
		Supersedes                 = $null
		Permissions                = $null
	}
}

function New-OutputRow
{
	param(
		[PSCustomObject]$Template,
		[string]$CAName,
		[string]$ComputerName,
		[Nullable[int]]$Issued,
		[Nullable[bool]]$Published
	)

	$hasFlags = -not $Template.IsDeleted -and $null -ne $Template.EnrollmentFlagList

	$row = [PSCustomObject]@{
		PSTypeName                 = $OutputTypeName
		TemplateDisplayName        = $Template.DisplayName
		TemplateName               = $Template.Name
		OID                        = $Template.OID
		CertificationAuthority     = $CAName
		ComputerName               = $ComputerName
		Published                  = $Published
		CAManagerApprovalRequired  = if ($hasFlags) { $Template.EnrollmentFlagList -contains 'CAManagerApproval' } else { $null }
		Issued                     = $Issued
		EKU                        = $Template.EKUs
		ValidityPeriod             = Format-TimeSpan -Value $Template.ValidityPeriodRaw
		ValidityPeriodRaw          = $Template.ValidityPeriodRaw
		RenewalPeriod              = Format-TimeSpan -Value $Template.RenewalOverlapRaw
		RenewalPeriodRaw           = $Template.RenewalOverlapRaw
		TemplateSchemaVersion      = $Template.SchemaVersion
		TemplateVersion            = if ($null -ne $Template.TemplateVersion) { "$($Template.TemplateVersion).$($Template.TemplateMinorRevision)" } else { $null }
		PublishAD                  = if ($hasFlags) { $Template.EnrollmentFlagList -contains 'DsPublish' } else { $null }
		ReEnroll                   = if ($hasFlags) { $Template.EnrollmentFlagList -contains 'ReenrollExistingCert' } else { $null }
		ArchiveKey                 = if ($hasFlags) { $Template.PrivateKeyFlagList -contains 'RequireKeyArchival' } else { $null }
		ExportKey                  = if ($hasFlags) { $Template.PrivateKeyFlagList -contains 'AllowKeyExport' } else { $null }
		SubjectName                = $Template.NameFlags
		NoRevoInCert               = if ($hasFlags) { $Template.EnrollmentFlagList -contains 'NoRevocationInformation' } else { $null }
		Supersedes                 = $Template.Supersedes
		Permissions                = $Template.Permissions
	}
	return $row
}

function Get-CATemplateRow
{
	<#
			.SYNOPSIS
				Builds the output rows for one CA: templates with valid certificates, then published
				templates without any, then with IncludeUnpublished the rest of the templates in AD.
				PublishedNames is $null when the CA has no enrollment service object in AD, and
				Published is then $null too. The CA's Counts is $null when its database could not be
				read. Issued is then $null for every row.
			#>
	param(
		[PSCustomObject]$CA,
		[AllowNull()]
		[AllowEmptyCollection()]
		[object[]]$PublishedNames,
		[hashtable]$OidLookup,
		[hashtable]$CnLookup,
		[switch]$ExcludeDeleted,
		[switch]$IssuedOnly,
		[switch]$IncludeUnpublished
	)

	$isKnown   = $null -ne $PublishedNames
	$published = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
	foreach ($name in $PublishedNames) { $null = $published.Add([string]$name) }
	$seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
	$common = @{ CAName = $CA.CAName; ComputerName = $CA.ComputerName }
	$counts = $CA.Counts
	$noneIssued = 0
	if ($null -eq $counts)
	{
		$counts = @{}
		$noneIssued = $null
	}

	foreach ($key in $counts.Keys)
	{
		$template = Resolve-TemplateIdentifier -Identifier $key -OidLookup $OidLookup -CnLookup $CnLookup
		$null = $seen.Add($template.Name)
		if ($ExcludeDeleted -and $template.IsDeleted) { continue }
		$isPublished = if ($isKnown) { $published.Contains($template.Name) } else { $null }
		New-OutputRow -Template $template -Issued $counts[$key] -Published $isPublished @common
	}
	if ($IssuedOnly) { return }

	foreach ($name in $published)
	{
		if (-not $seen.Add($name)) { continue }
		$template = Resolve-TemplateIdentifier -Identifier $name -OidLookup $OidLookup -CnLookup $CnLookup
		if ($ExcludeDeleted -and $template.IsDeleted) { continue }
		New-OutputRow -Template $template -Issued $noneIssued -Published $true @common
	}
	if (-not $IncludeUnpublished) { return }

	foreach ($name in $CnLookup.Keys)
	{
		if (-not $seen.Add($name)) { continue }
		$isPublished = if ($isKnown) { $false } else { $null }
		New-OutputRow -Template $CnLookup[$name] -Issued $noneIssued -Published $isPublished @common
	}
}

#endregion

#region --- Main ---

# Short default table in the console. Every property is still there for Select-Object,
# Format-List * and the export.
$typeDataParams = @{
	TypeName                  = $OutputTypeName
	DefaultDisplayPropertySet = @('TemplateDisplayName', 'CertificationAuthority', 'Published', 'Issued', 'ValidityPeriod')
	Force                     = $true
}
Update-TypeData @typeDataParams

# Step 1: Load template lookup tables from AD
Write-Verbose 'Loading certificate templates from Active Directory...'
$configContext = Get-ConfigurationNamingContext
$oidLookup, $cnLookup = Get-CertificateTemplatesFromAD -ConfigContext $configContext

Write-Verbose 'Loading published templates for each CA from Active Directory...'
$enrollmentServices = @(Get-EnrollmentServicesFromAD -ConfigContext $configContext)

# Step 2: Resolve CA config strings
if ($CAConfig -eq 'All')
{
	Write-Verbose 'Enumerating all enterprise CAs...'
	$caConfigStrings = Get-EnterpriseCAConfigStrings
	if ($caConfigStrings.Count -eq 0)
	{
		Write-Warning 'No CAs found in the enterprise. Falling back to the default CA.'
		$caConfigStrings = @(Get-SingleCAConfigString -Constant $CAConfigMap['Default'])
	}
}
elseif ($CAConfig.Contains('\'))
{
	$caConfigStrings = @($CAConfig)
}
elseif ($CAConfig -eq 'Prompt')
{
	if (-not (Get-Command -Name Out-GridView -ErrorAction SilentlyContinue))
	{
		throw 'CAConfig Prompt needs Out-GridView, which is not available in this session (for example on Server Core). Use -CAConfig All or Default instead.'
	}
	Write-Verbose 'Enumerating enterprise CAs for selection...'
	$allConfigs = Get-EnterpriseCAConfigStrings
	$caItems = $allConfigs | ForEach-Object {
		$parts = $_.Split('\')
		[PSCustomObject]@{
			ConfigString = $_
			Server       = $parts[0]
			CAName       = if ($parts.Count -gt 1) { $parts[1] } else { $_ }
		}
	}
	$selected = @($caItems | Out-GridView -Title 'Select Certificate Authorities to query (Ctrl+Click for multiple)' -PassThru)
	if ($selected.Count -eq 0)
	{
		throw 'No Certificate Authority was selected. Exiting.'
	}
	$caConfigStrings = @($selected | ForEach-Object { $_.ConfigString })
}
else
{
	$caConfigStrings = @(Get-SingleCAConfigString -Constant $CAConfigMap[$CAConfig])
}

# Step 3: Query each CA and count certificates by template
$caResults = [System.Collections.Generic.List[object]]::new()
$failedCAs = [System.Collections.Generic.List[string]]::new()
$caIndex   = 0

foreach ($configString in $caConfigStrings)
{
	$caIndex++
	# Config strings look like "hostname\CA Name"
	$parts        = $configString.Split('\')
	$computerName = $parts[0]
	$caName       = if ($parts.Count -gt 1) { $parts[1] } else { $configString }

	$counts     = @{}
	$pageCursor = 0
	$totalRows  = 0
	$activity   = "Querying CA $caIndex of $(@($caConfigStrings).Count): $configString"

	try
	{
		do
		{
			Write-Progress -Id 1 -Activity $activity -Status "$totalRows certificates read"
			Write-Verbose ("{0}: reading page after RequestID {1}" -f $configString, $pageCursor)

			$caViewPageParams = @{
				ConfigString  = $configString
				CountTable    = $counts
				RequestCursor = $pageCursor
				PageSize      = $PageSize
				NotAfterMax   = $(if ($PSBoundParameters.ContainsKey('NotAfterMax')) { $NotAfterMax } else { $null })
			}
			$page = Invoke-CaViewPage @caViewPageParams

			$totalRows += $page.RowsRead
			# Stop if the view didn't move forward, so a bad page can't loop forever
			if ($page.RowsRead -gt 0 -and $page.LastRequestId -le $pageCursor) { break }
			$pageCursor = $page.LastRequestId
		} while ($page.RowsRead -eq $PageSize)

		Write-Verbose ("{0}: {1} valid certificates" -f $configString, $totalRows)
	}
	catch
	{
		Write-Warning ("Could not count the certificates on CA {0}, so Issued is empty for it: {1}" -f $configString, $_.Exception.Message)
		$failedCAs.Add($configString)
		# A count from only some of the pages would be wrong
		$counts = $null
	}
	$caResults.Add([PSCustomObject]@{
			ConfigString = $configString
			CAName       = $caName
			ComputerName = $computerName
			Counts       = $counts
		})
}
Write-Progress -Id 1 -Activity 'Querying CAs' -Completed

# Step 4: Resolve template details and build output objects (one row per template per CA)
$output = [System.Collections.Generic.List[object]]::new()
foreach ($ca in $caResults)
{
	$enrollmentServiceParams = @{
		Services     = $enrollmentServices
		ComputerName = $ca.ComputerName
		CAName       = $ca.CAName
		ExactName    = $null -eq $ca.Counts
	}
	$service = Find-EnrollmentService @enrollmentServiceParams
	$publishedNames = $null
	if ($null -eq $service)
	{
		$listed = if ($null -eq $ca.Counts) { '' } else { ' Only templates with valid certificates are listed for it, and Published is empty.' }
		Write-Warning ("Could not find {0} in AD Enrollment Services, so the templates it publishes are not known.{1}" -f $ca.ConfigString, $listed)
	}
	else
	{
		$publishedNames = @($service.Templates)
	}

	$templateRowParams = @{
		CA                 = $ca
		PublishedNames     = $publishedNames
		OidLookup          = $oidLookup
		CnLookup           = $cnLookup
		ExcludeDeleted     = $ExcludeDeleted
		IssuedOnly         = $IssuedOnly
		IncludeUnpublished = $IncludeUnpublished
	}
	foreach ($row in (Get-CATemplateRow @templateRowParams)) { $output.Add($row) }
}

$output = @($output | Sort-Object -Property CertificationAuthority, @{ Expression = 'Issued'; Descending = $true }, TemplateDisplayName)

if ($failedCAs.Count -gt 0)
{
	Write-Warning ("{0} of {1} CA(s) could not be queried: {2}" -f $failedCAs.Count, @($caConfigStrings).Count, ($failedCAs -join ', '))
}
# Deleted templates have no permissions to read, so only the ones in AD count.
$unreadable = @($output |
		Where-Object { $null -eq $_.Permissions -and $cnLookup.ContainsKey($_.TemplateName) } |
		ForEach-Object { $_.TemplateName } |
		Sort-Object -Unique)
if ($unreadable.Count -gt 0)
{
	Write-Warning ("Could not read the permissions on {0} template(s), so Permissions is empty for them: {1}" -f $unreadable.Count, ($unreadable -join ', '))
}
if ($output.Count -eq 0)
{
	Write-Warning 'No matching templates or certificates were found.'
}

# Step 5: Export and/or emit to pipeline
if ($ExportPath)
{
	$ext      = [System.IO.Path]::GetExtension($ExportPath).ToLower()
	$fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ExportPath)
	Write-Verbose "Exporting results to: $fullPath"

	# Write UTF-8 with a BOM in both PowerShell 5.1 and 7, so Excel reads it correctly
	$utf8Bom = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $true
	switch ($ext)
	{
		'.csv'
		{
			# PowerShell 7 leaves out type information by default and warns about -NoTypeInformation
			$csvArgs = @{}
			if ($PSVersionTable.PSVersion.Major -lt 6) { $csvArgs['NoTypeInformation'] = $true }
			$lines = @($output | ConvertTo-Csv @csvArgs)
			[System.IO.File]::WriteAllLines($fullPath, [string[]]$lines, $utf8Bom)
		}
		'.json'
		{
			$json = ConvertTo-Json -InputObject @($output) -Depth 3
			[System.IO.File]::WriteAllText($fullPath, $json, $utf8Bom)
		}
	}

	Write-Host ("Exported {0} row(s) to {1}" -f $output.Count, $fullPath)
}

if (-not $ExportPath -or $PassThru)
{
	$output
}

if ($FailOnIncomplete)
{
	$skipped = @($failedCAs) + @($unreadable | ForEach-Object { "Permissions on template $_" })
	if ($skipped.Count -gt 0) { throw "The report is incomplete. Skipped: $($skipped -join ', ')" }
}

#endregion
