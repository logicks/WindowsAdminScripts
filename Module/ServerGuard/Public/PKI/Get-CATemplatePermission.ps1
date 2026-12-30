<#
.SYNOPSIS
	Reports who can change certificate templates in Active Directory, and who can enroll in them.

.DESCRIPTION
	Reads the permissions on the certificate templates in Active Directory and returns one object per template,
	principal and right. Someone who can change a template that a CA publishes can often get a certificate that
	lets them log on as someone else, so only PKI administrators should hold these rights.

	For each template it lists the owner and anyone who can take full control, change permissions, take
	ownership, write properties or delete the template. Read rights are left out. Add -IncludeEnroll to also
	list who can enroll and autoenroll.

	All templates are listed by default, because an unpublished template can be published later. PublishedOn
	lists the CAs that issue from a template. Add -PublishedOnly to leave out templates that no CA publishes.

	Each row has a PrincipalCategory of Privileged, BroadGroup or Other. Privileged covers SYSTEM,
	Administrators, Domain Admins, Enterprise Admins, Schema Admins, domain controllers and Cert Publishers.
	BroadGroup covers Everyone, Authenticated Users, Users, Domain Users, Domain Computers, guests and
	anonymous logons. A row is marked Risky when a broad group holds a right other than Enroll or AutoEnroll.
	Rows in the Other category are the ones to review, because they are rights that someone granted on purpose.

	The script only reads. It changes nothing in Active Directory. For the permissions on the CAs and the PKI
	containers, use Get-CAPermissionReport.ps1.

	Output properties:
		TemplateName, TemplateDisplayName, Published, PublishedOn, DistinguishedName, Principal, PrincipalSid,
		PrincipalCategory, AccessType, Right, AppliesTo, IsInherited, Risky, Note

	Right is one of Owner, FullControl, WriteDacl, WriteOwner, WriteProperty, Delete, CreateChild and
	DeleteChild, and with -IncludeEnroll also Enroll, AutoEnroll and AllExtendedRights. AppliesTo names the
	attribute or object class for WriteProperty, CreateChild and DeleteChild, or "All" when the right covers
	all of them.

.PARAMETER TemplateName
	Only report on templates whose name or display name matches one of these wildcard patterns. Also binds from
	a TemplateName property on pipeline input, so the output of Get-CATemplateDetails.ps1 can be piped in.

.PARAMETER PublishedOnly
	Only report on templates that at least one enterprise CA publishes.

.PARAMETER IncludeEnroll
	Also lists Enroll, AutoEnroll and AllExtendedRights.

.PARAMETER ExcludePrivileged
	Leaves out rows for privileged built-in principals, so the report shows only rights that were delegated to
	other accounts and groups.

.PARAMETER Server
	The domain controller to read Active Directory from. By default the script uses any domain controller in
	the current domain.

.PARAMETER FailOnIncomplete
	End with an error when the permissions on a template could not be read. Without it the script warns and
	carries on. What could be read is still returned before the error.

.PARAMETER AcceptDisclaimer
	Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
	.\Get-CATemplatePermission.ps1
	Shows who can change each certificate template.

.EXAMPLE
	.\Get-CATemplatePermission.ps1 -PublishedOnly -ExcludePrivileged
	Shows the rights that were delegated beyond the built-in admin groups, on templates that a CA publishes.

.EXAMPLE
	.\Get-CATemplatePermission.ps1 | Where-Object { $_.Risky }
	Shows broad groups such as Authenticated Users that can change a template.

.EXAMPLE
	.\Get-CATemplatePermission.ps1 -TemplateName WebServer*, *VPN* -IncludeEnroll
	Shows who can change or enroll in the matching templates.

.EXAMPLE
	.\Get-CATemplateDetails.ps1 -CAConfig All | Where-Object { $_.ExportKey } | .\Get-CATemplatePermission.ps1 -IncludeEnroll
	Shows who can change or enroll in published templates that allow the private key to be exported.

.EXAMPLE
	.\Get-CATemplatePermission.ps1 | Export-Csv -Path C:\Reports\template-permissions.csv -NoTypeInformation
	Saves the full report to a CSV file.

.EXAMPLE
	.\Get-CATemplatePermission.ps1 -FailOnIncomplete -AcceptDisclaimer
	Reports on every template and ends with an error if any permissions could not be read, for use in a scheduled
	task.

.NOTES
	Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it
	at your own risk and test it thoroughly in a non-production environment first.

	Security descriptor and ACE layout
		https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/7d4dac05-9cef-4563-a058-f108abecce1d
#>
#Requires -Version 5.1

[CmdletBinding()]
param(
	[Parameter(Position = 0, ValueFromPipelineByPropertyName = $true)]
	[ValidateNotNullOrEmpty()]
	[string[]]$TemplateName = '*',

	[switch]$PublishedOnly,

	[switch]$IncludeEnroll,

	[switch]$ExcludePrivileged,

	[string]$Server,

	[switch]$FailOnIncomplete,

	[switch]$AcceptDisclaimer
)

begin
{
	Set-StrictMode -Version Latest
	$ErrorActionPreference = 'Stop'

	$script:Cancelled = -not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)
	Register-OutputFormat -TypeName 'ServerGuard.CATemplatePermission'

	#@include adpermissions

	function Get-TemplatePublisher
	{
		# Template name -> the names of the CAs that publish it.
		param([object[]]$EnrollmentService)
		$publishers = @{}
		foreach ($service in $EnrollmentService)
		{
			$caName = Get-AdDisplayName -AdObject $service
			foreach ($name in $service.Properties['certificateTemplates'])
			{
				if (-not $publishers.ContainsKey($name)) { $publishers[$name] = [System.Collections.Generic.List[string]]::new() }
				$publishers[$name].Add($caName)
			}
		}
		return $publishers
	}

	function Test-TemplateMatch
	{
		param([object]$Template, [string[]]$Pattern)
		$displayName = Get-AdDisplayName -AdObject $Template
		foreach ($p in $Pattern)
		{
			if ($Template.Name -like $p -or $displayName -like $p) { return $true }
		}
		return $false
	}

	function ConvertTo-TemplatePermissionRow
	{
		# Turns the permissions on a template into output rows.
		param([object]$Template, [string[]]$PublishedOn, [switch]$IncludeEnroll)

		foreach ($entry in (Get-AdPermission -AdObject $Template -IncludeEnroll:$IncludeEnroll))
		{
			$category = Get-PrincipalCategory -Sid $entry.Sid
			[PSCustomObject]@{
				PSTypeName          = 'ServerGuard.CATemplatePermission'
				TemplateName        = $Template.Name
				TemplateDisplayName = Get-AdDisplayName -AdObject $Template
				Published           = [bool]$PublishedOn
				PublishedOn         = $PublishedOn -join ', '
				DistinguishedName   = $Template.DistinguishedName
				Principal           = Resolve-SidName -Sid $entry.Sid
				PrincipalSid        = $entry.Sid
				PrincipalCategory   = $category
				AccessType          = $entry.AccessType
				Right               = $entry.Right
				AppliesTo           = $entry.AppliesTo
				IsInherited         = $entry.IsInherited
				Risky               = ($entry.AccessType -eq 'Allow' -and (Test-RiskyRight -Category $category -Right $entry.Right))
				Note                = $entry.Note
			}
		}
	}

	$patterns = [System.Collections.Generic.List[string]]::new()
}

process
{
	if ($script:Cancelled) { return }
	foreach ($name in $TemplateName) { $patterns.Add($name) }
}

end
{
	# No patterns means that the pipeline was empty, so there is nothing to report on.
	if ($script:Cancelled -or $patterns.Count -eq 0) { return }

	try
	{
		$pkiBase = "CN=Public Key Services,CN=Services,$(Get-ConfigurationNamingContext)"
		$publishers = Get-TemplatePublisher -EnrollmentService @(Get-EnrollmentService -PkiBase $pkiBase)
		$adObjectParams = @{
			SearchBase      = "CN=Certificate Templates,$pkiBase"
			Scope           = 'OneLevel'
			Filter          = '(objectClass=pKICertificateTemplate)'
			ExtraProperties = 'displayName'
		}
		$templates = @(Find-AdObject @adObjectParams | Sort-Object -Property Name)
	}
	catch
	{
		throw "Could not read the certificate templates from Active Directory: $($_.Exception.Message)"
	}

	$skipped = [System.Collections.Generic.List[string]]::new()
	foreach ($template in $templates)
	{
		if (-not (Test-TemplateMatch -Template $template -Pattern $patterns)) { continue }
		$publishedOn = @(if ($publishers.ContainsKey($template.Name)) { $publishers[$template.Name] })
		if ($PublishedOnly -and $publishedOn.Count -eq 0) { continue }
		if ($null -eq $template.SecurityDescriptor)
		{
			Write-Warning "Could not read the permissions on template $($template.Name)."
			$skipped.Add($template.Name)
			continue
		}
		$rowParams = @{
			Template      = $template
			PublishedOn   = $publishedOn
			IncludeEnroll = $IncludeEnroll
		}
		ConvertTo-TemplatePermissionRow @rowParams | Where-Object { -not ($ExcludePrivileged -and $_.PrincipalCategory -eq 'Privileged') }
	}

	if ($FailOnIncomplete -and $skipped.Count -gt 0) { throw "The report is incomplete. Skipped: $($skipped -join ', ')" }
}
