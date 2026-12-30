<#
.SYNOPSIS
	Reports who can manage an ADCS CA, approve certificate requests or change the PKI in Active Directory.

.DESCRIPTION
	Reads the permissions that control an Active Directory Certificate Services (ADCS) PKI and
	returns one object per principal and right. It covers two kinds of object:

		CertificationAuthority
			The CA's own security settings: Manage CA, Issue and Manage Certificates, and the
			Auditor and Operator entries if any are set. Members of the local Administrators
			group on the CA host are listed too, because a local administrator can take full
			control of the CA. The note on Issue and Manage Certificates rows says when
			certificate manager restrictions are turned on.

		PKIObject
			The containers and objects under CN=Public Key Services that control the PKI as a
			whole: Public Key Services itself, Certificate Templates, Enrollment Services and
			each CA's enrollment service object, Certification Authorities, AIA, CDP, KRA,
			NTAuthCertificates and the OID container. Someone who can write to these can, for
			example, publish templates on a CA or add a CA to the NTAuth store.

	For the permissions on certificate templates, use Get-CATemplatePermission.ps1.

	Read rights are left out. Add -IncludeEnroll to also list Read and Enroll on the CA, and
	Enroll, AutoEnroll and AllExtendedRights on AD objects.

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
		Risky, Note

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
	Which kinds of object to report on: CA and PKIObject. Both by default.

.PARAMETER IncludeEnroll
	Also lists Read and Enroll on the CA, and Enroll, AutoEnroll and AllExtendedRights on AD
	objects.

.PARAMETER ExcludePrivileged
	Leaves out rows for privileged built-in principals, so the report shows only rights that
	were delegated to other accounts and groups.

.PARAMETER Server
	The domain controller to read Active Directory from. By default the script uses any domain
	controller in the current domain.

.PARAMETER FailOnIncomplete
	End with an error when a CA or a PKI object could not be read. Without it the script warns and carries on.
	What could be read is still returned before the error.

.PARAMETER AcceptDisclaimer
	Skips the disclaimer prompt so the script can run unattended.

.EXAMPLE
	.\Get-CAPermissionReport.ps1
	Reports on the default CA and the PKI containers.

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
	.\Get-CAPermissionReport.ps1 -CAConfig All | Export-Csv -Path C:\Reports\ca-permissions.csv -NoTypeInformation
	Saves the full report to a CSV file.

.EXAMPLE
	.\Get-CAPermissionReport.ps1 -CAConfig All -FailOnIncomplete -AcceptDisclaimer
	Reports on every CA and ends with an error if anything was left out, for use in a scheduled task.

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

	[ValidateSet('CA', 'PKIObject')]
	[string[]]$Target = @('CA', 'PKIObject'),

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

	#region --- Active Directory permissions ---

	#@include adpermissions

	#endregion

	#region --- Output rows ---

	function ConvertTo-CARightList
	{
		# Returns the CA role names an ACE grants.
		param([uint32]$Mask, [switch]$IncludeEnroll)
		foreach ($name in $script:CARights.Keys)
		{
			if ($name -in 'Read', 'Enroll' -and -not $IncludeEnroll) { continue }
			if ($Mask -band $script:CARights[$name]) { $name }
		}
	}

	function New-PermissionRow
	{
		param(
			[string]$ObjectType, [string]$ObjectName, [string]$CertificationAuthority,
			[string]$ComputerName, [string]$DistinguishedName, [string]$Sid, [string]$PrincipalName,
			[string]$AccessType, [string]$Right, [string]$AppliesTo, [bool]$IsInherited,
			[string]$Note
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
			Note                   = $Note
		}
	}

	function ConvertTo-AdPermissionRow
	{
		# Turns the permissions on an AD object into output rows.
		param(
			[object]$AdObject, [string]$ObjectType, [string]$ObjectName,
			[string]$CertificationAuthority, [string]$ComputerName
		)

		foreach ($entry in (Get-AdPermission -AdObject $AdObject -IncludeEnroll:$IncludeEnroll))
		{
			$permissionRowParams = @{
				ObjectType             = $ObjectType
				ObjectName             = $ObjectName
				CertificationAuthority = $CertificationAuthority
				ComputerName           = $ComputerName
				DistinguishedName      = $AdObject.DistinguishedName
				Sid                    = $entry.Sid
				AccessType             = $entry.AccessType
				Right                  = $entry.Right
				AppliesTo              = $entry.AppliesTo
				IsInherited            = $entry.IsInherited
				Note                   = $entry.Note
			}
			New-PermissionRow @permissionRowParams
		}
	}

	function ConvertTo-CAPermissionRow
	{
		# Turns the CA's own security descriptor into one row per principal, access type and role.
		param([byte[]]$SecurityDescriptor, [string]$CAName, [string]$ComputerName, [string]$Config, [bool]$OfficerRestricted)

		$sd = ConvertFrom-SecurityDescriptorBytes -Bytes $SecurityDescriptor
		$seen = @{}
		foreach ($ace in $sd.Aces)
		{
			if ($ace.InheritOnly) { continue }
			foreach ($right in (ConvertTo-CARightList -Mask $ace.Mask -IncludeEnroll:$IncludeEnroll))
			{
				$key = '{0}|{1}|{2}' -f $ace.Sid, $ace.AccessType, $right
				if ($seen.ContainsKey($key)) { continue }
				$seen[$key] = $true
				$note = $null
				if ($right -eq 'ManageCertificates' -and $ace.AccessType -eq 'Allow')
				{
					$note = if ($OfficerRestricted) { 'Certificate manager restrictions are on.' } else { 'Can approve, deny and revoke for every template.' }
				}
				if ($ace.IsNullDacl) { $note = 'The CA has no DACL, so everyone has full access.' }
				$permissionRowParams = @{
					ObjectType             = 'CertificationAuthority'
					ObjectName             = $CAName
					CertificationAuthority = $CAName
					ComputerName           = $ComputerName
					DistinguishedName      = $Config
					Sid                    = $ace.Sid
					AccessType             = $ace.AccessType
					Right                  = $right
					AppliesTo              = 'All'
					IsInherited            = $ace.IsInherited
					Note                   = $note
				}
				New-PermissionRow @permissionRowParams
			}
		}
	}

	#endregion

	#region --- Lookups and data access ---

	function Get-CAConfigString
	{
		param([int]$Constant)
		$certConfig = New-Object -ComObject CertificateAuthority.Config
		try { return [string]$certConfig.GetConfig($Constant) }
		finally { $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($certConfig) }
	}

	function ConvertTo-ByteArray
	{
		param($Value)
		if ($null -eq $Value) { return $null }
		if ($Value -is [byte[]]) { return , $Value }
		return , [byte[]]@($Value)
	}

	function Get-CASecurityData
	{
		<#
						.SYNOPSIS
							Reads the CA's Security value and checks whether OfficerRights is set. Uses the CA's
							admin interface first and the remote registry if the CA refuses.
						#>
		param([string]$Config, [string]$ComputerName)

		$security = $null
		$officer  = $false
		$admin = New-Object -ComObject CertificateAuthority.Admin
		try
		{
			try
			{
				$security = ConvertTo-ByteArray -Value ($admin.GetConfigEntry($Config, '', 'Security'))
				try
				{
					$officer = $null -ne $admin.GetConfigEntry($Config, '', 'OfficerRights')
				}
				catch { $officer = $false }
			}
			catch
			{
				Write-Verbose "The CA admin interface refused the read on ${Config}: $($_.Exception.Message). Trying the remote registry."
			}
		}
		finally { $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($admin) }

		if ($null -eq $security)
		{
			$base = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $ComputerName)
			try
			{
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

	function Get-LocalAdministratorMember
	{
		# Lists the direct members of the local Administrators group on a computer, with SIDs.
		param([string]$ComputerName)
		# The group name is localized, so look it up from its well-known SID
		$groupName = ([System.Security.Principal.SecurityIdentifier]'S-1-5-32-544').Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
		$group = [adsi]"WinNT://$ComputerName/$groupName,group"
		foreach ($member in @($group.Invoke('Members')))
		{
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

	function Split-CAConfig
	{
		param([string]$Config)
		$i = $Config.IndexOf('\')
		if ($i -lt 1) { throw "'$Config' is not a CA config string. Use the form host\CA name." }
		[PSCustomObject]@{ Config = $Config; ComputerName = $Config.Substring(0, $i); CAName = $Config.Substring($i + 1) }
	}

	function Resolve-CARequest
	{
		<#
						.SYNOPSIS
							Turns the CA keywords, config strings and computer names that were passed in into
							a unique list of CAs.
						#>
		param([object[]]$Requests)

		$enterprise = $null
		$out = [ordered]@{}
		foreach ($req in $Requests)
		{
			$configs = @()
			try
			{
				if ($req.Kind -eq 'Config')
				{
					$value = $req.Value
					if ($value -eq 'All')
					{
						if ($null -eq $enterprise) { $enterprise = Get-EnterpriseCAConfigStrings }
						$configs = $enterprise
						if ($configs.Count -eq 0)
						{
							Write-Warning 'No enterprise CAs were found in Active Directory.'
							$script:Skipped.Add('All enterprise CAs')
						}
					}
					elseif ($script:CAConfigMap.ContainsKey($value))
					{
						$configs = @(Get-CAConfigString -Constant $script:CAConfigMap[$value])
					}
					elseif ($value.Contains('\'))
					{
						$configs = @($value)
					}
					else
					{
						# A bare name is taken as the CA host
						$req = [PSCustomObject]@{ Kind = 'Computer'; ComputerName = $value; CAName = $null; Value = $null }
					}
				}
				if ($req.Kind -eq 'Computer')
				{
					if ($req.CAName)
					{
						$configs = @("$($req.ComputerName)\$($req.CAName)")
					}
					else
					{
						if ($null -eq $enterprise) { $enterprise = Get-EnterpriseCAConfigStrings }
						$short = $req.ComputerName.Split('.')[0]
						$configs = @($enterprise | Where-Object {
								$h = $_.Split('\')[0]
								$h -eq $req.ComputerName -or $h.Split('.')[0] -eq $short
							})
						if ($configs.Count -eq 0)
						{
							Write-Warning "No enterprise CA was found on $($req.ComputerName). Add -CAName to name it."
							$script:Skipped.Add([string]$req.ComputerName)
						}
					}
				}
			}
			catch
			{
				Write-Warning "Could not find the CA for '$($req.Value)$($req.ComputerName)': $($_.Exception.Message)"
				$script:Skipped.Add("$($req.Value)$($req.ComputerName)")
				continue
			}

			foreach ($c in $configs)
			{
				$ca = Split-CAConfig -Config $c
				$key = $ca.Config.ToLowerInvariant()
				if (-not $out.Contains($key)) { $out[$key] = $ca }
			}
		}
		return , @($out.Values)
	}

	$script:Skipped = [System.Collections.Generic.List[string]]::new()

	#endregion

	function Write-AdPermissionRow
	{
		# Returns the rows for an AD object, or warns and notes it as skipped when its permissions can't be read.
		param([hashtable]$RowParameters)
		try
		{
			foreach ($row in (ConvertTo-AdPermissionRow @RowParameters)) { & $emit $row }
		}
		catch
		{
			$dn = $RowParameters.AdObject.DistinguishedName
			Write-Warning "Could not read the permissions on ${dn}: $($_.Exception.Message)"
			$script:Skipped.Add($dn)
		}
	}
}

process
{
	if ($script:Cancelled) { return }
	if ($PSCmdlet.ParameterSetName -eq 'Computer')
	{
		foreach ($c in $ComputerName)
		{
			if ($c) { $script:CARequests.Add([PSCustomObject]@{ Kind = 'Computer'; ComputerName = $c; CAName = $CAName; Value = $null }) }
		}
	}
	else
	{
		foreach ($c in $CAConfig)
		{
			if ($c) { $script:CARequests.Add([PSCustomObject]@{ Kind = 'Config'; Value = $c; ComputerName = $null; CAName = $null }) }
		}
	}
}

end
{
	if ($script:Cancelled) { return }

	#region --- Main ---

	# Short default table in the console. Every property is still on the objects.
	$typeDataParams = @{
		TypeName                  = $script:OutputTypeName
		DefaultDisplayPropertySet = @('ObjectName', 'Principal', 'AccessType', 'Right', 'AppliesTo')
		Force                     = $true
	}
	Update-TypeData @typeDataParams

	$emit = {
		param($Row)
		if ($ExcludePrivileged -and $Row.PrincipalCategory -eq 'Privileged') { return }
		$Row
	}

	$configContext = $null
	$enrollmentServices = @()
	if ($Target -contains 'PKIObject')
	{
		try
		{
			$configContext = Get-ConfigurationNamingContext
			$pkiBase = "CN=Public Key Services,CN=Services,$configContext"
			$enrollmentServices = @(Get-EnrollmentService -PkiBase $pkiBase)
		}
		catch
		{
			Write-Warning "Could not read Active Directory, so the PKI objects are left out: $($_.Exception.Message)"
			$script:Skipped.Add('Active Directory')
			$configContext = $null
		}
	}

	# Step 1: the CA's own permissions and local administrators
	if ($Target -contains 'CA')
	{
		$cas = Resolve-CARequest -Requests $script:CARequests.ToArray()
		foreach ($ca in $cas)
		{
			Write-Verbose "Reading permissions on $($ca.Config)..."
			try
			{
				$data = Get-CASecurityData -Config $ca.Config -ComputerName $ca.ComputerName
				$cAPermissionRowParams = @{
					SecurityDescriptor = $data.Security
					CAName             = $ca.CAName
					ComputerName       = $ca.ComputerName
					Config             = $ca.Config
					OfficerRestricted  = $data.OfficerRestricted
				}
				foreach ($row in (ConvertTo-CAPermissionRow @cAPermissionRowParams))
				{
					& $emit $row
				}
			}
			catch
			{
				Write-Warning "Could not read the permissions on $($ca.Config): $($_.Exception.Message)"
				$script:Skipped.Add($ca.Config)
				continue
			}

			try
			{
				foreach ($m in @(Get-LocalAdministratorMember -ComputerName $ca.ComputerName))
				{
					$permissionRowParams2 = @{
						ObjectType             = 'CertificationAuthority'
						ObjectName             = $ca.CAName
						CertificationAuthority = $ca.CAName
						ComputerName           = $ca.ComputerName
						DistinguishedName      = $ca.Config
						Sid                    = $m.Sid
						PrincipalName          = $m.Name
						AccessType             = 'Allow'
						Right                  = 'LocalAdministrator'
						AppliesTo              = 'All'
						IsInherited            = $false
						Note                   = 'Local administrators on the CA host can take full control of the CA.'
					}
					$row = New-PermissionRow @permissionRowParams2
					& $emit $row
				}
			}
			catch
			{
				Write-Warning "Could not list the local Administrators group on $($ca.ComputerName): $($_.Exception.Message)"
				$script:Skipped.Add("Local Administrators on $($ca.ComputerName)")
			}
		}
	}

	if ($null -ne $configContext)
	{
		$pkiBase = "CN=Public Key Services,CN=Services,$configContext"

		# Step 2: containers and objects that control the PKI as a whole
		foreach ($prefix in $script:PkiContainers)
		{
			$dn = "$prefix$pkiBase"
			try
			{
				$obj = @(Find-AdObject -SearchBase $dn -Scope Base)
			}
			catch
			{
				# 0x80072030: there is no such object, so nothing is missing from the report.
				if ($_.Exception.GetBaseException().HResult -eq -2147016656)
				{
					Write-Verbose "Skipping ${dn}: $($_.Exception.Message)"
				}
				else
				{
					Write-Warning "Could not read ${dn}: $($_.Exception.Message)"
					$script:Skipped.Add($dn)
				}
				continue
			}
			foreach ($o in $obj)
			{
				$adPermissionRowParams = @{
					AdObject   = $o
					ObjectType = 'PKIObject'
					ObjectName = $o.Name
				}
				Write-AdPermissionRow -RowParameters $adPermissionRowParams
			}
		}
		foreach ($svc in $enrollmentServices)
		{
			$caName = Get-AdDisplayName -AdObject $svc
			$host_ = if ($svc.Properties['dNSHostName'].Count -gt 0) { $svc.Properties['dNSHostName'][0] } else { $null }
			$adPermissionRowParams2 = @{
				AdObject               = $svc
				ObjectType             = 'PKIObject'
				ObjectName             = $svc.Name
				CertificationAuthority = $caName
				ComputerName           = $host_
			}
			Write-AdPermissionRow -RowParameters $adPermissionRowParams2
		}
	}

	if ($script:Skipped.Count -gt 0)
	{
		$skippedText = ($script:Skipped | Select-Object -Unique) -join ', '
		if ($FailOnIncomplete) { throw "The report is incomplete. Skipped: $skippedText" }
		Write-Warning "Skipped: $skippedText"
	}

	#endregion
}
