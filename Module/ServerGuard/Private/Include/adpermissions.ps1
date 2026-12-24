# ---- Permissions on PKI objects in Active Directory ----
# Used by the commands that report who can change certificate templates and the other PKI objects. The script that
# includes this has a -Server parameter for the domain controller to read from.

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

function ConvertFrom-SidBytes
{
	# Converts a binary SID at Offset to its S-1-... string form.
	param([byte[]]$Bytes, [int]$Offset)
	$subCount = $Bytes[$Offset + 1]
	[uint64]$authority = 0
	for ($i = 2; $i -le 7; $i++) { $authority = ($authority -shl 8) + $Bytes[$Offset + $i] }
	$parts = [System.Collections.Generic.List[string]]::new()
	$parts.Add("S-$($Bytes[$Offset])-$authority")
	for ($i = 0; $i -lt $subCount; $i++)
	{
		$parts.Add([string][System.BitConverter]::ToUInt32($Bytes, $Offset + 8 + 4 * $i))
	}
	return $parts -join '-'
}

function ConvertFrom-SecurityDescriptorBytes
{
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
	if ($daclPresent -and $daclOffset -eq 0)
	{
		# A NULL DACL grants everyone full access
		$aces.Add([PSCustomObject]@{
				AccessType = 'Allow'; Mask = [uint32]::MaxValue; ObjectType = $null
				IsInherited = $false; InheritOnly = $false; Sid = 'S-1-1-0'; IsNullDacl = $true
			})
	}
	elseif ($daclPresent)
	{
		$aceCount = [System.BitConverter]::ToUInt16($Bytes, $daclOffset + 4)
		$pos = $daclOffset + 8
		for ($n = 0; $n -lt $aceCount; $n++)
		{
			$aceType  = $Bytes[$pos]
			$aceFlags = $Bytes[$pos + 1]
			$aceSize  = [System.BitConverter]::ToUInt16($Bytes, $pos + 2)
			if ($aceSize -lt 8) { throw 'The security descriptor has a malformed ACE.' }

			# 0 allow, 1 deny, 5 allow object, 6 deny object, 9 and 10 callback, 11 and 12 callback object
			$isObject = $aceType -in 5, 6, 11, 12
			$isAllow  = $aceType -in 0, 5, 9, 11
			if ($aceType -in 0, 1, 5, 6, 9, 10, 11, 12)
			{
				$mask = [System.BitConverter]::ToUInt32($Bytes, $pos + 4)
				$sidPos = $pos + 8
				$objectType = $null
				if ($isObject)
				{
					$objFlags = [System.BitConverter]::ToUInt32($Bytes, $pos + 8)
					$sidPos = $pos + 12
					if ($objFlags -band 1)
					{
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

function Get-PrincipalCategory
{
	param([string]$Sid)
	foreach ($p in $script:PrivilegedSidPatterns) { if ($Sid -match $p) { return 'Privileged' } }
	foreach ($p in $script:BroadSidPatterns) { if ($Sid -match $p) { return 'BroadGroup' } }
	return 'Other'
}

function ConvertTo-AdRightList
{
	# Returns one entry per management right an AD ACE grants, with what it applies to.
	param([object]$Ace, [switch]$IncludeEnroll)

	$mask = [uint32]$Ace.Mask
	$appliesTo = 'All'
	if ($null -ne $Ace.ObjectType) { $appliesTo = Resolve-AdGuidName -Guid $Ace.ObjectType }

	if (($mask -band $script:GENERIC_ALL_BIT) -or (($mask -band $script:AD_GENERIC_ALL) -eq $script:AD_GENERIC_ALL))
	{
		return , @([PSCustomObject]@{ Right = 'FullControl'; AppliesTo = $appliesTo })
	}

	$list = [System.Collections.Generic.List[object]]::new()
	if ($mask -band $script:AD_WRITE_DAC)   { $list.Add([PSCustomObject]@{ Right = 'WriteDacl';  AppliesTo = 'All' }) }
	if ($mask -band $script:AD_WRITE_OWNER) { $list.Add([PSCustomObject]@{ Right = 'WriteOwner'; AppliesTo = 'All' }) }
	if ($mask -band ($script:AD_DELETE -bor $script:AD_DELETE_TREE))
	{
		$list.Add([PSCustomObject]@{ Right = 'Delete'; AppliesTo = 'All' })
	}
	if ($mask -band $script:GENERIC_WRITE_BIT)
	{
		$list.Add([PSCustomObject]@{ Right = 'WriteProperty'; AppliesTo = 'All' })
	}
	elseif ($mask -band $script:AD_WRITE_PROP)
	{
		$list.Add([PSCustomObject]@{ Right = 'WriteProperty'; AppliesTo = $appliesTo })
	}
	if ($mask -band $script:AD_CREATE_CHILD) { $list.Add([PSCustomObject]@{ Right = 'CreateChild'; AppliesTo = $appliesTo }) }
	if ($mask -band $script:AD_DELETE_CHILD) { $list.Add([PSCustomObject]@{ Right = 'DeleteChild'; AppliesTo = $appliesTo }) }

	if ($IncludeEnroll -and ($mask -band $script:AD_EXTENDED_RIGHT))
	{
		if ($null -eq $Ace.ObjectType)
		{
			$list.Add([PSCustomObject]@{ Right = 'AllExtendedRights'; AppliesTo = 'All' })
		}
		elseif ($Ace.ObjectType -eq $script:EnrollGuid)
		{
			$list.Add([PSCustomObject]@{ Right = 'Enroll'; AppliesTo = 'All' })
		}
		elseif ($Ace.ObjectType -eq $script:AutoEnrollGuid)
		{
			$list.Add([PSCustomObject]@{ Right = 'AutoEnroll'; AppliesTo = 'All' })
		}
	}
	return , $list.ToArray()
}

function Test-RiskyRight
{
	param([string]$Category, [string]$Right)
	return ($Category -eq 'BroadGroup' -and $Right -notin 'Read', 'Enroll', 'AutoEnroll')
}

function Get-AdPermission
{
	# The owner of an AD object, then one entry per principal, access type and right. A right granted by several ACEs
	# is listed once, and counts as inherited only if every ACE that grants it is inherited.
	param([object]$AdObject, [switch]$IncludeEnroll)

	$sd = ConvertFrom-SecurityDescriptorBytes -Bytes $AdObject.SecurityDescriptor
	if ($sd.Owner)
	{
		[PSCustomObject]@{ Sid = $sd.Owner; AccessType = 'Allow'; Right = 'Owner'; AppliesTo = 'All'; IsInherited = $false; Note = $null }
	}

	$entries = [ordered]@{}
	foreach ($ace in $sd.Aces)
	{
		# Inherit-only entries apply to child objects, not this one
		if ($ace.InheritOnly) { continue }
		foreach ($r in (ConvertTo-AdRightList -Ace $ace -IncludeEnroll:$IncludeEnroll))
		{
			$key = '{0}|{1}|{2}|{3}' -f $ace.Sid, $ace.AccessType, $r.Right, $r.AppliesTo
			if ($entries.Contains($key))
			{
				if (-not $ace.IsInherited) { $entries[$key].IsInherited = $false }
				continue
			}
			$note = if ($ace.IsNullDacl) { 'The object has no DACL, so everyone has full access.' } else { $null }
			$entries[$key] = [PSCustomObject]@{
				Sid         = $ace.Sid
				AccessType  = $ace.AccessType
				Right       = $r.Right
				AppliesTo   = $r.AppliesTo
				IsInherited = $ace.IsInherited
				Note        = $note
			}
		}
	}
	$entries.Values
}

function Get-LdapPath
{
	param([string]$DistinguishedName)
	if ($Server) { return "LDAP://$Server/$DistinguishedName" }
	return "LDAP://$DistinguishedName"
}

function Get-ConfigurationNamingContext
{
	$root = [adsi](Get-LdapPath -DistinguishedName 'RootDSE')
	return [string]$root.Properties['configurationNamingContext'][0]
}

function Get-SchemaNamingContext
{
	$root = [adsi](Get-LdapPath -DistinguishedName 'RootDSE')
	return [string]$root.Properties['schemaNamingContext'][0]
}

function Find-AdObject
{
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
	try
	{
		foreach ($result in $results)
		{
			$p = $result.Properties
			$extra = @{}
			foreach ($name in $ExtraProperties)
			{
				# Get-AdValues keeps an empty or single value as an array, which callers count and index.
				$extra[$name] = Get-AdValues -Properties $p -Name $name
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
	finally
	{
		$results.Dispose()
		$searcher.Dispose()
	}
}

function Resolve-AdGuidName
{
	# Names an attribute, class, property set or extended right GUID from the schema.
	param([guid]$Guid)
	$key = $Guid.ToString()
	if ($script:GuidNameCache.ContainsKey($key)) { return $script:GuidNameCache[$key] }

	$name = $key
	try
	{
		$escaped = -join ($Guid.ToByteArray() | ForEach-Object { '\{0:x2}' -f $_ })
		$adObjectParams = @{
			SearchBase      = (Get-SchemaNamingContext)
			Scope           = 'OneLevel'
			Filter          = "(schemaIDGUID=$escaped)"
			ExtraProperties = 'lDAPDisplayName'
		}
		$schema = Find-AdObject @adObjectParams
		$hit = @($schema | Select-Object -First 1)
		if ($hit.Count -gt 0 -and $hit[0].Properties['lDAPDisplayName'].Count -gt 0)
		{
			$name = $hit[0].Properties['lDAPDisplayName'][0]
		}
		else
		{
			$adObjectParams2 = @{
				SearchBase      = "CN=Extended-Rights,$(Get-ConfigurationNamingContext)"
				Scope           = 'OneLevel'
				Filter          = "(rightsGuid=$key)"
				ExtraProperties = 'displayName'
			}
			$rights = Find-AdObject @adObjectParams2
			$hit = @($rights | Select-Object -First 1)
			if ($hit.Count -gt 0 -and $hit[0].Properties['displayName'].Count -gt 0)
			{
				$name = $hit[0].Properties['displayName'][0]
			}
		}
	}
	catch
	{
		Write-Verbose "Could not look up GUID ${key}: $($_.Exception.Message)"
	}
	$script:GuidNameCache[$key] = $name
	return $name
}

function Get-EnrollmentService
{
	# The enrollment service object of every enterprise CA, with the templates each one publishes.
	param([string]$PkiBase)
	$adObjectParams = @{
		SearchBase      = "CN=Enrollment Services,$PkiBase"
		Scope           = 'OneLevel'
		Filter          = '(objectClass=pKIEnrollmentService)'
		ExtraProperties = @('displayName', 'dNSHostName', 'certificateTemplates')
	}
	Find-AdObject @adObjectParams
}

function Get-AdDisplayName
{
	param([object]$AdObject)
	if ($AdObject.Properties['displayName'].Count -gt 0) { return $AdObject.Properties['displayName'][0] }
	return $AdObject.Name
}
