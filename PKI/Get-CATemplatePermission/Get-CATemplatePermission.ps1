# This file is generated from Module/ServerGuard/Public/PKI/Get-CATemplatePermission.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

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

function Register-OutputFormat
{
	# Makes sure PowerShell knows the table view for an output type. The module loads its views from the Formats
	# folder when it is imported, so this does nothing there. A standalone script carries the views it needs in
	# $OutputFormats (added by Module/build.ps1) and loads them for the current session.
	param(
		[Parameter(Mandatory = $true)]
		[string[]]$TypeName
	)
	# GetValue returns $null when the variable is missing, without adding an error to the caller's -ErrorVariable.
	$formats = $ExecutionContext.SessionState.PSVariable.GetValue('OutputFormats')
	foreach ($t in $TypeName)
	{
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

$OutputFormats = @{
    'ServerGuard.CATemplatePermission' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.CATemplatePermission</Name>
            <ViewSelectedBy><TypeName>ServerGuard.CATemplatePermission</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>TemplateDisplayName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Principal</Label></TableColumnHeader>
                    <TableColumnHeader><Label>AccessType</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Right</Label></TableColumnHeader>
                    <TableColumnHeader><Label>AppliesTo</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>TemplateDisplayName</PropertyName></TableColumnItem>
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
	Register-OutputFormat -TypeName 'ServerGuard.CATemplatePermission'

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
