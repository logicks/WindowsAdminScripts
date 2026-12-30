# Pester 5 tests for the PKI commands that read Active Directory, certificate stores and CA settings, export CSV files
# and check LDAPS certificates. No CA or domain is needed. Most tests run the real functions from the source files.

BeforeAll {
	$moduleRoot = Join-Path -Path $PSScriptRoot -ChildPath '..\ServerGuard'
	Import-Module -Name (Join-Path -Path $moduleRoot -ChildPath 'ServerGuard.psd1') -Force -DisableNameChecking

	. (Join-Path -Path $moduleRoot -ChildPath 'Private\Expand-Include.ps1')

	function Get-SourceStatement
	{
		# The text of the one statement in a PKI command that the filter picks.
		param([string]$Command, [scriptblock]$Filter)
		$file = (Resolve-Path -Path (Join-Path -Path $moduleRoot -ChildPath "Public\PKI\$Command.ps1")).ProviderPath
		$text = Expand-Include -Text ([IO.File]::ReadAllText($file)) -IncludeFolder (Join-Path -Path $moduleRoot -ChildPath 'Private\Include')
		$ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$null)
		$found = @($ast.FindAll($Filter, $true))
		if ($found.Count -ne 1) { throw "Expected one statement in $Command, found $($found.Count)." }
		return $found[0].Extent.Text
	}

	function Get-CommandText
	{
		# The source text of a PKI command, from the module or its standalone script, with the includes filled in.
		param([string]$Command, [string]$Source)
		if ($Source -eq 'module') { $file = Join-Path -Path $moduleRoot -ChildPath "Public\PKI\$Command.ps1" }
		else { $file = Join-Path -Path $PSScriptRoot -ChildPath "..\..\PKI\$Command\$Command.ps1" }
		$text = [IO.File]::ReadAllText((Resolve-Path -Path $file).ProviderPath)
		return Expand-Include -Text $text -IncludeFolder (Join-Path -Path $moduleRoot -ChildPath 'Private\Include')
	}

	function New-TestCommand
	{
		# Turns command text into something that can be run, inside the module or as a script file.
		param([string]$Text, [string]$Source, [string]$Name)
		if ($Source -eq 'module') { return (Get-Module -Name ServerGuard).NewBoundScriptBlock([scriptblock]::Create($Text)) }
		$file = Join-Path -Path $TestDrive -ChildPath "$Name.ps1"
		Set-Content -LiteralPath $file -Value $Text -Encoding UTF8
		return $file
	}

	function Set-FunctionStub
	{
		# Replaces functions in command text. A function that isn't in the text, because the module holds it in a
		# file of its own, is added at the start of the command and hides the module's copy.
		param([string]$Text, [hashtable]$Stubs)
		$ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$null, [ref]$null)
		$functions = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $Stubs.ContainsKey($n.Name) }, $true))
		$added = @($Stubs.Keys | Where-Object { $functions.Name -notcontains $_ } | ForEach-Object { $Stubs[$_] })
		foreach ($function in @($functions | Sort-Object -Property { $_.Extent.StartOffset } -Descending))
		{
			$length = $function.Extent.EndOffset - $function.Extent.StartOffset
			$Text = $Text.Remove($function.Extent.StartOffset, $length).Insert($function.Extent.StartOffset, $Stubs[$function.Name])
		}
		if ($added.Count -gt 0)
		{
			$start = [regex]::Match($Text, '(?m)^\s*Set-StrictMode -Version Latest\r?$')
			if (-not $start.Success) { throw 'The command has no Set-StrictMode line to add stubs after.' }
			$Text = $Text.Insert($start.Index + $start.Length, "`n" + ($added -join "`n") + "`n")
		}
		return $Text
	}

	function ConvertTo-SampleDescriptor
	{
		param([string]$Sddl)
		$descriptor = New-Object -TypeName System.Security.AccessControl.RawSecurityDescriptor -ArgumentList $Sddl
		$bytes = New-Object -TypeName 'byte[]' -ArgumentList $descriptor.BinaryLength
		$descriptor.GetBinaryForm($bytes, 0)
		return , $bytes
	}

	function New-SampleObject
	{
		# An object as Find-AdObject returns it. Without Sddl its permissions could not be read.
		param([string]$Name, [string]$DisplayName, [string]$Sddl, [string[]]$Template = @())
		[PSCustomObject]@{
			DistinguishedName  = "CN=$Name,DC=lab"
			Name               = $Name
			SecurityDescriptor = if ($Sddl) { ConvertTo-SampleDescriptor -Sddl $Sddl } else { $null }
			Properties         = @{
				displayName          = [string[]]@($DisplayName | Where-Object { $_ })
				dNSHostName          = [string[]]@('ca01.lab')
				certificateTemplates = $Template
			}
		}
	}
}

BeforeDiscovery {
	$inDomain = [bool](Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain
}

Describe '<Command> attribute reading (<Source>)' -ForEach @(
	@{ Command = 'Get-CATemplatePermission'; Source = 'module' }
	@{ Command = 'Get-CATemplatePermission'; Source = 'standalone' }
	@{ Command = 'Get-CAPermissionReport'; Source = 'module' }
	@{ Command = 'Get-CAPermissionReport'; Source = 'standalone' }
) {
	BeforeAll {
		# Takes the real Find-AdObject and what it calls. The module keeps Get-AdValues in a file of its own.
		$text = Get-CommandText -Command $Command -Source $Source
		$ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$null)
		$names = @('Find-AdObject', 'Get-LdapPath') + @(if ($Source -eq 'standalone') { 'Get-AdValues' })
		$functions = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $names -contains $n.Name }, $true))
		$functions.Count | Should -Be $names.Count
		$finder = @(
			'param($SearchBase, $Filter, $ExtraProperties, $Server)'
			'Set-StrictMode -Version Latest'
			'$ErrorActionPreference = ''Stop'''
			$functions | ForEach-Object { $_.Extent.Text }
			'Find-AdObject -SearchBase $SearchBase -Scope Base -Filter $Filter -ExtraProperties $ExtraProperties'
		) -join "`n"
	}

	Context 'on search results made here' {
		BeforeAll {
			# Only the searcher itself is replaced. The results are the same types that a real search returns.
			$create = '[System.DirectoryServices.DirectorySearcher]::new([adsi](Get-LdapPath -DistinguishedName $SearchBase), $Filter)'
			($finder.Length - $finder.Replace($create, '').Length) | Should -Be $create.Length
			$find = New-TestCommand -Text $finder.Replace($create, '$global:SampleSearcher') -Source $Source -Name "$Command-find"

			$members = [System.Reflection.BindingFlags]'Instance, Public, NonPublic'
			$collectionType = [System.DirectoryServices.ResultPropertyCollection]
			$valuesConstructor = [System.DirectoryServices.ResultPropertyValueCollection].GetConstructor($members, $null, [type[]]@([object[]]), $null)
			$add = $collectionType.GetMethod('Add', $members, $null, [type[]]@([string], [System.DirectoryServices.ResultPropertyValueCollection]), $null)
			$properties = [Activator]::CreateInstance($collectionType, $true)
			$descriptor = ConvertTo-SampleDescriptor -Sddl 'O:SYD:(A;;WD;;;AU)'
			$attributes = @{
				distinguishedname    = [object[]]@('CN=WebServer,DC=lab')
				name                 = [object[]]@('WebServer')
				ntsecuritydescriptor = [object[]]@(, $descriptor)
				emptyvalue           = [object[]]@()
				singlevalue          = [object[]]@('Web Server')
				singlenumber         = [object[]]@(131680)
				multiplevalue        = [object[]]@('User', 'Machine', 'WebServer')
			}
			foreach ($name in $attributes.Keys)
			{
				$values = $valuesConstructor.Invoke([object[]]@(, $attributes[$name]))
				[void]$add.Invoke($properties, [object[]]@($name, $values))
			}

			$found = New-Object -TypeName System.Collections.ArrayList
			[void]$found.Add([PSCustomObject]@{ Properties = $properties })
			$found | Add-Member -MemberType ScriptMethod -Name Dispose -Value { }
			$global:SampleSearcher = [PSCustomObject]@{
				SearchScope = $null; PageSize = 0; SecurityMasks = $null; Results = $found
				PropertiesToLoad = New-Object -TypeName System.Collections.Specialized.StringCollection
			}
			$global:SampleSearcher | Add-Member -MemberType ScriptMethod -Name FindAll -Value { return , $this.Results }
			$global:SampleSearcher | Add-Member -MemberType ScriptMethod -Name Dispose -Value { }

			$findParams = @{
				SearchBase      = 'CN=WebServer,DC=lab'
				Filter          = '(objectClass=*)'
				ExtraProperties = @('missingValue', 'emptyValue', 'singleValue', 'singleNumber', 'multipleValue')
				Server          = ''
			}
			$object = & $find @findParams
		}

		AfterAll {
			Remove-Variable -Name SampleSearcher -Scope Global -ErrorAction SilentlyContinue
		}

		It 'returns <Attribute> as a string array with <Expected.Count> values' -ForEach @(
			@{ Attribute = 'missingValue'; Expected = @() }
			@{ Attribute = 'emptyValue'; Expected = @() }
			@{ Attribute = 'singleValue'; Expected = @('Web Server') }
			@{ Attribute = 'singleNumber'; Expected = @('131680') }
			@{ Attribute = 'multipleValue'; Expected = @('User', 'Machine', 'WebServer') }
		) {
			Set-StrictMode -Version Latest
			$value = $object.Properties[$Attribute]
			, $value | Should -BeOfType [string[]]
			$value.Count | Should -Be $Expected.Count
			for ($i = 0; $i -lt $Expected.Count; $i++) { $value[$i] | Should -BeExactly $Expected[$i] }
		}

		It 'returns the name, distinguished name and whole security descriptor' {
			@($object).Count | Should -Be 1
			$object.Name | Should -BeExactly 'WebServer'
			$object.DistinguishedName | Should -BeExactly 'CN=WebServer,DC=lab'
			$object.SecurityDescriptor | Should -Be $descriptor
		}

		It 'asks the search for every attribute it reads' {
			foreach ($name in @('distinguishedName', 'name', 'nTSecurityDescriptor') + $findParams.ExtraProperties)
			{
				$global:SampleSearcher.PropertiesToLoad.Contains($name) | Should -BeTrue
			}
		}
	}

	# Runs on a domain member only. It reads objects that every domain has, and the PKI objects if there are any.
	Context 'on live Active Directory objects' -Skip:(-not $inDomain) {
		It 'returns the same values as a plain search' {
			$find = New-TestCommand -Text $finder -Source $Source -Name "$Command-live"
			$configuration = [string]([adsi]'LDAP://RootDSE').Properties['configurationNamingContext'][0]
			$pki = "CN=Public Key Services,CN=Services,$configuration"
			$paths = New-Object -TypeName 'System.Collections.Generic.List[string]'
			$paths.Add($configuration)
			foreach ($container in "CN=Enrollment Services,$pki", "CN=Certificate Templates,$pki")
			{
				$path = "LDAP://$container"
				if (-not [System.DirectoryServices.DirectoryEntry]::Exists($path)) { continue }
				$search = New-Object -TypeName System.DirectoryServices.DirectorySearcher -ArgumentList @([adsi]$path, '(objectClass=*)')
				$search.SearchScope = 'OneLevel'
				foreach ($result in $search.FindAll()) { $paths.Add([string]$result.Properties['distinguishedName'][0]) }
			}

			$attributes = @('objectClass', 'cn', 'displayName', 'certificateTemplates', 'pKIExtendedKeyUsage', 'msPKI-Certificate-Application-Policy', 'description')
			foreach ($path in $paths)
			{
				$object = & $find -SearchBase $path -Filter '(objectClass=*)' -ExtraProperties $attributes -Server ''
				$plain = New-Object -TypeName System.DirectoryServices.DirectorySearcher -ArgumentList @([adsi]"LDAP://$path", '(objectClass=*)', [string[]]$attributes, 'Base')
				$expected = $plain.FindOne().Properties
				foreach ($attribute in $attributes)
				{
					$value = $object.Properties[$attribute]
					, $value | Should -BeOfType [string[]] -Because "$attribute of $path"
					$value.Count | Should -Be $expected[$attribute].Count -Because "$attribute of $path"
					for ($i = 0; $i -lt $value.Count; $i++) { $value[$i] | Should -BeExactly ([string]$expected[$attribute][$i]) }
				}
			}
		}
	}
}
Describe 'Get-CATemplateDetails CSV export' {
	BeforeAll {
		$getSourceStatementParams = @{
			Command = 'Get-CATemplateDetails'
			Filter  = { param($n) $n -is [System.Management.Automation.Language.StatementBlockAst] -and $n.Parent -is [System.Management.Automation.Language.SwitchStatementAst] -and $n.Extent.Text -match 'WriteAllLines' }
		}
		$block = Get-SourceStatement @getSourceStatementParams
		$export = [scriptblock]::Create($block.Trim().TrimStart('{').TrimEnd('}'))
		$utf8Bom = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $true
	}

	It 'writes an empty file when nothing matched' {
		$fullPath = Join-Path -Path $TestDrive -ChildPath 'empty.csv'
		$output = @()
		. $export
		Test-Path -Path $fullPath | Should -BeTrue
		@(Get-Content -Path $fullPath).Count | Should -Be 0
	}

	It 'writes a header and one line per row' {
		$fullPath = Join-Path -Path $TestDrive -ChildPath 'rows.csv'
		$output = @([PSCustomObject]@{ Template = 'User' })
		. $export
		@(Import-Csv -Path $fullPath).Template | Should -Be 'User'
		@(Get-Content -Path $fullPath).Count | Should -Be 2
	}
}

Describe 'Get-DomainControllerCertificate name check' {
	BeforeAll {
		$dnsName = [System.Net.Dns]::GetHostEntry('localhost').HostName
		$standalone = (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\..\PKI\Get-DomainControllerCertificate\Get-DomainControllerCertificate.ps1')).ProviderPath

		function New-AliasCommand
		{
			# The command with name lookups answered here, so it can check a full name that no DNS server knows.
			param([string]$Source, [string]$CanonicalName)
			$text = Get-CommandText -Command 'Get-DomainControllerCertificate' -Source $Source
			$lookups = @{
				'$tcp.BeginConnect($Server, '                      = '$tcp.BeginConnect(''127.0.0.1'', '
				'[System.Net.Dns]::GetHostEntry($Server).HostName' = "'$CanonicalName'"
			}
			foreach ($lookup in $lookups.Keys)
			{
				($text.Length - $text.Replace($lookup, '').Length) | Should -Be $lookup.Length
				$text = $text.Replace($lookup, $lookups[$lookup])
			}
			return New-TestCommand -Text $text -Source $Source -Name 'alias'
		}

		function Get-NameFinding
		{
			# Serves a certificate for one name on a local port and returns the name findings for the server given.
			# With CanonicalName, the server is an alias: it connects to this computer and DNS returns CanonicalName.
			param([string[]]$CertificateName, [string]$Server, [string]$Source, [string]$CanonicalName)
			$listener = New-Object -TypeName System.Net.Sockets.TcpListener -ArgumentList @([System.Net.IPAddress]::Loopback, 0)
			$listener.Start()
			$runspace = [powershell]::Create()
			try
			{
				[void]$runspace.AddScript({
						param($Listener, $Names)
						$rsa = [System.Security.Cryptography.RSA]::Create(2048)
						$request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$($Names[0])", $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
						$san = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
						foreach ($name in $Names) { $san.AddDnsName($name) }
						$request.CertificateExtensions.Add($san.Build())
						$created = $request.CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddDays(200))
						$pfx = $created.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, 'test')
						$certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($pfx, 'test')
						$client = $Listener.AcceptTcpClient()
						$stream = [System.Net.Security.SslStream]::new($client.GetStream())
						$stream.AuthenticateAsServer($certificate)
						# Wait for the client to close, so the handshake isn't cut off.
						try { [void]$stream.ReadByte() } catch { $null = $_ }
						$client.Close()
						$certificate.Dispose()
					}).AddArgument($listener).AddArgument($CertificateName)
				$handle = $runspace.BeginInvoke()
				$ldapsParams = @{
					ComputerName     = $Server
					Port             = $listener.LocalEndpoint.Port
					TimeoutSeconds   = 20
					AcceptDisclaimer = $true
				}
				$command = if ($Source -eq 'module') { 'Get-DomainControllerCertificate' } else { $standalone }
				if ($CanonicalName) { $command = New-AliasCommand -Source $Source -CanonicalName $CanonicalName }
				$row = & $command @ldapsParams
				[void]$handle.AsyncWaitHandle.WaitOne(5000)
				$row.Thumbprint | Should -Not -BeNullOrEmpty
				return @($row.Findings | Where-Object { $_ -match 'is not in the certificate' })
			}
			finally
			{
				$listener.Stop()
				$runspace.Dispose()
			}
		}
	}

	It 'accepts a short name that is in the certificate (<_>)' -ForEach @('module', 'standalone') {
		@(Get-NameFinding -CertificateName 'localhost' -Server 'localhost' -Source $_).Count | Should -Be 0
	}

	It 'flags <Server> when only the name DNS returns is in the certificate (<Source>)' -ForEach @(
		@{ Server = 'localhost'; Source = 'module' }
		@{ Server = 'localhost'; Source = 'standalone' }
		@{ Server = 'localhost.'; Source = 'module' }
		@{ Server = 'localhost.'; Source = 'standalone' }
	) {
		if ($dnsName -eq 'localhost') { Set-ItResult -Skipped -Because 'DNS returns localhost for itself here' }
		$found = @(Get-NameFinding -CertificateName $dnsName -Server $Server -Source $Source)
		$found.Count | Should -Be 1
		$found[0] | Should -Match '^High: The name localhost is not in the certificate'
		$found[0] | Should -Match ([regex]::Escape("does match $dnsName"))
	}

	It 'flags a full alias when the certificate has only the canonical name (<_>)' -ForEach @('module', 'standalone') {
		$found = @(Get-NameFinding -CertificateName 'dc01.contoso.com' -Server 'ldap.contoso.com' -CanonicalName 'dc01.contoso.com' -Source $_)
		$found.Count | Should -Be 1
		$found[0] | Should -Match '^High: The name ldap\.contoso\.com is not in the certificate \(dc01\.contoso\.com\)'
		$found[0] | Should -Match 'does match dc01\.contoso\.com, the name DNS returns for it'
	}

	It 'flags a full alias when the certificate has neither name (<_>)' -ForEach @('module', 'standalone') {
		$found = @(Get-NameFinding -CertificateName 'dc02.contoso.com' -Server 'ldap.contoso.com' -CanonicalName 'dc01.contoso.com' -Source $_)
		$found.Count | Should -Be 1
		$found[0] | Should -Not -Match 'does match'
	}

	It 'accepts <Server> when the certificate has <Names> (<Source>)' -ForEach @(
		foreach ($source in 'module', 'standalone')
		{
			@{ Server = 'dc01.contoso.com'; Names = @('dc01.contoso.com'); Source = $source }
			@{ Server = 'ldap.contoso.com'; Names = @('dc01.contoso.com', 'ldap.contoso.com'); Source = $source }
			@{ Server = 'LDAP.contoso.com.'; Names = @('*.contoso.com'); Source = $source }
		}
	) {
		@(Get-NameFinding -CertificateName $Names -Server $Server -CanonicalName 'dc01.contoso.com' -Source $Source).Count | Should -Be 0
	}

	It 'reports no LDAPS, and no name problem, when <Case> (<Source>)' -ForEach @(
		foreach ($source in 'module', 'standalone')
		{
			@{ Case = 'the port is closed'; Listening = $false; Source = $source }
			@{ Case = 'the server never answers the handshake'; Listening = $true; Source = $source }
		}
	) {
		$listener = New-Object -TypeName System.Net.Sockets.TcpListener -ArgumentList @([System.Net.IPAddress]::Loopback, 0)
		$listener.Start()
		try
		{
			$port = $listener.LocalEndpoint.Port
			if (-not $Listening) { $listener.Stop() }
			$command = New-AliasCommand -Source $Source -CanonicalName 'dc01.contoso.com'
			$row = & $command -ComputerName 'ldap.contoso.com' -Port $port -TimeoutSeconds 3 -AcceptDisclaimer
			$row.ComputerName | Should -Be 'ldap.contoso.com'
			$row.Severity | Should -Be 'High'
			$row.Thumbprint | Should -BeNullOrEmpty
			@($row.Findings).Count | Should -Be 1
			$row.Findings[0] | Should -Match "^High: No LDAPS on port $port\. \S"
		}
		finally { $listener.Stop() }
	}

	It 'does not check the name for an IP address (<_>)' -ForEach @('module', 'standalone') {
		@(Get-NameFinding -CertificateName 'dc01.contoso.com' -Server '127.0.0.1' -Source $_).Count | Should -Be 0
	}
}
Describe 'Get-CATemplateDetails template list' {
	BeforeAll {
		$names = 'Resolve-TemplateIdentifier', 'New-OutputRow', 'Get-CATemplateRow', 'Format-TimeSpan'
		$functions = foreach ($name in $names)
		{
			$getSourceStatementParams = @{
				Command = 'Get-CATemplateDetails'
				Filter  = [scriptblock]::Create("param(`$n) `$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and `$n.Name -eq '$name'")
			}
			Get-SourceStatement @getSourceStatementParams
		}
		. ([scriptblock]::Create($functions -join "`n"))
		$NoTemplateKey = '<NoTemplate>'
		$DeletedLabel = '<DELETED>'
		$OutputTypeName = 'ServerGuard.CATemplateDetail'

		$byOid = @{}
		$byName = @{}
		foreach ($t in @(@('WebServer', '1.3.6.1.4.1.311.21.8.1'), @('CustomA', '1.3.6.1.4.1.311.21.8.2'), @('CustomB', '1.3.6.1.4.1.311.21.8.3'), @('Retired', '1.3.6.1.4.1.311.21.8.4')))
		{
			$template = Resolve-TemplateIdentifier -Identifier $t[0] -OidLookup @{} -CnLookup @{}
			$template.IsDeleted = $false
			$template.DisplayName = $t[0]
			$template.OID = $t[1]
			$byOid[$t[1]] = $template
			$byName[$t[0]] = $template
		}
		$rowParams = @{
			CA             = [PSCustomObject]@{ CAName = 'Lab CA'; ComputerName = 'CA01'; Counts = @{ 'WebServer' = 3; '1.3.6.1.4.1.311.21.8.4' = 2; '1.3.6.1.4.1.311.21.8.99' = 1 } }
			PublishedNames = @('WebServer', 'CustomA')
			OidLookup      = $byOid
			CnLookup       = $byName
		}
	}

	It 'lists every published template, also without certificates' {
		$rows = @(Get-CATemplateRow @rowParams)
		$rows.Count | Should -Be 4
		@($rows | Where-Object { $_.Published } | Sort-Object -Property TemplateName | ForEach-Object { "$($_.TemplateName)=$($_.Issued)" }) | Should -Be @('CustomA=0', 'WebServer=3')
		($rows | Where-Object { $_.TemplateName -eq 'Retired' }).Published | Should -BeFalse
		($rows | Where-Object { $_.TemplateDisplayName -eq '<DELETED>' }).OID | Should -Be '1.3.6.1.4.1.311.21.8.99'
	}

	It 'leaves out templates without certificates with IssuedOnly' {
		$rows = @(Get-CATemplateRow @rowParams -IssuedOnly)
		$rows.Count | Should -Be 3
		$rows.TemplateName | Should -Not -Contain 'CustomA'
	}

	It 'adds unpublished templates with IncludeUnpublished' {
		$rows = @(Get-CATemplateRow @rowParams -IncludeUnpublished -ExcludeDeleted)
		@($rows.TemplateName | Sort-Object) | Should -Be @('CustomA', 'CustomB', 'Retired', 'WebServer')
		($rows | Where-Object { $_.TemplateName -eq 'CustomB' }).Published | Should -BeFalse
	}

	It 'leaves Published empty when the CA is not in AD' {
		$unknown = $rowParams.Clone()
		$unknown.PublishedNames = $null
		$rows = @(Get-CATemplateRow @unknown)
		$rows.Count | Should -Be 3
		$rows | ForEach-Object { $_.Published | Should -BeNullOrEmpty }
	}

	It 'handles a CA that publishes nothing' {
		$none = $rowParams.Clone()
		$none.PublishedNames = @()
		@(Get-CATemplateRow @none | Where-Object { $_.Published -eq $false }).Count | Should -Be 3
	}
}

Describe 'Get-ServerCertificate location and name' {
	BeforeAll {
		$names = 'Get-CertificateSource', 'Get-CertificateName'
		$functions = foreach ($name in $names)
		{
			$getSourceStatementParams = @{
				Command = 'Get-ServerCertificate'
				Filter  = [scriptblock]::Create("param(`$n) `$n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and `$n.Name -eq '$name'")
			}
			Get-SourceStatement @getSourceStatementParams
		}
		. ([scriptblock]::Create($functions -join "`n"))

		function New-TestCertificate([string]$Subject)
		{
			$rsa = [System.Security.Cryptography.RSA]::Create(2048)
			$requestParams = @{
				TypeName     = 'System.Security.Cryptography.X509Certificates.CertificateRequest'
				ArgumentList = @($Subject, $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
			}
			$request = New-Object @requestParams
			return $request.CreateSelfSigned([DateTimeOffset]::Now, [DateTimeOffset]::Now.AddDays(10))
		}
	}

	It 'uses the common name, then the DNS name' {
		Get-CertificateName -Cert (New-TestCertificate -Subject 'CN=web01, O=Contoso') -DnsNames @('other.contoso.com') | Should -Be 'web01'
		Get-CertificateName -Cert (New-TestCertificate -Subject '') -DnsNames @('web01.contoso.com') | Should -Be 'web01.contoso.com'
		Get-CertificateName -Cert (New-TestCertificate -Subject '') -DnsNames @() | Should -Be '(no name)'
	}

	It 'says where each root certificate on this computer comes from (<_>)' -ForEach @('module', 'standalone') {
		$command = if ($_ -eq 'module') { 'Get-ServerCertificate' } else { (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\..\PKI\Get-ServerCertificate\Get-ServerCertificate.ps1')).ProviderPath }
		$rows = @(& $command -StoreName 'Root' -AcceptDisclaimer -WarningAction SilentlyContinue)
		$rows.Count | Should -BeGreaterThan 0
		@($rows | Where-Object { $_.Source -eq 'Unknown' } | ForEach-Object { "$($_.Subject) [$($_.Thumbprint)]" }) | Should -BeNullOrEmpty
		foreach ($row in $rows)
		{
			$row.Location | Should -Be 'Certificates (Local Computer) > Trusted Root Certification Authorities'
			$row.StorePath | Should -Be "Cert:\LocalMachine\Root\$($row.Thumbprint)"
			$row.Name | Should -Not -BeNullOrEmpty
			$row.Source | Should -Match 'Local|Group Policy|Active Directory|Windows root program|Windows test root'
		}
	}

	It 'reports Unknown for a certificate that is in no store' {
		Get-CertificateSource -Store 'My' -Thumbprint ('0' * 40) | Should -Be 'Unknown'
	}
}

Describe 'Test-CAConfiguration auditing' {
	BeforeAll {
		$getSourceStatementParams = @{
			Command = 'Test-CAConfiguration'
			Filter  = { param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-CAFinding' }
		}
		. ([scriptblock]::Create((Get-SourceStatement @getSourceStatementParams)))
		$data = [pscustomobject]@{
			Name = 'Lab CA'; Active = $true; ServiceStatus = 'Running'; CNGHashAlgorithm = 'SHA256'; HashAlgorithm = $null; Provider = ''
			PolicyModule = 'CertificateAuthority_MicrosoftDefault.Policy'; EditFlags = 0x11014E; DisableExtensionList = @(); InterfaceFlags = 0x641
			AuditFilter = 127; RoleSeparation = 0; AuditPolicy = 3; Certificate = $null; WebApps = @()
		}
	}

	It 'checks EDITF_AUDITCERTTEMPLATELOAD (<Flags> is <Setting>)' -ForEach @(
		@{ Flags = 0x11014E; Setting = 'Off'; Severity = 'Low' }
		@{ Flags = 0x31014E; Setting = 'On'; Severity = 'OK' }
		@{ Flags = $null; Setting = 'EditFlags not set'; Severity = 'Info' }
	) {
		$data.EditFlags = $Flags
		$rows = Get-CAFinding -Data $data
		$finding = @($rows | Where-Object { $_.Check -eq 'EDITF_AUDITCERTTEMPLATELOAD' })
		$finding.Count | Should -Be 1
		$finding[0].Setting | Should -Be $Setting
		$finding[0].Severity | Should -Be $Severity
	}

	It 'names the audit policy Object Access > Certificate Services' {
		$rows = Get-CAFinding -Data $data
		$finding = @($rows | Where-Object { $_.Check -eq 'Object Access > Certificate Services' })
		$finding.Count | Should -Be 1
		$finding[0].Severity | Should -Be 'OK'
	}
}

Describe 'Find-StaleCertificate application checks' {
	BeforeAll {
		$includes = Join-Path -Path $moduleRoot -ChildPath 'Private\Include'
		. (Join-Path -Path $includes -ChildPath 'folders.ps1')
		. (Join-Path -Path $includes -ChildPath 'appcertificates.ps1')
		$warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
		$thumb = 'A1B2C3D4E5F60718293A4B5C6D7E8F9001122334'
		$other = 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF'
		$pattern = Get-ThumbprintPattern -Thumbprints @{ $thumb = $thumb }
	}

	It 'finds a thumbprint written as <_>' -ForEach @(
		'A1B2C3D4E5F60718293A4B5C6D7E8F9001122334'
		'a1b2c3d4e5f60718293a4b5c6d7e8f9001122334'
		'a1 b2 c3 d4 e5 f6 07 18 29 3a 4b 5c 6d 7e 8f 90 01 12 23 34'
		'A1:B2:C3:D4:E5:F6:07:18:29:3A:4B:5C:6D:7E:8F:90:01:12:23:34'
	) {
		Find-Thumbprint -Text "<add thumbprint=""$_"" />" -Pattern $pattern | Should -Be $thumb
	}

	It 'does not match inside a longer hex string' {
		@(Find-Thumbprint -Text "AB$thumb" -Pattern $pattern).Count | Should -Be 0
		@(Find-Thumbprint -Text "$($thumb)AB" -Pattern $pattern).Count | Should -Be 0
		@(Find-Thumbprint -Text $other -Pattern $pattern).Count | Should -Be 0
	}

	It 'finds configuration files in subfolders and skips logs' {
		$folder = Join-Path -Path $TestDrive -ChildPath 'app'
		$null = New-Item -ItemType Directory -Path (Join-Path -Path $folder -ChildPath 'conf') -Force
		Set-Content -Path (Join-Path -Path $folder -ChildPath 'conf\server.json') -Value "{ ""thumbprint"": ""$($thumb.ToLowerInvariant())"" }" -Encoding Unicode
		Set-Content -Path (Join-Path -Path $folder -ChildPath 'app.log') -Value $thumb
		Set-Content -Path (Join-Path -Path $folder -ChildPath 'other.config') -Value $other
		$uses = @(Get-FileCertificateUse -Folder $folder -Pattern $pattern)
		$uses.Count | Should -Be 1
		$uses[0].Hash | Should -Be $thumb
		$uses[0].UsedBy | Should -Match 'conf\\server\.json$'
	}

	It 'reads the certificate from a TLS port' {
		$rsa = [System.Security.Cryptography.RSA]::Create(2048)
		$requestParams = @{
			TypeName     = 'System.Security.Cryptography.X509Certificates.CertificateRequest'
			ArgumentList = @('CN=app', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
		}
		$made = (New-Object @requestParams).CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddDays(10))
		# Schannel can't use the in-memory key, so the certificate goes through a PFX.
		$cert = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @($made.Export('Pfx', 'x'), 'x')
		$listener = New-Object -TypeName System.Net.Sockets.TcpListener -ArgumentList @([System.Net.IPAddress]::Loopback, 0)
		$listener.Start()
		$server = [powershell]::Create()
		$null = $server.AddScript({
				param($Listener, $Certificate)
				$client = $Listener.AcceptTcpClient()
				$ssl = New-Object -TypeName System.Net.Security.SslStream -ArgumentList $client.GetStream()
				try { $ssl.AuthenticateAsServer($Certificate) } catch { $null = $_ } finally { $ssl.Dispose(); $client.Close() }
			}).AddArgument($listener).AddArgument($cert)
		$running = $server.BeginInvoke()
		try
		{
			$shown = Get-PortCertificate -Address ([System.Net.IPAddress]::Loopback) -Port $listener.LocalEndpoint.Port -HostName 'app'
			$shown.Thumbprint | Should -Be $cert.Thumbprint
		}
		finally
		{
			$listener.Stop()
			$null = $server.EndInvoke($running)
			$server.Dispose()
			$cert.Dispose()
		}
	}
}

Describe '<Command> on sample AD objects' -ForEach @(
	@{ Command = 'Get-CATemplatePermission'; Source = 'module' }
	@{ Command = 'Get-CATemplatePermission'; Source = 'standalone' }
	@{ Command = 'Get-CAPermissionReport'; Source = 'module' }
	@{ Command = 'Get-CAPermissionReport'; Source = 'standalone' }
) {
	BeforeAll {
		# Runs the whole command with only the AD search replaced, so no domain is needed.
		$stubs = @{
			'Get-ConfigurationNamingContext' = 'function Get-ConfigurationNamingContext { ''CN=Configuration,DC=lab'' }'
			'Find-AdObject'                  = 'function Find-AdObject { param($SearchBase, $Scope, $Filter, $ExtraProperties) & $global:SampleSearch $SearchBase $Scope $Filter }'
		}
		$text = Set-FunctionStub -Text (Get-CommandText -Command $Command -Source $Source) -Stubs $stubs
		$run = New-TestCommand -Text $text -Source $Source -Name $Command
		# Local System owns each object. Authenticated Users can write to WebServer and enroll in it.
		$enroll = '0e10c968-78fb-11d2-90d4-00c04f79dc55'
		$service = New-SampleObject -Name 'LabCA' -DisplayName 'Lab CA' -Sddl 'O:SYD:(A;;WD;;;AU)' -Template 'WebServer', 'User'
		$templates = @(
			New-SampleObject -Name 'WebServer' -DisplayName 'Web Server' -Sddl "O:SYD:(A;;WP;;;AU)(OA;;CR;$enroll;;AU)"
			New-SampleObject -Name 'User' -Sddl 'O:SYD:(A;;WD;;;S-1-5-21-1-2-3-1105)'
			New-SampleObject -Name 'OldVpn' -DisplayName 'Old VPN' -Sddl 'O:SYD:(A;;WO;;;S-1-5-21-1-2-3-1105)'
		)
		$container = New-SampleObject -Name 'Container' -Sddl 'O:SYD:(A;;WO;;;AU)'
		$global:SampleSearch = {
			param($SearchBase, $Scope, $Filter)
			if ($Filter -eq '(objectClass=pKIEnrollmentService)') { return $service }
			if ($Filter -eq '(objectClass=pKICertificateTemplate)') { return $templates }
			if ($Scope -eq 'Base') { return $container }
		}.GetNewClosure()
	}

	AfterAll {
		Remove-Variable -Name SampleSearch -Scope Global -ErrorAction SilentlyContinue
	}

	It 'lists every template with the CAs that publish it' -Skip:($Command -ne 'Get-CATemplatePermission') {
		$rows = @(& $run -AcceptDisclaimer)
		@($rows.TemplateName | Select-Object -Unique) | Should -Be @('OldVpn', 'User', 'WebServer')
		@($rows | Where-Object { $_.TemplateName -eq 'WebServer' })[0].PublishedOn | Should -Be 'Lab CA'
		@($rows | Where-Object { $_.TemplateName -eq 'OldVpn' })[0].Published | Should -BeFalse
		@($rows | Where-Object { $_.TemplateName -eq 'User' })[0].TemplateDisplayName | Should -Be 'User'
		@($rows | Where-Object { $_.Right -eq 'Owner' }).Count | Should -Be 3
		@($rows | Where-Object { $_.Right -eq 'Enroll' }).Count | Should -Be 0
	}

	It 'marks a broad group that can change a template as risky, but not one that can enroll' -Skip:($Command -ne 'Get-CATemplatePermission') {
		$rows = @(& $run -AcceptDisclaimer -IncludeEnroll -TemplateName 'Web Ser*')
		@($rows | Where-Object { $_.Risky }).Right | Should -Be 'WriteProperty'
		@($rows | Where-Object { $_.Right -eq 'Enroll' }).PrincipalCategory | Should -Be 'BroadGroup'
	}

	It 'leaves out unpublished templates and privileged principals when asked' -Skip:($Command -ne 'Get-CATemplatePermission') {
		$rows = @(& $run -AcceptDisclaimer -PublishedOnly -ExcludePrivileged)
		@($rows.TemplateName) | Should -Be @('User', 'WebServer')
		@($rows.Right) | Should -Be @('WriteDacl', 'WriteProperty')
	}

	It 'takes template names from the pipeline and returns nothing for an empty pipeline' -Skip:($Command -ne 'Get-CATemplatePermission') {
		$piped = @([PSCustomObject]@{ TemplateName = 'User' }, [PSCustomObject]@{ TemplateName = 'User' })
		$rows = @($piped | & $run -AcceptDisclaimer)
		$rows.Count | Should -Be 2
		@($rows.TemplateName | Select-Object -Unique) | Should -Be 'User'
		@(@() | & $run -AcceptDisclaimer).Count | Should -Be 0
	}

	It 'reports the PKI containers and enrollment services, and no templates' -Skip:($Command -ne 'Get-CAPermissionReport') {
		$rows = @(& $run -AcceptDisclaimer -Target PKIObject)
		@($rows.ObjectName | Select-Object -Unique) | Should -Be @('Container', 'LabCA')
		$ca = @($rows | Where-Object { $_.ObjectName -eq 'LabCA' -and $_.Right -eq 'WriteDacl' })
		$ca.Count | Should -Be 1
		$ca[0].CertificationAuthority | Should -Be 'Lab CA'
		$ca[0].ComputerName | Should -Be 'ca01.lab'
		$ca[0].Risky | Should -BeTrue
	}
}

Describe 'Incomplete permission reports (<Source>)' -ForEach @(
	@{ Source = 'module' }
	@{ Source = 'standalone' }
) {
	BeforeAll {
		$adStubs = @{
			'Get-ConfigurationNamingContext' = 'function Get-ConfigurationNamingContext { ''CN=Configuration,DC=lab'' }'
			'Find-AdObject'                  = 'function Find-AdObject { param($SearchBase, $Scope, $Filter, $ExtraProperties) & $global:SampleSearch $SearchBase $Scope $Filter }'
		}
		$text = Set-FunctionStub -Text (Get-CommandText -Command 'Get-CATemplatePermission' -Source $Source) -Stubs $adStubs
		$templateReport = New-TestCommand -Text $text -Source $Source -Name 'templates'
		$text = Set-FunctionStub -Text (Get-CommandText -Command 'Get-CAPermissionReport' -Source $Source) -Stubs $adStubs
		$caReport = New-TestCommand -Text $text -Source $Source -Name 'cas'
		$adStubs['Get-CASecurityData'] = 'function Get-CASecurityData { param($Config, $ComputerName) [PSCustomObject]@{ Security = $global:SampleSecurity; OfficerRestricted = $false } }'
		$adStubs['Get-LocalAdministratorMember'] = 'function Get-LocalAdministratorMember { param($ComputerName) throw ''Access is denied.'' }'
		$text = Set-FunctionStub -Text (Get-CommandText -Command 'Get-CAPermissionReport' -Source $Source) -Stubs $adStubs
		$noAdministrators = New-TestCommand -Text $text -Source $Source -Name 'administrators'
		$global:SampleSecurity = ConvertTo-SampleDescriptor -Sddl 'O:BAD:(A;;0x1;;;AU)'

		$readable = New-SampleObject -Name 'WebServer' -Sddl 'O:SYD:(A;;WD;;;AU)'
		$denied = New-SampleObject -Name 'Locked'
		$container = New-SampleObject -Name 'Container' -Sddl 'O:SYD:(A;;WO;;;AU)'
		# What the PKI containers and the enrollment service return is set by each test.
		$global:SampleState = @{ Service = $readable; Missing = ''; Denied = '' }
		$global:SampleSearch = {
			param($SearchBase, $Scope, $Filter)
			if ($Filter -eq '(objectClass=pKIEnrollmentService)') { return $global:SampleState.Service }
			if ($Filter -eq '(objectClass=pKICertificateTemplate)') { return @($readable, $denied) }
			if ($Scope -ne 'Base') { return }
			if ($global:SampleState.Missing -and $SearchBase -like $global:SampleState.Missing)
			{
				throw (New-Object -TypeName System.Runtime.InteropServices.COMException -ArgumentList @('There is no such object on the server.', -2147016656))
			}
			if ($global:SampleState.Denied -and $SearchBase -like $global:SampleState.Denied)
			{
				throw (New-Object -TypeName System.UnauthorizedAccessException -ArgumentList 'Access is denied.')
			}
			return $container
		}.GetNewClosure()

		function Get-Outcome
		{
			# Runs a report and returns its rows, warnings and error, with the rows that came before the error.
			param($Command, [hashtable]$Parameters)
			$rows = New-Object -TypeName System.Collections.ArrayList
			$failure = $null
			$warned = @()
			try { & $Command @Parameters -AcceptDisclaimer -WarningVariable warned -WarningAction SilentlyContinue | ForEach-Object { [void]$rows.Add($_) } }
			catch { $failure = $_.Exception.Message }
			return [PSCustomObject]@{ Rows = $rows.ToArray(); Warnings = @($warned | ForEach-Object { "$_" }); Failure = $failure }
		}
	}

	BeforeEach {
		$global:SampleState.Service = $readable
		$global:SampleState.Missing = ''
		$global:SampleState.Denied = ''
	}

	AfterAll {
		Remove-Variable -Name SampleSearch, SampleState, SampleSecurity -Scope Global -ErrorAction SilentlyContinue
	}

	It 'warns about a template it was denied, and fails only when asked' {
		$default = Get-Outcome -Command $templateReport -Parameters @{}
		$default.Failure | Should -BeNullOrEmpty
		$default.Warnings | Should -Be 'Could not read the permissions on template Locked.'
		@($default.Rows.TemplateName | Select-Object -Unique) | Should -Be 'WebServer'

		$strict = Get-Outcome -Command $templateReport -Parameters @{ FailOnIncomplete = $true }
		$strict.Failure | Should -Be 'The report is incomplete. Skipped: Locked'
		$strict.Rows.Count | Should -Be $default.Rows.Count
	}

	It 'does not fail for a denied template that was not asked for' {
		$outcome = Get-Outcome -Command $templateReport -Parameters @{ FailOnIncomplete = $true; TemplateName = 'Web*' }
		$outcome.Failure | Should -BeNullOrEmpty
		$outcome.Rows.Count | Should -BeGreaterThan 0
	}

	It 'fails even when errors are silenced' {
		{ & $templateReport -FailOnIncomplete -AcceptDisclaimer -ErrorAction SilentlyContinue -WarningAction SilentlyContinue } | Should -Throw 'The report is incomplete*'
	}

	It 'warns about a PKI container it was denied, and fails only when asked' {
		$global:SampleState.Denied = 'CN=KRA,*'
		$default = Get-Outcome -Command $caReport -Parameters @{ Target = 'PKIObject' }
		$default.Failure | Should -BeNullOrEmpty
		($default.Warnings -join "`n") | Should -Match 'Could not read CN=KRA,.*Access is denied'
		$default.Rows.Count | Should -BeGreaterThan 0

		$strict = Get-Outcome -Command $caReport -Parameters @{ Target = 'PKIObject'; FailOnIncomplete = $true }
		$strict.Failure | Should -Match '^The report is incomplete\. Skipped: CN=KRA,'
		$strict.Rows.Count | Should -Be $default.Rows.Count
	}

	It 'does not count a PKI container that does not exist' {
		$global:SampleState.Missing = 'CN=KRA,*'
		$outcome = Get-Outcome -Command $caReport -Parameters @{ Target = 'PKIObject'; FailOnIncomplete = $true }
		$outcome.Failure | Should -BeNullOrEmpty
		$outcome.Warnings.Count | Should -Be 0
	}

	It 'carries on after an enrollment service with permissions it was denied' {
		$global:SampleState.Service = $denied
		$default = Get-Outcome -Command $caReport -Parameters @{ Target = 'PKIObject' }
		$default.Failure | Should -BeNullOrEmpty
		($default.Warnings -join "`n") | Should -Match 'Could not read the permissions on CN=Locked,DC=lab'
		$default.Rows.Count | Should -BeGreaterThan 0
		(Get-Outcome -Command $caReport -Parameters @{ Target = 'PKIObject'; FailOnIncomplete = $true }).Failure | Should -Be 'The report is incomplete. Skipped: CN=Locked,DC=lab'
	}

	It 'warns about a CA it can''t reach, and fails only when asked' {
		$default = Get-Outcome -Command $caReport -Parameters @{ CAConfig = 'ca01.invalid\Lab CA' }
		$default.Failure | Should -BeNullOrEmpty
		$default.Warnings[0] | Should -Match '^Could not read the permissions on ca01\.invalid\\Lab CA: \S'
		$default.Warnings[-1] | Should -Be 'Skipped: ca01.invalid\Lab CA'
		@($default.Rows.ObjectType | Select-Object -Unique) | Should -Be 'PKIObject'

		$strict = Get-Outcome -Command $caReport -Parameters @{ CAConfig = 'ca01.invalid\Lab CA'; FailOnIncomplete = $true }
		$strict.Failure | Should -Be 'The report is incomplete. Skipped: ca01.invalid\Lab CA'
		$strict.Rows.Count | Should -Be $default.Rows.Count
	}

	It 'counts local administrators it was not allowed to list' {
		$outcome = Get-Outcome -Command $noAdministrators -Parameters @{ CAConfig = 'ca01.lab\Lab CA'; Target = 'CA'; FailOnIncomplete = $true }
		$outcome.Failure | Should -Be 'The report is incomplete. Skipped: Local Administrators on ca01.lab'
		$outcome.Rows.Right | Should -Be 'ManageCA'
	}
}

Describe 'Incomplete CA database reports (<Source>)' -ForEach @(
	@{ Source = 'module' }
	@{ Source = 'standalone' }
) {
	BeforeAll {
		# One CA answers with no certificates and the other can't be reached.
		$stubs = @{
			'Get-ConfigurationNamingContext' = 'function Get-ConfigurationNamingContext { ''CN=Configuration,DC=lab'' }'
			'Get-CertificateTemplatesFromAD' = 'function Get-CertificateTemplatesFromAD { param($ConfigContext) return @{}, @{} }'
			'Get-EnrollmentServicesFromAD'   = 'function Get-EnrollmentServicesFromAD { param($ConfigContext) [PSCustomObject]@{ Cn = ''Good CA''; DisplayName = ''Good CA''; DnsHostName = $global:SampleHost; Templates = [string[]]@(''WebServer'') } }'
			'Get-EnterpriseCAConfigStrings'  = 'function Get-EnterpriseCAConfigStrings { return , $global:SampleConfigs }'
			'Invoke-CaViewPage'              = 'function Invoke-CaViewPage { param($ConfigString, $CountTable, $RequestCursor, $PageSize, $NotAfterMax) if ($ConfigString -like ''ca02*'') { throw ''The RPC server is unavailable.'' } [PSCustomObject]@{ RowsRead = 0; LastRequestId = 0 } }'
		}
		$text = Set-FunctionStub -Text (Get-CommandText -Command 'Get-CATemplateDetails' -Source $Source) -Stubs $stubs
		$detailsText = $text
		$details = New-TestCommand -Text $text -Source $Source -Name 'details'

		# The same, but with the real template reading on top of a sample search.
		$stubs.Remove('Get-CertificateTemplatesFromAD')
		$stubs['New-AdSearcher'] = 'function New-AdSearcher { param($Path, $Filter, $Properties, $SecurityMasks) return $global:SampleSearcher }'
		$text = Set-FunctionStub -Text (Get-CommandText -Command 'Get-CATemplateDetails' -Source $Source) -Stubs $stubs
		$detailsFromSearch = New-TestCommand -Text $text -Source $Source -Name 'detailsfromsearch'

		function Set-SampleTemplate
		{
			# Sets the templates that the sample search returns, as name and security descriptor.
			param([hashtable]$Descriptors)
			$found = New-Object -TypeName System.Collections.ArrayList
			foreach ($name in $Descriptors.Keys)
			{
				$properties = @{ name = @($name); displayName = @($name) }
				if ($null -ne $Descriptors[$name]) { $properties['nTSecurityDescriptor'] = @(, $Descriptors[$name]) }
				[void]$found.Add([PSCustomObject]@{ Properties = $properties })
			}
			Add-Member -InputObject $found -MemberType ScriptMethod -Name Dispose -Value { }
			$global:SampleSearcher = [PSCustomObject]@{ Results = $found }
			$global:SampleSearcher | Add-Member -MemberType ScriptMethod -Name FindAll -Value { return , $this.Results }
			$global:SampleSearcher | Add-Member -MemberType ScriptMethod -Name Dispose -Value { }
		}

		$stubs = @{
			'Get-TemplateDirectory'   = 'function Get-TemplateDirectory { if ($global:SampleDirectory) { return New-TemplateDirectory -Templates @() } }'
			'Remove-ComObject'        = 'function Remove-ComObject { param($Object) }'
			'Invoke-CertificatePage'  = 'function Invoke-CertificatePage { param($ConfigString, $RequestCursor, $TemplateKey, $Filter) if ($ConfigString -like ''ca02*'') { throw ''Access is denied.'' } [PSCustomObject]@{ Rows = @(@{ RequestID = 7; CommonName = ''web01''; Template = ''WebServer''; RawCertificate = $global:SampleRaw }); LastRequestId = 7 } }'
		}
		$text = Set-FunctionStub -Text (Get-CommandText -Command 'Get-IssuedCertificate' -Source $Source) -Stubs $stubs
		# The CA database class is only on computers with the CA tools.
		$probe = 'New-Object -ComObject CertificateAuthority.View'
		$text.Contains("`$probe = $probe") | Should -BeTrue
		$text = $text.Replace("`$probe = $probe", '$probe = $null')
		# The rows here have only the columns that matter.
		$text = $text.Replace('Set-StrictMode -Version Latest', 'Set-StrictMode -Version 1.0')
		$issued = New-TestCommand -Text $text -Source $Source -Name 'issued'

		# The real CA lookup, on top of a sample CertSvc service. The helper is put in the command, so it finds the sample.
		$serviceStubs = @{ 'Get-Service' = 'function Get-Service { [CmdletBinding()] param($Name) if ($global:SampleService -eq ''Missing'') { Write-Error -Message ''Not found.'' -ErrorId ''NoServiceFoundForGivenName'' } else { [PSCustomObject]@{ Status = $global:SampleService } } }' }
		if ($Source -eq 'module')
		{
			$serviceStubs['Get-SingleCAConfigString'] = [IO.File]::ReadAllText((Join-Path -Path $moduleRoot -ChildPath 'Private\Get-SingleCAConfigString.ps1'))
		}
		$localActive = @{}
		$texts = @{
			'Get-CATemplateDetails'  = $detailsText
			'Get-IssuedCertificate'  = $text
			'Get-CAPermissionReport' = Get-CommandText -Command 'Get-CAPermissionReport' -Source $Source
		}
		foreach ($name in $texts.Keys)
		{
			# The version that Get-IssuedCertificate runs with above is lower, and the stubs go after the line that sets it.
			$withService = $texts[$name].Replace('Set-StrictMode -Version 1.0', 'Set-StrictMode -Version Latest')
			$withService = Set-FunctionStub -Text $withService -Stubs $serviceStubs
			$localActive[$name] = New-TestCommand -Text $withService -Source $Source -Name "localactive-$name"
		}
	}

	BeforeEach {
		$global:SampleConfigs = @('ca01.lab\Good CA', 'ca02.lab\Bad CA')
		$global:SampleDirectory = $true
		$global:SampleHost = 'ca01.lab'
		$global:SampleRaw = $null
	}

	AfterAll {
		Remove-Variable -Name SampleConfigs, SampleDirectory, SampleHost, SampleRaw, SampleSearcher, SampleService -Scope Global -ErrorAction SilentlyContinue
	}

	It 'Get-CATemplateDetails warns about a CA it can''t reach' {
		$rows = @(& $details -CAConfig All -AcceptDisclaimer -WarningVariable warned -WarningAction SilentlyContinue)
		$rows.CertificationAuthority | Should -Be 'Good CA'
		"$($warned[0])" | Should -Be 'Could not count the certificates on CA ca02.lab\Bad CA, so Issued is empty for it: The RPC server is unavailable.'
		"$($warned[1])" | Should -Be 'Could not find ca02.lab\Bad CA in AD Enrollment Services, so the templates it publishes are not known.'
	}

	It 'Get-CATemplateDetails lists the templates of a CA that is down, with an empty count' {
		$global:SampleHost = 'ca02.lab'
		$file = Join-Path -Path $TestDrive -ChildPath 'down.csv'
		$rows = @(& $details -CAConfig 'ca02.lab\Good CA' -AcceptDisclaimer -ExportPath $file -PassThru -WarningAction SilentlyContinue 6> $null)
		$rows.TemplateName | Should -Be 'WebServer'
		$rows[0].Published | Should -BeTrue
		$null -eq $rows[0].Issued | Should -BeTrue
		@(Import-Csv -Path $file)[0].Issued | Should -Be ''
		@(& $details -CAConfig 'ca02.lab\Good CA' -IssuedOnly -AcceptDisclaimer -WarningAction SilentlyContinue).Count | Should -Be 0
		{ & $details -CAConfig 'ca02.lab\Good CA' -FailOnIncomplete -AcceptDisclaimer -WarningAction SilentlyContinue } | Should -Throw 'The report is incomplete. Skipped: ca02.lab\Good CA'
		# A mistyped CA name on the right server is not taken for the CA there.
		@(& $details -CAConfig 'ca02.lab\Goood CA' -AcceptDisclaimer -WarningAction SilentlyContinue).Count | Should -Be 0
	}

	It 'Get-CATemplateDetails takes a CA by name' {
		$rows = @(& $details -CAConfig 'ca01.lab\Good CA' -FailOnIncomplete -AcceptDisclaimer)
		$rows.CertificationAuthority | Should -Be 'Good CA'
		$rows[0].Issued | Should -Be 0
		{ & $details -CAConfig 'Good CA' -AcceptDisclaimer } | Should -Throw '*is not a CA config string*'
	}

	It '<Command> says when the local CA service is <Status>' -ForEach @(
		foreach ($status in 'Stopped', 'Missing')
		{
			foreach ($command in 'Get-CATemplateDetails', 'Get-IssuedCertificate', 'Get-CAPermissionReport') { @{ Command = $command; Status = $status } }
		}
	) {
		$global:SampleService = $Status
		$reason = if ($Status -eq 'Stopped') { 'The CertSvc service on this computer is not running. Its status is Stopped' } else { 'The CertSvc service is not installed on this computer, so it has no local CA' }
		$report = $localActive[$Command]
		$reportParams = @{ CAConfig = 'LocalActive'; AcceptDisclaimer = $true; WarningAction = 'SilentlyContinue' }
		if ($Command -eq 'Get-CAPermissionReport') { $reportParams['Target'] = 'CA' }
		if ($Command -eq 'Get-CATemplateDetails')
		{
			{ & $report @reportParams } | Should -Throw $reason
			return
		}
		@(& $report @reportParams -WarningVariable warned).Count | Should -Be 0
		"$($warned[0])" | Should -BeLike "*LocalActive*: $reason"
		{ & $report @reportParams -FailOnIncomplete } | Should -Throw "The report is incomplete. Skipped: LocalActive ($reason)"
	}

	It 'Get-CATemplateDetails still writes the export before it fails' {
		$file = Join-Path -Path $TestDrive -ChildPath 'details.csv'
		{ & $details -CAConfig All -FailOnIncomplete -ExportPath $file -AcceptDisclaimer -WarningAction SilentlyContinue 6> $null } | Should -Throw 'The report is incomplete. Skipped: ca02.lab\Bad CA'
		@(Import-Csv -Path $file).CertificationAuthority | Should -Be 'Good CA'
	}

	It 'Get-CATemplateDetails warns about template permissions it can''t read (<Case>), and fails only when asked' -ForEach @(
		@{ Case = 'denied'; Descriptor = $null }
		@{ Case = 'damaged'; Descriptor = [byte[]](1, 2, 3) }
	) {
		$global:SampleConfigs = @('ca01.lab\Good CA')
		Set-SampleTemplate -Descriptors @{ WebServer = $Descriptor }
		$rows = @(& $detailsFromSearch -CAConfig All -AcceptDisclaimer -WarningVariable warned -WarningAction SilentlyContinue)
		$rows.TemplateName | Should -Be 'WebServer'
		$rows[0].Permissions | Should -BeNullOrEmpty
		@($warned | ForEach-Object { "$_" }) | Should -Be 'Could not read the permissions on 1 template(s), so Permissions is empty for them: WebServer'

		$file = Join-Path -Path $TestDrive -ChildPath "permissions-$Case.csv"
		{ & $detailsFromSearch -CAConfig All -FailOnIncomplete -ExportPath $file -AcceptDisclaimer -WarningAction SilentlyContinue 6> $null } | Should -Throw 'The report is incomplete. Skipped: Permissions on template WebServer'
		@(Import-Csv -Path $file).TemplateName | Should -Be 'WebServer'
	}

	It 'Get-CATemplateDetails names both the CAs and the templates it could not read' {
		Set-SampleTemplate -Descriptors @{ WebServer = $null }
		{ & $detailsFromSearch -CAConfig All -FailOnIncomplete -AcceptDisclaimer -WarningAction SilentlyContinue } | Should -Throw 'The report is incomplete. Skipped: ca02.lab\Bad CA, Permissions on template WebServer'
	}

	It 'Get-CATemplateDetails does not count permissions it could read or templates it does not list' {
		$global:SampleConfigs = @('ca01.lab\Good CA')
		$sddl = @{ enroll = 'O:SYD:(OA;;CR;0e10c968-78fb-11d2-90d4-00c04f79dc55;;AU)'; none = 'O:SYD:' }
		foreach ($name in $sddl.Keys)
		{
			# The unpublished template is unreadable, but it is only listed with IncludeUnpublished.
			Set-SampleTemplate -Descriptors @{ WebServer = (ConvertTo-SampleDescriptor -Sddl $sddl[$name]); Unpublished = $null }
			$rows = @(& $detailsFromSearch -CAConfig All -FailOnIncomplete -AcceptDisclaimer -WarningVariable warned)
			$rows.TemplateName | Should -Be 'WebServer'
			$warned.Count | Should -Be 0
			if ($name -eq 'enroll') { $rows[0].Permissions | Should -Match ': Enroll$' }
		}
		{ & $detailsFromSearch -CAConfig All -IncludeUnpublished -FailOnIncomplete -AcceptDisclaimer -WarningAction SilentlyContinue } | Should -Throw '*Permissions on template Unpublished'
	}

	It 'Get-CATemplateDetails does not fail when every CA answered' {
		$global:SampleConfigs = @('ca01.lab\Good CA')
		@(& $details -CAConfig All -FailOnIncomplete -AcceptDisclaimer).Count | Should -Be 1
	}

	It 'Get-IssuedCertificate warns about a CA that refuses it, and fails only when asked' {
		$rows = @(& $issued -CAConfig $global:SampleConfigs -AcceptDisclaimer -WarningVariable warned -WarningAction SilentlyContinue)
		$rows.CommonName | Should -Be 'web01'
		"$($warned[0])" | Should -Be 'Skipping CA ca02.lab\Bad CA: Access is denied.'
		{ & $issued -CAConfig $global:SampleConfigs -FailOnIncomplete -AcceptDisclaimer -WarningAction SilentlyContinue } | Should -Throw 'The report is incomplete. Skipped: ca02.lab\Bad CA'
		@(& $issued -CAConfig 'ca01.lab\Good CA' -FailOnIncomplete -AcceptDisclaimer).Count | Should -Be 1
	}

	It 'Get-IssuedCertificate fails without template names only when it filters on a template' {
		$global:SampleDirectory = $false
		@(& $issued -CAConfig 'ca01.lab\Good CA' -FailOnIncomplete -AcceptDisclaimer).Count | Should -Be 1
		{ & $issued -CAConfig 'ca01.lab\Good CA' -Template 'WebServer' -FailOnIncomplete -AcceptDisclaimer } | Should -Throw 'The report is incomplete. Skipped: Template names in Active Directory'
		{ & $issued -CAConfig 'ca01.lab\Good CA' -Template '<NoTemplate>' -FailOnIncomplete -AcceptDisclaimer -WarningAction SilentlyContinue } | Should -Not -Throw
	}

	It 'Get-IssuedCertificate fails without template names when <Case> comes from the pipeline' -ForEach @(
		@{ Case = 'only an OID'; Row = @{ TemplateOID = '1.3.6.1.4.1.311.21.8.1' } }
		@{ Case = 'a name and an OID'; Row = @{ TemplateName = 'WebServer'; TemplateOID = '1.3.6.1.4.1.311.21.8.1' } }
	) {
		$Row['CAConfig'] = 'ca01.lab\Good CA'
		$piped = @([PSCustomObject]$Row, [PSCustomObject]$Row)
		{ $piped | & $issued -FailOnIncomplete -AcceptDisclaimer } | Should -Not -Throw
		$global:SampleDirectory = $false
		{ $piped | & $issued -FailOnIncomplete -AcceptDisclaimer } | Should -Throw 'The report is incomplete. Skipped: Template names in Active Directory'
		@($piped | & $issued -AcceptDisclaimer).Count | Should -Be 1
	}

	It 'Get-IssuedCertificate counts a certificate it can''t read (<Case>), and fails only when asked' -ForEach @(
		@{ Case = 'damaged'; Raw = 'AAAA' }
		@{ Case = 'missing'; Raw = $null }
	) {
		$global:SampleRaw = $Raw
		$issuedParams = @{ CAConfig = 'ca01.lab\Good CA'; IncludeCertificate = $true; AcceptDisclaimer = $true; WarningAction = 'SilentlyContinue' }
		$rows = @(& $issued @issuedParams -WarningVariable warned)
		$rows.CommonName | Should -Be 'web01'
		$rows[0].Certificate | Should -BeNullOrEmpty
		"$($warned[0])" | Should -Match '^Could not read the certificate for request 7 on ca01\.lab\\Good CA: \S'
		{ & $issued @issuedParams -FailOnIncomplete } | Should -Throw 'The report is incomplete. Skipped: 1 certificate(s) on ca01.lab\Good CA'
	}

	It 'Get-IssuedCertificate does not fail when the certificate can be read' {
		$rsa = [System.Security.Cryptography.RSA]::Create(2048)
		$requestParams = @{
			TypeName     = 'System.Security.Cryptography.X509Certificates.CertificateRequest'
			ArgumentList = @('CN=web01', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
		}
		$made = (New-Object @requestParams).CreateSelfSigned([DateTimeOffset]::Now, [DateTimeOffset]::Now.AddDays(10))
		$global:SampleRaw = [Convert]::ToBase64String($made.RawData)
		$rows = @(& $issued -CAConfig 'ca01.lab\Good CA' -IncludeCertificate -FailOnIncomplete -AcceptDisclaimer)
		$rows[0].Certificate.Thumbprint | Should -Be $made.Thumbprint
	}
}
