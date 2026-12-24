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
}

Describe 'Get-CAPermissionReport attribute reading' {
	It 'keeps a missing, empty, single and multiple value as a string array' {
		$getSourceStatementParams = @{
			Command = 'Get-CAPermissionReport'
			Filter  = { param($n) $n -is [System.Management.Automation.Language.ForEachStatementAst] -and $n.Condition.Extent.Text -eq '$ExtraProperties' }
		}
		$loop = Get-SourceStatement @getSourceStatementParams
		InModuleScope ServerGuard -Parameters @{ Loop = $loop } {
			param($Loop)
			Set-StrictMode -Version Latest
			$p = @{ empty = @(); single = @('Web Server'); multiple = @('User', 'Machine') }
			$ExtraProperties = @('missing', 'empty', 'single', 'multiple')
			$extra = @{}
			. ([scriptblock]::Create($Loop))
			foreach ($name in $ExtraProperties) { , $extra[$name] | Should -BeOfType [string[]] }
			$extra['missing'].Count | Should -Be 0
			$extra['empty'].Count | Should -Be 0
			$extra['single'].Count | Should -Be 1
			$extra['single'][0] | Should -Be 'Web Server'
			$extra['multiple'] | Should -Be @('User', 'Machine')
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

		function Get-NameFinding
		{
			# Serves a certificate for one name on a local port and returns the name findings for the server given.
			param([string]$CertificateName, [string]$Server, [string]$Source)
			$listener = New-Object -TypeName System.Net.Sockets.TcpListener -ArgumentList @([System.Net.IPAddress]::Loopback, 0)
			$listener.Start()
			$runspace = [powershell]::Create()
			try
			{
				[void]$runspace.AddScript({
						param($Listener, $Name)
						$rsa = [System.Security.Cryptography.RSA]::Create(2048)
						$request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$Name", $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
						$san = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
						$san.AddDnsName($Name)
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
		# Names the certificates it can't place, and where the registry has them.
		$roots = @('HKLM:\SOFTWARE\Microsoft\SystemCertificates', 'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates', 'HKLM:\SOFTWARE\Policies\Microsoft\SystemCertificates')
		$unknown = @($rows | Where-Object { $_.Source -eq 'Unknown' } | ForEach-Object {
				$thumbprint = $_.Thumbprint
				$keys = @(Get-ChildItem -Path $roots -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -eq $thumbprint } | ForEach-Object { $_.Name })
				"$($_.Subject) [$thumbprint] in: $($keys -join '; ')"
			})
		$unknown | Should -BeNullOrEmpty
		foreach ($row in $rows)
		{
			$row.Location | Should -Be 'Certificates (Local Computer) > Trusted Root Certification Authorities'
			$row.StorePath | Should -Be "Cert:\LocalMachine\Root\$($row.Thumbprint)"
			$row.Name | Should -Not -BeNullOrEmpty
			$row.Source | Should -Match 'Local|Group Policy|Active Directory|Windows root program'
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
		if ($Source -eq 'module') { $file = Join-Path -Path $moduleRoot -ChildPath "Public\PKI\$Command.ps1" }
		else { $file = Join-Path -Path $PSScriptRoot -ChildPath "..\..\PKI\$Command\$Command.ps1" }
		$text = Expand-Include -Text ([IO.File]::ReadAllText((Resolve-Path -Path $file).ProviderPath)) -IncludeFolder (Join-Path -Path $moduleRoot -ChildPath 'Private\Include')
		$ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$null)
		$stubs = @{
			'Get-ConfigurationNamingContext' = 'function Get-ConfigurationNamingContext { ''CN=Configuration,DC=lab'' }'
			'Find-AdObject'                  = 'function Find-AdObject { param($SearchBase, $Scope, $Filter, $ExtraProperties) & $global:SampleSearch $SearchBase $Scope $Filter }'
		}
		$functions = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $stubs.ContainsKey($n.Name) }, $true))
		$functions.Count | Should -Be 2
		foreach ($function in @($functions | Sort-Object -Property { $_.Extent.StartOffset } -Descending))
		{
			$length = $function.Extent.EndOffset - $function.Extent.StartOffset
			$text = $text.Remove($function.Extent.StartOffset, $length).Insert($function.Extent.StartOffset, $stubs[$function.Name])
		}
		if ($Source -eq 'module')
		{
			$run = (Get-Module -Name ServerGuard).NewBoundScriptBlock([scriptblock]::Create($text))
		}
		else
		{
			$run = Join-Path -Path $TestDrive -ChildPath "$Command.ps1"
			Set-Content -LiteralPath $run -Value $text -Encoding UTF8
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
			param([string]$Name, [string]$DisplayName, [string]$Sddl, [string[]]$Template = @())
			[PSCustomObject]@{
				DistinguishedName  = "CN=$Name,DC=lab"
				Name               = $Name
				SecurityDescriptor = ConvertTo-SampleDescriptor -Sddl $Sddl
				Properties         = @{
					displayName          = [string[]]@($DisplayName | Where-Object { $_ })
					dNSHostName          = [string[]]@('ca01.lab')
					certificateTemplates = $Template
				}
			}
		}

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
