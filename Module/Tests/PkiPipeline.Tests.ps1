# Pester 5 tests for the PKI commands that read Active Directory, export CSV files and check LDAPS certificates.
# No CA or domain is needed. The AD and export tests run the real statements from the source files.

BeforeAll {
	$moduleRoot = Join-Path -Path $PSScriptRoot -ChildPath '..\ServerGuard'
	Import-Module -Name (Join-Path -Path $moduleRoot -ChildPath 'ServerGuard.psd1') -Force -DisableNameChecking

	function Get-SourceStatement
	{
		# The text of the one statement in a PKI command that the filter picks.
		param([string]$Command, [scriptblock]$Filter)
		$file = (Resolve-Path -Path (Join-Path -Path $moduleRoot -ChildPath "Public\PKI\$Command.ps1")).ProviderPath
		$ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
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

Describe 'Get-LdapsCertificate name check' {
	BeforeAll {
		$dnsName = [System.Net.Dns]::GetHostEntry('localhost').HostName
		$standalone = (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\..\PKI\Get-LdapsCertificate\Get-LdapsCertificate.ps1')).ProviderPath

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
				$command = if ($Source -eq 'module') { 'Get-LdapsCertificate' } else { $standalone }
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
