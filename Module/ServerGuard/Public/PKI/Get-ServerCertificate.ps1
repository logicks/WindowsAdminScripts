<#
.SYNOPSIS
	Lists the certificates in the local machine certificate stores on one or more servers, with expiry, key size,
	signature algorithm and whether the private key can be exported.

.DESCRIPTION
	For each certificate in the chosen LocalMachine stores, this script returns one object with the subject,
	issuer, thumbprint, expiry date, days left, key algorithm and size, signature algorithm, DNS names, enhanced
	key usages, the certificate template, and whether the certificate has a private key that can be exported.
	Nothing is changed.

	Each object also says where the certificate was found. Store is the short store name, StorePath is the path
	in the Cert: drive, and Location is the place to look in the Certificates console (certlm.msc). Source tells
	how the certificate got into the store: Local, Group Policy, Active Directory, Windows root
	program or Windows test root (test roots from Microsoft, which some computers trust).

	By default it reads the stores that hold server certificates with private keys: My (Personal), WebHosting
	and Remote Desktop. Stores that don't exist on a server are skipped. Use -StoreName to pick other stores, such
	as Root or CA, or * for every store. Because more than one store is read, the list can be longer than the
	Personal folder in the Certificates console. For example, Windows makes a self-signed certificate for Remote
	Desktop that is only in the Remote Desktop store.

	Many certificates from an enterprise CA have an empty subject and only carry DNS names. Name shows the common
	name, or the first DNS name when the subject is empty, so these rows can be told apart.

	Archived certificates, such as old ones that autoenrollment renewed, are hidden from the console and left out
	here. Use -IncludeArchived to list them too.

	Each certificate gets a Severity and a list of Findings:
	  High    The certificate has expired.
	  Medium  The certificate expires within -WarningDays days, or is not valid yet.
	  Medium  The certificate is signed with SHA-1 or MD5. Self-signed certificates, such as roots, are not
			  flagged for this, because their own signature is not checked.
	  Medium  The RSA or DSA key is under 2048 bits, or the ECDSA key is under 256 bits.
	  Low     The private key can be exported.
	  Low     A certificate in My, WebHosting or Remote Desktop is self-signed.
	  Info    The certificate says it has a private key, but the key could not be opened.

	Reading whether a private key can be exported needs local admin rights. Without them the Exportable column is
	left empty for keys the account can't open.

	The script only returns objects. The console shows a short table with the server, store, name, days left
	and severity. Every other property is still on the objects. Use Format-List *, Select-Object, Where-Object,
	Export-Csv or ConvertTo-Json to see, filter or save them.

.PARAMETER ComputerName
	Servers to check. Accepts pipeline input, including objects with a DNSHostName property such as the output of
	Get-ADComputer. Without it the local server is checked. The local server is always read directly, other
	servers through PowerShell remoting.

.PARAMETER StoreName
	LocalMachine stores to read, by their short name, for example My, WebHosting, 'Remote Desktop', Root, CA or
	TrustedPeople. Use * for every store. Default: My, WebHosting and 'Remote Desktop'.

.PARAMETER IncludeArchived
	Also list archived certificates. Their Archived property is True.

.PARAMETER WarningDays
	Flag certificates that expire within this many days. Default: 30.

.PARAMETER Credential
	Optional. Account with local administrator rights on every target server.

.PARAMETER UseSSL
	Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
	Optional remoting endpoint (session configuration). Default: microsoft.powershell.

.PARAMETER ThrottleLimit
	How many servers are checked at the same time. Default: 32.

.PARAMETER AcceptDisclaimer
	Skips the disclaimer prompt so the script can run unattended.

.OUTPUTS
	One object per certificate, with these properties: ComputerName, Store, Name, Location, StorePath, Source,
	Archived, Subject, FriendlyName, Issuer, Thumbprint, SerialNumber, NotBefore, NotAfter, DaysLeft, Status,
	KeyAlgorithm, KeySize, SignatureAlgorithm, HasPrivateKey, Exportable, KeyProvider, SelfSigned, IsCA, DnsNames,
	EnhancedKeyUsage, Template, Severity and Findings.

.EXAMPLE
	.\Get-ServerCertificate.ps1
	Lists the certificates in the My, WebHosting and Remote Desktop stores on this server.

.EXAMPLE
	.\Get-ServerCertificate.ps1 -IncludeArchived | Format-Table -Property Name, Location, Source, Archived, NotAfter
	Shows where each certificate on this server was found, archived ones included.

.EXAMPLE
	.\Get-ServerCertificate.ps1 -ComputerName WEB01, WEB02 -AcceptDisclaimer | Where-Object { $_.DaysLeft -lt 60 }
	Lists the certificates on two servers that expire within 60 days, or have already expired.

.EXAMPLE
	Get-ADComputer -Filter 'OperatingSystem -like "*Server*"' | .\Get-ServerCertificate.ps1 -AcceptDisclaimer | Where-Object { $_.Exportable } | Export-Csv -Path .\ExportableKeys.csv -NoTypeInformation
	Finds every server certificate in the domain with a private key that can be exported, and saves the list.

.EXAMPLE
	.\Get-ServerCertificate.ps1 -StoreName Root, CA | Where-Object { $_.SignatureAlgorithm -match 'sha1|md5' } | Format-Table -Property ComputerName, Store, Subject, SignatureAlgorithm
	Lists root and intermediate CA certificates that use a SHA-1 or MD5 signature.

.NOTES
	Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
	and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
	[Parameter(ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
	[Alias('DNSHostName', 'Server', 'CN', 'PSComputerName')]
	[string[]]$ComputerName,

	[ValidateNotNullOrEmpty()]
	[string[]]$StoreName = @('My', 'WebHosting', 'Remote Desktop'),

	[switch]$IncludeArchived,

	[ValidateRange(1, 3650)]
	[int]$WarningDays = 30,

	[System.Management.Automation.PSCredential]$Credential,

	[switch]$UseSSL,

	[string]$ConfigurationName,

	[ValidateRange(1, 1000)]
	[int]$ThrottleLimit = 32,

	[switch]$AcceptDisclaimer
)

begin
{
	# Keep the caller's -ErrorAction for the per-server errors this script writes.
	$callerErrorAction = $ErrorActionPreference
	Set-StrictMode -Version 2.0
	$ErrorActionPreference = 'Stop'

	$cancelled = -not (Confirm-Disclaimer -Accepted:$AcceptDisclaimer)
	Register-OutputFormat -TypeName 'ServerGuard.ServerCertificate'

	$targets = New-Object -TypeName 'System.Collections.Generic.List[string]'

	#region Worker: runs on each target server (locally or through Invoke-Command) ---------------------------
	$Worker = {
		param([hashtable]$Options)

		Set-StrictMode -Version 2.0
		$ErrorActionPreference = 'Stop'

		$warnings = New-Object -TypeName 'System.Collections.Generic.List[string]'
		$out = [pscustomobject]@{ Server = $env:COMPUTERNAME; Certificates = @(); Warnings = @(); Error = '' }
		$now = Get-Date
		$serverStores = @('My', 'WebHosting', 'Remote Desktop')

		# The folder names the Certificates console uses for the stores.
		$storeLabels = @{
			'My' = 'Personal'; 'WebHosting' = 'Web Hosting'; 'Root' = 'Trusted Root Certification Authorities'
			'CA' = 'Intermediate Certification Authorities'; 'AuthRoot' = 'Third-Party Root Certification Authorities'
			'TrustedPeople' = 'Trusted People'; 'TrustedPublisher' = 'Trusted Publishers'; 'Trust' = 'Enterprise Trust'
			'Disallowed' = 'Untrusted Certificates'; 'AddressBook' = 'Other People'
			'ClientAuthIssuer' = 'Client Authentication Issuers'; 'SmartCardRoot' = 'Smart Card Trusted Roots'
		}

		#@include x509

		function Get-CertificateSource([string]$Store, [string]$Thumbprint)
		{
			# A LocalMachine store is a view over several places in the registry. Which one holds the certificate
			# tells how it got there.
			$software = 'HKLM:\SOFTWARE'
			$places = @(
				@{ Name = 'Group Policy'; Path = "$software\Policies\Microsoft\SystemCertificates\$Store" }
				@{ Name = 'Active Directory'; Path = "$software\Microsoft\EnterpriseCertificates\$Store" }
				@{ Name = 'Local'; Path = "$software\Microsoft\SystemCertificates\$Store" }
			)
			if ($Store -eq 'Root')
			{
				$places += @{ Name = 'Windows root program'; Path = "$software\Microsoft\SystemCertificates\AuthRoot" }
				# Test roots from Microsoft. Some computers have them in Root as well.
				$places += @{ Name = 'Windows test root'; Path = "$software\Microsoft\SystemCertificates\TestSignRoot" }
				$places += @{ Name = 'Windows test root'; Path = "$software\Microsoft\SystemCertificates\FlightRoot" }
			}
			$found = @($places | Where-Object { Test-Path -LiteralPath "$($_.Path)\Certificates\$Thumbprint" } | ForEach-Object { $_.Name })
			if ($found.Count -eq 0) { return 'Unknown' }
			return ($found -join ', ')
		}

		function Get-CertificateName([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert, [string[]]$DnsNames)
		{
			# The common name, or the first DNS name when the subject is empty.
			$name = ''
			if ($Cert.Subject) { $name = $Cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) }
			if ($name) { return $name }
			if ($Cert.Subject) { return $Cert.Subject }
			if ($DnsNames.Count -gt 0) { return $DnsNames[0] }
			if ($Cert.FriendlyName) { return $Cert.FriendlyName }
			return '(no name)'
		}

		function Get-PrivateKeyInfo([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert, [string]$KeyOid)
		{
			$r = @{ Exportable = $null; Provider = ''; Note = '' }
			if (-not $Cert.HasPrivateKey) { return $r }
			$key = $null
			try
			{
				switch ($KeyOid)
				{
					'1.2.840.113549.1.1.1' { $key = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Cert) }
					'1.2.840.10045.2.1'    { $key = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Cert) }
					'1.2.840.10040.4.1'    { $key = [System.Security.Cryptography.X509Certificates.DSACertificateExtensions]::GetDSAPrivateKey($Cert) }
				}
				if (-not $key) { $r.Note = 'The private key type is not one this script can read.'; return $r }
				if ($key.PSObject.Properties['Key'] -and $key.Key -is [System.Security.Cryptography.CngKey])
				{
					# CNG key: AllowExport (1) or AllowPlaintextExport (2).
					$r.Exportable = (([int]$key.Key.ExportPolicy -band 3) -ne 0)
					$r.Provider = [string]$key.Key.Provider.Provider
				}
				elseif ($key.PSObject.Properties['CspKeyContainerInfo'])
				{
					$r.Exportable = [bool]$key.CspKeyContainerInfo.Exportable
					$r.Provider = [string]$key.CspKeyContainerInfo.ProviderName
				}
				else { $r.Note = 'The export setting of this private key could not be read.' }
			}
			catch { $r.Note = "The private key could not be opened ($($_.Exception.GetBaseException().Message.Trim()))." }
			finally { if ($key) { $key.Dispose() } }
			return $r
		}

		function Get-CertificateInfo([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert, [string]$Store)
		{
			$f = New-Object -TypeName 'System.Collections.Generic.List[object]'
			$key = Get-PublicKeyInfo -Cert $Cert
			$keyAlg = $key.Algorithm
			$keySize = $key.Size

			$sig = [string]$Cert.SignatureAlgorithm.FriendlyName
			if (-not $sig) { $sig = [string]$Cert.SignatureAlgorithm.Value }
			$selfSigned = ($Cert.SubjectName.RawData.Length -eq $Cert.IssuerName.RawData.Length) -and ([Convert]::ToBase64String($Cert.SubjectName.RawData) -eq [Convert]::ToBase64String($Cert.IssuerName.RawData))
			$isCA = $false
			$bc = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' } | Select-Object -First 1
			if ($bc) { $isCA = [bool]([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]$bc).CertificateAuthority }
			$eku = @()
			$ekuExt = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | Select-Object -First 1
			if ($ekuExt)
			{
				$eku = @(([System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]$ekuExt).EnhancedKeyUsages | ForEach-Object {
						if ($_.FriendlyName) { $_.FriendlyName } else { $_.Value }
					})
			}
			$pk = Get-PrivateKeyInfo -Cert $Cert -KeyOid $Cert.PublicKey.Oid.Value

			$daysLeft = [int][Math]::Floor(($Cert.NotAfter - $now).TotalDays)
			$status = 'Valid'
			if ($Cert.NotAfter -lt $now)
			{
				$status = 'Expired'
				$f.Add(@('High', "The certificate expired on $($Cert.NotAfter.ToString('yyyy-MM-dd'))."))
			}
			elseif ($Cert.NotBefore -gt $now)
			{
				$status = 'NotYetValid'
				$f.Add(@('Medium', "The certificate is not valid until $($Cert.NotBefore.ToString('yyyy-MM-dd'))."))
			}
			elseif ($daysLeft -le $Options.WarningDays)
			{
				$status = 'Expiring'
				$f.Add(@('Medium', "The certificate expires in $daysLeft days, on $($Cert.NotAfter.ToString('yyyy-MM-dd'))."))
			}
			if (-not $selfSigned -and $sig -match '(?i)sha1|md5|md2') { $f.Add(@('Medium', "The certificate is signed with $sig.")) }
			if ($keyAlg -in @('RSA', 'DSA') -and $keySize -gt 0 -and $keySize -lt 2048) { $f.Add(@('Medium', "The $keyAlg key is only $keySize bits.")) }
			if ($keyAlg -eq 'ECDSA' -and $keySize -gt 0 -and $keySize -lt 256) { $f.Add(@('Medium', "The ECDSA key is only $keySize bits.")) }
			if ($pk.Exportable -eq $true) { $f.Add(@('Low', 'The private key can be exported.')) }
			if ($selfSigned -and $serverStores -contains $Store) { $f.Add(@('Low', 'The certificate is self-signed.')) }
			if ($pk.Note) { $f.Add(@('Info', $pk.Note)) }

			$rank = @{ Info = 1; Low = 2; Medium = 3; High = 4 }
			$top = @($f | ForEach-Object { $_[0] } | Sort-Object -Property @{ Expression = { $rank[$_] } } -Descending)

			$dnsNames = [string[]](Get-SanName -Cert $Cert)
			$label = if ($storeLabels.ContainsKey($Store)) { $storeLabels[$Store] } else { $Store }

			[pscustomobject]@{
				Store              = $Store
				Name               = (Get-CertificateName -Cert $Cert -DnsNames $dnsNames)
				Location           = "Certificates (Local Computer) > $label"
				StorePath          = "Cert:\LocalMachine\$Store\$($Cert.Thumbprint)"
				Source             = (Get-CertificateSource -Store $Store -Thumbprint $Cert.Thumbprint)
				Archived           = $Cert.Archived
				Subject            = $Cert.Subject
				FriendlyName       = $Cert.FriendlyName
				Issuer             = $Cert.Issuer
				Thumbprint         = $Cert.Thumbprint
				SerialNumber       = $Cert.SerialNumber
				NotBefore          = $Cert.NotBefore
				NotAfter           = $Cert.NotAfter
				DaysLeft           = $daysLeft
				Status             = $status
				KeyAlgorithm       = $keyAlg
				KeySize            = $keySize
				SignatureAlgorithm = $sig
				HasPrivateKey      = $Cert.HasPrivateKey
				Exportable         = $pk.Exportable
				KeyProvider        = $pk.Provider
				SelfSigned         = $selfSigned
				IsCA               = $isCA
				DnsNames           = $dnsNames
				EnhancedKeyUsage   = [string[]]$eku
				Template           = (Get-TemplateName -Cert $Cert)
				Severity           = $(if ($top.Count -gt 0) { $top[0] } else { '' })
				Findings           = [string[]]@($f | ForEach-Object { "$($_[0]): $($_[1])" })
			}
		}

		try
		{
			$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
			$isAdmin = (New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList @(, $identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
			if (-not $isAdmin) { $warnings.Add("The session for '$($identity.Name)' is not elevated, so some private keys can't be opened and their Exportable value is left empty.") }

			$stores = @($Options.StoreName)
			if ($stores -contains '*')
			{
				$stores = @(Get-ChildItem -Path Cert:\LocalMachine | ForEach-Object { $_.Name } | Sort-Object)
			}
			$openFlags = [System.Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly, OpenExistingOnly'
			if ($Options.IncludeArchived) { $openFlags = $openFlags -bor [System.Security.Cryptography.X509Certificates.OpenFlags]::IncludeArchived }
			$rows = New-Object -TypeName 'System.Collections.Generic.List[object]'
			foreach ($name in $stores)
			{
				$store = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Store -ArgumentList $name, ([System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine)
				try
				{
					try { $store.Open($openFlags) }
					catch
					{
						if ($Options.WarnMissingStore) { $warnings.Add("The LocalMachine\$name store does not exist or can't be opened ($($_.Exception.GetBaseException().Message.Trim())).") }
						continue
					}
					foreach ($cert in @($store.Certificates))
					{
						try { $rows.Add((Get-CertificateInfo -Cert $cert -Store $name)) }
						catch { $warnings.Add("A certificate in LocalMachine\$name could not be read ($($cert.Thumbprint): $($_.Exception.GetBaseException().Message.Trim())).") }
					}
				}
				finally { $store.Close() }
			}
			$out.Certificates = $rows.ToArray()
		}
		catch { $out.Error = $_.Exception.GetBaseException().Message }
		$out.Warnings = @($warnings | Select-Object -Unique)
		return $out
	}
	#endregion

	$defaultDisplay = New-Object -TypeName System.Management.Automation.PSPropertySet -ArgumentList 'DefaultDisplayPropertySet', ([string[]]@('ComputerName', 'Store', 'Name', 'DaysLeft', 'Severity'))
	$standardMembers = [System.Management.Automation.PSMemberInfo[]]@($defaultDisplay)
	$properties = @('ComputerName', 'Store', 'Name', 'Location', 'StorePath', 'Source', 'Archived', 'Subject', 'FriendlyName', 'Issuer', 'Thumbprint', 'SerialNumber', 'NotBefore', 'NotAfter', 'DaysLeft', 'Status',
		'KeyAlgorithm', 'KeySize', 'SignatureAlgorithm', 'HasPrivateKey', 'Exportable', 'KeyProvider', 'SelfSigned', 'IsCA', 'DnsNames', 'EnhancedKeyUsage', 'Template', 'Severity', 'Findings')

	function Write-Result([object]$Result, [string]$Target)
	{
		foreach ($w in @($Result.Warnings)) { Write-Warning "$($Result.Server): $w" }
		if ($Result.Error)
		{
			Write-Error "$($Result.Server): $($Result.Error)" -TargetObject $Target -Category ReadError -ErrorAction $callerErrorAction
			return
		}
		foreach ($c in @($Result.Certificates))
		{
			$o = [ordered]@{ PSTypeName = 'ServerGuard.ServerCertificate' }
			foreach ($p in $properties)
			{
				if ($p -eq 'ComputerName') { $o[$p] = $Result.Server }
				elseif ($p -in @('DnsNames', 'EnhancedKeyUsage', 'Findings')) { $o[$p] = [string[]]@($c.$p) }
				else { $o[$p] = $c.$p }
			}
			$obj = [pscustomobject]$o
			$obj | Add-Member -MemberType MemberSet -Name PSStandardMembers -Value $standardMembers -Force
			$obj
		}
	}
}

process
{
	if ($cancelled) { return }
	foreach ($c in @($ComputerName))
	{
		if (-not [string]::IsNullOrWhiteSpace($c) -and -not $targets.Contains($c.Trim())) { $targets.Add($c.Trim()) }
	}
}

end
{
	if ($cancelled) { return }
	$options = @{ StoreName = $StoreName; WarningDays = $WarningDays; IncludeArchived = [bool]$IncludeArchived; WarnMissingStore = $PSBoundParameters.ContainsKey('StoreName') }

	$where = if ($targets.Count -gt 0) { $targets -join ', ' } else { $env:COMPUTERNAME }
	Write-Verbose "Reading the certificate stores on $where."
	# Remoting errors are reported here, one per server and message, so a caller's -ErrorVariable gets one error
	# per server that failed.
	$remoting = Get-RemotingParameter -BoundParameters $PSBoundParameters
	$run = Invoke-RemoteWorker -Worker $Worker -Options $options -ComputerName $targets.ToArray() -ReturnErrors @remoting
	foreach ($r in $run.Results) { Write-Result -Result $r -Target $r.ComputerName }
	foreach ($e in @($run.Errors | Sort-Object -Property ComputerName, Message -Unique))
	{
		Write-Error "Remoting error: $($e.Message)" -TargetObject $e.ComputerName -Category ConnectionError -ErrorAction $callerErrorAction
	}
	$failed = @($run.Errors | ForEach-Object { $_.ComputerName })
	foreach ($m in @($run.Missing | Where-Object { $failed -notcontains $_ }))
	{
		Write-Error "$m did not answer." -TargetObject $m -Category ConnectionError -ErrorAction $callerErrorAction
	}
}
