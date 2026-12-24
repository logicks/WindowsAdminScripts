# This file is generated from Module/ServerGuard/Public/PKI/Get-ServerCertificate.ps1 by Module/build.ps1.
# Don't edit it here. Make the change in the module and run the build again.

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

function Get-RemotingParameter
{
	# The remoting parameters a command was called with, as a splat for Invoke-RemoteWorker.
	param(
		[Parameter(Mandatory = $true)]
		[System.Collections.IDictionary]$BoundParameters
	)
	$splat = @{}
	foreach ($name in @('Credential', 'UseSSL', 'ConfigurationName', 'HostName', 'UserName', 'KeyFilePath', 'ThrottleLimit'))
	{
		if ($BoundParameters.Keys -contains $name) { $splat[$name] = $BoundParameters[$name] }
	}
	return $splat
}

function Invoke-RemoteWorker
{
	# Runs a worker script block on each computer: here, without remoting, for this computer (also when no
	# computer is named), and through Invoke-Command for the rest, over WinRM (-ComputerName) or SSH (-HostName,
	# PowerShell 7). The worker gets $Options.
	# By default it returns Results, Missing (the computers that did not answer) and Errors (remoting errors),
	# and every result gets a ComputerName property with the name the caller used. Remoting errors are written
	# as warnings unless -ReturnErrors is set, for commands that report them their own way.
	# -Stream writes the results as they come instead, without the properties remoting adds, for workers that
	# return finished output objects. Remoting errors then go to the error stream.
	param(
		[Parameter(Mandatory = $true)]
		[scriptblock]$Worker,

		[hashtable]$Options = @{},

		[AllowEmptyCollection()]
		[string[]]$ComputerName,

		[System.Management.Automation.PSCredential]$Credential,

		[switch]$UseSSL,

		[string]$ConfigurationName,

		[string[]]$HostName,

		[string]$UserName,

		[string]$KeyFilePath,

		[int]$ThrottleLimit = 32,

		[switch]$Stream,

		[switch]$ReturnErrors
	)
	$named = @($ComputerName | Where-Object { $_ } | Select-Object -Unique)
	$localNamed = @($named | Where-Object { Test-LocalComputer -Name $_ })
	$HostName = @($HostName | Where-Object { $_ } | Select-Object -Unique)
	$calls = New-Object -TypeName 'System.Collections.Generic.List[hashtable]'
	$remote = @($named | Where-Object { -not (Test-LocalComputer -Name $_) })
	if ($remote.Count -gt 0)
	{
		$call = @{ ComputerName = $remote }
		if ($Credential) { $call.Credential = $Credential }
		if ($UseSSL) { $call.UseSSL = $true }
		if ($ConfigurationName) { $call.ConfigurationName = $ConfigurationName }
		$calls.Add($call)
	}
	if ($HostName.Count -gt 0)
	{
		if ($PSVersionTable.PSVersion.Major -lt 7) { throw '-HostName needs PowerShell 7 or later.' }
		$call = @{ HostName = $HostName }
		if ($UserName) { $call.UserName = $UserName }
		if ($KeyFilePath) { $call.KeyFilePath = $KeyFilePath }
		$calls.Add($call)
	}

	$results = New-Object -TypeName 'System.Collections.Generic.List[object]'
	$missing = New-Object -TypeName 'System.Collections.Generic.List[string]'
	$errors = New-Object -TypeName 'System.Collections.Generic.List[object]'
	if ($localNamed.Count -gt 0 -or $calls.Count -eq 0)
	{
		# The name the caller used for this computer, so piped objects keep it. '.', localhost and loopback
		# addresses become the computer name.
		$given = @($localNamed | Where-Object { $_ -notin @('.', 'localhost', '127.0.0.1', '::1') })
		$name = if ($given.Count -gt 0) { $given[0] } else { [Environment]::MachineName }
		foreach ($r in @(& $Worker -Options $Options))
		{
			if ($Stream) { $r; continue }
			$r | Add-Member -NotePropertyName ComputerName -NotePropertyValue $name -Force
			$results.Add($r)
		}
	}
	foreach ($call in $calls)
	{
		$call.ScriptBlock = $Worker
		$call.ArgumentList = @(, $Options)
		$call.ThrottleLimit = $ThrottleLimit
		if ($Stream)
		{
			Invoke-Command @call -ErrorAction Continue | Select-Object -Property * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName
			continue
		}
		$icmErrors = @()
		$answers = @(Invoke-Command @call -ErrorAction SilentlyContinue -ErrorVariable icmErrors)
		foreach ($e in @($icmErrors))
		{
			$target = if ($e.OriginInfo -and $e.OriginInfo.PSComputerName) { $e.OriginInfo.PSComputerName } elseif ($e.TargetObject -is [string]) { $e.TargetObject } else { '' }
			$errors.Add([pscustomobject]@{ ComputerName = $target; Message = $e.Exception.Message })
			if (-not $ReturnErrors) { Write-Warning "Remoting error: $($e.Exception.Message)" }
		}
		foreach ($r in $answers)
		{
			$r | Add-Member -NotePropertyName ComputerName -NotePropertyValue $r.PSComputerName -Force
			$results.Add($r)
		}
		$answered = @($answers | ForEach-Object { $_.PSComputerName })
		$asked = if ($call.ContainsKey('ComputerName')) { $call.ComputerName } else { $call.HostName }
		foreach ($t in $asked) { if ($answered -notcontains $t) { $missing.Add($t) } }
	}
	if (-not $Stream) { return [pscustomobject]@{ Results = $results.ToArray(); Missing = $missing.ToArray(); Errors = $errors.ToArray() } }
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

function Test-LocalComputer
{
	# True when a computer name means this computer: no name, '.', localhost, a loopback address, the computer
	# name or a full DNS name that starts with it. Commands run the worker here, without remoting, for these.
	param(
		[AllowEmptyString()]
		[string]$Name
	)
	$me = [Environment]::MachineName
	return (-not $Name) -or ($Name -in @('.', 'localhost', '127.0.0.1', '::1')) -or ($Name -ieq $me) -or ($Name -like "$me.*")
}

$OutputFormats = @{
    'ServerGuard.ServerCertificate' = @'
<?xml version="1.0" encoding="utf-8"?>
<Configuration>
    <ViewDefinitions>
        <View>
            <Name>ServerGuard.ServerCertificate</Name>
            <ViewSelectedBy><TypeName>ServerGuard.ServerCertificate</TypeName></ViewSelectedBy>
            <TableControl>
                <TableHeaders>
                    <TableColumnHeader><Label>ComputerName</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Store</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Name</Label></TableColumnHeader>
                    <TableColumnHeader><Label>DaysLeft</Label></TableColumnHeader>
                    <TableColumnHeader><Label>Severity</Label></TableColumnHeader>
                </TableHeaders>
                <TableRowEntries>
                    <TableRowEntry>
                        <Wrap/>
                        <TableColumnItems>
                            <TableColumnItem><PropertyName>ComputerName</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Store</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Name</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>DaysLeft</PropertyName></TableColumnItem>
                            <TableColumnItem><PropertyName>Severity</PropertyName></TableColumnItem>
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

		# ---- Certificate helpers shared by the PKI and IIS workers ----
		function Read-DerLength([byte[]]$Data, [ref]$Pos)
		{
			$l = [int]$Data[$Pos.Value]; $Pos.Value++
			if ($l -band 0x80)
			{
				$n = $l -band 0x7F; $l = 0
				for ($k = 0; $k -lt $n; $k++) { $l = ($l -shl 8) -bor $Data[$Pos.Value]; $Pos.Value++ }
			}
			return $l
		}

		function Get-DerChildren([byte[]]$Data, [int]$Start, [int]$End)
		{
			# Splits the content of a DER structure into its child elements.
			$list = New-Object -TypeName 'System.Collections.Generic.List[object]'
			$pos = $Start
			while ($pos -lt $End -and $pos -lt $Data.Length)
			{
				$tag = [int]$Data[$pos]; $pos++
				$len = Read-DerLength -Data $Data -Pos ([ref]$pos)
				$list.Add([pscustomobject]@{ Tag = $tag; Start = $pos; End = $pos + $len })
				$pos += $len
			}
			$list.ToArray()
		}

		function Get-SanName([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert, [switch]$IncludeIp)
		{
			# DNS names from the Subject Alternative Name extension (dNSName is [2]), and IP addresses ([7]) with -IncludeIp.
			$names = New-Object -TypeName 'System.Collections.Generic.List[string]'
			$ext = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | Select-Object -First 1
			if ($ext)
			{
				try
				{
					$d = $ext.RawData
					$outer = @(Get-DerChildren -Data $d -Start 0 -End $d.Length)
					if ($outer.Count -gt 0)
					{
						foreach ($c in (Get-DerChildren -Data $d -Start $outer[0].Start -End $outer[0].End))
						{
							$len = $c.End - $c.Start
							if ($c.Tag -eq 0x82) { $names.Add([Text.Encoding]::ASCII.GetString($d, $c.Start, $len)) }
							elseif ($IncludeIp -and $c.Tag -eq 0x87 -and ($len -eq 4 -or $len -eq 16))
							{
								$ip = New-Object -TypeName byte[] -ArgumentList $len
								[Array]::Copy($d, $c.Start, $ip, 0, $len)
								$names.Add(([Net.IPAddress]$ip).ToString())
							}
						}
					}
				}
				catch { $null = $_ }
			}
			return , $names.ToArray()
		}

		function Get-DnsNames([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert, [switch]$IncludeIp)
		{
			# The Subject Alternative Names, or the DNS name in the subject when there are none.
			$names = Get-SanName -Cert $Cert -IncludeIp:$IncludeIp
			if ($names.Count -gt 0) { return , $names }
			$cn = $Cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::DnsName, $false)
			if ($cn) { return , @($cn) }
			return , @()
		}

		function Test-HostNameMatch([string]$HostName, [string[]]$Names)
		{
			# True when a name matches the host name, also through a wildcard for one label (*.contoso.com).
			foreach ($n in $Names)
			{
				if ($n -ieq $HostName) { return $true }
				if ($n -like '`*.*')
				{
					$suffix = $n.Substring(1)
					if ($HostName.Length -gt $suffix.Length -and $HostName.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase) -and $HostName.Substring(0, $HostName.Length - $suffix.Length) -notmatch '\.') { return $true }
				}
			}
			return $false
		}

		function Get-TemplateName([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
		{
			# Version 2 and later templates (1.3.6.1.4.1.311.21.7). Windows shows "<label>=Name(OID), ..." when it can
			# resolve the OID. The label is translated, so it is not matched.
			$v2 = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.311.21.7' } | Select-Object -First 1
			if ($v2)
			{
				$text = $v2.Format($false)
				if ($text -match '^[^=]+=(.*?)\(([\d.]+)\)')
				{
					$name = $Matches[1].Trim()
					if ($name) { return $name } else { return $Matches[2] }
				}
				# No readable text, so decode the template OID itself (DER: SEQUENCE { OID, INTEGER, INTEGER }).
				try
				{
					$d = $v2.RawData
					$outer = @(Get-DerChildren -Data $d -Start 0 -End $d.Length)
					$oid = @(Get-DerChildren -Data $d -Start $outer[0].Start -End $outer[0].End)[0]
					if ($oid.Tag -eq 0x06)
					{
						$parts = New-Object -TypeName 'System.Collections.Generic.List[string]'
						$parts.Add([string][Math]::Floor($d[$oid.Start] / 40)); $parts.Add([string]($d[$oid.Start] % 40))
						[long]$v = 0
						for ($i = $oid.Start + 1; $i -lt $oid.End; $i++)
						{
							$v = ($v -shl 7) -bor ($d[$i] -band 0x7F)
							if (-not ($d[$i] -band 0x80)) { $parts.Add([string]$v); $v = 0 }
						}
						return ($parts -join '.')
					}
				}
				catch { $null = $_ }
				return ''
			}
			# Version 1 templates (1.3.6.1.4.1.311.20.2) hold the name as a BMPString or UTF8String.
			$v1 = $Cert.Extensions | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.311.20.2' } | Select-Object -First 1
			if ($v1)
			{
				try
				{
					$d = $v1.RawData
					$pos = 1
					$len = Read-DerLength -Data $d -Pos ([ref]$pos)
					if ($d[0] -eq 0x1E) { return [Text.Encoding]::BigEndianUnicode.GetString($d, $pos, $len) }
					return [Text.Encoding]::UTF8.GetString($d, $pos, $len)
				}
				catch { return $v1.Format($false) }
			}
			return ''
		}

		function Get-PublicKeyInfo([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
		{
			# The key algorithm (RSA, ECDSA, DSA or the OID's name) and its size in bits, or 0 when it can't be read.
			$oid = $Cert.PublicKey.Oid
			$algorithm = switch ($oid.Value)
			{
				'1.2.840.113549.1.1.1' { 'RSA' }
				'1.2.840.10045.2.1' { 'ECDSA' }
				'1.2.840.10040.4.1' { 'DSA' }
				default { if ($oid.FriendlyName) { [string]$oid.FriendlyName } else { [string]$oid.Value } }
			}
			$size = 0
			$key = $null
			try
			{
				$key = switch ($algorithm)
				{
					'RSA' { [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert) }
					'ECDSA' { [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Cert) }
					'DSA' { [System.Security.Cryptography.X509Certificates.DSACertificateExtensions]::GetDSAPublicKey($Cert) }
				}
				# Some key classes hide the KeySize getter from PowerShell, so read it through the base class.
				if ($key) { $size = [int]([System.Security.Cryptography.AsymmetricAlgorithm].GetProperty('KeySize').GetValue($key)) }
			}
			catch { $size = 0 }
			finally { if ($key) { $key.Dispose() } }
			return [pscustomobject]@{ Algorithm = $algorithm; Size = $size }
		}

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
