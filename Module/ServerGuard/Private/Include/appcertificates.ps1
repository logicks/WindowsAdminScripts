# ---- Certificates that installed applications use ----
# There is no list in Windows of the applications that use a certificate, so these functions look for signs of it:
# the thumbprint in a configuration file or in the registry, and the certificate a program shows on a TLS port.
# They need the registry and folders includes, and $warnings.

function Get-ThumbprintPattern([hashtable]$Thumbprints)
{
	# A regex that finds any of the thumbprints (the keys of the table), also with a space, colon or dash between
	# the bytes and in any case. The check for a hex digit in front comes after the first byte, because a regex that
	# starts with a lookbehind is much slower on big files.
	$parts = @($Thumbprints.Keys | ForEach-Object { $bytes = @(([string]$_) -split '(..)' | Where-Object { $_ }); "$($bytes[0])(?<![0-9A-F]..)[\s:-]?$($bytes[1..($bytes.Count - 1)] -join '[\s:-]?')" })
	$options = [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant, Compiled'
	return New-Object -TypeName System.Text.RegularExpressions.Regex -ArgumentList @("(?:$($parts -join '|'))(?![0-9A-F])", $options)
}

function Find-Thumbprint([string]$Text, [System.Text.RegularExpressions.Regex]$Pattern)
{
	# Each thumbprint in the text, once, as upper case hex.
	return @($Pattern.Matches($Text) | ForEach-Object { ($_.Value -replace '[\s:-]', '').ToUpperInvariant() } | Select-Object -Unique)
}

function Get-ApplicationFolder([object]$IisConfig)
{
	# The folders where applications usually keep their configuration: the program folders, ProgramData, inetpub, the
	# folders of IIS applications, and the folder of each service that runs from somewhere else.
	$folders = New-Object -TypeName 'System.Collections.Generic.List[string]'
	foreach ($f in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432, $env:ProgramData, "$env:SystemDrive\inetpub")) { if ($f) { $folders.Add($f) } }
	if ($IisConfig)
	{
		foreach ($v in @($IisConfig.SelectNodes('/configuration/system.applicationHost/sites/site/application/virtualDirectory')))
		{
			$folders.Add([Environment]::ExpandEnvironmentVariables($v.GetAttribute('physicalPath')))
		}
	}
	$services = 'HKLM:\SYSTEM\CurrentControlSet\Services'
	foreach ($s in @(Get-ChildItem -LiteralPath $services -ErrorAction SilentlyContinue))
	{
		$image = [string]$s.GetValue('ImagePath')
		if ($image -match '^\s*"?([A-Za-z]:\\[^"]+?\.exe)') { $folders.Add((Split-Path -Path $Matches[1] -Parent)) }
	}
	$windows = $env:windir.TrimEnd('\') + '\'
	return @($folders | Where-Object {
			# A drive root would mean searching the whole drive, and Windows itself is covered by the other checks.
			$_ -and $_.TrimEnd('\').Length -gt 2 -and -not ($_.TrimEnd('\') + '\').StartsWith($windows, [StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $_ -PathType Container)
		} | Select-Object -Unique)
}

function Get-FileCertificateUse([string[]]$Folder, [System.Text.RegularExpressions.Regex]$Pattern)
{
	# Configuration files that hold one of the thumbprints. Logs are left out on purpose, because an old thumbprint in
	# a log doesn't mean the certificate is still used.
	$extensions = @('.config', '.cfg', '.conf', '.cnf', '.ini', '.inf', '.json', '.properties', '.settings', '.toml', '.xml', '.yaml', '.yml', '.ps1', '.cmd', '.bat', '.reg')
	# Package folders, and development tools, which hold gigabytes of XML documentation and no settings.
	$exclude = @(
		'node_modules', 'Package Cache', 'WindowsApps', 'Windows Defender', 'Crypto', '.git', 'packs', 'NuGetPackages'
		'Reference Assemblies', 'Microsoft SDKs', 'Windows Kits', 'Microsoft Visual Studio', 'android-sdk'
	)
	$maxSize = 5MB
	$unread = 0
	$tooBig = 0
	foreach ($file in (Get-FolderFile -Root (Get-TopLevelFolders -Folders $Folder) -Exclude $exclude))
	{
		if ($extensions -notcontains $file.Extension -or $file.Length -lt 40) { continue }
		if ($file.Length -gt $maxSize) { $tooBig++; continue }
		$reader = $null
		try
		{
			# Shared for reading and writing, so a file that an application has open can be read too.
			$stream = New-Object -TypeName System.IO.FileStream -ArgumentList @($file.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
			$reader = New-Object -TypeName System.IO.StreamReader -ArgumentList @($stream, $true)
			$text = $reader.ReadToEnd()
		}
		catch { $unread++; continue }
		finally { if ($reader) { $reader.Dispose() } }
		foreach ($t in (Find-Thumbprint -Text $text -Pattern $Pattern)) { [pscustomobject]@{ Hash = $t; UsedBy = "Named in file $($file.FullName)" } }
	}
	if ($unread -gt 0) { $warnings.Add("$unread configuration files could not be read, so they were not searched for thumbprints.") }
	if ($tooBig -gt 0) { $warnings.Add("$tooBig configuration files are larger than 5 MB and were not searched for thumbprints.") }
}

function Get-RegistryCertificateUse([System.Text.RegularExpressions.Regex]$Pattern)
{
	# Registry values of installed software and services that hold one of the thumbprints, as text or as bytes. The
	# parts of the registry that hold the certificate stores, or that the other checks already read, are left out.
	$skip = @(
		'SOFTWARE\Classes', 'SOFTWARE\Policies\Microsoft\SystemCertificates', 'SOFTWARE\Microsoft\SystemCertificates'
		'SOFTWARE\Microsoft\EnterpriseCertificates', 'SOFTWARE\Microsoft\Cryptography', 'SOFTWARE\Microsoft\Windows'
		'SOFTWARE\Microsoft\Windows NT', 'SOFTWARE\Microsoft\WindowsRuntime', 'SOFTWARE\Microsoft\Microsoft SQL Server'
		'SOFTWARE\WOW6432Node\Classes', 'SOFTWARE\WOW6432Node\Microsoft', 'SYSTEM\CurrentControlSet\Services\HTTP'
		'SYSTEM\CurrentControlSet\Services\SstpSvc', 'SYSTEM\CurrentControlSet\Services\CertSvc'
	)
	$view = if ([Environment]::Is64BitOperatingSystem) { [Microsoft.Win32.RegistryView]::Registry64 } else { [Microsoft.Win32.RegistryView]::Default }
	$machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
	$stack = New-Object -TypeName 'System.Collections.Generic.Stack[string]'
	$stack.Push('SOFTWARE')
	$stack.Push('SYSTEM\CurrentControlSet\Services')
	try
	{
		while ($stack.Count -gt 0)
		{
			$path = $stack.Pop()
			if ($skip -contains $path) { continue }
			$key = $null
			try
			{
				$key = $machine.OpenSubKey($path)
				if (-not $key) { continue }
				foreach ($name in $key.GetValueNames())
				{
					$value = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
					if ($value -is [byte[]])
					{
						if ($value.Length -lt 20 -or $value.Length -gt 64KB) { continue }
						# As hex, and as text for programs that store a string in a binary value.
						$hex = [BitConverter]::ToString($value) -replace '-', ''
						$found = @($Pattern.Matches($hex) | Where-Object { $_.Index % 2 -eq 0 } | ForEach-Object { $_.Value })
						if ($found.Count -eq 0 -and $value.Length -ge 80) { $found = @(Find-Thumbprint -Text ([Text.Encoding]::Unicode.GetString($value)) -Pattern $Pattern) }
					}
					else
					{
						$text = @($value) -join "`n"
						if ($text.Length -lt 40) { continue }
						$found = @(Find-Thumbprint -Text $text -Pattern $Pattern)
					}
					foreach ($t in $found) { [pscustomobject]@{ Hash = $t; UsedBy = "Named in registry value HKLM\$path\$name" } }
				}
				foreach ($s in $key.GetSubKeyNames()) { $stack.Push("$path\$s") }
			}
			catch { Write-Verbose "Skipped HKLM\$path ($($_.Exception.GetBaseException().Message))" }
			finally { if ($key) { $key.Close() } }
		}
	}
	finally { $machine.Close() }
}

function Get-PortCertificate([System.Net.IPAddress]$Address, [int]$Port, [string]$HostName)
{
	# The certificate a program shows when a TLS client connects, or $null when the port doesn't speak TLS.
	$captured = @{ Cert = $null }
	$callback = [System.Net.Security.RemoteCertificateValidationCallback] {
		param($source, $certificate, $chain, $sslPolicyErrors)
		if ($certificate) { $captured.Cert = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @(, $certificate) }
		return $true
	}
	$tcp = New-Object -TypeName System.Net.Sockets.TcpClient -ArgumentList $Address.AddressFamily
	$ssl = $null
	try
	{
		$connect = $tcp.BeginConnect($Address, $Port, $null, $null)
		if (-not $connect.AsyncWaitHandle.WaitOne(1000)) { return $null }
		$tcp.EndConnect($connect)
		$stream = $tcp.GetStream()
		$stream.ReadTimeout = 2000
		$stream.WriteTimeout = 2000
		$ssl = New-Object -TypeName System.Net.Security.SslStream -ArgumentList @($stream, $false, $callback)
		$ssl.AuthenticateAsClient($HostName, $null, [System.Security.Authentication.SslProtocols]::None, $false)
	}
	catch { Write-Verbose "Port $Port gave no certificate ($($_.Exception.GetBaseException().Message))" }
	finally
	{
		if ($ssl) { $ssl.Dispose() }
		$tcp.Close()
	}
	return $captured.Cert
}

function Get-ListenerCertificateUse([string]$HostName)
{
	# Connects to each TCP port a program on this server listens on, and reads the certificate it shows.
	try { $listeners = @(Get-NetTCPConnection -State Listen -ErrorAction Stop) }
	catch { $warnings.Add("The listening ports could not be read ($($_.Exception.Message)), so they were not checked."); return }
	# HTTP.sys ports belong to System and are checked through its bindings. The others here are Windows RPC ports,
	# except the LDAPS ports of a domain controller.
	$windowsProcesses = @('System', 'Idle', 'wininit', 'services', 'svchost', 'spoolsv')
	$seen = @{}
	foreach ($l in $listeners)
	{
		$process = Get-Process -Id $l.OwningProcess -ErrorAction SilentlyContinue
		$name = if ($process) { $process.ProcessName } else { "process $($l.OwningProcess)" }
		if ($windowsProcesses -contains $name) { continue }
		if ($name -eq 'lsass' -and $l.LocalPort -notin @(636, 3269)) { continue }
		$id = "$($l.OwningProcess):$($l.LocalPort)"
		if ($seen.ContainsKey($id)) { continue }
		$seen[$id] = $true
		$address = [System.Net.IPAddress]::Parse($l.LocalAddress)
		if ($address.Equals([System.Net.IPAddress]::Any)) { $address = [System.Net.IPAddress]::Loopback }
		elseif ($address.Equals([System.Net.IPAddress]::IPv6Any)) { $address = [System.Net.IPAddress]::IPv6Loopback }
		$cert = Get-PortCertificate -Address $address -Port $l.LocalPort -HostName $HostName
		if ($cert) { [pscustomobject]@{ Hash = $cert.Thumbprint.ToUpperInvariant(); UsedBy = "Shown on TCP port $($l.LocalPort) by $name" } }
	}
}
