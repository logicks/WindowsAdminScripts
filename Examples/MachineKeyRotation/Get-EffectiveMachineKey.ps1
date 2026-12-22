<#
.SYNOPSIS
	Shows the machine key that each IIS application on this server gets from its configuration, and the file it
	comes from.

.DESCRIPTION
	An application can set its own machine key or inherit one from a parent site, the root web.config or
	machine.config. This script works out which key applies and returns its key id, with the File and Location
	that set it. These are the same values that Get-MachineKey shows, so they can go straight into the scope file.

	It covers .NET Framework 4 app pools and older ones (2.0, 3.0 and 3.5, which all use the 2.0 runtime), in 32-bit
	and 64-bit. Each combination has its own machine.config and root web.config.

	The script follows the files itself to find where the key is set, and also asks .NET for the resulting key. When
	the two disagree it says so in Note and leaves File empty. If .NET can't read the configuration, which can happen for
	2.0 app pools, the result comes from the files only, and Note says that too.

	It reads the files as they are now. It doesn't show what a running worker process has in memory. It changes
	nothing and never returns a key.

	Run it on the server itself, elevated, in 64-bit Windows PowerShell 5.1. The classes it uses don't exist in
	PowerShell 7. From another machine, use Invoke-Command with -FilePath.

.PARAMETER Site
	Only show the applications of these sites. Wildcards are allowed.

.PARAMETER ConfigPath
	The IIS configuration file. Only change it for testing or for a shared configuration.

.PARAMETER FrameworkPath
	The folder with the .NET Framework versions. Only change it for testing.

.EXAMPLE
	Invoke-Command -ComputerName $farm -FilePath .\Get-EffectiveMachineKey.ps1 | Format-List
	Shows the key id and the file behind it for each application on every farm member.

.NOTES
	Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
	and test it thoroughly in a non-production environment first.
#>
[CmdletBinding()]
param(
	[SupportsWildcards()]
	[string[]]$Site = '*',

	[string]$ConfigPath = (Join-Path -Path $env:windir -ChildPath 'System32\inetsrv\config\applicationHost.config'),

	[string]$FrameworkPath = (Join-Path -Path $env:windir -ChildPath 'Microsoft.NET')
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -ne 5) { throw 'Run this in Windows PowerShell 5.1 (powershell.exe).' }
if (-not [Environment]::Is64BitProcess) { throw 'Run this in 64-bit Windows PowerShell.' }
Add-Type -AssemblyName System.Web

function Get-Sha256Hex([string]$Text)
{
	$sha = [Security.Cryptography.SHA256]::Create()
	try { $hash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)) } finally { $sha.Dispose() }
	-join ($hash | ForEach-Object { $_.ToString('x2') })
}

function Get-PoolSetting($Pool, [string]$Name, [string]$Default)
{
	# A setting of an app pool, or the default for all pools when the pool doesn't have its own.
	if ($Pool -and $Pool.HasAttribute($Name)) { return $Pool.GetAttribute($Name) }
	$defaults = $iis.SelectSingleNode('/configuration/system.applicationHost/applicationPools/applicationPoolDefaults')
	if ($defaults -and $defaults.HasAttribute($Name)) { return $defaults.GetAttribute($Name) }
	return $Default
}

function Get-ParentPath([string]$Path)
{
	# The path itself and every path above it, nearest first: /a/b, /a, /
	while ($Path -ne '/')
	{
		$Path
		$Path = $Path.Substring(0, $Path.LastIndexOf('/'))
		if (-not $Path) { $Path = '/' }
	}
	'/'
}

function Get-FileElement([string]$File)
{
	# Every machineKey element in a file, with the path of the location tag around it ('' for none).
	if (-not (Test-Path -LiteralPath $File -PathType Leaf)) { return }
	$doc = New-Object -TypeName 'System.Xml.XmlDocument'
	$doc.Load($File)
	foreach ($node in $doc.SelectNodes("/*/*[local-name()='system.web']/*[local-name()='machineKey'] | /*/*[local-name()='location']/*[local-name()='system.web']/*[local-name()='machineKey']"))
	{
		$tag = $node.ParentNode.ParentNode
		$isTag = $tag.LocalName -eq 'location'
		$tagPath = if ($isTag) { $tag.GetAttribute('path') } else { '' }
		$element = [pscustomobject]@{
			Node      = $node
			File      = $File
			Location  = if ($isTag -and $tag.HasAttribute('path')) { "location path='$tagPath'" } else { '(file root)' }
			Target    = $tagPath.Trim('/', '.')
			Inherit   = -not ($isTag -and $tag.GetAttribute('inheritInChildApplications') -eq 'false')
			Encrypted = $node.HasAttribute('configProtectionProvider')
		}
		if ($node.HasAttribute('configSource'))
		{
			# The keys are in another file, and that is the file to rotate.
			$element.File = Join-Path -Path (Split-Path -Path $File -Parent) -ChildPath $node.GetAttribute('configSource')
			$element.Location = '(file root)'
			$external = New-Object -TypeName 'System.Xml.XmlDocument'
			$external.Load($element.File)
			$element.Node = $external.DocumentElement
			$element.Encrypted = $external.DocumentElement.HasAttribute('configProtectionProvider')
		}
		$element
	}
}

function Get-ElementChain([string]$Application, $Folders, $AppPaths, [string]$SiteName, [string]$FrameworkConfig)
{
	# The machineKey elements that apply to an application, in order: the first one that sets a key wins.
	$levels = @(Get-ParentPath -Path $Application)
	$files = @{}
	foreach ($level in $levels)
	{
		# The folder comes from the nearest virtual directory, plus the rest of the path.
		$mount = @(Get-ParentPath -Path $level | Where-Object { $Folders.ContainsKey($_) })[0]
		$folder = Join-Path -Path $Folders[$mount] -ChildPath $level.Substring($mount.TrimEnd('/').Length).Trim('/').Replace('/', '\')
		$files[$level] = @(Get-FileElement -File (Join-Path -Path $folder -ChildPath 'web.config'))
	}
	$rootElements = @(foreach ($name in 'web.config', 'machine.config') { Get-FileElement -File (Join-Path -Path $FrameworkConfig -ChildPath $name) })
	foreach ($level in $levels)
	{
		# First the web.config in the folder itself, then location tags for this folder in the files above it.
		foreach ($source in (Get-ParentPath -Path $level))
		{
			$target = $level.Substring($source.TrimEnd('/').Length).Trim('/')
			$ownerApp = @(Get-ParentPath -Path $source | Where-Object { $AppPaths -contains $_ })[0]
			$files[$source] | Where-Object { $_.Target -eq $target -and ($_.Inherit -or $ownerApp -eq $Application) }
		}
		$target = ($SiteName + $level).TrimEnd('/')
		$rootElements | Where-Object { $_.Target -eq $target }
	}
	$rootElements | Where-Object { -not $_.Target }
}

function Get-KeyText([string]$Value)
{
	# The key without the ,IsolateApps and ,IsolateByAppId modifiers.
	($Value -replace '(?i)(\s*,\s*(IsolateApps|IsolateByAppId))+\s*$', '').ToUpperInvariant()
}

$iis = New-Object -TypeName 'System.Xml.XmlDocument'
$iis.Load($ConfigPath)
$pools = @{}
foreach ($pool in $iis.SelectNodes('/configuration/system.applicationHost/applicationPools/add')) { $pools[$pool.GetAttribute('name')] = $pool }
$appDefaults = $iis.SelectSingleNode('/configuration/system.applicationHost/sites/applicationDefaults')
$defaultPool = if ($appDefaults -and $appDefaults.HasAttribute('applicationPool')) { $appDefaults.GetAttribute('applicationPool') } else { 'DefaultAppPool' }
# A pool with no runtime version anywhere uses 2.0 up to IIS 7.5, and no managed code from IIS 8 (Windows 6.2).
$defaultRuntime = if ([Environment]::OSVersion.Version -lt [Version]'6.2') { 'v2.0' } else { '' }
$versionFolders = @{ 'v4.0' = 'v4.0.30319'; 'v2.0' = 'v2.0.50727' }

foreach ($siteNode in $iis.SelectNodes('/configuration/system.applicationHost/sites/site'))
{
	$siteName = $siteNode.GetAttribute('name')
	if (@($Site | Where-Object { $siteName -like $_ }).Count -eq 0) { continue }
	$folders = @{}
	$appPaths = @($siteNode.SelectNodes('application') | ForEach-Object { $_.GetAttribute('path') })
	foreach ($app in $siteNode.SelectNodes('application'))
	{
		foreach ($folder in $app.SelectNodes('virtualDirectory'))
		{
			$virtualPath = ($app.GetAttribute('path').TrimEnd('/') + '/' + $folder.GetAttribute('path').Trim('/')).TrimEnd('/')
			if (-not $virtualPath) { $virtualPath = '/' }
			$folders[$virtualPath] = [Environment]::ExpandEnvironmentVariables($folder.GetAttribute('physicalPath'))
		}
	}
	foreach ($app in $siteNode.SelectNodes('application'))
	{
		$poolName = if ($app.HasAttribute('applicationPool')) { $app.GetAttribute('applicationPool') } else { $defaultPool }
		$pool = $pools[$poolName]
		$runtime = Get-PoolSetting -Pool $pool -Name 'managedRuntimeVersion' -Default $defaultRuntime
		$is32Bit = (Get-PoolSetting -Pool $pool -Name 'enable32BitAppOnWin64' -Default 'false') -eq 'true'
		$row = [pscustomobject]@{
			Site        = $siteName
			Application = $app.GetAttribute('path')
			AppPool     = $poolName
			Runtime     = $runtime
			Is32Bit     = $is32Bit
			KeyType     = ''
			KeyId       = ''
			File        = ''
			Location    = ''
			FcnMode     = ''
			Note        = ''
		}
		$row.Note = @(
			try
			{
				if (-not $runtime) { throw 'The app pool runs no .NET Framework code, so it has no machine key.' }
				if (-not $versionFolders.ContainsKey($runtime)) { throw "The runtime version $runtime is not supported by this script." }
				$bitness = if ($is32Bit) { 'Framework' } else { 'Framework64' }
				$frameworkConfig = Join-Path -Path $FrameworkPath -ChildPath "$bitness\$($versionFolders[$runtime])\Config"
				if (-not (Test-Path -LiteralPath $frameworkConfig -PathType Container)) { throw "$frameworkConfig was not found. Is that .NET Framework version installed?" }

				# 1. Where each key is set, from the files. The two keys can come from different elements.
				$chainParams = @{
					Application     = $row.Application
					Folders         = $folders
					AppPaths        = $appPaths
					SiteName        = $siteName
					FrameworkConfig = $frameworkConfig
				}
				$chain = @(Get-ElementChain @chainParams)
				$setBy = foreach ($name in 'validationKey', 'decryptionKey') { , @($chain | Where-Object { $_.Encrypted -or $_.Node.HasAttribute($name) } | Select-Object -First 1) }
				$fromFiles = for ($i = 0; $i -lt 2; $i++)
				{
					$name = ('validationKey', 'decryptionKey')[$i]
					if ($setBy[$i].Count -eq 0) { 'AUTOGENERATE' } elseif ($setBy[$i][0].Encrypted) { '' } else { Get-KeyText -Value $setBy[$i][0].Node.GetAttribute($name) }
				}

				# 2. The key that .NET gets from the same files.
				$fromNet = $null
				try
				{
					$map = New-Object -TypeName 'System.Web.Configuration.WebConfigurationFileMap'
					$map.MachineConfigFilename = Join-Path -Path $frameworkConfig -ChildPath 'machine.config'
					foreach ($virtualPath in $folders.Keys)
					{
						$mapping = New-Object -TypeName 'System.Web.Configuration.VirtualDirectoryMapping' -ArgumentList $folders[$virtualPath], ($appPaths -contains $virtualPath)
						$map.VirtualDirectories.Add($virtualPath, $mapping)
					}
					$config = [Web.Configuration.WebConfigurationManager]::OpenMappedWebConfiguration($map, $row.Application, $siteName)
					$section = $config.GetSection('system.web/machineKey')
					$fromNet = @((Get-KeyText -Value $section.ValidationKey), (Get-KeyText -Value $section.DecryptionKey))
					# fcnMode came with .NET Framework 4.5.
					if ($runtime -eq 'v4.0') { $row.FcnMode = [string]$config.GetSection('system.web/httpRuntime').FcnMode }
				}
				catch
				{
					if ($fromFiles -contains '') { throw "The key is encrypted and .NET could not read it: $($_.Exception.GetBaseException().Message)" }
					"Worked out from the files only, because .NET could not read the configuration: $($_.Exception.GetBaseException().Message)"
				}

				$keys = if ($fromNet) { $fromNet } else { $fromFiles }
				$explicit = @($keys | Where-Object { $_ -match '^[0-9A-F]+$' }).Count
				$row.KeyType = switch ($explicit) { 2 { 'Explicit' } 1 { 'Partly explicit' } default { 'AutoGenerate' } }
				# The key id is worked out in the same way as in Get-MachineKey.
				if ($explicit -gt 0) { $row.KeyId = (Get-Sha256Hex -Text ('EXPLICIT|' + (Get-Sha256Hex -Text ($keys -join '|')))).Substring(0, 12) }

				$differs = @(0, 1 | Where-Object { $fromFiles[$_] -and $fromFiles[$_] -ne $keys[$_] }).Count -gt 0
				if ($differs) { 'The file that sets this key could not be determined. Compare the key id with Get-MachineKey.' }
				elseif ($setBy[0].Count -gt 0)
				{
					$row.File = $setBy[0][0].File
					$row.Location = $setBy[0][0].Location
				}
				if (-not $differs -and $setBy[1].Count -gt 0 -and ($setBy[0].Count -eq 0 -or $setBy[1][0].Node -ne $setBy[0][0].Node))
				{
					"The decryption key is set in another place: $($setBy[1][0].File), $($setBy[1][0].Location). The key id covers both keys, so Get-MachineKey shows a different one."
				}
			}
			catch { $_.Exception.GetBaseException().Message }
		) -join ' '
		$row
	}
}
