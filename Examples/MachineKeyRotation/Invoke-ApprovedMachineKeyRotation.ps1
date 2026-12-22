<#
.SYNOPSIS
	Example wrapper that runs one approved machine key rotation unattended and returns a clear exit code.

.DESCRIPTION
	Works with any scheduler that can start PowerShell and read an exit code. It uses Get-MachineKey and
	Rotate-MachineKey from the ServerGuard module and does five things:

	  1. Loads the approved scope file and checks its SHA-256 hash, contents and optional time limits.
	  2. Validates the farm or server: every server answers, and the machine keys found in the approved files are
		 exactly the approved ones. Farm members must share the same keys. Then it runs a preview.
	  3. Rotates exactly those elements.
	  4. Reads every server again and checks that each key changed and that farm members still match.
	  5. Writes a result file, returns a summary object and ends with an exit code.

	Nothing is changed unless steps 1 and 2 pass. A failed rotation is never rolled back automatically, because
	that would put the old keys back. The checks read configuration files. They don't prove that running apps have
	loaded the new keys. The operations guide covers that.

	EXIT CODES
	   0  Success. Rotated and verified, already completed for this approval, or a clean -WhatIf run.
	   1  Unexpected error before any change. PowerShell also returns 1 when it can't start the script.
	  10  Not approved. The scope file, its hash, its time limits or a parameter is wrong. Nothing was changed.
	  20  Validation failed. A server or its keys don't match the scope. Nothing was changed.
	  30  Rotation failed, and a new read shows that nothing was changed.
	  40  Incomplete. Some keys may have changed and others not. Farm members may have different keys. Act now.
	  50  Rotated, but the check afterwards doesn't confirm the result. Act now.
	  60  Rotated and verified, but there are warnings to follow up, such as an IIS restart that is still needed.
	  70  Another run is using the same log folder. This run changed nothing.

.PARAMETER ScopePath
	The approved scope file (JSON). See scope.example.json.

.PARAMETER ScopeHash
	SHA-256 hash of the scope file, taken when it was approved. Keep it in the job definition or change ticket,
	not next to the scope file, so that an edited scope file is refused.

.PARAMETER LogFolder
	Full path of a folder for logs, results and state. Always use the same folder for the same farm: it is how a
	later run knows that a rotation is complete or has to be resumed. Limit write access to administrators.

.PARAMETER ModulePath
	Name or path of the ServerGuard module. Default: ServerGuard.

.PARAMETER UseSSL
	Connect to WinRM over HTTPS.

.PARAMETER ConfigurationName
	Optional remoting endpoint (session configuration).

.PARAMETER AcceptDisclaimer
	Accepts the ServerGuard disclaimer. Required, because an unattended run can't answer the prompt.

.EXAMPLE
	powershell.exe -NoProfile -NonInteractive -File .\Invoke-ApprovedMachineKeyRotation.ps1 -ScopePath D:\Rotation\shop-farm.json -ScopeHash $hash -LogFolder D:\Rotation\Logs -AcceptDisclaimer -WhatIf
	Checks the approval, the servers and the keys without changing anything.

.NOTES
	Provided as a sample, as is and without warranty. It is not supported by Microsoft. Use it at your own risk
	and test it thoroughly in a non-production environment first.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
	[Parameter(Mandatory = $true)]
	[string]$ScopePath,

	[Parameter(Mandatory = $true)]
	[string]$ScopeHash,

	[Parameter(Mandatory = $true)]
	[string]$LogFolder,

	[string]$ModulePath = 'ServerGuard',

	[switch]$UseSSL,

	[string]$ConfigurationName,

	[switch]$AcceptDisclaimer
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$exitCodes = @{
	Success            = 0
	AlreadyComplete    = 0
	Validated          = 0
	UnexpectedError    = 1
	NotApproved        = 10
	ValidationFailed   = 20
	FailedNoChange     = 30
	Incomplete         = 40
	VerificationFailed = 50
	NeedsAttention     = 60
	Busy               = 70
}
$preview = [bool]$WhatIfPreference
# From here -WhatIf is passed on by name. Left on, it would also stop the module from loading.
$WhatIfPreference = $false
if (Get-Variable -Name PSStyle -ErrorAction SilentlyContinue) { $PSStyle.OutputRendering = 'PlainText' }    # no color codes in job logs
$started = [DateTime]::UtcNow
$result = [ordered]@{
	Status    = ''
	ExitCode  = 0
	Name      = ''
	ChangeId  = ''
	ScopeHash = ''
	Servers   = @()
	Run       = ''
	WhatIf    = $preview
	Started   = $started.ToString('o')
	Finished  = ''
	Messages  = @()
}
$messages = New-Object -TypeName 'System.Collections.Generic.List[string]'
$changesPossible = $false    # true from the moment the rotation starts
$resuming = $false           # true when an earlier run for this scope name didn't finish
$lock = $null

function Stop-Run([string]$Status, [string[]]$Message)
{
	# Ends the run with one of the statuses above.
	foreach ($m in $Message) { $messages.Add($m) }
	$result.Status = $Status
	throw "$Status`: $($Message -join ' ')"
}

function ConvertTo-UtcDate($Value, [string]$Name)
{
	# ValidFrom and ValidUntil are optional. Empty means no limit.
	if ([string]::IsNullOrWhiteSpace([string]$Value)) { return $null }

	# PowerShell 7 turns ISO dates in JSON into DateTime objects, and 5.1 leaves them as text. A date without a UTC
	# offset is refused, because it means a different moment on a server in another time zone.
	if ($Value -is [DateTime])
	{
		if ($Value.Kind -ne [DateTimeKind]::Unspecified) { return $Value.ToUniversalTime() }
	}
	elseif ([string]$Value -match '^\d{4}-\d{2}-\d{2}T.+(Z|[+-]\d{2}:\d{2})$')
	{
		$parsed = [DateTimeOffset]::MinValue
		if ([DateTimeOffset]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsed)) { return $parsed.UtcDateTime }
	}
	Stop-Run -Status 'NotApproved' -Message "$Name must be a date and time with a UTC offset, such as 2027-01-16T22:00:00-05:00."
}

function Read-ApprovedScope([string]$Path, [string]$ExpectedHash)
{
	# The bytes that are hashed are the bytes that are used, so the file can't change in between.
	try { $bytes = [IO.File]::ReadAllBytes($PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)) }
	catch { Stop-Run -Status 'NotApproved' -Message "The scope file could not be read: $($_.Exception.GetBaseException().Message)" }
	$sha = [Security.Cryptography.SHA256]::Create()
	try { $hash = -join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() }
	$result.ScopeHash = $hash
	if ($hash -ne $ExpectedHash.Trim()) { Stop-Run -Status 'NotApproved' -Message "The scope file is not the approved one. Its SHA-256 hash is $hash." }

	try { $scope = [Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF) | ConvertFrom-Json }
	catch { Stop-Run -Status 'NotApproved' -Message "The scope file is not valid JSON: $($_.Exception.Message)" }

	$required = 'Version', 'Name', 'ChangeId', 'ApprovedBy', 'Type', 'Servers', 'Elements', 'RestartIIS'
	$optional = 'ValidFrom', 'ValidUntil', 'RepeatAfterDays'
	$names = @($scope.PSObject.Properties | ForEach-Object { $_.Name })
	$issues = @(
		foreach ($n in $required) { if ($names -notcontains $n) { "$n is missing." } }
		# A misspelled setting must not be ignored silently.
		foreach ($n in $names) { if (($required + $optional) -notcontains $n) { "$n is not a known setting." } }
	)
	if ($issues.Count -gt 0) { Stop-Run -Status 'NotApproved' -Message $issues }

	$servers = @($scope.Servers | ForEach-Object { [string]$_ })
	$issues = @(
		if ($scope.Version -ne 1) { 'Version must be 1.' }
		if ([string]$scope.Name -notmatch '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$') { 'Name can only have letters, digits, - and _.' }
		if (-not $scope.ChangeId -or -not $scope.ApprovedBy) { 'ChangeId and ApprovedBy can not be empty.' }
		if ($scope.RestartIIS -isnot [bool]) { 'RestartIIS must be true or false.' }
		if ('Farm', 'Standalone' -notcontains $scope.Type) { 'Type must be Farm or Standalone.' }
		if ($scope.Type -eq 'Farm' -and $servers.Count -lt 2) { 'A Farm needs at least two servers.' }
		if ($scope.Type -eq 'Standalone' -and $servers.Count -ne 1) { 'Standalone needs exactly one server. Use one scope file for each standalone server.' }
		foreach ($s in $servers) { if ($s -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]*$' -or $s -eq 'localhost') { "'$s' is not a server name." } }
		if (@($servers | Sort-Object -Unique).Count -ne $servers.Count) { 'A server is listed twice.' }
		if (@($scope.Elements).Count -eq 0) { 'Elements is empty.' }
		foreach ($e in @($scope.Elements))
		{
			$elementNames = @($e.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object)
			if (($elementNames -join ',') -ne 'File,Location') { 'Every element needs File and Location, and nothing else.' }
			elseif ($e.File -notmatch '^[A-Za-z]:\\[^*?"<>|/]+\.config$' -or $e.File -match '\\\.{1,2}\\') { "'$($e.File)' is not the full local path of a .config file." }
			elseif (-not $e.Location) { "$($e.File) has an empty Location. Use the value that Get-MachineKey shows." }
		}
		if ($names -contains 'RepeatAfterDays' -and ($scope.RepeatAfterDays -isnot [int] -and $scope.RepeatAfterDays -isnot [long] -or $scope.RepeatAfterDays -lt 1)) { 'RepeatAfterDays must be a whole number of 1 or more.' }
	)
	if ($issues.Count -gt 0) { Stop-Run -Status 'NotApproved' -Message $issues }

	return [pscustomobject]@{
		Name        = [string]$scope.Name
		ChangeId    = [string]$scope.ChangeId
		ValidFrom   = if ($names -contains 'ValidFrom') { ConvertTo-UtcDate -Value $scope.ValidFrom -Name 'ValidFrom' } else { $null }
		ValidUntil  = if ($names -contains 'ValidUntil') { ConvertTo-UtcDate -Value $scope.ValidUntil -Name 'ValidUntil' } else { $null }
		IsFarm      = $scope.Type -eq 'Farm'
		Servers     = $servers
		Files       = @($scope.Elements | ForEach-Object { [string]$_.File } | Sort-Object -Unique)
		Elements    = @($scope.Elements | ForEach-Object { "$($_.File)|$($_.Location)" })
		RestartIIS  = $scope.RestartIIS
		RepeatAfter = if ($names -contains 'RepeatAfterDays') { [int]$scope.RepeatAfterDays } else { 0 }
	}
}

function Get-ScopeInventory($Scope)
{
	# Reads the approved files on every server and compares what is there with the scope. Issues is empty when
	# they match.
	$readErrors = @()
	$getParams = @{
		ComputerName     = $Scope.Servers
		Path             = $Scope.Files
		AcceptDisclaimer = $true
		ErrorAction      = 'SilentlyContinue'
		ErrorVariable    = 'readErrors'
	}
	$found = @(Get-MachineKey @getParams @remoting)
	# Elements that only point to a configSource file hold no key. The file they point to is read as well.
	# AutoGenerate elements are never rotated here, so they only matter when the scope lists them.
	$keys = @($found | Where-Object { $_.KeyType -ne 'External' -and $_.KeyType -ne 'AutoGenerate' })

	$issues = @(
		foreach ($e in $readErrors) { $e.Exception.Message }
		foreach ($k in $keys) { if ($k.Note) { "$($k.ComputerName): $($k.File): $($k.Note)" } }
		foreach ($server in $Scope.Servers)
		{
			$here = @($keys | Where-Object { $_.ComputerName -eq $server } | ForEach-Object { "$($_.File)|$($_.Location)" })
			foreach ($e in $Scope.Elements) { if ($here -notcontains $e) { "$server has no explicit key at $e." } }
			foreach ($e in $here) { if ($Scope.Elements -notcontains $e) { "$server has a key that is not in the scope: $e." } }
			if (@($here | Sort-Object -Unique).Count -ne $here.Count) { "$server has more than one key element at the same place." }
		}
		if (@($keys | ForEach-Object { $_.Server } | Sort-Object -Unique).Count -ne @($keys | ForEach-Object { $_.ComputerName } | Sort-Object -Unique).Count)
		{
			'Two names in the scope lead to the same server.'
		}
	)
	return [pscustomobject]@{ Keys = $keys; Issues = @($issues | Select-Object -Unique) }
}

function Get-FarmMismatch($Keys)
{
	# Every place in the scope must have one key id across the farm.
	foreach ($g in ($Keys | Group-Object -Property { "$($_.File)|$($_.Location)" }))
	{
		if (@($g.Group | ForEach-Object { $_.KeyId } | Sort-Object -Unique).Count -gt 1)
		{
			"The farm members have different keys at $($g.Name): $(@($g.Group | ForEach-Object { "$($_.ComputerName)=$($_.KeyId)" }) -join ', ')."
		}
	}
}

function Get-KeyMap($Keys)
{
	$map = @{}
	foreach ($k in $Keys) { $map["$($k.ComputerName)|$($k.File)|$($k.Location)"] = $k.KeyId }
	return $map
}

function Save-State([string]$Status)
{
	$state = [ordered]@{ Name = $scope.Name; ScopeHash = $result.ScopeHash; Status = $Status; Run = $result.Run; Updated = [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss') }
	# Written to a second file and swapped in, so an interrupted write can't leave half a state file.
	$temp = "$stateFile.tmp"
	ConvertTo-Json -InputObject $state | Set-Content -LiteralPath $temp -Encoding UTF8
	Move-Item -LiteralPath $temp -Destination $stateFile -Force
}

try
{
	# ---- 1. Approval ----
	if (-not $AcceptDisclaimer) { Stop-Run -Status 'NotApproved' -Message 'Add -AcceptDisclaimer. An unattended run can not answer the disclaimer prompt.' }
	if ($LogFolder -notmatch '^([A-Za-z]:\\|\\\\)') { Stop-Run -Status 'NotApproved' -Message '-LogFolder must be a full path, because schedulers start jobs in different folders.' }
	$scope = Read-ApprovedScope -Path $ScopePath -ExpectedHash $ScopeHash
	$result.Name = $scope.Name
	$result.ChangeId = $scope.ChangeId
	$result.Servers = $scope.Servers

	New-Item -ItemType Directory -Path $LogFolder -Force | Out-Null
	try { $lock = [IO.File]::Open((Join-Path -Path $LogFolder -ChildPath 'rotation.lock'), 'OpenOrCreate', 'ReadWrite', 'None') }
	catch [IO.IOException] { Stop-Run -Status 'Busy' -Message "Another run is using $LogFolder." }

	$stateFile = Join-Path -Path $LogFolder -ChildPath "$($scope.Name).state.json"
	$oldState = $null
	if (Test-Path -LiteralPath $stateFile) { $oldState = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json }
	$resuming = $null -ne $oldState -and $oldState.Status -ne 'Complete'
	if (-not $preview -and $oldState -and $oldState.Status -eq 'Complete' -and $oldState.ScopeHash -eq $result.ScopeHash)
	{
		# One approval is one rotation, unless the scope says to repeat it. This makes a scheduler retry harmless.
		$finished = [DateTime]::ParseExact([string]$oldState.Updated, 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
		if ($scope.RepeatAfter -eq 0 -or $started -lt $finished.AddDays($scope.RepeatAfter))
		{
			$result.Run = [string]$oldState.Run
			Stop-Run -Status 'AlreadyComplete' -Message "This approval was completed on $($oldState.Updated) UTC. Nothing was changed."
		}
	}
	if (-not $preview -and $scope.ValidFrom -and $started -lt $scope.ValidFrom) { Stop-Run -Status 'NotApproved' -Message "The approval starts at $($scope.ValidFrom.ToString('u'))." }
	if (-not $preview -and $scope.ValidUntil -and $started -ge $scope.ValidUntil) { Stop-Run -Status 'NotApproved' -Message "The approval ended at $($scope.ValidUntil.ToString('u'))." }

	# ---- 2. Validation ----
	try { Import-Module -Name $ModulePath -DisableNameChecking }
	catch { Stop-Run -Status 'ValidationFailed' -Message "The ServerGuard module could not be loaded: $($_.Exception.Message)" }
	$remoting = @{ UseSSL = $UseSSL }
	if ($ConfigurationName) { $remoting.ConfigurationName = $ConfigurationName }

	$before = Get-ScopeInventory -Scope $scope
	$issues = @($before.Issues)
	# After an unfinished run the members are expected to differ. The preview below checks that Rotate-MachineKey
	# recognises the old and new keys as the same farm key.
	if ($scope.IsFarm -and -not $resuming) { $issues += @(Get-FarmMismatch -Keys $before.Keys) }
	if ($issues.Count -gt 0) { Stop-Run -Status 'ValidationFailed' -Message $issues }

	$rotateParams = @{
		WebFarm          = $scope.IsFarm
		RestartIIS       = $scope.RestartIIS
		LogFolder        = $LogFolder
		AcceptDisclaimer = $true
		Confirm          = $false
	}
	$previewWarnings = @()
	$before.Keys | Rotate-MachineKey @rotateParams @remoting -WhatIf -WarningVariable 'previewWarnings' | Out-Null
	if (@($previewWarnings).Count -gt 0) { Stop-Run -Status 'ValidationFailed' -Message @($previewWarnings | ForEach-Object { "Preview: $_" }) }
	if ($preview) { Stop-Run -Status 'Validated' -Message "$($before.Keys.Count) elements on $($scope.Servers.Count) servers are ready to rotate. Nothing was changed." }

	# ---- 3. Rotation ----
	Save-State -Status 'InProgress'
	$changesPossible = $true
	$rotated = New-Object -TypeName 'System.Collections.Generic.List[object]'
	$rotationWarnings = @()
	$rotationError = ''
	# The rows are collected one by one, because Rotate-MachineKey returns them and then throws when a server failed.
	try { $before.Keys | Rotate-MachineKey @rotateParams @remoting -WarningVariable 'rotationWarnings' | ForEach-Object { $rotated.Add($_) } }
	catch { $rotationError = $_.Exception.Message }
	foreach ($w in @($rotationWarnings)) { $messages.Add("Warning: $w") }
	if ($rotated.Count -gt 0) { $result.Run = [string]$rotated[0].Run }

	# ---- 4. Verification ----
	$after = Get-ScopeInventory -Scope $scope
	$oldIds = Get-KeyMap -Keys $before.Keys
	$newIds = Get-KeyMap -Keys $after.Keys
	$unchanged = @($oldIds.Keys | Where-Object { $newIds[$_] -eq $oldIds[$_] })
	if ($rotationError)
	{
		if (-not $resuming -and $after.Issues.Count -eq 0 -and $unchanged.Count -eq $oldIds.Count)
		{
			if ($oldState) { Move-Item -LiteralPath $stateFile -Destination "$stateFile.failed" -Force; ConvertTo-Json -InputObject $oldState | Set-Content -LiteralPath $stateFile -Encoding UTF8 }
			else { Remove-Item -LiteralPath $stateFile }
			Stop-Run -Status 'FailedNoChange' -Message $rotationError
		}
		Stop-Run -Status 'Incomplete' -Message (@($rotationError) + $after.Issues)
	}
	$issues = @(
		$after.Issues
		foreach ($u in $unchanged) { "The key did not change: $u." }
		if (@($rotated | Where-Object { $_.Action -eq 'Rotated' }).Count -ne $before.Keys.Count) { 'Rotate-MachineKey did not report every element as rotated.' }
		if ($scope.IsFarm) { Get-FarmMismatch -Keys $after.Keys }
		# Elements that shared a key before must share one now.
		foreach ($g in ($before.Keys | Group-Object -Property KeyId))
		{
			$ids = @($g.Group | ForEach-Object { $newIds["$($_.ComputerName)|$($_.File)|$($_.Location)"] } | Sort-Object -Unique)
			if ($ids.Count -gt 1) { "Elements that shared key $($g.Name) now have different keys: $($ids -join ', ')." }
		}
	)
	if ($issues.Count -gt 0) { Stop-Run -Status 'VerificationFailed' -Message $issues }
	try { Save-State -Status 'Complete' }
	catch { $messages.Add("Warning: the state file could not be updated, so the next run will rotate again: $($_.Exception.Message)") }
	$messages.Add("$($before.Keys.Count) elements on $($scope.Servers.Count) servers have new keys.")
	$result.Status = if ($messages.Count -gt 1) { 'NeedsAttention' } else { 'Success' }
}
catch
{
	$problem = $_
	if (-not $result.Status)
	{
		$messages.Add($problem.Exception.Message)
		$result.Status = if ($changesPossible) { 'Incomplete' } else { 'UnexpectedError' }
	}
	# While an earlier rotation is unfinished the farm needs action, whatever stopped this run.
	if ($resuming -and $result.Status -in 'NotApproved', 'ValidationFailed', 'UnexpectedError')
	{
		$messages.Add("An earlier rotation of $($result.Name) is still unfinished, and this run could not finish it.")
		$result.Status = 'Incomplete'
	}
}
finally
{
	if ($lock) { $lock.Dispose() }
}

# ---- 5. Result ----
$result.ExitCode = $exitCodes[$result.Status]
$result.Finished = [DateTime]::UtcNow.ToString('o')
$result.Messages = $messages.ToArray()
if ($result.Name -and $result.Status -ne 'Busy')
{
	$resultFile = Join-Path -Path $LogFolder -ChildPath "$($result.Name)-$($started.ToString('yyyyMMdd-HHmmss-fff')).result.json"
	try { ConvertTo-Json -InputObject $result | Set-Content -LiteralPath $resultFile -Encoding UTF8 }
	catch { Write-Warning "The result file could not be written: $($_.Exception.Message)" }
}
[pscustomobject]$result
exit $result.ExitCode
