# Custom PSScriptAnalyzer rules for the ServerGuard code style. Module\Style\Test-Style.ps1 runs them with the
# settings in PSScriptAnalyzerSettings.psd1.

# Commands whose first positional argument is allowed: the script block of Where-Object and ForEach-Object, and the
# text of the message cmdlets.
$script:PositionalAllowed = @{
	'Where-Object'      = 1
	'ForEach-Object'    = 1
	'Write-Host'        = 1
	'Write-Output'      = 1
	'Write-Verbose'     = 1
	'Write-Warning'     = 1
	'Write-Debug'       = 1
	'Write-Information' = 1
	'Write-Error'       = 1
	# Pester blocks read as sentences: Describe 'name' { }, It 'does this' { }, BeforeAll { }.
	'Describe'          = 2
	'Context'           = 2
	'It'                = 2
	'InModuleScope'     = 2
	'BeforeAll'         = 1
	'AfterAll'          = 1
	'BeforeEach'        = 1
	'AfterEach'         = 1
	'BeforeDiscovery'   = 1
	# Should -Be 3: the expected value follows the assertion switch.
	'Should'            = 1
}

function Get-SwitchName
{
	# The switch parameters (and their aliases) of a command that can be found, so that the value after a switch is
	# not taken as that switch's argument. Commands that can't be found (functions of the module that is being
	# checked) are read without this: there, a value after a parameter always counts as that parameter's argument.
	param([string]$Name)
	$command = Get-Command -Name $Name -ErrorAction Ignore | Select-Object -First 1
	if (-not $command -or $command.CommandType -eq 'Application') { return $null }
	if ($command.CommandType -eq 'Alias') { $command = $command.ResolvedCommand }
	$names = foreach ($p in $command.Parameters.Values)
	{
		if ($p.SwitchParameter) { $p.Name; $p.Aliases }
	}
	return , [string[]]@($names)
}

function Measure-NamedParameter
{
	<#
				.SYNOPSIS
				Arguments are passed by parameter name, except for the allowed positional ones.
				.DESCRIPTION
				Write Get-ChildItem -Path C:\Temp, not Get-ChildItem C:\Temp. Allowed: the script block of Where-Object and
				ForEach-Object (ForEach-Object only without -Begin or -End), the text of Write-Host, Write-Output,
				Write-Verbose, Write-Warning, Write-Debug, Write-Information and Write-Error, and the Pester blocks.
				#>
	[CmdletBinding()]
	[OutputType([Microsoft.Windows.PowerShell.ScriptAnalyzer.Generic.DiagnosticRecord[]])]
	param(
		[Parameter(Mandatory = $true)]
		[System.Management.Automation.Language.ScriptBlockAst]$ScriptBlockAst
	)
	# PSScriptAnalyzer calls the rule for every script block. Only the outermost one is read, so that each command is
	# reported once.
	if ($null -ne $ScriptBlockAst.Parent) { return }
	$switchCache = @{}
	$commands = $ScriptBlockAst.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true)
	foreach ($command in $commands)
	{
		$name = $command.GetCommandName()
		if (-not $name -or $command.InvocationOperator -ne 'Unknown') { continue }
		# Native programs (netsh.exe, git) have their own syntax.
		if ($name -match '\.(exe|cmd|bat)$') { continue }
		$elements = $command.CommandElements
		if (@($elements | Where-Object { $_ -is [System.Management.Automation.Language.VariableExpressionAst] -and $_.Splatted }).Count -gt 0) { continue }
		if (-not $switchCache.ContainsKey($name)) { $switchCache[$name] = Get-SwitchName -Name $name }
		$switches = $switchCache[$name]
		if ($null -eq $switches -and $name -notmatch '^[A-Za-z]+-[A-Za-z]+$' -and -not $script:PositionalAllowed.ContainsKey($name)) { continue }

		$positional = New-Object -TypeName 'System.Collections.Generic.List[System.Management.Automation.Language.Ast]'
		$named = New-Object -TypeName 'System.Collections.Generic.List[string]'
		$expectValue = $false
		for ($i = 1; $i -lt $elements.Count; $i++)
		{
			$element = $elements[$i]
			if ($element -is [System.Management.Automation.Language.CommandParameterAst])
			{
				$named.Add($element.ParameterName)
				$isSwitch = $null -ne $switches -and @($switches | Where-Object { $_ -like "$($element.ParameterName)*" }).Count -gt 0
				$expectValue = -not $element.Argument -and -not $isSwitch
				continue
			}
			if ($expectValue) { $expectValue = $false; continue }
			$positional.Add($element)
		}

		$allowed = if ($script:PositionalAllowed.ContainsKey($name)) { $script:PositionalAllowed[$name] } else { 0 }
		if ($name -eq 'ForEach-Object' -and ($named -contains 'Begin' -or $named -contains 'End')) { $allowed = 0 }
		for ($i = $allowed; $i -lt $positional.Count; $i++)
		{
			$argument = $positional[$i]
			[Microsoft.Windows.PowerShell.ScriptAnalyzer.Generic.DiagnosticRecord]@{
				Message  = "$name gets '$($argument.Extent.Text)' by position. Name the parameter it is for."
				Extent   = $argument.Extent
				RuleName = 'Measure-NamedParameter'
				Severity = 'Warning'
			}
		}
	}
}

function Measure-ScriptBlockParameterName
{
	<#
				.SYNOPSIS
				Where-Object and ForEach-Object take their script block directly.
				.DESCRIPTION
				Write Where-Object { $_.Status -eq 'OK' }, not Where-Object -FilterScript { ... }, and ForEach-Object { ... }, not
				ForEach-Object -Process { ... }, unless -Begin or -End is also used: then all three are named.
				#>
	[CmdletBinding()]
	[OutputType([Microsoft.Windows.PowerShell.ScriptAnalyzer.Generic.DiagnosticRecord[]])]
	param(
		[Parameter(Mandatory = $true)]
		[System.Management.Automation.Language.ScriptBlockAst]$ScriptBlockAst
	)
	if ($null -ne $ScriptBlockAst.Parent) { return }
	$commands = $ScriptBlockAst.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true)
	foreach ($command in $commands)
	{
		$name = $command.GetCommandName()
		if ($name -ne 'Where-Object' -and $name -ne 'ForEach-Object') { continue }
		$parameters = @($command.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] })
		$names = @($parameters | ForEach-Object { $_.ParameterName })
		foreach ($p in $parameters)
		{
			$flagged = ($name -eq 'Where-Object' -and $p.ParameterName -eq 'FilterScript') -or
			($name -eq 'ForEach-Object' -and $p.ParameterName -eq 'Process' -and $names -notcontains 'Begin' -and $names -notcontains 'End')
			if ($flagged)
			{
				[Microsoft.Windows.PowerShell.ScriptAnalyzer.Generic.DiagnosticRecord]@{
					Message  = "Pass the script block of $name directly, without -$($p.ParameterName)."
					Extent   = $p.Extent
					RuleName = 'Measure-ScriptBlockParameterName'
					Severity = 'Warning'
				}
			}
		}
	}
}

function Measure-NamedMessage
{
	<#
				.SYNOPSIS
				Message cmdlets take their text by position.
				.DESCRIPTION
				Write Write-Host 'Done' and Write-Verbose "Reading $file", not Write-Host -Object 'Done'. Write-Error keeps
				-Message when it also has -Exception or -ErrorRecord, where the text can't be given by position.
				#>
	[CmdletBinding()]
	[OutputType([Microsoft.Windows.PowerShell.ScriptAnalyzer.Generic.DiagnosticRecord[]])]
	param(
		[Parameter(Mandatory = $true)]
		[System.Management.Automation.Language.ScriptBlockAst]$ScriptBlockAst
	)
	if ($null -ne $ScriptBlockAst.Parent) { return }
	$messageParameter = @{
		'Write-Host' = 'Object'; 'Write-Output' = 'InputObject'; 'Write-Verbose' = 'Message'; 'Write-Warning' = 'Message'
		'Write-Debug' = 'Message'; 'Write-Information' = 'MessageData'; 'Write-Error' = 'Message'
	}
	$commands = $ScriptBlockAst.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true)
	foreach ($command in $commands)
	{
		$name = $command.GetCommandName()
		if (-not $name -or -not $messageParameter.ContainsKey($name)) { continue }
		$parameters = @($command.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] })
		$names = @($parameters | ForEach-Object { $_.ParameterName })
		if ($name -eq 'Write-Error' -and ($names -contains 'Exception' -or $names -contains 'ErrorRecord')) { continue }
		foreach ($p in $parameters | Where-Object { $_.ParameterName -eq $messageParameter[$name] })
		{
			[Microsoft.Windows.PowerShell.ScriptAnalyzer.Generic.DiagnosticRecord]@{
				Message  = "Give the text of $name by position, without -$($p.ParameterName)."
				Extent   = $p.Extent
				RuleName = 'Measure-NamedMessage'
				Severity = 'Warning'
			}
		}
	}
}

Export-ModuleMember -Function 'Measure-*'
