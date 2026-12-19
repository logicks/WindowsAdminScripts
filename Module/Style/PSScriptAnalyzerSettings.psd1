@{
	# The ServerGuard code style. Module\Style\Test-Style.ps1 checks the module with these settings and the custom
	# rules in ServerGuardStyle.psm1, and Module\Style\Format-Code.ps1 lays the code out to match.
	IncludeRules = @(
		# Full command names, no aliases.
		'PSAvoidUsingCmdletAliases'
		# Named parameters, with the allowed positional ones (ServerGuardStyle.psm1).
		'Measure-NamedParameter'
		'Measure-ScriptBlockParameterName'
		'Measure-NamedMessage'
		# Allman braces and tab indentation.
		'PSPlaceOpenBrace'
		'PSPlaceCloseBrace'
		'PSUseConsistentIndentation'
	)
	Rules        = @{
		PSPlaceOpenBrace           = @{
			Enable             = $true
			OnSameLine         = $false
			NewLineAfter       = $true
			IgnoreOneLineBlock = $true
		}
		PSPlaceCloseBrace          = @{
			Enable             = $true
			NewLineAfter       = $true
			IgnoreOneLineBlock = $true
			NoEmptyLineBefore  = $false
		}
		PSUseConsistentIndentation = @{
			Enable              = $true
			Kind                = 'tab'
			IndentationSize     = 4
			PipelineIndentation = 'IncreaseIndentationForFirstPipeline'
		}
	}
}
