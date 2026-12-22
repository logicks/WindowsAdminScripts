<#
.SYNOPSIS
Checks the module code against the ServerGuard code style.

.DESCRIPTION
Runs PSScriptAnalyzer with PSScriptAnalyzerSettings.psd1 and the custom rules in ServerGuardStyle.psm1 over the
module, its tests and its tools, and over the Examples folder. The standalone scripts are left out: Module\build.ps1 makes them from the module.
Lists every finding, and fails when there is one.

The style:
- Full command names, no aliases.
- Named parameters, except the script block of Where-Object and ForEach-Object, the text of the message cmdlets
  (Write-Host, Write-Output, Write-Verbose, Write-Warning, Write-Debug, Write-Information, Write-Error) and the
  Pester blocks.
- Allman braces and tab indentation. Module\Style\Format-Code.ps1 fixes these two.

.EXAMPLE
.\Module\Style\Test-Style.ps1
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Import-Module -Name PSScriptAnalyzer -MinimumVersion 1.21
$moduleFolder = Split-Path -Path $PSScriptRoot -Parent
$repoFolder = Split-Path -Path $moduleFolder -Parent
$analyzerParams = @{
	Settings       = Join-Path -Path $PSScriptRoot -ChildPath 'PSScriptAnalyzerSettings.psd1'
	CustomRulePath = Join-Path -Path $PSScriptRoot -ChildPath 'ServerGuardStyle.psm1'
	IncludeDefaultRules = $true
	Recurse        = $true
}
$findings = foreach ($path in 'ServerGuard', 'Tests', 'Style', 'build.ps1', '..\Examples')
{
	Invoke-ScriptAnalyzer -Path (Convert-Path -Path (Join-Path -Path $moduleFolder -ChildPath $path)) @analyzerParams
}
$findings = @($findings)
foreach ($f in $findings)
{
	$file = $f.ScriptPath.Substring($repoFolder.Length + 1)
	Write-Host "$file`:$($f.Line): $($f.RuleName): $($f.Message)"
}
if ($findings.Count -gt 0) { throw "$($findings.Count) code style findings. Module\Style\Format-Code.ps1 fixes the braces and the indentation." }
Write-Host 'The code follows the style.'
