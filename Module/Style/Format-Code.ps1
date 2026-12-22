<#
.SYNOPSIS
Lays out the module code in the ServerGuard style: Allman braces and tab indentation.

.DESCRIPTION
Runs the PSScriptAnalyzer formatter with the brace and indentation rules of PSScriptAnalyzerSettings.psd1 over the
module, its tests, its tools and the examples, and indents the text of block comments with tabs too. Each file is checked before
it is saved: apart from line breaks and indentation, its code must be the same as before, so the layout can't change
what the code does. Run Module\build.ps1 afterwards to update the standalone scripts.

.PARAMETER Path
The files to format. By default every .ps1, .psm1 and .psd1 file of the module, its tests, its tools and the examples.

.EXAMPLE
.\Module\Style\Format-Code.ps1
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
	[string[]]$Path
)
$ErrorActionPreference = 'Stop'
Import-Module -Name PSScriptAnalyzer -MinimumVersion 1.21
$moduleFolder = Split-Path -Path $PSScriptRoot -Parent
if (-not $Path)
{
	$folders = foreach ($name in 'ServerGuard', 'Tests', 'Style', '..\Examples') { Join-Path -Path $moduleFolder -ChildPath $name }
	$Path = @(Get-ChildItem -Path $folders -Recurse -File -Include '*.ps1', '*.psm1', '*.psd1' | ForEach-Object { $_.FullName }) + (Join-Path -Path $moduleFolder -ChildPath 'build.ps1')
}

# Only the layout rules: the formatter must not change anything else.
$styleSettings = Import-PowerShellDataFile -Path (Join-Path -Path $PSScriptRoot -ChildPath 'PSScriptAnalyzerSettings.psd1')
$layoutRules = 'PSPlaceOpenBrace', 'PSPlaceCloseBrace', 'PSUseConsistentIndentation'
$formatterSettings = @{ IncludeRules = $layoutRules; Rules = @{} }
foreach ($rule in $layoutRules) { $formatterSettings.Rules[$rule] = $styleSettings.Rules[$rule] }

function Get-CodeToken([string]$Text)
{
	# The tokens of the code without line breaks, to compare two layouts of the same code. Comments are compared
	# without their whitespace, because their inner lines are indented too.
	$tokens = $null
	$null = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tokens, [ref]$null)
	foreach ($t in $tokens)
	{
		if ($t.Kind -eq 'NewLine') { continue }
		if ($t.Kind -eq 'Comment') { "Comment:$($t.Text -replace '\s+', ' ')" }
		else { "$($t.Kind):$($t.Text)" }
	}
}

function Format-CommentIndent([string]$Text)
{
	# Inner lines of block comments (comment-based help) start with groups of four spaces; these become tabs, after the
	# tabs the comment itself is indented with.
	$tokens = $null
	$null = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tokens, [ref]$null)
	$builder = New-Object -TypeName System.Text.StringBuilder -ArgumentList $Text
	foreach ($t in @($tokens | Where-Object { $_.Kind -eq 'Comment' -and $_.Text.StartsWith('<#') }) | Sort-Object -Property { $_.Extent.StartOffset } -Descending)
	{
		$lineStart = $Text.LastIndexOf("`n", [Math]::Max(0, $t.Extent.StartOffset - 1)) + 1
		$indent = $Text.Substring($lineStart, $t.Extent.StartOffset - $lineStart)
		if ($indent.Trim()) { $indent = '' }
		$lines = $t.Text -split '\r?\n'
		for ($i = 1; $i -lt $lines.Count; $i++)
		{
			$match = [regex]::Match($lines[$i], '^(\t*)((?: {4})*)(.*)$')
			$body = $match.Groups[3].Value
			if (-not $body) { $lines[$i] = ''; continue }
			$depth = $match.Groups[1].Value.Length + $match.Groups[2].Value.Length / 4
			if ($match.Groups[1].Value.Length -eq 0) { $depth = [Math]::Max(0, $depth - $indent.Length) }
			$lines[$i] = $indent + ("`t" * $depth) + $body
		}
		$null = $builder.Remove($t.Extent.StartOffset, $t.Extent.EndOffset - $t.Extent.StartOffset).Insert($t.Extent.StartOffset, ($lines -join "`r`n"))
	}
	return $builder.ToString()
}

function Repair-ClauseIndent([string]$Text)
{
	# The formatter can leave else, elseif, catch and finally indented with a space after it moves them off the line of
	# the closing brace. They get the indentation of that brace.
	$lines = $Text -split '\r?\n'
	for ($i = 1; $i -lt $lines.Count; $i++)
	{
		if ($lines[$i] -match '^[ \t]*(else|elseif|catch|finally|until|while)\b' -and $lines[$i - 1] -match '^([ \t]*)\}\s*$')
		{
			$lines[$i] = $Matches[1] + $lines[$i].TrimStart()
		}
	}
	return ($lines -join "`r`n")
}

$changed = 0
foreach ($file in $Path)
{
	$text = [IO.File]::ReadAllText($file)
	$new = $text -replace '\r?\n', "`r`n"
	# The formatter fixes some braces only on a second run.
	for ($run = 0; $run -lt 3; $run++)
	{
		$next = Repair-ClauseIndent -Text (Invoke-Formatter -ScriptDefinition $new -Settings $formatterSettings)
		if ($next -eq $new) { break }
		$new = $next
	}
	$new = Format-CommentIndent -Text $new
	$new = ($new -replace '[ \t]+(\r?\n)', '$1').TrimEnd() + "`r`n"
	if ($new -eq $text) { continue }
	$before = @(Get-CodeToken -Text $text)
	$after = @(Get-CodeToken -Text $new)
	if (($before -join "`n") -ne ($after -join "`n")) { throw "Formatting would change the code of $file, so it was left as it is." }
	if ($PSCmdlet.ShouldProcess($file, 'Lay out with Allman braces and tabs'))
	{
		$bytes = [IO.File]::ReadAllBytes($file)
		$bom = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
		[IO.File]::WriteAllText($file, $new, (New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $bom))
		$changed++
	}
}
Write-Host "$changed files laid out."
