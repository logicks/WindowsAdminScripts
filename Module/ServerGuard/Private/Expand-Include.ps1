function Expand-Include
{
	# Replaces each "#@include <name>" line in a public script with Private\Include\<name>.ps1. Shared code that
	# runs inside a remoting script block can't call module functions, so it is copied in as text. The module
	# does this when it loads, and Module\build.ps1 does it for the standalone scripts.
	param(
		[Parameter(Mandatory = $true)]
		[string]$Text,

		[Parameter(Mandatory = $true)]
		[string]$IncludeFolder,

		[string]$Source = 'script',

		[int]$Depth = 0
	)
	# Most scripts include nothing, and this runs for every script when the module loads.
	if (-not $Text.Contains('#@include')) { return ($Text -replace '\r?\n', "`r`n") }
	$out = New-Object -TypeName 'System.Collections.Generic.List[string]'
	foreach ($line in ($Text -split '\r?\n'))
	{
		if ($line -match '^(\s*)#@include\s+([A-Za-z0-9_-]+)\s*$')
		{
			$indent = $Matches[1]
			$name = $Matches[2]
			$file = Join-Path -Path $IncludeFolder -ChildPath "$name.ps1"
			if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "$Source includes $name, but $file does not exist." }
			# An include can include others, such as a shared worker that needs the helper files.
			if ($Depth -ge 5) { throw "$Source includes too deeply. Check for an include that includes itself." }
			$includeParams = @{
				Text          = ([IO.File]::ReadAllText($file))
				IncludeFolder = $IncludeFolder
				Source        = "$Source > $name"
				Depth         = ($Depth + 1)
			}
			$inner = Expand-Include @includeParams
			# The include is indented like the #@include line, so it lines up with the code around it. A here-string
			# would get that indentation in its text, so include files can't have one.
			if ($indent -and $inner -match '@["'']\r?\n') { throw "$name has a here-string, which an indented #@include would change." }
			foreach ($innerLine in ($inner.TrimEnd("`r", "`n") -split "`r`n"))
			{
				if ($innerLine) { $out.Add($indent + $innerLine) } else { $out.Add('') }
			}
		}
		else { $out.Add($line) }
	}
	return ($out -join "`r`n")
}
