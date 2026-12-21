# Loads the private helpers, then turns each file under Public into a command of the same name.
# The public files are written as scripts (help, param block, body), so Module/build.ps1 can also publish each
# one as a standalone .ps1 with the helpers it uses inlined.

foreach ($file in @(Get-ChildItem -Path (Join-Path -Path $PSScriptRoot -ChildPath 'Private') -Filter '*.ps1' -File))
{
	. $file.FullName
}

$publicFiles = @(Get-ChildItem -Path (Join-Path -Path $PSScriptRoot -ChildPath 'Public') -Filter '*.ps1' -File -Recurse)
foreach ($file in $publicFiles)
{
	$includeParams = @{
		Text          = ([IO.File]::ReadAllText($file.FullName))
		IncludeFolder = (Join-Path -Path $PSScriptRoot -ChildPath 'Private\Include')
		Source        = $file.Name
	}
	$text = Expand-Include @includeParams
	$scriptBlock = [scriptblock]::Create($text)
	# Binding the script block to this module lets the command call the private helpers and keeps them hidden.
	$bound = $ExecutionContext.SessionState.Module.NewBoundScriptBlock($scriptBlock)
	Set-Item -Path "function:script:$($file.BaseName)" -Value $bound
}

Export-ModuleMember -Function @($publicFiles | ForEach-Object { $_.BaseName })
