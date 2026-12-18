function Expand-Include {
    # Replaces each "#@include <name>" line in a public script with Private\Include\<name>.ps1. Shared code that
    # runs inside a remoting script block can't call module functions, so it is copied in as text. The module
    # does this when it loads, and Module\build.ps1 does it for the standalone scripts.
    param(
        [Parameter(Mandatory = $true)]
        [string]$Text,

        [Parameter(Mandatory = $true)]
        [string]$IncludeFolder,

        [string]$Source = 'script'
    )
    $lines = ($Text -replace "`r`n", "`n") -split "`n"
    $out = New-Object -TypeName 'System.Collections.Generic.List[string]'
    foreach ($line in $lines) {
        if ($line -match '^\s*#@include\s+([A-Za-z0-9_-]+)\s*$') {
            $file = Join-Path -Path $IncludeFolder -ChildPath "$($Matches[1]).ps1"
            if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "$Source includes $($Matches[1]), but $file does not exist." }
            foreach ($l in (([IO.File]::ReadAllText($file) -replace "`r`n", "`n").TrimEnd("`n") -split "`n")) { $out.Add($l) }
        }
        else { $out.Add($line) }
    }
    return ($out -join "`r`n")
}
