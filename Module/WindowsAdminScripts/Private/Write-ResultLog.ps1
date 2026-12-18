function Write-ResultLog {
    # Writes the results of a run for -LogFolder. A path ending in .json is a JSON file, written with every
    # property and dates in ISO 8601. Any other path is a folder, and a CSV log named <BaseName>-<Stamp>.csv is
    # written in it, with list properties joined by " | ". Returns the path of the file written.
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$BaseName,

        [Parameter(Mandatory = $true)]
        [string]$Stamp,

        [object[]]$Rows = @(),

        [Parameter(Mandatory = $true)]
        [string[]]$Property
    )
    if ([IO.Path]::GetExtension($Path) -ieq '.json') {
        $folder = Split-Path -Path $Path -Parent
        if ($folder -and -not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder -Force -WhatIf:$false -Confirm:$false | Out-Null }
        $items = foreach ($r in $Rows) {
            $o = [ordered]@{}
            foreach ($p in $Property) {
                $v = $r.$p
                $o[$p] = if ($v -is [datetime]) { $v.ToString('o') } elseif ($v -is [array] -or $v -is [System.Collections.IList]) { @($v | ForEach-Object -Process { "$_" }) } else { $v }
            }
            [pscustomobject]$o
        }
        $json = ConvertTo-Json -InputObject @($items) -Depth 4
        [IO.File]::WriteAllText($Path, $json, (New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false))
        return $Path
    }
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force -WhatIf:$false -Confirm:$false | Out-Null }
    $file = Join-Path -Path $Path -ChildPath "$BaseName-$Stamp.csv"
    $columns = foreach ($p in $Property) { @{ Name = $p; Expression = [scriptblock]::Create("`$v = `$_.'$p'; if (`$v -is [array] -or `$v -is [System.Collections.IList]) { `$v -join ' | ' } else { `$v }") } }
    $csv = @{ LiteralPath = $file; WhatIf = $false; Confirm = $false }
    if ($PSVersionTable.PSVersion.Major -lt 6) { $csv.NoTypeInformation = $true }    # the default from PowerShell 6
    $Rows | Select-Object -Property $columns | Export-Csv @csv
    return $file
}
