function Write-ResultLog {
    # Writes the CSV audit log of a command that changes something: <BaseName>-<Stamp>.csv in the -LogFolder
    # folder, with list properties joined by " | ". Returns the path of the file written.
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
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force -WhatIf:$false -Confirm:$false | Out-Null }
    $file = Join-Path -Path $Path -ChildPath "$BaseName-$Stamp.csv"
    $columns = foreach ($p in $Property) { @{ Name = $p; Expression = [scriptblock]::Create("`$v = `$_.'$p'; if (`$v -is [array] -or `$v -is [System.Collections.IList]) { `$v -join ' | ' } else { `$v }") } }
    $csv = @{ LiteralPath = $file; WhatIf = $false; Confirm = $false }
    if ($PSVersionTable.PSVersion.Major -lt 6) { $csv.NoTypeInformation = $true }    # the default from PowerShell 6
    $Rows | Select-Object -Property $columns | Export-Csv @csv
    return $file
}
