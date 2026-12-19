function Get-AdValues {
    # Every value of a multi-valued attribute as a string array.
    param($Properties, [string]$Name)
    $col = $Properties[$Name]
    if ($null -eq $col -or $col.Count -eq 0) { return , [string[]]@() }
    $values = New-Object -TypeName 'string[]' -ArgumentList $col.Count
    for ($i = 0; $i -lt $col.Count; $i++) { $values[$i] = [string]$col[$i] }
    return , $values
}
