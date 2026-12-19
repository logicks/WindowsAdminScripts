function Get-AdInt {
    # A single-valued integer attribute, or 0 when it isn't set.
    param($Properties, [string]$Name)
    $v = Get-AdValue -Properties $Properties -Name $Name
    if ($null -eq $v) { return 0 }
    return [int]$v
}
