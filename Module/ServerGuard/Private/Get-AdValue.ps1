function Get-AdValue {
    # The first value of an attribute in a search result's Properties, or $null.
    param($Properties, [string]$Name)
    $col = $Properties[$Name]
    if ($null -eq $col -or $col.Count -eq 0) { return $null }
    # The comma keeps a byte[] value in one piece instead of sending each byte down the pipeline.
    return , $col[0]
}
