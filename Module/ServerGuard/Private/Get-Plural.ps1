function Get-Plural {
    # "1 file", "2 files": the count with the right form of the word.
    param(
        [Parameter(Mandatory = $true)]
        [int]$Count,

        [Parameter(Mandatory = $true)]
        [string]$Singular,

        [Parameter(Mandatory = $true)]
        [string]$Plural
    )
    if ($Count -eq 1) { "$Count $Singular" } else { "$Count $Plural" }
}
