function Add-OutputType {
    # Gives each object a type name, so PowerShell shows it with the table view for that type.
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [object]$InputObject,

        [Parameter(Mandatory = $true)]
        [string]$TypeName
    )
    process {
        $InputObject.PSObject.TypeNames.Insert(0, $TypeName)
        $InputObject
    }
}
