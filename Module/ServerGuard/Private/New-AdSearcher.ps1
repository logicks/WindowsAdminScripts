function New-AdSearcher {
    # A one-level paged search under an Active Directory container. -SecurityMasks Dacl (or 'Dacl, Owner') loads
    # nTSecurityDescriptor for those parts.
    param(
        [string]$Path,
        [string]$Filter,
        [string[]]$Properties,
        [System.DirectoryServices.SecurityMasks]$SecurityMasks = [System.DirectoryServices.SecurityMasks]::None
    )
    $searcher = New-Object -TypeName System.DirectoryServices.DirectorySearcher -ArgumentList @([adsi]$Path, $Filter)
    $searcher.SearchScope = [System.DirectoryServices.SearchScope]::OneLevel
    $searcher.PageSize = 1000
    $searcher.PropertiesToLoad.AddRange($Properties)
    if ($SecurityMasks -ne [System.DirectoryServices.SecurityMasks]::None) { $searcher.SecurityMasks = $SecurityMasks }
    return $searcher
}
