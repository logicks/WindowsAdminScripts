function Add-PathGroup {
    # Keeps piped paths per set of servers ("WEB01,WEB02", or "" for this computer), so piped apps and services
    # are scanned on the server they came from. Used in a process block, with Invoke-PathGroup in the end block.
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Groups,

        [string[]]$ComputerName,

        [string[]]$Path
    )
    $key = @($ComputerName | Where-Object { $_ }) -join ','
    if (-not $Groups.Contains($key)) { $Groups[$key] = New-Object -TypeName 'System.Collections.Generic.List[string]' }
    foreach ($p in @($Path)) { if ($p) { $Groups[$key].Add($p) } }
}
