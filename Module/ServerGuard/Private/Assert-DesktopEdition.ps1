function Assert-DesktopEdition {
    # Some protected configuration providers work only in Windows PowerShell 5.1. Throws when this computer is
    # one of the targets (no name means this computer) and this session is PowerShell 7.
    param(
        [AllowEmptyCollection()]
        [string[]]$ComputerName,

        [string]$Message = 'Run this from Windows PowerShell 5.1 (powershell.exe). The RSA protected configuration provider does not work in PowerShell 7.'
    )
    if ($PSVersionTable.PSEdition -eq 'Desktop') { return }
    $names = @($ComputerName)
    if ($names.Count -eq 0) { $names = @('') }
    if (@($names | Where-Object { Test-LocalComputer -Name $_ }).Count -gt 0) { throw $Message }
}
