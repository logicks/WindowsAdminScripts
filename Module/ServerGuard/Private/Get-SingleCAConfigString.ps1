function Get-SingleCAConfigString {
    # The config string of one CA, picked with a CertificateAuthority.Config constant (0 default, 1 prompt, 3 local).
    param([int]$Constant)
    $certConfig = New-Object -ComObject CertificateAuthority.Config
    try { return [string]$certConfig.GetConfig($Constant) }
    finally { $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($certConfig) }
}
