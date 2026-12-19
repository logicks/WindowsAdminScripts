function Get-EnterpriseCAConfigStrings {
    # The config strings ("server\CA name") of every enterprise CA in Active Directory. Empty when there are none.
    $certConfig = New-Object -ComObject CertificateAuthority.Config
    $configs = New-Object -TypeName 'System.Collections.Generic.List[string]'
    try {
        $null = $certConfig.Reset(0)
        while ($certConfig.Next() -ne -1) { $configs.Add([string]$certConfig.GetField('Config')) }
    }
    finally { $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($certConfig) }
    return , $configs.ToArray()
}
