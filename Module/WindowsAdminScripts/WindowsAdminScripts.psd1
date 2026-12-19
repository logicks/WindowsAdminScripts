@{
    RootModule           = 'WindowsAdminScripts.psm1'
    ModuleVersion        = '0.1.0'
    GUID                 = 'ab8bf15d-2429-471e-99a2-ff9391792598'
    Author               = 'Norman Drews'
    Copyright            = '(c) Norman Drews. MIT License.'
    Description          = 'PowerShell scripts for Windows server administration: Active Directory, .NET, IIS and PKI.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport    = @(
        'Audit-LDAPCommunications'
        'Copy-ConfigRsaKey'
        'Find-OrphanedCertificate'
        'Find-PlaintextConfigSecret'
        'Get-AppPoolIdentityReport'
        'Get-CAHealth'
        'Get-CAPermissionReport'
        'Get-CATemplateDetails'
        'Get-ConfigRsaKey'
        'Get-DotNetCompatibility'
        'Get-IisApplication'
        'Get-IisBindingCertificate'
        'Get-IssuedCertificate'
        'Get-LdapsCertificate'
        'Get-MachineKey'
        'Get-MachineKeyBackup'
        'Get-ProtectedConfigSection'
        'Get-RdpCertificate'
        'Get-ServerCertificate'
        'Protect-ConfigSection'
        'Restore-MachineKeyBackup'
        'Rotate-MachineKey'
        'Set-ConfigRsaKey'
        'Test-AspNetHardening'
        'Test-CAConfiguration'
        'Test-CATemplateVulnerability'
        'Test-IisTlsConfig'
        'Test-MachineKeyExposure'
        'Update-IisBindingCertificate'
    )
    FormatsToProcess     = @(
        'Formats\WindowsAdminScripts.AppPoolIdentity.Format.ps1xml'
        'Formats\WindowsAdminScripts.AspNetHardeningFinding.Format.ps1xml'
        'Formats\WindowsAdminScripts.CAConfigurationFinding.Format.ps1xml'
        'Formats\WindowsAdminScripts.CAHealth.Format.ps1xml'
        'Formats\WindowsAdminScripts.CAPermission.Format.ps1xml'
        'Formats\WindowsAdminScripts.CATemplateFinding.Format.ps1xml'
        'Formats\WindowsAdminScripts.ConfigRsaKey.Format.ps1xml'
        'Formats\WindowsAdminScripts.ConfigRsaKeyCopy.Format.ps1xml'
        'Formats\WindowsAdminScripts.ConfigRsaKeyMove.Format.ps1xml'
        'Formats\WindowsAdminScripts.ConfigSecret.Format.ps1xml'
        'Formats\WindowsAdminScripts.ConfigSectionChange.Format.ps1xml'
        'Formats\WindowsAdminScripts.IisApplication.Format.ps1xml'
        'Formats\WindowsAdminScripts.IisBindingCertificate.Format.ps1xml'
        'Formats\WindowsAdminScripts.IisBindingUpdate.Format.ps1xml'
        'Formats\WindowsAdminScripts.IisTlsSetting.Format.ps1xml'
        'Formats\WindowsAdminScripts.IssuedCertificate.Format.ps1xml'
        'Formats\WindowsAdminScripts.LdapsCertificate.Format.ps1xml'
        'Formats\WindowsAdminScripts.MachineKey.Format.ps1xml'
        'Formats\WindowsAdminScripts.MachineKeyBackup.Format.ps1xml'
        'Formats\WindowsAdminScripts.MachineKeyExposure.Format.ps1xml'
        'Formats\WindowsAdminScripts.MachineKeyRestore.Format.ps1xml'
        'Formats\WindowsAdminScripts.MachineKeyRotation.Format.ps1xml'
        'Formats\WindowsAdminScripts.OrphanedCertificate.Format.ps1xml'
        'Formats\WindowsAdminScripts.ProtectedConfigSection.Format.ps1xml'
        'Formats\WindowsAdminScripts.RdpCertificate.Format.ps1xml'
        'Formats\WindowsAdminScripts.ServerCertificate.Format.ps1xml'
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    PrivateData          = @{
        PSData = @{
            Tags       = @('IIS', 'ActiveDirectory', 'PKI', 'ADCS', 'DotNet', 'Windows', 'Administration')
            LicenseUri = 'https://github.com/logicks/WindowsAdminScripts/blob/main/LICENSE'
            ProjectUri = 'https://github.com/logicks/WindowsAdminScripts'
        }
    }
}
