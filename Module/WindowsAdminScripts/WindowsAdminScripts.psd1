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
        'Find-PlaintextConfigSecret'
        'Get-AppPoolIdentityReport'
        'Get-CATemplateDetails'
        'Get-DotNetCompatibility'
        'Get-IisBindingCertificate'
        'Protect-ConfigSection'
        'Rotate-MachineKey'
        'Set-ConfigRsaKey'
        'Test-AspNetHardening'
        'Test-IisTlsConfig'
        'Test-MachineKeyExposure'
        'Update-IisBindingCertificate'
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
