# WindowsAdminScripts

PowerShell scripts for Windows server administration. Scripts are grouped into folders by the product or role they work with. Each script has its own folder with a README that explains what it does, what it needs and how to run it.

## Two ways to get them

**One script.** If you only need one script, download its .ps1 from its folder, for example [IIS/Set-ConfigRsaKey](IIS/Set-ConfigRsaKey). It runs on its own, with nothing to install. Each [release](https://github.com/logicks/WindowsAdminScripts/releases) also has every script attached as its own file.

**All of them as a module.** The scripts are also one module, ServerGuard, for IIS, PKI, .NET and Active Directory. Download `ServerGuard-<version>.zip` from the latest [release](https://github.com/logicks/WindowsAdminScripts/releases) and extract it into a folder in your `$env:PSModulePath`, such as `C:\Program Files\WindowsPowerShell\Modules`. Each script is then a command with the same name, parameters and help:

```powershell
Import-Module -Name ServerGuard -DisableNameChecking
Get-Command -Module ServerGuard
Get-Help -Name Get-ConfigRsaKey -Examples
Get-ConfigRsaKey
```

`-DisableNameChecking` hides the warning about `Rotate` and `Audit`, which aren't approved PowerShell verbs. The commands work the same without it. You can also import the module straight from a clone with `Import-Module -Name .\Module\ServerGuard`.

## Pipeline

The IIS scripts return objects and work together in a pipeline, as module commands or as standalone scripts. A script that lists things, such as Get-IisApplication.ps1, Get-MachineKey.ps1 or Find-PlaintextConfigSecret.ps1, can be piped to a script that changes them, which then works on exactly those items on the servers they came from. Check that the selection is right with `-WhatIf` first:

```powershell
$farm = 'WEB01.contoso.com', 'WEB02.contoso.com'
Get-IisApplication -ComputerName $farm -Site Shop | Find-PlaintextConfigSecret | Where-Object { $_.CanProtect } | Protect-ConfigSection -WhatIf
Get-MachineKey -ComputerName $farm | Test-MachineKeyExposure | Where-Object { $_.Disclosed } | Rotate-MachineKey -WebFarm -WhatIf
```

Scripts that only read and report write no files. Pipe their output to `Export-Csv` or `ConvertTo-Json` to keep it. Scripts that change things always write a CSV log of what they did to `-LogFolder`.

## Running at scale

The scripts are plain PowerShell with no extra modules, so they should work with the tools most companies already use to run scripts on servers. That includes Configuration Manager (SCCM) Run Scripts or packages, Azure Arc Run Command, Azure Automation runbooks on a Hybrid Runbook Worker, Group Policy startup scripts or scheduled tasks, PowerShell remoting with Invoke-Command, and third-party tools such as Ansible, Tanium or PDQ Deploy.

A few things to keep in mind:

- The scripts need an elevated session, so run them as SYSTEM or as an account with local admin rights.
- Add `-Confirm:$false` for unattended runs. Scripts that change things ask for confirmation by default.
- Every script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.
- Do a `-WhatIf` run through the same tool first, and check the output before you run it for real.
- For a web farm, run Rotate-MachineKey.ps1 once from a central machine with `-ComputerName` and `-WebFarm`. If a tool runs it on each server separately, every server gets different keys, unless you use `-WebFarm -KeyFile` with a key file on a share.
- Rotate-MachineKey.ps1 ends with an error when a rotation doesn't finish on every server, so your tool can flag the run as failed.

These tools aren't tested with every script here, so treat this as a starting point.

## Disclaimer

These scripts are not made, supported or endorsed by Microsoft. They are provided as-is, without warranty of any kind, as set out in the [license](LICENSE). You use them at your own risk.

Many of them change server configuration, sometimes on several servers at once. Before you run a script in production:

- Read the script and its README so you know what it changes.
- Test it thoroughly in a non-production environment that matches yours.
- Take a backup or snapshot of anything it changes, and have a rollback plan.
- Run it during a maintenance window where it could cause an outage.

## Scripts

| Category | Script | What it does |
| --- | --- | --- |
| Active Directory | [Audit-LDAPCommunications.ps1](ActiveDirectory/Audit-LDAPCommunications) | Finds which clients talk to your domain controllers over secure LDAP, and which domain controllers see no LDAPS traffic. |
| .NET | [Clear-AspNetTempFile.ps1](DotNet/Clear-AspNetTempFile) | Reports and deletes old files in the Temporary ASP.NET Files folders on IIS servers. |
| .NET | [Find-SelfContainedApp.ps1](DotNet/Find-SelfContainedApp) | Finds .NET apps that ship their own runtime, so .NET updates on the server do not patch them. |
| .NET | [Find-UnsafeDeserializer.ps1](DotNet/Find-UnsafeDeserializer) | Finds assemblies that use serializers known to allow remote code execution, such as BinaryFormatter. |
| .NET | [Find-VulnerableNuGetPackage.ps1](DotNet/Find-VulnerableNuGetPackage) | Finds NuGet packages with known security advisories in deployed apps and source trees. |
| .NET | [Get-DataProtectionKeyRing.ps1](DotNet/Get-DataProtectionKeyRing) | Lists ASP.NET Core Data Protection keys with their dates and protection, and checks that farm servers share them. |
| .NET | [Get-DotNetCompatibility.ps1](DotNet/Get-DotNetCompatibility) | Finds running processes and installed apps that use a .NET runtime older than a target version. |
| .NET | [Get-DotNetCrashReport.ps1](DotNet/Get-DotNetCrashReport) | Groups .NET crashes and unhandled exceptions from the Windows event logs or the Linux journal. |
| .NET | [Get-DotNetInstall.ps1](DotNet/Get-DotNetInstall) | Lists every installed .NET runtime, SDK and .NET Framework version with its support status. |
| .NET | [Get-DotNetMigrationReadiness.ps1](DotNet/Get-DotNetMigrationReadiness) | Rates how hard it is to move each .NET Framework app to modern .NET and lists the blockers. |
| .NET | [Get-DotNetServiceIdentity.ps1](DotNet/Get-DotNetServiceIdentity) | Lists the services and systemd units that run .NET apps and flags accounts with too much power. |
| .NET | [Test-AspNetCoreConfig.ps1](DotNet/Test-AspNetCoreConfig) | Checks ASP.NET Core app settings for the Development environment, detailed errors, plain text secrets and more. |
| .NET | [Test-DotNetPatchLevel.ps1](DotNet/Test-DotNetPatchLevel) | Checks .NET versions against the latest patch and lists the CVEs fixed in the missing patches. |
| .NET | [Test-WcfEndpointSecurity.ps1](DotNet/Test-WcfEndpointSecurity) | Checks WCF config for endpoints without security, exposed exception details and other weak settings. |
| IIS | [Copy-ConfigRsaKey.ps1](IIS/Copy-ConfigRsaKey) | Copies an RSA protected configuration key from one server, or from an exported key file, to other members of a web farm. |
| IIS | [Find-PlaintextConfigSecret.ps1](IIS/Find-PlaintextConfigSecret) | Finds passwords, keys and other secrets stored in plain text in ASP.NET and IIS configuration files. |
| IIS | [Get-AppPoolIdentityReport.ps1](IIS/Get-AppPoolIdentityReport) | Lists the account each IIS app pool runs as and flags pools that run as LocalSystem, an administrator or a shared account. |
| IIS | [Get-ConfigRsaKey.ps1](IIS/Get-ConfigRsaKey) | Lists the RSA protected configuration providers on one or more servers, with the key size and readers of each key. |
| IIS | [Get-IisApplication.ps1](IIS/Get-IisApplication) | Lists the IIS sites and applications with their folders, app pools and web.config files, to pipe to the other IIS scripts. |
| IIS | [Get-IisBindingCertificate.ps1](IIS/Get-IisBindingCertificate) | Lists the certificate behind every IIS HTTPS binding and flags certificates that are expiring, weak or missing. |
| IIS | [Get-MachineKey.ps1](IIS/Get-MachineKey) | Lists the ASP.NET machine keys on one or more servers by key id, without showing the keys. |
| IIS | [Get-MachineKeyBackup.ps1](IIS/Get-MachineKeyBackup) | Lists the backups that Rotate-MachineKey.ps1 made on one or more servers. |
| IIS | [Get-ProtectedConfigSection.ps1](IIS/Get-ProtectedConfigSection) | Lists the encrypted ASP.NET configuration sections with the provider and key size that protect each one. |
| IIS | [Protect-ConfigSection.ps1](IIS/Protect-ConfigSection) | Encrypts sections of ASP.NET configuration, such as connection strings, on one or more servers, and can decrypt them again. |
| IIS | [Restore-MachineKeyBackup.ps1](IIS/Restore-MachineKeyBackup) | Puts back the configuration files from one machine key rotation, so the old keys come back. |
| IIS | [Rotate-MachineKey.ps1](IIS/Rotate-MachineKey) | Replaces ASP.NET machine keys on one or more IIS servers, including web farms. |
| IIS | [Set-ConfigRsaKey.ps1](IIS/Set-ConfigRsaKey) | Moves encrypted ASP.NET configuration sections to a new RSA key of the size you choose, on one server or a web farm. |
| IIS | [Test-AspNetHardening.ps1](IIS/Test-AspNetHardening) | Checks ASP.NET and IIS configuration for settings that weaken security, such as debug mode, detailed errors or a disabled ViewState MAC. |
| IIS | [Test-IisTlsConfig.ps1](IIS/Test-IisTlsConfig) | Checks the TLS protocols, cipher suites and .NET Framework TLS settings that IIS and ASP.NET apps use. |
| IIS | [Test-MachineKeyExposure.ps1](IIS/Test-MachineKeyExposure) | Checks ASP.NET machine keys against the list of publicly disclosed keys that Microsoft published. |
| IIS | [Update-IisBindingCertificate.ps1](IIS/Update-IisBindingCertificate) | Replaces a certificate on every IIS HTTPS binding that uses it, on one or more servers. |
| PKI | [Find-StaleCertificate.ps1](PKI/Find-StaleCertificate) | Finds stale certificates in the machine certificate stores, such as old ones left behind after a renewal, by checking what on the server uses each one. |
| PKI | [Get-CAHealth.ps1](PKI/Get-CAHealth) | Checks CA certificates, CRLs, CDP and AIA locations, the CA service and the CA database on your ADCS CAs. |
| PKI | [Get-CAPermissionReport.ps1](PKI/Get-CAPermissionReport) | Reports who can manage your ADCS CAs, approve certificate requests or change the PKI objects in Active Directory. |
| PKI | [Get-CATemplateDetails.ps1](PKI/Get-CATemplateDetails) | Lists the templates your ADCS CAs publish, with the number of valid certificates from each one and its settings and permissions. |
| PKI | [Get-CATemplatePermission.ps1](PKI/Get-CATemplatePermission) | Reports who can change each certificate template and, if you ask, who can enroll. Covers all templates or only published ones. |
| PKI | [Get-DomainControllerCertificate.ps1](PKI/Get-DomainControllerCertificate) | Checks the LDAPS certificate each domain controller presents and flags ones that are expired, expiring, untrusted or wrong for the server. |
| PKI | [Get-IssuedCertificate.ps1](PKI/Get-IssuedCertificate) | Lists certificates from your ADCS CA databases by template, requester or expiry date, so you can find what is about to expire. |
| PKI | [Get-RdpCertificate.ps1](PKI/Get-RdpCertificate) | Checks the certificate behind each Remote Desktop listener on one or more servers and flags certificates that are self-signed, expiring or weak. |
| PKI | [Get-ServerCertificate.ps1](PKI/Get-ServerCertificate) | Lists the certificates in the machine stores on one or more servers, with where each one was found, its expiry, key size, signature algorithm and whether the private key can be exported. |
| PKI | [Test-CAConfiguration.ps1](PKI/Test-CAConfiguration) | Checks ADCS CAs for weak settings such as SHA-1 signing, small CA keys, the EDITF_ATTRIBUTESUBJECTALTNAME2 flag and missing auditing, including changes to certificate templates. |
| PKI | [Test-CATemplateVulnerability.ps1](PKI/Test-CATemplateVulnerability) | Checks AD CS templates and CAs for known misconfigurations such as ESC1 to ESC8 that let a normal user get a certificate they can abuse. |
| PKI | [Test-CertificateChain.ps1](PKI/Test-CertificateChain) | Checks that a certificate from a store, a file or a TLS endpoint chains to a trusted root and is not revoked. |

## Examples

The [Examples](Examples) folder has scripts that show how to put the commands together for a larger job. Unlike the scripts above they are written by hand, and you are expected to change them to fit your environment.

- [MachineKeyRotation](Examples/MachineKeyRotation): an operations guide for rotating machine keys, from finding the key each app uses to confirming that the new keys are in use, with a wrapper that runs an approved rotation from any scheduler and returns a clear exit code.

## Layout

```
ActiveDirectory/
    Audit-LDAPCommunications/
        Audit-LDAPCommunications.ps1
        README.md
DotNet/
    Clear-AspNetTempFile/
        Clear-AspNetTempFile.ps1
        README.md
    Find-SelfContainedApp/
        Find-SelfContainedApp.ps1
        README.md
    Find-UnsafeDeserializer/
        Find-UnsafeDeserializer.ps1
        README.md
    Find-VulnerableNuGetPackage/
        Find-VulnerableNuGetPackage.ps1
        README.md
    Get-DataProtectionKeyRing/
        Get-DataProtectionKeyRing.ps1
        README.md
    Get-DotNetCompatibility/
        Get-DotNetCompatibility.ps1
        README.md
    Get-DotNetCrashReport/
        Get-DotNetCrashReport.ps1
        README.md
    Get-DotNetInstall/
        Get-DotNetInstall.ps1
        README.md
    Get-DotNetMigrationReadiness/
        Get-DotNetMigrationReadiness.ps1
        README.md
    Get-DotNetServiceIdentity/
        Get-DotNetServiceIdentity.ps1
        README.md
    Test-AspNetCoreConfig/
        Test-AspNetCoreConfig.ps1
        README.md
    Test-DotNetPatchLevel/
        Test-DotNetPatchLevel.ps1
        README.md
    Test-WcfEndpointSecurity/
        Test-WcfEndpointSecurity.ps1
        README.md
Examples/
    MachineKeyRotation/
        Get-EffectiveMachineKey.ps1
        Invoke-ApprovedMachineKeyRotation.ps1
        OPERATIONS-GUIDE.md
        README.md
        scope.example.json
IIS/
    Copy-ConfigRsaKey/
        Copy-ConfigRsaKey.ps1
        README.md
    Find-PlaintextConfigSecret/
        Find-PlaintextConfigSecret.ps1
        README.md
    Get-AppPoolIdentityReport/
        Get-AppPoolIdentityReport.ps1
        README.md
    Get-ConfigRsaKey/
        Get-ConfigRsaKey.ps1
        README.md
    Get-IisApplication/
        Get-IisApplication.ps1
        README.md
    Get-IisBindingCertificate/
        Get-IisBindingCertificate.ps1
        README.md
    Get-MachineKey/
        Get-MachineKey.ps1
        README.md
    Get-MachineKeyBackup/
        Get-MachineKeyBackup.ps1
        README.md
    Get-ProtectedConfigSection/
        Get-ProtectedConfigSection.ps1
        README.md
    Protect-ConfigSection/
        Protect-ConfigSection.ps1
        README.md
    Restore-MachineKeyBackup/
        Restore-MachineKeyBackup.ps1
        README.md
    Rotate-MachineKey/
        Rotate-MachineKey.ps1
        README.md
    Set-ConfigRsaKey/
        Set-ConfigRsaKey.ps1
        README.md
    Test-AspNetHardening/
        Test-AspNetHardening.ps1
        README.md
    Test-IisTlsConfig/
        Test-IisTlsConfig.ps1
        README.md
    Test-MachineKeyExposure/
        Test-MachineKeyExposure.ps1
        README.md
    Update-IisBindingCertificate/
        Update-IisBindingCertificate.ps1
        README.md
PKI/
    Find-StaleCertificate/
        Find-StaleCertificate.ps1
        README.md
    Get-CAHealth/
        Get-CAHealth.ps1
        README.md
    Get-CAPermissionReport/
        Get-CAPermissionReport.ps1
        README.md
    Get-CATemplateDetails/
        Get-CATemplateDetails.ps1
        README.md
    Get-CATemplatePermission/
        Get-CATemplatePermission.ps1
        README.md
    Get-DomainControllerCertificate/
        Get-DomainControllerCertificate.ps1
        README.md
    Get-IssuedCertificate/
        Get-IssuedCertificate.ps1
        README.md
    Get-RdpCertificate/
        Get-RdpCertificate.ps1
        README.md
    Get-ServerCertificate/
        Get-ServerCertificate.ps1
        README.md
    Test-CAConfiguration/
        Test-CAConfiguration.ps1
        README.md
    Test-CATemplateVulnerability/
        Test-CATemplateVulnerability.ps1
        README.md
    Test-CertificateChain/
        Test-CertificateChain.ps1
        README.md
Module/
    build.ps1
    ServerGuard/
        ServerGuard.psd1
        ServerGuard.psm1
        Private/
            Include/
        Public/
            ActiveDirectory/
            DotNet/
            IIS/
            PKI/
```

## Making changes

The module is the source for every script. The .ps1 files in the category folders are generated from it, and each one starts with a note saying so. Don't edit them by hand.

1. Change the script in `Module/ServerGuard/Public/<Category>/<Name>.ps1`. Code that more than one script uses goes in `Module/ServerGuard/Private` as a function. Code that runs inside a remoting script block can't call a module function, so it goes in `Private/Include/<name>.ps1` instead, and the script pulls it in with a `#@include <name>` line where the code belongs.
2. Run `.\Module\Style\Format-Code.ps1` to lay out the code, and `.\Module\Style\Test-Style.ps1` to check it (see Code style below). Both need PSScriptAnalyzer: `Install-Module -Name PSScriptAnalyzer -Scope CurrentUser`.
3. Run `.\Module\build.ps1`. It writes each standalone script to `<Category>/<Name>/<Name>.ps1` with each `#@include` line replaced by its file and the private functions the script calls copied in. The module does the same includes when it loads.
4. Commit both the module file and the generated script.

To add a script, put it in `Public/<Category>/` and add its name to `FunctionsToExport` in the manifest. If it returns objects with a `PSTypeName`, add a table view for that type in `Formats/` and list it in `FormatsToProcess`. Then run the build, and add a README in the new `<Category>/<Name>/` folder. Add a new category folder when a script doesn't fit an existing one.

Each file in `Public` is written as a script, not a function: comment-based help, then the param block, then the body. The module turns it into a command, and the build turns it into a standalone script, so both have the same help and parameters.

### Code style

- Full command names, no aliases.
- Named parameters: `Get-ChildItem -Path $folder`, not `Get-ChildItem $folder`. The exceptions are the script block of `Where-Object { ... }` and `ForEach-Object { ... }` (named only when `ForEach-Object` also has `-Begin` or `-End`), the text of `Write-Host`, `Write-Output`, `Write-Verbose`, `Write-Warning`, `Write-Debug`, `Write-Information` and `Write-Error` (`Write-Verbose "Reading $file"`), and the Pester blocks and `Should`.
- Splatting for calls with many parameters, instead of long lines or backtick continuations.
- Allman braces (an opening brace on its own line) and tab indentation. A script block passed to a command, such as `Where-Object { ... }`, keeps its brace on the same line, because PowerShell needs it there.

The rules are in `Module/Style`: PSScriptAnalyzer settings, and custom rules for the named parameters and their exceptions.

CI runs `.\Module\build.ps1 -Check` and `.\Module\Style\Test-Style.ps1` on every push and pull request. It fails if a generated script doesn't match the module, the manifest doesn't list every command, or the code doesn't follow the style. To publish a release, set `ModuleVersion` in the manifest and push a matching tag, such as `v0.1.0`.

## License

[MIT](LICENSE)
