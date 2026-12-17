# WindowsAdminScripts

PowerShell scripts for Windows server administration. Scripts are grouped into folders by the product or role they work with. Each script has its own folder with a README that explains what it does, what it needs and how to run it.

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
| .NET | [Get-DotNetCompatibility.ps1](DotNet/Get-DotNetCompatibility) | Finds running processes and installed apps that use a .NET runtime older than a target version. |
| IIS | [Rotate-MachineKey.ps1](IIS/Rotate-MachineKey) | Replaces ASP.NET machine keys on one or more IIS servers, including web farms. |
| IIS | [Set-ConfigRsaKey.ps1](IIS/Set-ConfigRsaKey) | Reports the RSA key size behind encrypted ASP.NET configuration and moves those sections to a new key of the size you choose. |
| PKI | [Get-CATemplateDetails.ps1](PKI/Get-CATemplateDetails) | Counts valid issued certificates per template on your ADCS CAs and shows each template's settings and permissions. |

## Layout

```
ActiveDirectory/
    Audit-LDAPCommunications/
        Audit-LDAPCommunications.ps1
        README.md
DotNet/
    Get-DotNetCompatibility/
        Get-DotNetCompatibility.ps1
        README.md
IIS/
    Rotate-MachineKey/
        Rotate-MachineKey.ps1
        README.md
    Set-ConfigRsaKey/
        Set-ConfigRsaKey.ps1
        README.md
PKI/
    Get-CATemplateDetails/
        Get-CATemplateDetails.ps1
        README.md
```

New scripts go in the folder for their category, in a folder named after the script. Add a new category folder when a script doesn't fit an existing one.

## License

[MIT](LICENSE)
