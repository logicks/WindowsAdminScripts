# WindowsAdminScripts

PowerShell scripts for Windows server administration. Scripts are grouped into folders by the product or role they work with. Each script has its own folder with a README that explains what it does, what it needs and how to run it.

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
| IIS | [Rotate-MachineKey.ps1](IIS/Rotate-MachineKey) | Replaces ASP.NET machine keys on one or more IIS servers, including web farms. |

## Layout

```
ActiveDirectory/
    Audit-LDAPCommunications/
        Audit-LDAPCommunications.ps1
        README.md
IIS/
    Rotate-MachineKey/
        Rotate-MachineKey.ps1
        README.md
```

New scripts go in the folder for their category, in a folder named after the script. Add a new category folder when a script doesn't fit an existing one.

## License

[MIT](LICENSE)
