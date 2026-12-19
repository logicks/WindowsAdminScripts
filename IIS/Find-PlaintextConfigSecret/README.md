# Find-PlaintextConfigSecret.ps1

Finds passwords, keys and other secrets stored in plain text in ASP.NET and IIS configuration files, on one server or many. It changes nothing.

It searches the .NET Framework `machine.config` and root `web.config` files, every `web.config` under the IIS sites, files that a `configSource` or `appSettings file=` attribute points to, and `appsettings*.json` files. Use `-Path` to search only the files or folders you name instead.

## What it finds

- connection strings that hold a password, an account key, a shared access key or signature, or a client secret
- `appSettings`, `applicationSettings` and JSON settings whose names look like secrets, such as `ApiKey`, `SmtpPassword` or `Jwt:SigningKey`
- explicit `machineKey` validation and decryption keys
- `sessionState` connection strings
- `password`, `clientSecret`, `secret` and `apiKey` attributes anywhere else, including `<identity impersonate="true" password="...">`

It skips sections that are already encrypted, and values that are clearly placeholders, such as `#{DbPassword}`, `$(Secret)`, `__TOKEN__`, `{{value}}`, `%VAR%` or `true`.

## Output

Each finding names the server, the file, where in the file the secret is, what kind it is and how long the value is. The value itself is never shown, so the output is safe to save and share. The script returns one object per finding and writes no files of its own. Pipe it to `Export-Csv` to keep a report.

Each finding also names the configuration section that holds it, and whether that section can be encrypted with protected configuration. Pipe the findings to [Protect-ConfigSection.ps1](../Protect-ConfigSection) to encrypt exactly those sections, in the files and on the servers where they were found. Pipe apps from [Get-IisApplication.ps1](../Get-IisApplication) to search only those apps.

Secrets in XML configuration can be encrypted with [Protect-ConfigSection.ps1](../Protect-ConfigSection). Machine keys that are in plain text should also be checked with [Test-MachineKeyExposure.ps1](../Test-MachineKeyExposure).

## Requirements

- Windows PowerShell 5.1 or PowerShell 7.
- An elevated session with local admin rights on every target server.
- WinRM enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Search this server
.\Find-PlaintextConfigSecret.ps1

# Search a farm and save the findings
$farm = 'WEB01.contoso.com', 'WEB02.contoso.com'
.\Find-PlaintextConfigSecret.ps1 -ComputerName $farm | Export-Csv -Path .\secrets.csv -NoTypeInformation

# Search one app in a release pipeline and fail the run if anything is found
.\Find-PlaintextConfigSecret.ps1 -Path 'D:\Sites\Billing' -FailOnFinding -AcceptDisclaimer

# Search XML configuration only
.\Find-PlaintextConfigSecret.ps1 -ExcludeJson

# With the module: encrypt every section that holds a secret on a farm, after a preview
Find-PlaintextConfigSecret -ComputerName $farm | Where-Object { $_.CanProtect } | Protect-ConfigSection -GrantAppPoolAccess -WhatIf
```
