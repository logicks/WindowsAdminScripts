# Get-IisApplication.ps1

Lists the IIS sites and applications on one or more servers, with the folder, app pool, pool account and `web.config` file of each. It changes nothing.

It reads IIS `applicationHost.config` directly, or the shared configuration when that is turned on, so the WebAdministration module is not needed.

## Pipeline

Each application is returned as an object with a `ComputerName` and a `PhysicalPath`. Pipe them to the other IIS scripts, which then work only on those applications, on the servers they came from:

- [Find-PlaintextConfigSecret.ps1](../Find-PlaintextConfigSecret), [Test-AspNetHardening.ps1](../Test-AspNetHardening), [Get-MachineKey.ps1](../Get-MachineKey) and [Get-ProtectedConfigSection.ps1](../Get-ProtectedConfigSection) read only the folders of the piped applications.
- [Get-IisBindingCertificate.ps1](../Get-IisBindingCertificate) checks only the piped sites.
- [Protect-ConfigSection.ps1](../Protect-ConfigSection) and [Set-ConfigRsaKey.ps1](../Set-ConfigRsaKey) work on the `web.config` files of the piped applications.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7.
- IIS on each target server.
- An elevated session with local admin rights on every target server.
- WinRM enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# List the applications on this server
.\Get-IisApplication.ps1

# List the applications of the Shop sites on two servers
'WEB01.contoso.com', 'WEB02.contoso.com' | .\Get-IisApplication.ps1 -Site 'Shop*'

# Search only the Billing site on a farm for plain text secrets
$farm = 'WEB01.contoso.com', 'WEB02.contoso.com'
.\Get-IisApplication.ps1 -ComputerName $farm -Site Billing | .\Find-PlaintextConfigSecret.ps1
```