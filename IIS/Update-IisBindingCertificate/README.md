# Update-IisBindingCertificate.ps1

Replaces a certificate on every IIS HTTPS binding that uses it, on one or more servers. Use it when a certificate is renewed and every binding on every server in the farm has to move to the new one.

## How it works

1. With `-PfxPath`, it imports the new certificate and its private key into the local machine store on each server first, along with any intermediate certificates in the file. The file is read once on the machine running the script and sent through the encrypted remoting session. Without `-PfxPath`, the new certificate must already be in the store on each server.
2. It finds every HTTPS binding whose certificate is `-OldThumbprint`, in IIS and in HTTP.sys. Use `-Site` to limit it to some sites.
3. It checks the new certificate on every server before anything changes. It must be in the store or the file, have its private key, be valid now, and cover the host names of the bindings. If any server fails a check, nothing is changed anywhere. `-Force` skips the host name check.
4. It backs up `applicationHost.config` and the old HTTP.sys settings to `%ProgramData%\UpdateIisBindingCertificate\<timestamp>` on each server, in a folder only administrators can read.
5. It points the bindings to the new certificate through the IIS management API, then checks HTTP.sys and updates any SSL setting there that still has the old certificate.
6. It reads the bindings back and reports the certificate each one now uses.

The old certificate is left in the store. Remove it once you no longer need it.

Bindings that use the Centralized Certificate Store are not changed. Replace the .pfx file in the store instead.

Changing a binding's certificate doesn't restart the app pools, and open connections finish with the old certificate.

## Output

Pipe bindings from [Get-IisBindingCertificate.ps1](../Get-IisBindingCertificate) to replace the certificate on exactly those bindings, on the servers they came from. Bindings that were not piped keep their certificate. The script returns one object per binding with what it did, and always writes a CSV log to `-LogFolder`.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7.
- IIS on each target server.
- An elevated session with local admin rights on every target server.
- WinRM enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- The .pfx file and its password are sent to the targets as arguments. If your organization uses PowerShell transcription or module logging, check those policies before you run it.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Find the thumbprint in use, then preview the change on this server
.\Get-IisBindingCertificate.ps1 | Select-Object -Property Site, Binding, Thumbprint
.\Update-IisBindingCertificate.ps1 -OldThumbprint 4850EF5E0E203308991B524D3557DA8BE60BB5AB -NewThumbprint C328D89B74A84D5584483FF1A1E89BC328465D4E -WhatIf

# Import the renewed certificate on a farm and move every binding to it
$farm = 'WEB01.contoso.com', 'WEB02.contoso.com'
.\Update-IisBindingCertificate.ps1 -ComputerName $farm -OldThumbprint 4850EF5E0E203308991B524D3557DA8BE60BB5AB -PfxPath 'D:\Certs\www2027.pfx'

# Move only the bindings of one site
.\Update-IisBindingCertificate.ps1 -OldThumbprint 4850EF5E0E203308991B524D3557DA8BE60BB5AB -NewThumbprint C328D89B74A84D5584483FF1A1E89BC328465D4E -Site 'Shop'
```
