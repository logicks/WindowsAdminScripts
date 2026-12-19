# Get-DataProtectionKeyRing.ps1

Lists the ASP.NET Core Data Protection keys on one or more servers. It shows their dates, how they're protected at rest and whether the servers of a farm share them. It never reads or shows the secret key material, and it changes nothing. It runs on Windows, Linux and macOS.

ASP.NET Core uses these keys to protect login cookies, antiforgery tokens and TempData. They do the job that the machine key does in ASP.NET on .NET Framework, which [Rotate-MachineKey](../../IIS/Rotate-MachineKey) and [Test-MachineKeyExposure](../../IIS/Test-MachineKeyExposure) cover. Anyone who can read a key can forge a login cookie. A farm whose servers hold different keys logs users out whenever the load balancer moves them.

## Where it looks

- Windows: `%LOCALAPPDATA%\ASP.NET\DataProtection-Keys` in every user profile. That includes IIS app pool profiles and the system, network service and local service profiles. It also reads `HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\<SID>\DataProtection`, which IIS apps use when the app pool doesn't load its profile.
- Linux and macOS: `~/.aspnet/DataProtection-Keys` in the home folder of every account in `/etc/passwd`.
- `-Path`: any other folder, such as a share used with PersistKeysToFileSystem. It's searched for `key-*.xml` files.

## What it flags

| Severity | Finding |
| --- | --- |
| High | The key is stored without encryption on Windows, or on Linux in a file every user can read. |
| Medium | The key is stored without encryption on Linux. Only the file permissions protect it. |
| Low | The key is protected with DPAPI, so only this server can read it. That's fine for one server, but a farm needs a certificate or DPAPI-NG. |
| Info | The key ring has no key that's valid now. The app makes a new one when it starts. |

Each key has a Status of Active, Expired, Revoked or NotYetActive. IsDefault marks the key that the app uses to protect new data. For certificate protected keys, ProtectionDetail shows the certificate subject, thumbprint and expiry date.

With more than one server, SeenOn shows how many of them have each key. In a farm, every server should have the same default key.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7. PowerShell 7 on Linux and macOS.
- An elevated session on Windows, or root on Linux, to read other accounts' profiles. The registry keys are readable only by their app pool account and by SYSTEM. If they can't be read, the script warns.
- WinRM on the targets for `-ComputerName`. PowerShell 7 and SSH remoting for `-HostName`.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Keys on this server
.\Get-DataProtectionKeyRing.ps1

# The default key of every ring on a two-server farm, and whether both servers have it
.\Get-DataProtectionKeyRing.ps1 -ComputerName WEB01, WEB02 |
    Where-Object { $_.IsDefault } |
    Format-Table -Property ComputerName, Location, KeyId, Expiration, SeenOn

# A Linux server, including a shared key folder
.\Get-DataProtectionKeyRing.ps1 -HostName app01 -UserName admin -Path /mnt/keys
```
