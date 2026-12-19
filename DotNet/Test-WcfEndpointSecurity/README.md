# Test-WcfEndpointSecurity.ps1

Checks the WCF settings in `web.config` and `*.exe.config` files for endpoints and behaviors that weaken security. It changes nothing.

It reads the `system.serviceModel` section of every config file under the folders you give, or under the IIS sites when you give no folders. For each service and client endpoint it works out the security mode, including the default that applies when a binding has no security element. For example, `basicHttpBinding` and `webHttpBinding` have no security unless you turn it on.

## What it flags

| Severity | Finding |
| --- | --- |
| High | A service endpoint uses security mode None, so messages are neither signed nor encrypted. This includes custom bindings with plain `httpTransport` and no security element. |
| High | TransportCredentialOnly with Basic authentication sends passwords over plain HTTP. |
| High | `certificateValidationMode` is None, so any certificate is trusted. |
| Medium | TransportCredentialOnly with another credential type. |
| Medium | `includeExceptionDetailInFaults` is true, so callers see exception details. |
| Medium | A client endpoint calls a service over plain HTTP with no message security. |
| Medium | The app has `.svc` files but no services in config, so WCF adds default endpoints that use basicHttpBinding with no security over HTTP. |
| Low | Metadata is published through `httpGetEnabled`, `httpsGetEnabled` or a mex endpoint. |
| Low | `revocationMode` is NoCheck. |
| Low | Message size or reader quotas are set to their maximum. |

The script only reads files. On Linux it can check a copy of the files with `-Path`, but it finds the IIS sites only on Windows.

## Pipeline

Pipe apps from [Get-IisApplication.ps1](../../IIS/Get-IisApplication) or services from [Get-DotNetServiceIdentity.ps1](../Get-DotNetServiceIdentity) to check only their folders. The script checks the configuration on the server each one came from, so a farm needs no `-ComputerName`. Folders piped from `Get-ChildItem` are checked on this machine, or on the servers in `-ComputerName`.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7.
- An elevated session to read the IIS configuration, when you don't give `-Path`.
- WinRM on the targets for `-ComputerName`.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# WCF settings of every IIS site on this server
.\Test-WcfEndpointSecurity.ps1

# Services under D:\Services on two servers, High and Medium only
.\Test-WcfEndpointSecurity.ps1 -ComputerName APP01, APP02 -Path 'D:\Services' |
    Where-Object { $_.Severity -in 'High', 'Medium' }

# A copy of the config files on Linux
./Test-WcfEndpointSecurity.ps1 -Path ~/wcf-configs

# Checks the WCF settings of every IIS app on two servers.
.\Get-IisApplication.ps1 -ComputerName WEB01, WEB02 | .\Test-WcfEndpointSecurity.ps1
```
