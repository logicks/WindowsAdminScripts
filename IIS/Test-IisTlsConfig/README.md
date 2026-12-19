# Test-IisTlsConfig.ps1

Checks the TLS settings that IIS and .NET Framework apps use on one or more servers. It changes nothing.

IIS uses the Windows TLS stack (SCHANNEL), so the protocols and cipher suites a site accepts are set for the whole server in the registry, not in IIS. .NET Framework apps have their own registry switches that decide which TLS versions they use when they call other services. This script reads those settings and reports weak ones.

## What it checks

- **Server protocols.** SSL 2.0, SSL 3.0, TLS 1.0 and TLS 1.1 should be off and TLS 1.2 on. TLS 1.3 is reported on Windows Server 2022 and later. A protocol with no registry value uses the Windows default and is shown as not set.
- **.NET Framework.** `SchUseStrongCrypto` and `SystemDefaultTlsVersions` for .NET 4 and .NET 2, in both the 64-bit and the 32-bit registry. Without them, older apps can fall back to TLS 1.0 or weak ciphers for outgoing calls.
- **Cipher suites.** The enabled list is checked for RC4, 3DES, DES, EXPORT and MD5 suites. NULL suites and suites without forward secrecy (`TLS_RSA_WITH_...`) are reported as Low. The list comes from Group Policy when it is set, and from `Get-TlsCipherSuite` or the registry otherwise.
- **SCHANNEL ciphers and hashes** turned on by hand in the registry, such as RC4 or MD5.
- **Diffie-Hellman.** The smallest key the server accepts.
- **HSTS.** HTTPS sites in IIS that don't send HTTP Strict Transport Security, on IIS 10 version 1709 and later.

SCHANNEL changes need a restart to take effect. The script says when a protocol setting changed after Windows last started.

## Output

The script returns one object per setting checked, with its severity, and writes no files of its own. Filter with `Where-Object` and pipe to `Export-Csv` to keep a report. Server names can be piped in.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7.
- An elevated session with local admin rights on every target server.
- WinRM enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Check this server
.\Test-IisTlsConfig.ps1

# Check a farm and fail the run on any Medium or High finding
$farm = 'WEB01.contoso.com', 'WEB02.contoso.com'
.\Test-IisTlsConfig.ps1 -ComputerName $farm -FailOnSeverity Medium -AcceptDisclaimer
```
