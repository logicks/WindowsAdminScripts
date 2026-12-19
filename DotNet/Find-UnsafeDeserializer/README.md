# Find-UnsafeDeserializer.ps1

Finds .NET assemblies that use serializers known to allow remote code execution, such as BinaryFormatter. It reads assembly metadata only. It never loads or runs the assemblies, and it changes nothing. It runs on Windows, Linux and macOS.

Some .NET serializers create any type that the data names. If an attacker can send that data, they can often run code on the server. Microsoft marks these serializers as dangerous and removed BinaryFormatter from .NET 9.

## What it flags

| Severity | Finding |
| --- | --- |
| Critical | The assembly calls Deserialize on BinaryFormatter, SoapFormatter, NetDataContractSerializer, LosFormatter, ObjectStateFormatter or BinaryMessageFormatter. |
| High | The assembly references one of those types, but no Deserialize call shows in its metadata. |
| High | JavaScriptSerializer with SimpleTypeResolver. |
| Medium | Json.NET TypeNameHandling, XamlReader, ActivitySurrogateSelector, and DataSet or DataTable ReadXml. These are only unsafe with some settings or with untrusted input. |

A finding means the assembly can use the type. It doesn't prove that untrusted data reaches it. Use the results to decide which code to review.

Assemblies whose name starts with `System.` or `Microsoft.` are skipped by default, because the .NET libraries reference these types themselves. Add `-IncludeFrameworkAssemblies` to scan them too.

## PowerShell 7 or Windows PowerShell

PowerShell 7 reads the metadata tables with System.Reflection.Metadata. It sees each type reference and each Deserialize call exactly. These results have Method Metadata.

Windows PowerShell 5.1 has no metadata reader. There the script searches the metadata for the type names. These results have Method TextScan and don't show whether Deserialize is called. Run it from PowerShell 7 when you can.

## Pipeline

Pipe apps from [Get-IisApplication.ps1](../../IIS/Get-IisApplication) or services from [Get-DotNetServiceIdentity.ps1](../Get-DotNetServiceIdentity) to check only their folders. The script checks the assemblies on the server each one came from, so a farm needs no `-ComputerName`. Folders piped from `Get-ChildItem` are checked on this machine, or on the servers in `-ComputerName`.

## Requirements

- PowerShell 7 for exact results. Windows PowerShell 5.1 works with the limits above.
- Read access to the folders you search.
- WinRM on the targets for `-ComputerName`. PowerShell 7 and SSH remoting for `-HostName`.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Assemblies under D:\Sites that use a dangerous serializer
.\Find-UnsafeDeserializer.ps1 -Path D:\Sites

# Only the ones that call Deserialize, on two IIS servers
.\Find-UnsafeDeserializer.ps1 -ComputerName WEB01, WEB02 | Where-Object { $_.Severity -eq 'Critical' }

# A Linux server, grouped by app folder
.\Find-UnsafeDeserializer.ps1 -HostName app01 -UserName admin -Path /opt |
    Group-Object -Property { Split-Path -Path $_.Path -Parent }

# Checks the folder of every .NET service on APP01.
.\Get-DotNetServiceIdentity.ps1 -ComputerName APP01 | Where-Object { $_.Folder } | .\Find-UnsafeDeserializer.ps1
```
