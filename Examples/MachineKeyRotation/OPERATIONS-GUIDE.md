# Operations guide: rotating ASP.NET machine keys

This guide takes a farm or a single server from "where are the keys?" to "every app uses the new ones". It uses the ServerGuard module and the example files in this folder.

| Step | Result |
| --- | --- |
| 1. Find the key each app uses | The keys that matter, the files that set them and the apps that share them |
| 2. Get the scope approved | A scope file and its hash |
| 3. Preview | A clean `-WhatIf` run |
| 4. Rotate | New keys in the files, and an exit code |
| 5. Confirm the new keys are in use | Proof from the running apps |
| 6. Close or roll back | Old keys gone, or a planned way back |

## Before you start

- Install the latest Windows and .NET Framework updates first. New keys don't help on a server that can still be attacked.
- If a key may have leaked, check the servers for signs of compromise first. An attacker who is still on the server can read the new keys too.
- Plan a maintenance window. Users are signed out, and forms that are open in a browser fail when they are submitted. While the servers are being changed, some have the new key and some the old one.
- If a product manages its own web.config files, check the vendor's procedure. A deployment can also put an old key back, so update the key wherever the deployment gets it from.

Run the commands from a domain-joined management server, in an elevated Windows PowerShell 5.1 window:

```powershell
Import-Module -Name ServerGuard -DisableNameChecking
$farm = 'WEB01.contoso.com', 'WEB02.contoso.com'
```

For a single server, use just its name in `$farm`. Get the list of members from the load balancer, not from memory. No script can notice a member you forgot.

## 1. Find the key each app uses

Start with the key that each app really gets. An app can set its own key or inherit one from a parent site, the root web.config or machine.config. This read-only script works that out and shows the file it comes from:

```powershell
$effective = Invoke-Command -ComputerName $farm -FilePath .\Get-EffectiveMachineKey.ps1
$effective | Sort-Object -Property Site, Application, PSComputerName | Format-List -Property PSComputerName, Site, Application, AppPool, Runtime, Is32Bit, KeyType, KeyId, File, Location, FcnMode, Note
```

On the server itself, run `.\Get-EffectiveMachineKey.ps1` directly.

Apps with the same key id use the same key. For each app you plan to rotate:

1. Check that every farm member shows the same key id and the same file. If they differ, the farm already has a problem. Fix that first.
2. Find the other apps with that key id. Rotate them together, or single sign-on between them breaks.
3. Read the `Note`. It tells you when the script couldn't work out the key or the file, and when the two halves of the key are set in different files. In that last case both files belong in the scope.

`AutoGenerate` means that Windows makes the key and there is nothing in a file to rotate. On a farm that usually means the app isn't sharing keys between members.

Also note the apps with `FcnMode` set to `Disabled`, and any `File` that isn't a web.config or machine.config. Those apps may not notice a changed file. You need this in step 5.

**Older app pools.** App pools for .NET Framework 2.0, 3.0 and 3.5 all show `v2.0` as their `Runtime`. They read a different machine.config and root web.config than 4.0 pools, and 32-bit pools read different ones than 64-bit pools. A key in one of those files only reaches the apps with the same runtime and bitness. If apps in 2.0 and 4.0 pools have to share a key and get it from these files, include every file that has it. App pools for .NET Framework 1.1 aren't covered, so check those by hand.

**Optional: search every file.** `Get-MachineKey -ComputerName $farm -AcceptDisclaimer` lists every key in the configuration files, including keys that no app uses. You don't need it to rotate the keys in use. It helps when a `Note` says that a file could not be determined, and it finds old copies of a key that you may want to clean up.

If site content is on a file share, a remote session can't read it and the script shows an error in `Note` or a key from a parent file. Run the script on the server itself for those sites. The wrapper can't rotate them. Use `Rotate-MachineKey -WebFarm -KeyFile`, as described in its README.

## 2. Get the scope approved

Take the files behind the apps you want to rotate, and list every explicit key in those files. This example takes one site:

```powershell
$files = @($effective | Where-Object { $_.Site -eq 'Shop' -and $_.File } | Select-Object -ExpandProperty File -Unique)
$keys = Get-MachineKey -ComputerName $farm -Path $files -AcceptDisclaimer
$explicit = $keys | Where-Object { $_.KeyType -in 'Explicit', 'Partly explicit' }
$explicit | Format-Table -Property ComputerName, File, Location, KeyId

# Every app that is affected, also in other sites
$effective | Where-Object { $_.File -in $files } | Select-Object -Property Site, Application, AppPool -Unique
```

The wrapper wants every explicit key in an approved file to be in the scope, so that nothing in the file is a surprise. Then write the scope file:

```powershell
$scope = [ordered]@{
	Version    = 1
	Name       = 'shop-farm'
	ChangeId   = 'CHG0012345'
	ApprovedBy = 'Change Advisory Board'
	Type       = 'Farm'
	Servers    = @($farm)
	Elements   = @($explicit | Select-Object -Property File, Location -Unique)
	RestartIIS = $false
}
$scope | ConvertTo-Json -Depth 5 | Set-Content -Path D:\Rotation\shop-farm.json -Encoding UTF8
```

Set `RestartIIS` to `true` when the scope includes machine.config or the root web.config. It restarts every site on the server.

The scheduler decides when the job runs. If the approval itself should also have a start or an end, add `ValidFrom` or `ValidUntil`. The [README](README.md) explains both.

The approver should look at the servers, the files, any time limits and the list of affected apps. After the approval, take the hash and put it in the job:

```powershell
(Get-FileHash -Path D:\Rotation\shop-farm.json -Algorithm SHA256).Hash
```

Any later edit to the file needs a new approval and a new hash.

## 3. Preview

Run the job once with `-WhatIf`, under the same account and through the same scheduler as the real run:

```powershell
powershell.exe -NoProfile -NonInteractive -File .\Invoke-ApprovedMachineKeyRotation.ps1 -ScopePath D:\Rotation\shop-farm.json -ScopeHash $hash -LogFolder D:\Rotation\Logs -AcceptDisclaimer -WhatIf
$LASTEXITCODE
```

It must return 0. Fix anything else before the real run. Before the real run, also sign in to the app in a browser and leave that session open. Step 5 uses it.

## 4. Rotate

Let the scheduler run the same command without `-WhatIf` in the maintenance window. Then look at the exit code:

- **0**: go to step 5.
- **60**: the new keys are in the files. Read the warnings, deal with them and go to step 5.
- **40**: act now, because farm members may have different keys. Fix the cause and run the same job again with the same log folder. If you can, take the members that weren't changed out of the load balancer until then.
- **50**: act now. Compare the servers with the script from step 1.
- **10, 20, 30 or 70**: the keys weren't changed. The message says why.

The [README](README.md) has the full list.

## 5. Confirm the new keys are in use

Exit code 0 proves that the files are right. It doesn't prove that the apps have read them. Check three things.

**The configuration gives each app the new key.** Run step 1 again and compare it with the earlier output. Every app in the scope must show a new key id, the same one on every member. An app that still shows the old id gets its key from a file that wasn't in the scope.

**The running processes started after the rotation.** ASP.NET normally restarts an app when its web.config changes. It may not do so for a `configSource` file or when `FcnMode` is `Disabled`. Recycling the app pools removes the doubt. If you used `RestartIIS`, skip the recycle and only do the check:

```powershell
$pools = @($effective | Where-Object { $_.Site -eq 'Shop' } | Select-Object -ExpandProperty AppPool -Unique)
Invoke-Command -ComputerName $farm -ArgumentList (, $pools) -ScriptBlock {
	param($Pools)
	foreach ($pool in $Pools) { & "$env:windir\System32\inetsrv\appcmd.exe" recycle apppool "/apppool.name:$pool" }
}
```

Open the app once on each member, wait for the old processes to finish, and list what is running:

```powershell
Invoke-Command -ComputerName $farm -ScriptBlock {
	Get-CimInstance -ClassName Win32_Process -Filter "Name = 'w3wp.exe'" | Select-Object -Property ProcessId, CreationDate, CommandLine
}
```

Every process of those app pools must have started after the rotation finished. The app pool name is in the command line, after `-ap`.

**The app behaves as if the key changed.** This is the best proof, and it works for apps that protect their sign-in cookie with the machine key, such as apps with forms authentication:

1. Refresh the session you opened before the rotation, on each member. The app must ask you to sign in again. If a member still accepts the old session, it still uses the old key.
2. Sign in on one member, then send the same session to each of the others. They must accept it. If one doesn't, its key is different.

To reach one member at a time, take the others out of the load balancer, or point the site's name at that member in the hosts file of a test machine. If the app doesn't use such a cookie, open a Web Forms page on one member and submit it on another. A "Validation of viewstate MAC failed" error means that the keys differ.

The rotation is effective when all three checks pass on every member.

## 6. Close or roll back

**Close.** Keep the result file, the CSV log and your notes from step 5 with the change. Update the key in the deployment pipeline, server image or configuration store, or the next deployment brings the old key back. Once you know you won't roll back, delete the run's folder under `%ProgramData%\MachineKeyRotation` on every server, because it holds the old keys. Disable the job if the approval was for one rotation.

**Roll back** only when the apps don't work with the new keys and you can't fix them in time. It puts the old keys back and signs users out again. If the old keys may have leaked, don't roll back. Fix the app or rotate again instead.

```powershell
Get-MachineKeyBackup -ComputerName $farm -AcceptDisclaimer
Restore-MachineKeyBackup -ComputerName $farm -Run 20270116-223000 -LogFolder D:\Rotation\Logs -AcceptDisclaimer -WhatIf
Restore-MachineKeyBackup -ComputerName $farm -Run 20270116-223000 -LogFolder D:\Rotation\Logs -AcceptDisclaimer
```

The run name is in the result file. After an incomplete run, list only the members that were changed. After a rollback, do step 5 again and look for the old key ids. To rotate again later, get a new scope approved.

## More information

- [Editing ASP.NET configuration files](https://learn.microsoft.com/en-us/previous-versions/aspnet/ackhksh7(v=vs.100)): which changes restart an app
- [File change notification settings](https://support.microsoft.com/en-us/kb/911272/): what `FcnMode` does
- [Code injection attacks using publicly disclosed ASP.NET machine keys](https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/): why leaked keys matter
