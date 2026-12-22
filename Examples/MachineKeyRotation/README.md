# Unattended machine key rotation: example wrapper

`Invoke-ApprovedMachineKeyRotation.ps1` runs one approved machine key rotation without anyone at the keyboard. It loads an approved scope, validates the farm or server, rotates the keys, checks the result and ends with an exit code. It works with any scheduler that can start PowerShell and read an exit code.

Read the [operations guide](OPERATIONS-GUIDE.md) first. It covers how to find the right files, how to get a scope approved and how to confirm that the apps use the new keys.

| File | What it is |
| --- | --- |
| `Invoke-ApprovedMachineKeyRotation.ps1` | The wrapper. It uses the ServerGuard module. |
| `scope.example.json` | An example of an approved scope. |
| `Get-EffectiveMachineKey.ps1` | Read-only. Shows which key each IIS application gets and the file that sets it, for 2.0 and 4.0 app pools. |
| `OPERATIONS-GUIDE.md` | The full procedure, from path discovery to keys in use. |

## The approved scope

| Setting | Meaning |
| --- | --- |
| `Version` | Always 1. |
| `Name` | Name of the farm or server. State and result files use it, so keep it the same for every rotation of that farm. |
| `ChangeId`, `ApprovedBy` | For the record. The wrapper checks only that they are filled in. |
| `ValidFrom`, `ValidUntil` | Optional. The earliest and latest time a rotation may start, with a UTC offset, such as `2027-01-16T22:00:00-05:00`. Leave out or empty either one for no limit. |
| `Type` | `Farm` (two or more servers that share keys) or `Standalone` (exactly one server). |
| `Servers` | Every server in the farm. The wrapper can't tell when a member is missing from this list. |
| `Elements` | Each approved key, as the `File` and `Location` that Get-MachineKey shows. Every server must have all of them. |
| `RestartIIS` | `true` restarts IIS on every server that was changed. |
| `RepeatAfterDays` | Optional. Without it, one approval is good for one rotation. With it, the same approval can rotate again after that many days, until `ValidUntil` if that is set. |

The scheduler decides when the job starts. `ValidFrom` and `ValidUntil` only decide whether a start is still allowed. Use them to refuse a run at the wrong time, such as a missed task that catches up during the day, or to let an approval expire. If you move the job, remember to change them too.

### How ScopeHash works

`-ScopeHash` is the SHA-256 hash of the approved scope file. It makes sure that the wrapper only runs with exactly the file that was approved.

1. When the scope is approved, take the hash:

   ```powershell
   (Get-FileHash -Path D:\Rotation\shop-farm.json -Algorithm SHA256).Hash
   ```

2. Keep it in the job definition or the change ticket, and pass it to the wrapper as `-ScopeHash`.
3. On every run the wrapper hashes the file again. If the two differ, it stops with exit code 10 and changes nothing. Any edit changes the hash, even an extra space.

The hash also tells the wrapper which approval it is working with. The state file holds the hash of the last rotation:

- The same hash is the same approval. It doesn't rotate again, unless `RepeatAfterDays` allows it.
- A new hash is a new approval, and the next run rotates the keys. This is also true when only a typo in the scope file was fixed. Don't put a new hash in the job unless you want another rotation.

The hash is not a secret and has nothing to do with the machine keys. It doesn't prove who approved the file, and it only helps if the people who can edit the scope file can't edit the job.

## What it checks

Before it changes anything:

- The hash and the settings are right, and the time is within `ValidFrom` and `ValidUntil` if they are set. A setting it doesn't know is an error, so a typo is not ignored.
- Every server answers with administrator rights.
- The explicit keys in the approved files are exactly the approved ones on every server, with none missing and none extra.
- Farm members have the same key in the same place.
- A `-WhatIf` run of Rotate-MachineKey gives no warnings.

Afterwards it reads every server again and checks that every approved key changed, that farm members still match, and that elements that shared a key before still share one.

These checks read configuration files. They don't show that a running app has loaded the new key. See step 5 of the operations guide.

## Exit codes

| Code | Status | Was anything changed? | What to do |
| --- | --- | --- | --- |
| 0 | `Success`, `AlreadyComplete` or `Validated` | Only with `Success` | Continue with step 5 of the guide after `Success`. |
| 1 | `UnexpectedError` | No | Read the message. PowerShell also returns 1 when it can't start the script. |
| 10 | `NotApproved` | No | Fix the scope, the hash, the time limits or the parameters. |
| 20 | `ValidationFailed` | No | A server or its keys don't match the scope. Find out why before you change the scope. |
| 30 | `FailedNoChange` | No | Fix the cause and run it again. |
| 40 | `Incomplete` | Maybe, on some servers | Urgent. Farm members may have different keys. Fix the cause and run the same job again. |
| 50 | `VerificationFailed` | Yes | Urgent. Check the servers by hand. |
| 60 | `NeedsAttention` | Yes | The new keys are in the files, but read the warnings. An IIS restart may still be needed. |
| 70 | `Busy` | No | Another run is using the log folder. Try again later. |

If the process is killed, its exit code means nothing. Run the job again: it knows from the state file that a rotation was started.

The wrapper also returns a summary object. It writes the summary to `<Name>-<time>.result.json` in the log folder once the scope is accepted. Results and logs hold key ids, never keys.

## When a rotation is incomplete

The wrapper never rolls back by itself. A rollback puts the old keys back, and they may be the reason for the rotation.

Run the same job again with the same log folder. The files in that folder tell Rotate-MachineKey which members already have the new key, so it can finish the farm. Until that works, every run for that farm returns 40, even when the cause is something simple like a server that is still down.

If `ValidUntil` has passed, get a new scope approved with the same `Name`. If the run stops because it can't match the old and new keys, restore the unfinished run on the members that changed (step 6 of the guide). Then delete `<Name>.state.json` and start again.

## Running it from a scheduler

```powershell
powershell.exe -NoProfile -NonInteractive -File D:\Rotation\Invoke-ApprovedMachineKeyRotation.ps1 -ScopePath D:\Rotation\shop-farm.json -ScopeHash <approved hash> -LogFolder D:\Rotation\Logs -AcceptDisclaimer
```

- Use `-File`. With `-Command`, PowerShell turns every failure into exit code 1 unless you end the command with `; exit $LASTEXITCODE`.
- Tools that run a script inside their own PowerShell session often don't pass on exit codes. Have them start `powershell.exe` as above.
- Run it from one management server, not on every farm member.
- For a farm, use a domain account with local administrator rights on every member, such as a group managed service account. For a standalone server, SYSTEM works when the job runs on that server.
- Automatic retries are safe for 30 and 70, and useful for 40. Alert someone for 40 and 50 either way.
- Only administrators should be able to change the script, the module, the scope file and the log folder.
- Add `-WhatIf` for a test run. It checks everything except the time limits and changes nothing.

Use Windows PowerShell 5.1 when a local key section is encrypted with the RSA provider. Otherwise PowerShell 7 works too.

### Repeating a rotation

`RepeatAfterDays` is not a timer, and nothing has to stay open between rotations. The scheduler starts the wrapper, and the wrapper reads the date of the last rotation from `<Name>.state.json` in the log folder:

| When the job starts | Result |
| --- | --- |
| Fewer than `RepeatAfterDays` days since the last rotation | `AlreadyComplete`, exit code 0. Nothing is changed. |
| The days have passed | The keys are rotated again. |
| The days have passed, and `ValidUntil` too | `NotApproved`, exit code 10. A new scope has to be approved. |

- Run the job more often than the keys should change. With a weekly job and `RepeatAfterDays` set to 90, the keys change on the first weekly run after 90 days.
- Set `ValidUntil` to the date when the approval should end, for example a year ahead. Without it, the job keeps rotating the keys until someone removes the job.
- The scheduler alone decides the day and time, so schedule the job in a maintenance window.
- An unattended repeat still needs someone to confirm that the apps use the new keys (step 5 of the guide). Have the scheduler tell someone when the status is `Success`.

### Example: Task Scheduler

This registers a weekly task on the management server. Run it as administrator, and replace the hash, the account and the time.

```powershell
$arguments = @(
	'-NoProfile -NonInteractive'
	'-File "D:\Rotation\Invoke-ApprovedMachineKeyRotation.ps1"'
	'-ScopePath "D:\Rotation\shop-farm.json"'
	'-ScopeHash <approved hash>'
	'-LogFolder "D:\Rotation\Logs"'
	'-AcceptDisclaimer'
) -join ' '

$task = @{
	TaskName  = 'Rotate machine keys - shop-farm'
	Action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arguments
	Trigger   = New-ScheduledTaskTrigger -Weekly -DaysOfWeek 'Sunday' -At '02:00'
	Principal = New-ScheduledTaskPrincipal -UserId 'CONTOSO\gmsa-rotation$' -LogonType 'Password' -RunLevel 'Highest'
	Settings  = New-ScheduledTaskSettingsSet -MultipleInstances 'IgnoreNew' -ExecutionTimeLimit (New-TimeSpan -Hours 2)
}
Register-ScheduledTask @task
```

`-LogonType 'Password'` is also right for a group managed service account. Windows gets the password itself, so none is stored in the task.

The exit code is the task's last run result:

```powershell
(Get-ScheduledTaskInfo -TaskName 'Rotate machine keys - shop-farm').LastTaskResult
```

Task Scheduler doesn't alert anyone about an exit code, so have your monitoring read this value or the result files.

### Central schedulers

Deployment tools, job schedulers and automation platforms can run the same command line. Three things matter:

- Always run it on the same management server, or put the log folder on a share that every worker can reach. If a worker starts with an empty log folder, it doesn't know about earlier rotations and rotates again.
- Allow one run at a time for each farm.
- Keep the approved hash in the job definition, not in a file that the job downloads together with the scope.

## Limits

- It needs PowerShell remoting for a farm. The `-KeyFile` way of rotating is not covered, because one run can't check the whole farm that way.
- It rotates explicit keys only. AutoGenerate elements are left alone.
- All servers in a scope must have the same files at the same paths.
