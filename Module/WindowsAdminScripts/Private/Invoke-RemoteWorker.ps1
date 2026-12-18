function Invoke-RemoteWorker {
    # Runs a worker script block on each computer: locally for this computer, through Invoke-Command for the rest.
    # Every result gets a ComputerName property with the name the caller used, so it can be piped to the next
    # command. Returns the results and the computers that did not answer.
    param(
        [string[]]$ComputerName,

        [Parameter(Mandatory = $true)]
        [scriptblock]$Worker,

        [hashtable]$Options = @{},

        [System.Management.Automation.PSCredential]$Credential,

        [switch]$UseSSL,

        [string]$ConfigurationName
    )
    $localNames = @('.', 'localhost', $env:COMPUTERNAME, "$env:COMPUTERNAME.$env:USERDNSDOMAIN")
    $targets = @($ComputerName | Where-Object -FilterScript { $_ } | Select-Object -Unique)
    $results = New-Object -TypeName 'System.Collections.Generic.List[object]'
    $missing = New-Object -TypeName 'System.Collections.Generic.List[string]'
    $remoteTargets = @($targets | Where-Object -FilterScript { $localNames -notcontains $_ })
    if ($targets.Count -eq 0 -or $remoteTargets.Count -lt $targets.Count) {
        $name = @($targets | Where-Object -FilterScript { $localNames -contains $_ } | Select-Object -First 1)
        $name = if ($name.Count -gt 0 -and $name[0] -ne '.') { $name[0] } else { $env:COMPUTERNAME }
        foreach ($r in @(& $Worker -Options $Options)) {
            $r | Add-Member -NotePropertyName ComputerName -NotePropertyValue $name -Force
            $results.Add($r)
        }
    }
    if ($remoteTargets.Count -gt 0) {
        $icm = @{ ComputerName = $remoteTargets; ScriptBlock = $Worker; ArgumentList = @(, $Options); ErrorAction = 'SilentlyContinue'; ErrorVariable = 'icmErrors' }
        if ($Credential) { $icm.Credential = $Credential }
        if ($UseSSL) { $icm.UseSSL = $true }
        if ($ConfigurationName) { $icm.ConfigurationName = $ConfigurationName }
        $remoteResults = @(Invoke-Command @icm)
        foreach ($e in $icmErrors) { Write-Warning -Message "Remoting error: $($e.Exception.Message)" }
        foreach ($r in $remoteResults) {
            $r | Add-Member -NotePropertyName ComputerName -NotePropertyValue $r.PSComputerName -Force
            $results.Add($r)
        }
        $answered = @($remoteResults | ForEach-Object -Process { $_.PSComputerName })
        foreach ($t in $remoteTargets) { if ($answered -notcontains $t) { $missing.Add($t) } }
    }
    return [pscustomobject]@{ Results = $results.ToArray(); Missing = $missing.ToArray() }
}
