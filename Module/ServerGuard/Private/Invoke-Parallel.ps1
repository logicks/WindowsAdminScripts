function Invoke-Parallel {
    # Runs a self-contained script block (such as a worker) once for each parameter set, up to ThrottleLimit at a
    # time, and returns the output in the order of the parameter sets. The script block runs in its own runspace,
    # so it can't call module functions or see the caller's variables. Warnings, verbose messages and errors are
    # passed on. Works the same in Windows PowerShell 5.1 and PowerShell 7.
    param(
        [Parameter(Mandatory = $true)]
        [scriptblock]$ScriptBlock,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [hashtable[]]$Parameters,

        [int]$ThrottleLimit = 16
    )
    if ($Parameters.Count -eq 0) { return }
    # One run gains nothing from a runspace.
    if ($Parameters.Count -eq 1) {
        $one = $Parameters[0]
        return & $ScriptBlock @one
    }
    # The runspaces get no host: a verbose message written to this session's host from another thread, while this
    # thread waits for the results, can hang the console. Their messages are read from their streams instead.
    $state = [initialsessionstate]::CreateDefault2()
    # The caller's -Verbose carries over, so the script block's verbose messages are kept.
    $state.Variables.Add((New-Object -TypeName System.Management.Automation.Runspaces.SessionStateVariableEntry -ArgumentList @('VerbosePreference', $VerbosePreference, '')))
    $pool = [runspacefactory]::CreateRunspacePool($state)
    $null = $pool.SetMaxRunspaces([Math]::Max(1, [Math]::Min($ThrottleLimit, $Parameters.Count)))
    $pool.Open()
    $runs = New-Object -TypeName 'System.Collections.Generic.List[object]'
    try {
        $code = $ScriptBlock.ToString()
        foreach ($p in $Parameters) {
            $ps = [powershell]::Create()
            $ps.RunspacePool = $pool
            $null = $ps.AddScript($code).AddParameters($p)
            $runs.Add([pscustomobject]@{ PowerShell = $ps; Handle = $ps.BeginInvoke() })
        }
        foreach ($r in $runs) {
            $output = $null
            try { $output = $r.PowerShell.EndInvoke($r.Handle) }
            catch { Write-Error -Message $_.Exception.GetBaseException().Message -ErrorAction Continue }
            foreach ($v in $r.PowerShell.Streams.Verbose) { Write-Verbose -Message $v.Message }
            foreach ($w in $r.PowerShell.Streams.Warning) { Write-Warning -Message $w.Message }
            foreach ($e in $r.PowerShell.Streams.Error) { Write-Error -ErrorRecord $e -ErrorAction Continue }
            if ($output) { foreach ($o in $output) { $o } }
        }
    }
    finally {
        foreach ($r in $runs) { $r.PowerShell.Dispose() }
        $pool.Dispose()
    }
}
