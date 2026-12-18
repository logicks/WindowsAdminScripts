function Invoke-OnTargets([hashtable]$Options) {
    if (-not $remote) { return , @(& $Worker -Options $Options) }
    $icm = @{
        ComputerName  = $ComputerName
        ScriptBlock   = $Worker
        ArgumentList  = @(, $Options)
        ErrorAction   = 'SilentlyContinue'
        ErrorVariable = 'icmErrors'
    }
    if ($Credential) { $icm.Credential = $Credential }
    if ($UseSSL) { $icm.UseSSL = $true }
    if ($ConfigurationName) { $icm.ConfigurationName = $ConfigurationName }
    $results = @(Invoke-Command @icm)
    foreach ($e in $icmErrors) { Write-Warning -Message "Remoting error: $($e.Exception.Message)" }
    return , $results
}

function Get-MissingTargets([object[]]$Results) {
    if (-not $remote) { return @() }
    $answered = @($Results | ForEach-Object -Process { $_.PSComputerName })
    @($ComputerName | Where-Object -FilterScript { $answered -notcontains $_ })
}
