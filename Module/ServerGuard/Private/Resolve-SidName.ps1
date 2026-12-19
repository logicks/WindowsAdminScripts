function Resolve-SidName {
    # The account name for a SID. A well-known name, or the SID itself, when it can't be translated. Names are
    # cached in $script:SidNameCache, which a command can reset at the start of a run.
    param([string]$Sid)
    # GetValue returns $null for a missing variable, also under Set-StrictMode.
    $cache = $ExecutionContext.SessionState.PSVariable.GetValue('SidNameCache')
    if ($null -eq $cache) { $cache = @{}; $script:SidNameCache = $cache }
    if (-not $cache.ContainsKey($Sid)) {
        try { $name = ([System.Security.Principal.SecurityIdentifier]$Sid).Translate([System.Security.Principal.NTAccount]).Value }
        catch {
            $wellKnown = @{
                'S-1-1-0'      = 'Everyone'
                'S-1-3-0'      = 'CREATOR OWNER'
                'S-1-5-7'      = 'NT AUTHORITY\ANONYMOUS LOGON'
                'S-1-5-9'      = 'NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS'
                'S-1-5-10'     = 'NT AUTHORITY\SELF'
                'S-1-5-11'     = 'NT AUTHORITY\Authenticated Users'
                'S-1-5-18'     = 'NT AUTHORITY\SYSTEM'
                'S-1-5-32-544' = 'BUILTIN\Administrators'
                'S-1-5-32-545' = 'BUILTIN\Users'
            }
            $name = if ($wellKnown.ContainsKey($Sid)) { $wellKnown[$Sid] } else { $Sid }
        }
        $cache[$Sid] = $name
    }
    return $cache[$Sid]
}
