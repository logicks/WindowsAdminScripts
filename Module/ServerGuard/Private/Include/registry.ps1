    # ---- Registry ----
    function Get-RegValue([string]$Path, [string]$Name) {
        # The value, or $null when the key or the value is missing. An array value comes back unrolled.
        try { return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name }
        catch { return $null }
    }
