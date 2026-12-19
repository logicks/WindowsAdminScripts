function Read-JsonSource {
    # Reads JSON from a URL or a file path, such as the .NET release index or a saved copy of it.
    param(
        [Parameter(Mandatory = $true)]
        [string]$Source
    )
    if ($Source -match '^https?://') {
        if ($PSVersionTable.PSVersion.Major -lt 6) {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        }
        return Invoke-RestMethod -Uri $Source -UseBasicParsing
    }
    return (Get-Content -LiteralPath $Source -Raw | ConvertFrom-Json)
}
