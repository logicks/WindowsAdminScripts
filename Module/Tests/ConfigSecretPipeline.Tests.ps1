# Pester 5 tests for Find-PlaintextConfigSecret and Protect-ConfigSection. The remoting call (Invoke-RemoteWorker)
# is replaced with canned results, so the tests run anywhere without IIS or admin rights.

BeforeAll {
    Import-Module -Name (Join-Path -Path $PSScriptRoot -ChildPath '..\WindowsAdminScripts\WindowsAdminScripts.psd1') -Force -DisableNameChecking

    $script:fakeWorker = {
        param($ComputerName, $Options)
        $results = foreach ($c in @($ComputerName)) {
            $server = $c.Split('.')[0].ToUpperInvariant()
            if (-not $Options.ContainsKey('Mode')) {
                # Find-PlaintextConfigSecret
                [pscustomobject]@{ ComputerName = $c; Server = $server; FilesSearched = 3; Warnings = @(); Error = ''; Findings = @(
                    [pscustomobject]@{ Server = $server; File = 'C:\inetpub\Shop\web.config'; Section = 'connectionStrings'; CanProtect = $true; Where = "connectionStrings name='Db'"; Kind = 'Connection string with Password'; Severity = 'High'; Length = 8 }
                    [pscustomobject]@{ Server = $server; File = 'C:\inetpub\Shop\web.config'; Section = 'appSettings'; CanProtect = $true; Where = "appSettings key='ApiKey'"; Kind = 'Setting that looks like a secret'; Severity = 'Medium'; Length = 12 }
                    [pscustomobject]@{ Server = $server; File = 'C:\inetpub\Api\appsettings.json'; Section = ''; CanProtect = $false; Where = 'Jwt:Secret'; Kind = 'JSON setting that looks like a secret'; Severity = 'Medium'; Length = 20 }
                ) }
                continue
            }
            # Protect-ConfigSection: one row for each "file|section" asked for, or for each section in the files.
            $pairs = if (@($Options.Only).Count -gt 0) { @($Options.Only) } else { foreach ($p in @($Options.Path)) { foreach ($s in @($Options.Section)) { "$p\web.config|$s" } } }
            $rows = foreach ($pair in $pairs) {
                $file, $section = $pair -split '\|'
                $action = if ($Options.Mode -eq 'Apply') { 'Encrypted' } else { 'Will encrypt' }
                [pscustomobject]@{ Server = $server; File = $file; Section = $section; Provider = 'RsaProtectedConfigurationProvider'; Action = $action }
            }
            [pscustomobject]@{ ComputerName = $c; Server = $server; Provider = 'RsaProtectedConfigurationProvider'; ProviderType = 'RSA'; Container = 'NetFrameworkConfigurationKey'; KeyHash = 'k1'; Rows = @($rows); FilesChanged = 1; BackupFolder = ''; Warnings = @(); Error = '' }
        }
        [pscustomobject]@{ Results = @($results); Missing = @() }
    }
}

AfterAll {
    Remove-Module -Name WindowsAdminScripts -Force -ErrorAction SilentlyContinue
}

Describe 'Find-PlaintextConfigSecret' {
    BeforeEach {
        Mock -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -MockWith { & $fakeWorker -ComputerName $ComputerName -Options $Options }
    }

    It 'returns typed findings with the section and whether it can be protected' {
        $found = @(Find-PlaintextConfigSecret -ComputerName WEB01 -AcceptDisclaimer)
        $found.Count | Should -Be 3
        $found[0].PSObject.TypeNames[0] | Should -Be 'WindowsAdminScripts.ConfigSecret'
        $found[0].ComputerName | Should -Be 'WEB01'
        @($found | Where-Object -FilterScript { $_.CanProtect }).Count | Should -Be 2
    }

    It 'searches only the folders of piped applications, with one call per group of servers' {
        $apps = @(
            [pscustomobject]@{ ComputerName = 'WEB01'; PhysicalPath = 'C:\inetpub\Shop' }
            [pscustomobject]@{ ComputerName = 'WEB02'; PhysicalPath = 'C:\inetpub\Shop' }
        )
        $null = $apps | Find-PlaintextConfigSecret -AcceptDisclaimer
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter { @($ComputerName).Count -eq 2 -and @($Options.Path) -contains 'C:\inetpub\Shop' }
    }

    It 'writes no files and ends with an error with -FailOnFinding' {
        Push-Location -Path $TestDrive
        try { { Find-PlaintextConfigSecret -ComputerName WEB01 -AcceptDisclaimer -FailOnFinding } | Should -Throw '*3 plain text secrets*' }
        finally { Pop-Location }
        @(Get-ChildItem -Path $TestDrive -Recurse).Count | Should -Be 0
    }
}

Describe 'Protect-ConfigSection' {
    BeforeEach {
        Mock -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -MockWith { & $fakeWorker -ComputerName $ComputerName -Options $Options }
    }

    It 'encrypts exactly the sections of the piped findings, and skips the JSON one with a warning' {
        $rows = @(Find-PlaintextConfigSecret -ComputerName WEB01, WEB02 -AcceptDisclaimer | Protect-ConfigSection -LogFolder $TestDrive -Confirm:$false -WarningVariable w -WarningAction SilentlyContinue 6>$null)
        @($w | Where-Object -FilterScript { "$_" -like '*appsettings.json*' }).Count | Should -Be 2
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter {
            $Options.Mode -eq 'Apply' -and @($ComputerName).Count -eq 2 -and @($Options.Only).Count -eq 2 -and
            @($Options.Only) -contains 'C:\inetpub\Shop\web.config|appSettings' -and @($Options.Path) -eq @('C:\inetpub\Shop\web.config')
        }
        $rows.Count | Should -Be 4
        $rows[0].PSObject.TypeNames[0] | Should -Be 'WindowsAdminScripts.ConfigSectionChange'
        @($rows | Where-Object -FilterScript { $_.Action -eq 'Encrypted' }).Count | Should -Be 4
        @(Get-ChildItem -Path $TestDrive -Filter 'ProtectConfigSection-*.csv').Count | Should -Be 1
    }

    It 'uses -Section for apps piped from Get-IisApplication' {
        $apps = [pscustomobject]@{ ComputerName = 'WEB01'; PhysicalPath = 'C:\inetpub\Shop'; WebConfig = 'C:\inetpub\Shop\web.config' }
        $null = $apps | Protect-ConfigSection -Section appSettings -WhatIf -AcceptDisclaimer 6>$null
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter {
            $Options.Mode -eq 'Discover' -and @($Options.Path) -eq @('C:\inetpub\Shop\web.config') -and @($Options.Section) -eq @('appSettings') -and @($Options.Only).Count -eq 0
        }
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 0 -Exactly -ParameterFilter { $Options.Mode -eq 'Apply' }
    }

    It 'still works with parameters only' {
        $rows = @(Protect-ConfigSection -ComputerName WEB01 -Path 'D:\Sites\Billing' -Section connectionStrings -LogFolder $TestDrive -Confirm:$false -AcceptDisclaimer 6>$null)
        $rows.Count | Should -Be 1
        $rows[0].Action | Should -Be 'Encrypted'
    }

    It 'refuses sections that cannot be encrypted' {
        { Protect-ConfigSection -ComputerName WEB01 -Section system.webServer/security -AcceptDisclaimer -WhatIf 6>$null } | Should -Throw "*can't be encrypted*"
    }
}
