# Pester 5 tests for Get-ConfigRsaKey, Get-ProtectedConfigSection, Set-ConfigRsaKey and Copy-ConfigRsaKey. The
# remoting call (Invoke-RemoteWorker) is replaced with canned results, so the tests run anywhere without IIS or
# admin rights.

BeforeAll {
    Import-Module -Name (Join-Path -Path $PSScriptRoot -ChildPath '..\WindowsAdminScripts\WindowsAdminScripts.psd1') -Force -DisableNameChecking

    $script:fakeWorker = {
        param($ComputerName, $Options)
        $results = foreach ($c in @($ComputerName)) {
            $server = $c.Split('.')[0].ToUpperInvariant()
            $base = @{ ComputerName = $c; Server = $server; Warnings = @(); Error = '' }
            switch ($Options.Mode) {
                # Copy-ConfigRsaKey
                'Export' { [pscustomobject]($base + @{ Container = 'ConfigRsaKey4096'; KeySize = 4096; KeyHash = 'aa11'; KeyBlob = 'blob'; ProviderAttributes = @{ name = 'RsaConfigProvider4096' } }) }
                { $_ -in 'Discover', 'Import' -and $Options.ContainsKey('KeyHash') } {
                    $action = if ($Options.Mode -eq 'Import') { 'Imported' } else { 'Will import' }
                    [pscustomobject]($base + @{ Container = $Options.ContainerName; Action = $action; ProviderState = 'Will register'; Accounts = @('BUILTIN\Administrators') })
                }
                # The RSA key worker
                'ImportKey' { [pscustomobject]($base + @{ Created = $true; Container = $null }) }
                'RemoveKey' { [pscustomobject]$base }
                default {
                    $providers = @(
                        [pscustomobject]@{ Server = $server; Provider = 'RsaProtectedConfigurationProvider'; Type = 'RSA'; DefinedIn = 'C:\Windows\Microsoft.NET\Framework\v4.0.30319\Config\machine.config'; Container = 'NetFrameworkConfigurationKey'; Store = 'Machine'; KeySize = 1024; Exportable = $true; KeyHash = 'k1024'; Readers = 'BUILTIN\Administrators; NT AUTHORITY\SYSTEM'; Note = 'Smaller than 2048 bits' }
                        [pscustomobject]@{ Server = $server; Provider = 'RsaProtectedConfigurationProvider'; Type = 'RSA'; DefinedIn = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config'; Container = 'NetFrameworkConfigurationKey'; Store = 'Machine'; KeySize = 1024; Exportable = $true; KeyHash = 'k1024'; Readers = 'BUILTIN\Administrators; NT AUTHORITY\SYSTEM'; Note = 'Smaller than 2048 bits' }
                        [pscustomobject]@{ Server = $server; Provider = 'RsaConfigProvider4096'; Type = 'RSA'; DefinedIn = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config'; Container = 'ConfigRsaKey4096'; Store = 'Machine'; KeySize = 4096; Exportable = $false; KeyHash = 'k4096'; Readers = ''; Note = '' }
                        [pscustomobject]@{ Server = $server; Provider = 'DataProtectionConfigurationProvider'; Type = 'DPAPI'; DefinedIn = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config'; Container = ''; Store = ''; KeySize = 0; Exportable = ''; KeyHash = ''; Readers = ''; Note = '' }
                    )
                    $all = @(
                        @{ File = 'C:\inetpub\Shop\web.config'; Section = 'connectionStrings'; Provider = 'RsaProtectedConfigurationProvider'; Type = 'RSA'; Container = 'NetFrameworkConfigurationKey'; KeySize = 1024 }
                        @{ File = 'C:\inetpub\Shop\web.config'; Section = 'appSettings'; Provider = 'RsaConfigProvider4096'; Type = 'RSA'; Container = 'ConfigRsaKey4096'; KeySize = 4096 }
                        @{ File = 'C:\inetpub\Intranet\web.config'; Section = 'connectionStrings'; Provider = 'DataProtectionConfigurationProvider'; Type = 'DPAPI'; Container = ''; KeySize = 0 }
                    )
                    $sections = foreach ($s in $all) {
                        if (@($Options.Only | Where-Object -FilterScript { $_ }).Count -gt 0 -and @($Options.Only) -notcontains "$($s.File)|$($s.Section)") { continue }
                        $action = if (-not $Options.ProviderName) { 'Reported' } elseif ($s.Type -ne 'RSA') { 'Left alone: not an RSA provider' } elseif ($Options.Mode -eq 'Apply') { 'Moved' } else { 'Will move' }
                        [pscustomobject]($s + @{ Server = $server; NewProvider = $Options.ProviderName; Action = $action })
                    }
                    if ($Options.ProvidersOnly) { $sections = @() }
                    [pscustomobject]($base + @{ Providers = $providers; Sections = @($sections); DefaultProvider = 'RsaProtectedConfigurationProvider'; ProviderClash = ''; Accounts = @('IIS APPPOOL\Shop')
                        Container = [pscustomobject]@{ Exists = ($Options.Mode -eq 'Apply'); Error = ''; KeyHash = 'new'; KeySize = $Options.KeySize; Readers = '' }; BackupFolder = ''; FilesChanged = 1; Created = $false })
                }
            }
        }
        [pscustomobject]@{ Results = @($results); Missing = @() }
    }
}

AfterAll {
    Remove-Module -Name WindowsAdminScripts -Force -ErrorAction SilentlyContinue
}

Describe 'Get-ConfigRsaKey' {
    BeforeEach {
        Mock -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -MockWith { & $fakeWorker -ComputerName $ComputerName -Options $Options }
    }

    It 'returns one typed object per RSA provider, without reading configuration files' {
        $keys = @(Get-ConfigRsaKey -ComputerName WEB01 -AcceptDisclaimer)
        $keys.Count | Should -Be 2
        $keys[0].PSObject.TypeNames[0] | Should -Be 'WindowsAdminScripts.ConfigRsaKey'
        $default = @($keys | Where-Object -FilterScript { $_.IsDefault })
        $default.Count | Should -Be 1
        $default[0].DefinedIn.Count | Should -Be 2
        $default[0].Readers | Should -Contain 'NT AUTHORITY\SYSTEM'
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter { $Options.ProvidersOnly }
    }

    It 'filters by provider name' {
        @(Get-ConfigRsaKey -ComputerName WEB01, WEB02 -Provider '*4096' -AcceptDisclaimer).Count | Should -Be 2
    }
}

Describe 'Get-ProtectedConfigSection' {
    BeforeEach {
        Mock -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -MockWith { & $fakeWorker -ComputerName $ComputerName -Options $Options }
    }

    It 'returns one typed object per encrypted section with its key size' {
        $sections = @(Get-ProtectedConfigSection -ComputerName WEB01 -AcceptDisclaimer)
        $sections.Count | Should -Be 3
        $sections[0].PSObject.TypeNames[0] | Should -Be 'WindowsAdminScripts.ProtectedConfigSection'
        @($sections | Where-Object -FilterScript { $_.KeySize -eq 1024 }).Count | Should -Be 1
    }

    It 'reads only the folders of piped applications' {
        $null = [pscustomobject]@{ ComputerName = 'WEB01'; PhysicalPath = 'C:\inetpub\Shop' } | Get-ProtectedConfigSection -AcceptDisclaimer
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter { @($Options.Path) -eq @('C:\inetpub\Shop') }
    }
}

Describe 'Set-ConfigRsaKey' {
    BeforeEach {
        Mock -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -MockWith { & $fakeWorker -ComputerName $ComputerName -Options $Options }
    }

    It 'moves only the piped sections, with one key for every server' {
        $rows = @(Get-ProtectedConfigSection -ComputerName WEB01, WEB02 -AcceptDisclaimer | Where-Object -FilterScript { $_.KeySize -eq 1024 } |
            Set-ConfigRsaKey -KeySize 3072 -LogFolder $TestDrive -Confirm:$false 6>$null)
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter {
            $Options.Mode -eq 'Discover' -and @($ComputerName).Count -eq 2 -and @($Options.Only) -eq @('C:\inetpub\Shop\web.config|connectionStrings')
        }
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter { $Options.Mode -eq 'ImportKey' -and @($ComputerName).Count -eq 2 -and $Options.KeyBlob }
        $rows.Count | Should -Be 2
        $rows[0].PSObject.TypeNames[0] | Should -Be 'WindowsAdminScripts.ConfigRsaKeyMove'
        @($rows | Where-Object -FilterScript { $_.Action -eq 'Moved' }).Count | Should -Be 2
        $rows[0].NewProvider | Should -Be 'RsaConfigProvider3072'
        @(Get-ChildItem -Path $TestDrive -Filter 'ConfigRsaKey-*.csv').Count | Should -Be 1
    }

    It 'changes nothing with -WhatIf' {
        $null = Set-ConfigRsaKey -ComputerName WEB01 -KeySize 2048 -WhatIf -AcceptDisclaimer 6>$null
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 0 -Exactly -ParameterFilter { $Options.Mode -in 'ImportKey', 'Apply' }
    }

    It 'still works with parameters only' {
        $rows = @(Set-ConfigRsaKey -ComputerName WEB01 -KeySize 4096 -ProviderName MyRsa -ContainerName MyKey -LogFolder $TestDrive -Confirm:$false -AcceptDisclaimer 6>$null)
        @($rows | Where-Object -FilterScript { $_.Action -eq 'Moved' }).Count | Should -Be 2
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter { $Options.Mode -eq 'Apply' -and $Options.ProviderName -eq 'MyRsa' -and @($Options.Only).Count -eq 0 }
    }
}

Describe 'Copy-ConfigRsaKey' {
    BeforeEach {
        Mock -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -MockWith { & $fakeWorker -ComputerName $ComputerName -Options $Options }
    }

    It 'copies the key of a piped provider to the named targets' -Skip:($PSVersionTable.PSEdition -ne 'Desktop') {
        $rows = @(Get-ConfigRsaKey -ComputerName WEB01 -Provider RsaConfigProvider4096 -AcceptDisclaimer | Copy-ConfigRsaKey -ComputerName WEB03 -LogFolder $TestDrive -Confirm:$false 6>$null)
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter { $Options.Mode -eq 'Export' -and @($ComputerName) -eq @('WEB01') -and $Options.ProviderName -eq 'RsaConfigProvider4096' }
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter { $Options.Mode -eq 'Import' -and @($ComputerName) -eq @('WEB03') }
        $rows.Count | Should -Be 1
        $rows[0].PSObject.TypeNames[0] | Should -Be 'WindowsAdminScripts.ConfigRsaKeyCopy'
        $rows[0].Action | Should -Be 'Imported'
        @(Get-ChildItem -Path $TestDrive -Filter 'CopyConfigRsaKey-*.csv').Count | Should -Be 1
    }

    It 'takes piped server names as the targets' -Skip:($PSVersionTable.PSEdition -ne 'Desktop') {
        $null = 'WEB03', 'WEB04' | Copy-ConfigRsaKey -SourceComputer WEB01 -ContainerName ConfigRsaKey4096 -WhatIf -AcceptDisclaimer 6>$null
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter { $Options.Mode -eq 'Discover' -and @($ComputerName).Count -eq 2 }
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 0 -Exactly -ParameterFilter { $Options.Mode -eq 'Import' }
    }

    It 'refuses two different keys at once' -Skip:($PSVersionTable.PSEdition -ne 'Desktop') {
        { Get-ConfigRsaKey -ComputerName WEB01 -AcceptDisclaimer | Copy-ConfigRsaKey -ComputerName WEB03 -Confirm:$false 6>$null } | Should -Throw '*one key at a time*'
    }
}
