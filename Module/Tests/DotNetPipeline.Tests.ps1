# Pester 5 tests for the .NET commands in a pipeline. The remoting call (Invoke-TargetScript) is replaced, so the
# tests check which servers and folders each scan gets, without scanning anything.

BeforeAll {
    Import-Module -Name (Join-Path -Path $PSScriptRoot -ChildPath '..\WindowsAdminScripts\WindowsAdminScripts.psd1') -Force -DisableNameChecking
    $script:apps = @(
        [pscustomobject]@{ ComputerName = 'WEB01'; Site = 'Shop'; PhysicalPath = 'D:\Sites\Shop' }
        [pscustomobject]@{ ComputerName = 'WEB01'; Site = 'Api'; PhysicalPath = 'D:\Sites\Api' }
        [pscustomobject]@{ ComputerName = 'WEB02'; Site = 'Shop'; PhysicalPath = 'D:\Sites\Shop' }
    )
}

AfterAll {
    Remove-Module -Name WindowsAdminScripts -Force -ErrorAction SilentlyContinue
}

Describe 'Folder scans with piped apps and services' {
    BeforeEach {
        Mock -ModuleName WindowsAdminScripts -CommandName Invoke-TargetScript -MockWith {
            foreach ($p in @($Options.Path)) { [pscustomobject]@{ ComputerName = @($ComputerName)[0]; Path = $p; Severity = 'High' } }
        }
    }

    It '<Command> scans each app on the server it came from' -TestCases @(
        @{ Command = 'Find-SelfContainedApp' }
        @{ Command = 'Find-UnsafeDeserializer' }
        @{ Command = 'Test-AspNetCoreConfig' }
        @{ Command = 'Get-DotNetMigrationReadiness' }
        @{ Command = 'Test-WcfEndpointSecurity' }
    ) {
        $null = $apps | & $Command -AcceptDisclaimer
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-TargetScript -Times 2 -Exactly
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-TargetScript -Times 1 -Exactly -ParameterFilter {
            @($ComputerName) -join ',' -eq 'WEB01' -and (@($Options.Path) -join ',') -eq 'D:\Sites\Shop,D:\Sites\Api'
        }
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-TargetScript -Times 1 -Exactly -ParameterFilter {
            @($ComputerName) -join ',' -eq 'WEB02' -and (@($Options.Path) -join ',') -eq 'D:\Sites\Shop'
        }
    }

    It 'scans the folders of piped services once each' {
        $services = @(
            [pscustomobject]@{ ComputerName = 'APP01'; Service = 'One'; Folder = 'C:\Apps\Worker' }
            [pscustomobject]@{ ComputerName = 'APP01'; Service = 'Two'; Folder = 'C:\Apps\Worker' }
        )
        $null = $services | Find-UnsafeDeserializer -AcceptDisclaimer
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-TargetScript -Times 1 -Exactly -ParameterFilter {
            @($ComputerName) -join ',' -eq 'APP01' -and (@($Options.Path) -join ',') -eq 'C:\Apps\Worker'
        }
    }

    It 'still takes -Path and -ComputerName as parameters' {
        $null = Test-AspNetCoreConfig -Path 'D:\Sites' -ComputerName WEB01, WEB02 -AcceptDisclaimer
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-TargetScript -Times 1 -Exactly -ParameterFilter {
            (@($ComputerName) -join ',') -eq 'WEB01,WEB02' -and (@($Options.Path) -join ',') -eq 'D:\Sites'
        }
    }

    It 'returns typed objects' {
        $found = @($apps | Find-UnsafeDeserializer -AcceptDisclaimer)
        $found.Count | Should -Be 3
        $found[0].PSObject.TypeNames[0] | Should -Be 'WindowsAdminScripts.DotNetUnsafeDeserializer'
    }
}

Describe 'Invoke-TargetScript' {
    It 'runs locally for this machine, also when it is named' {
        InModuleScope WindowsAdminScripts {
            Mock -CommandName Invoke-Command -MockWith { throw 'remoting was used' }
            $out = @(Invoke-TargetScript -ScriptBlock { param($o) $o.Value } -Options @{ Value = 42 } -ComputerName ([Environment]::MachineName), 'localhost')
            $out | Should -Be @(42)
            Should -Invoke -CommandName Invoke-Command -Times 0 -Exactly
        }
    }
}
