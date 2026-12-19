# Pester 5 tests for the .NET commands in a pipeline and the shared remoting helpers. The remoting call (Invoke-RemoteWorker) is replaced, so the
# tests check which servers and folders each scan gets, without scanning anything.

BeforeAll {
    Import-Module -Name (Join-Path -Path $PSScriptRoot -ChildPath '..\ServerGuard\ServerGuard.psd1') -Force -DisableNameChecking
    $script:apps = @(
        [pscustomobject]@{ ComputerName = 'WEB01'; Site = 'Shop'; PhysicalPath = 'D:\Sites\Shop' }
        [pscustomobject]@{ ComputerName = 'WEB01'; Site = 'Api'; PhysicalPath = 'D:\Sites\Api' }
        [pscustomobject]@{ ComputerName = 'WEB02'; Site = 'Shop'; PhysicalPath = 'D:\Sites\Shop' }
    )
}

AfterAll {
    Remove-Module -Name ServerGuard -Force -ErrorAction SilentlyContinue
}

Describe 'Folder scans with piped apps and services' {
    BeforeEach {
        Mock -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -MockWith {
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
        Should -Invoke -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -Times 2 -Exactly
        Should -Invoke -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter {
            @($ComputerName) -join ',' -eq 'WEB01' -and (@($Options.Path) -join ',') -eq 'D:\Sites\Shop,D:\Sites\Api'
        }
        Should -Invoke -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter {
            @($ComputerName) -join ',' -eq 'WEB02' -and (@($Options.Path) -join ',') -eq 'D:\Sites\Shop'
        }
    }

    It 'scans the folders of piped services once each' {
        $services = @(
            [pscustomobject]@{ ComputerName = 'APP01'; Service = 'One'; Folder = 'C:\Apps\Worker' }
            [pscustomobject]@{ ComputerName = 'APP01'; Service = 'Two'; Folder = 'C:\Apps\Worker' }
        )
        $null = $services | Find-UnsafeDeserializer -AcceptDisclaimer
        Should -Invoke -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter {
            @($ComputerName) -join ',' -eq 'APP01' -and (@($Options.Path) -join ',') -eq 'C:\Apps\Worker'
        }
    }

    It 'still takes -Path and -ComputerName as parameters' {
        $null = Test-AspNetCoreConfig -Path 'D:\Sites' -ComputerName WEB01, WEB02 -AcceptDisclaimer
        Should -Invoke -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter {
            (@($ComputerName) -join ',') -eq 'WEB01,WEB02' -and (@($Options.Path) -join ',') -eq 'D:\Sites'
        }
    }

    It 'returns typed objects' {
        $found = @($apps | Find-UnsafeDeserializer -AcceptDisclaimer)
        $found.Count | Should -Be 3
        $found[0].PSObject.TypeNames[0] | Should -Be 'ServerGuard.DotNetUnsafeDeserializer'
    }
}

Describe 'Invoke-RemoteWorker' {
    It 'runs locally for this machine, also when it is named' {
        InModuleScope ServerGuard {
            Mock -CommandName Invoke-Command -MockWith { throw 'remoting was used' }
            $out = @(Invoke-RemoteWorker -Worker { param($Options) $Options.Value } -Options @{ Value = 42 } -ComputerName ([Environment]::MachineName), 'localhost' -Stream)
            $out | Should -Be @(42)
            Should -Invoke -CommandName Invoke-Command -Times 0 -Exactly
        }
    }

    It 'returns results with the computer name, and the computers that did not answer' {
        InModuleScope ServerGuard {
            Mock -CommandName Invoke-Command -MockWith { [pscustomobject]@{ Value = 1; PSComputerName = 'WEB01' } }
            $run = Invoke-RemoteWorker -Worker { param($Options) [pscustomobject]@{ Value = 0 } } -ComputerName 'WEB01', 'WEB02', 'localhost'
            @($run.Results | ForEach-Object { $_.ComputerName }) | Should -Be @([Environment]::MachineName, 'WEB01')
            $run.Missing | Should -Be @('WEB02')
            Should -Invoke -CommandName Invoke-Command -Times 1 -Exactly -ParameterFilter { (@($ComputerName) -join ',') -eq 'WEB01,WEB02' }
        }
    }
}

Describe 'Test-LocalComputer' {
    It '<Name> is this computer: <Expected>' -TestCases @(
        @{ Name = ''; Expected = $true }
        @{ Name = '.'; Expected = $true }
        @{ Name = 'localhost'; Expected = $true }
        @{ Name = '127.0.0.1'; Expected = $true }
        @{ Name = [Environment]::MachineName.ToLowerInvariant(); Expected = $true }
        @{ Name = "$([Environment]::MachineName).contoso.com"; Expected = $true }
        @{ Name = 'WEB01'; Expected = $false }
    ) {
        InModuleScope ServerGuard -Parameters @{ Name = $Name; Expected = $Expected } {
            Test-LocalComputer -Name $Name | Should -Be $Expected
        }
    }
}

Describe 'Invoke-PathGroup' {
    It 'scans servers that have the same paths in one call' {
        InModuleScope ServerGuard {
            Mock -CommandName Invoke-RemoteWorker -MockWith { }
            $groups = [ordered]@{}
            Add-PathGroup -Groups $groups -ComputerName 'WEB01' -Path 'D:\Sites\Shop'
            Add-PathGroup -Groups $groups -ComputerName 'WEB02' -Path 'D:\Sites\Shop'
            Add-PathGroup -Groups $groups -ComputerName 'WEB03' -Path 'D:\Sites\Api'
            Invoke-PathGroup -Groups $groups -Worker { } -Options @{ Exclude = @() }
            Should -Invoke -CommandName Invoke-RemoteWorker -Times 2 -Exactly
            Should -Invoke -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter { (@($ComputerName) -join ',') -eq 'WEB01,WEB02' -and (@($Options.Path) -join ',') -eq 'D:\Sites\Shop' }
        }
    }
}
