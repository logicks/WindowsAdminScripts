# Pester 5 tests for the report commands: Test-AspNetHardening, Test-IisTlsConfig and Get-AppPoolIdentityReport.
# The remoting call (Invoke-RemoteWorker) is replaced with canned results, so the tests run anywhere.

BeforeAll {
    Import-Module -Name (Join-Path -Path $PSScriptRoot -ChildPath '..\WindowsAdminScripts\WindowsAdminScripts.psd1') -Force -DisableNameChecking

    $script:fakeWorker = {
        param($ComputerName, $Options)
        $results = foreach ($c in @($ComputerName)) {
            $server = $c.Split('.')[0].ToUpperInvariant()
            [pscustomobject]@{
                ComputerName = $c; Server = $server; Warnings = @(); Error = ''; FilesChecked = 2; OS = 'Windows Server 2022'; AdminGroups = @()
                Findings = @(
                    [pscustomobject]@{ Server = $server; Severity = 'High'; Finding = 'Debug compilation'; File = 'C:\inetpub\Shop\web.config'; Where = 'system.web/compilation'; Value = 'debug=true'; Fix = 'Set debug="false".' }
                    [pscustomobject]@{ Server = $server; Severity = 'Low'; Finding = 'Version header'; File = 'C:\inetpub\Shop\web.config'; Where = 'system.web/httpRuntime'; Value = 'enableVersionHeader=true'; Fix = 'Set enableVersionHeader="false".' }
                    [pscustomobject]@{ Server = $server; Severity = 'Info'; Finding = 'Note'; File = ''; Where = ''; Value = ''; Fix = '' }
                )
                Rows = @(
                    [pscustomobject]@{ Server = $server; Area = 'Protocol'; Item = 'TLS 1.0'; Setting = 'Enabled'; Severity = 'High'; Note = 'Disable it.' }
                    [pscustomobject]@{ Server = $server; Area = 'Protocol'; Item = 'TLS 1.2'; Setting = 'Enabled'; Severity = 'OK'; Note = '' }
                )
                Pools = @(
                    [pscustomobject]@{ Server = $server; Pool = 'Shop'; Severity = 'High'; IdentityType = 'LocalSystem'; Account = 'NT AUTHORITY\SYSTEM'; Runtime = 'v4.0'; Pipeline = 'Integrated'; Enable32Bit = $false; LoadUserProfile = $true; Apps = @('Shop/'); Findings = @('High: runs as LocalSystem') }
                    [pscustomobject]@{ Server = $server; Pool = 'Intranet'; Severity = ''; IdentityType = 'ApplicationPoolIdentity'; Account = 'IIS APPPOOL\Intranet'; Runtime = 'v4.0'; Pipeline = 'Integrated'; Enable32Bit = $false; LoadUserProfile = $true; Apps = @('Intranet/'); Findings = @() }
                )
            }
        }
        [pscustomobject]@{ Results = @($results); Missing = @() }
    }
}

AfterAll {
    Remove-Module -Name WindowsAdminScripts -Force -ErrorAction SilentlyContinue
}

Describe 'Report commands' {
    BeforeEach {
        Mock -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -MockWith { & $fakeWorker -ComputerName $ComputerName -Options $Options }
    }

    It 'Test-AspNetHardening returns typed findings, filtered by -MinimumSeverity' {
        $all = @(Test-AspNetHardening -ComputerName WEB01 -AcceptDisclaimer)
        $all.Count | Should -Be 3
        $all[0].PSObject.TypeNames[0] | Should -Be 'WindowsAdminScripts.AspNetHardeningFinding'
        $all[0].Severity | Should -Be 'High'
        @(Test-AspNetHardening -ComputerName WEB01 -MinimumSeverity Medium -AcceptDisclaimer).Count | Should -Be 1
    }

    It 'Test-AspNetHardening checks only the folders of piped applications' {
        $null = [pscustomobject]@{ ComputerName = 'WEB01'; PhysicalPath = 'C:\inetpub\Shop' }, [pscustomobject]@{ ComputerName = 'WEB02'; PhysicalPath = 'C:\inetpub\Shop' } | Test-AspNetHardening -AcceptDisclaimer
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter { @($ComputerName).Count -eq 2 -and @($Options.Path) -eq @('C:\inetpub\Shop') }
    }

    It 'Test-AspNetHardening ends with an error with -FailOnSeverity' {
        { Test-AspNetHardening -ComputerName WEB01 -FailOnSeverity High -AcceptDisclaimer } | Should -Throw '*1 findings of severity High*'
    }

    It 'Test-IisTlsConfig returns one typed object per setting for each piped server' {
        $rows = @('WEB01', 'WEB02' | Test-IisTlsConfig -AcceptDisclaimer)
        $rows.Count | Should -Be 4
        $rows[0].PSObject.TypeNames[0] | Should -Be 'WindowsAdminScripts.IisTlsSetting'
        @($rows | Where-Object -FilterScript { $_.Severity -eq 'High' }).Count | Should -Be 2
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 1 -Exactly
    }

    It 'Get-AppPoolIdentityReport returns one typed object per pool' {
        $pools = @(Get-AppPoolIdentityReport -ComputerName WEB01 -AcceptDisclaimer)
        $pools.Count | Should -Be 2
        $pools[0].PSObject.TypeNames[0] | Should -Be 'WindowsAdminScripts.AppPoolIdentity'
        $pools[0].Pool | Should -Be 'Shop'
        $pools[0].Findings | Should -Contain 'High: runs as LocalSystem'
    }

    It 'writes no files of their own' {
        Push-Location -Path $TestDrive
        try {
            $null = Test-AspNetHardening -ComputerName WEB01 -AcceptDisclaimer
            $null = Test-IisTlsConfig -ComputerName WEB01 -AcceptDisclaimer
            $null = Get-AppPoolIdentityReport -ComputerName WEB01 -AcceptDisclaimer
        }
        finally { Pop-Location }
        @(Get-ChildItem -Path $TestDrive -Recurse).Count | Should -Be 0
    }
}
