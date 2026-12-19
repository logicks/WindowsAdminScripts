# Pester 5 tests for the machine key commands. The remoting call (Invoke-RemoteWorker) is replaced with canned
# results for each worker mode, so the tests run anywhere without IIS or admin rights.

BeforeAll {
    Import-Module -Name (Join-Path -Path $PSScriptRoot -ChildPath '..\ServerGuard\ServerGuard.psd1') -Force -DisableNameChecking

    $script:disclosedHash = ('ab' * 32)
    # A stand-in for Microsoft's list: 120 random hashes and one that matches a key below.
    $script:hashList = Join-Path -Path $TestDrive -ChildPath 'MachineKeys.csv'
    $lines = @('Hash') + @(1..120 | ForEach-Object { -join (1..64 | ForEach-Object { '0123456789abcdef'[(Get-Random -Maximum 16)] }) }) + $disclosedHash
    Set-Content -LiteralPath $hashList -Value $lines

    # What the worker returns on every server: an explicit key in a site's web.config (on the list), one in
    # machine.config (not on the list) and an AutoGenerate element.
    $script:fakeWorker = {
        param($ComputerName, $Options)
        $computers = @(if ($ComputerName) { $ComputerName } else { 'LOCAL' })
        $results = foreach ($c in $computers) {
            $server = $c.Split('.')[0].ToUpperInvariant()
            switch ($Options.Mode) {
                'ListBackups' {
                    [pscustomobject]@{ ComputerName = $c; Server = $server; IsAdmin = $true; Error = ''; Warnings = @(); Elements = @(
                        [pscustomobject]@{ Server = $server; Run = '20261201-100000'; Files = 1; Status = '1 still rotated'; Folder = 'C:\ProgramData\MachineKeyRotation\20261201-100000' }
                        [pscustomobject]@{ Server = $server; Run = '20261210-100000'; Files = 1; Status = '1 still rotated'; Folder = 'C:\ProgramData\MachineKeyRotation\20261210-100000' }
                    ) }
                }
                { $_ -in 'RevertCheck', 'Revert' } {
                    $action = if ($Options.Mode -eq 'Revert') { 'Restored' } else { 'Will restore' }
                    [pscustomobject]@{ ComputerName = $c; Server = $server; IsAdmin = $true; Error = ''; Warnings = @(); FilesChanged = 1; Elements = @(
                        [pscustomobject]@{ Server = $server; Run = $Options.RevertStamp; File = 'C:\inetpub\Shop\web.config'; State = 'Will restore'; Action = $action }
                    ) }
                }
                default {
                    $elements = foreach ($e in @(
                        @{ File = 'C:\inetpub\Shop\web.config'; KeyType = 'Explicit'; KeyId = 'aaaaaaaaaaaa'; V = $disclosedHash; D = ('cd' * 32) }
                        @{ File = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config'; KeyType = 'Explicit'; KeyId = 'bbbbbbbbbbbb'; V = ('ef' * 32); D = ('01' * 32) }
                        @{ File = 'C:\inetpub\Intranet\web.config'; KeyType = 'AutoGenerate'; KeyId = 'cccccccccccc'; V = ''; D = '' }
                    )) {
                        $selected = @($Options.Only | Where-Object { $_ }).Count -eq 0 -or @($Options.Only) -contains "$server|$($e.File)|$($e.KeyId)"
                        $action = if (-not $selected) { 'Not selected' }
                                  elseif ($e.KeyType -eq 'AutoGenerate' -and -not $Options.IncludeAutoGenerate) { 'Not changed: AutoGenerate (use -IncludeAutoGenerate to replace with explicit keys)' }
                                  elseif ($Options.Mode -eq 'Apply') { 'Rotated' } else { 'Will rotate' }
                        [pscustomobject]@{ Server = $server; File = $e.File; Location = '(file root)'; KeyType = $e.KeyType; Encrypted = $false; Id = "EXPLICIT|$($e.KeyId)"; KeyId = $e.KeyId; NewId = 'EXPLICIT|new'; ValBytes = 64; DecBytes = 32; ValidationKeyHash = $e.V; DecryptionKeyHash = $e.D; Action = $action }
                    }
                    [pscustomobject]@{ ComputerName = $c; Server = $server; IsAdmin = $true; Error = ''; Warnings = @(); FilesChanged = 1; BackupFolder = 'C:\ProgramData\MachineKeyRotation\x'; Elements = @($elements) }
                }
            }
        }
        [pscustomobject]@{ Results = @($results); Missing = @() }
    }
}

AfterAll {
    Remove-Module -Name ServerGuard -Force -ErrorAction SilentlyContinue
}

Describe 'Get-MachineKey' {
    BeforeEach {
        Mock -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -MockWith { & $fakeWorker -ComputerName $ComputerName -Options $Options }
    }

    It 'returns one typed object per element, with hashes but no keys' {
        $keys = @(Get-MachineKey -ComputerName WEB01 -AcceptDisclaimer)
        $keys.Count | Should -Be 3
        $keys[0].PSObject.TypeNames[0] | Should -Be 'ServerGuard.MachineKey'
        $keys[0].PSObject.Properties.Name | Should -Not -Contain 'ValidationKey'
        @($keys | Where-Object { $_.KeyId -eq 'aaaaaaaaaaaa' })[0].ValidationKeyHash | Should -Be $disclosedHash
        @($keys | Where-Object { $_.KeyId -eq 'aaaaaaaaaaaa' })[0].Note | Should -BeNullOrEmpty
    }

    It 'reads only the folders of piped applications, with one call per server group' {
        $apps = @(
            [pscustomobject]@{ ComputerName = 'WEB01'; Site = 'Shop'; PhysicalPath = 'C:\inetpub\Shop' }
            [pscustomobject]@{ ComputerName = 'WEB02'; Site = 'Shop'; PhysicalPath = 'C:\inetpub\Shop' }
        )
        $null = $apps | Get-MachineKey -AcceptDisclaimer
        Should -Invoke -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter {
            @($ComputerName).Count -eq 2 -and @($Options.Path) -contains 'C:\inetpub\Shop' -and $Options.Mode -eq 'Discover'
        }
    }
}

Describe 'Test-MachineKeyExposure' {
    BeforeEach {
        Mock -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -MockWith { & $fakeWorker -ComputerName $ComputerName -Options $Options }
    }

    It 'checks piped elements without reading the servers again' {
        $keys = @(Get-MachineKey -ComputerName WEB01 -AcceptDisclaimer)
        $result = @($keys | Test-MachineKeyExposure -HashListPath $hashList -WarningAction SilentlyContinue)
        Should -Invoke -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -Times 1 -Exactly
        $result.Count | Should -Be 3
        $disclosed = @($result | Where-Object { $_.Disclosed })
        $disclosed.Count | Should -Be 1
        $disclosed[0].KeyId | Should -Be 'aaaaaaaaaaaa'
        $disclosed[0].DisclosedKeys | Should -Be @('validationKey')
        @($result | Where-Object { $_.KeyType -eq 'AutoGenerate' })[0].Result | Should -Be 'AutoGenerate (not on the list)'
    }

    It 'reads the servers itself when given server names' {
        $result = @(Test-MachineKeyExposure -ComputerName WEB01 -HashListPath $hashList -WarningAction SilentlyContinue)
        $result.Count | Should -Be 3
        Should -Invoke -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter { $Options.Mode -eq 'Discover' }
    }

    It 'ends with an error with -FailOnExposure' {
        { Test-MachineKeyExposure -ComputerName WEB01 -HashListPath $hashList -FailOnExposure -WarningAction SilentlyContinue } | Should -Throw '*disclosed*'
    }
}

Describe 'Rotate-MachineKey' {
    BeforeEach {
        Mock -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -MockWith { & $fakeWorker -ComputerName $ComputerName -Options $Options }
    }

    It 'rotates only the disclosed keys piped in, as one web farm' {
        $piped = @(Get-MachineKey -ComputerName WEB01, WEB02 -AcceptDisclaimer | Test-MachineKeyExposure -HashListPath $hashList -WarningAction SilentlyContinue | Where-Object { $_.Disclosed })
        $piped.Count | Should -Be 2
        $rows = @($piped | Rotate-MachineKey -WebFarm -LogFolder $TestDrive -Confirm:$false 6>$null -WarningAction SilentlyContinue)
        Should -Invoke -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter {
            $Options.Mode -eq 'Discover' -and @($ComputerName).Count -eq 2 -and @($Options.Only).Count -eq 2 -and @($Options.Only) -contains 'WEB01|C:\inetpub\Shop\web.config|aaaaaaaaaaaa'
        }
        Should -Invoke -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter { $Options.Mode -eq 'Apply' -and @($ComputerName).Count -eq 2 }
        $rows.Count | Should -Be 2
        @($rows | Where-Object { $_.Action -eq 'Rotated' }).Count | Should -Be 2
        $rows[0].PSObject.TypeNames[0] | Should -Be 'ServerGuard.MachineKeyRotation'
        $rows[0].Run | Should -Match '^\d{8}-\d{6}$'
    }

    It 'changes nothing with -WhatIf' {
        $null = Get-MachineKey -ComputerName WEB01 -AcceptDisclaimer | Rotate-MachineKey -WhatIf 6>$null
        Should -Invoke -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -Times 0 -Exactly -ParameterFilter { $Options.Mode -eq 'Apply' }
    }

    It 'still works with parameters only' {
        $rows = @(Rotate-MachineKey -ComputerName WEB01 -LogFolder $TestDrive -Confirm:$false -AcceptDisclaimer 6>$null)
        @($rows | Where-Object { $_.Action -eq 'Rotated' }).Count | Should -Be 2
        Should -Invoke -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter { $Options.Mode -eq 'Apply' -and @($Options.Only).Count -eq 0 }
    }

    It 'writes a CSV audit log' {
        $folder = Join-Path -Path $TestDrive -ChildPath 'rotation'
        $null = Rotate-MachineKey -ComputerName WEB01 -LogFolder $folder -Confirm:$false -AcceptDisclaimer 6>$null
        $logs = @(Get-ChildItem -Path $folder -Filter 'MachineKeyRotation-*.csv')
        $logs.Count | Should -Be 1
        $log = @(Import-Csv -LiteralPath $logs[0].FullName)
        @($log | Where-Object { $_.Action -eq 'Rotated' }).Count | Should -Be 2
        $log[0].PSObject.Properties.Name | Should -Be @('ComputerName', 'Server', 'File', 'Location', 'KeyType', 'Encrypted', 'Action', 'KeyId', 'Run')
    }

    It 'refuses elements from other servers with -KeyFile' {
        $piped = [pscustomobject]@{ ComputerName = 'WEB02'; Server = 'WEB02'; File = 'C:\inetpub\Shop\web.config'; KeyId = 'aaaaaaaaaaaa'; Location = '' }
        { $piped | Rotate-MachineKey -WebFarm -KeyFile (Join-Path -Path $TestDrive -ChildPath 'k.json') -Confirm:$false -AcceptDisclaimer 6>$null } | Should -Throw '*this server only*'
    }

    It 'skips piped elements that have no key of their own' {
        $piped = [pscustomobject]@{ ComputerName = 'WEB01'; Server = 'WEB01'; File = 'C:\inetpub\Shop\web.config'; KeyId = ''; Location = '' }
        $null = $piped | Rotate-MachineKey -Confirm:$false -AcceptDisclaimer -WarningVariable w -WarningAction SilentlyContinue 6>$null
        @($w).Count | Should -BeGreaterThan 0
        Should -Invoke -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -Times 0 -Exactly
    }
}

Describe 'Get-MachineKeyBackup and Restore-MachineKeyBackup' {
    BeforeEach {
        Mock -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -MockWith { & $fakeWorker -ComputerName $ComputerName -Options $Options }
    }

    It 'lists the runs, filtered by name' {
        $runs = @(Get-MachineKeyBackup -ComputerName WEB01, WEB02 -Run '202612*' -AcceptDisclaimer)
        $runs.Count | Should -Be 4
        $runs[0].PSObject.TypeNames[0] | Should -Be 'ServerGuard.MachineKeyBackup'
        @(Get-MachineKeyBackup -ComputerName WEB01 -Run '20261210-*' -AcceptDisclaimer).Count | Should -Be 1
    }

    It 'restores the piped run on the servers it came from' {
        $rows = @(Get-MachineKeyBackup -ComputerName WEB01, WEB02 -Run '20261201-100000' -AcceptDisclaimer | Restore-MachineKeyBackup -LogFolder $TestDrive -Confirm:$false -WarningAction SilentlyContinue 6>$null)
        $rows.Count | Should -Be 2
        @($rows | Where-Object { $_.Action -eq 'Restored' }).Count | Should -Be 2
        Should -Invoke -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter { $Options.Mode -eq 'Revert' -and $Options.RevertStamp -eq '20261201-100000' -and @($ComputerName).Count -eq 2 }
    }

    It 'refuses to restore two different runs at once' {
        { Get-MachineKeyBackup -ComputerName WEB01 -AcceptDisclaimer | Restore-MachineKeyBackup -Confirm:$false 6>$null } | Should -Throw '*one run at a time*'
    }

    It 'uses the newest run every server has for Latest, and changes nothing with -WhatIf' {
        $null = Restore-MachineKeyBackup -ComputerName WEB01, WEB02 -WhatIf -AcceptDisclaimer -WarningAction SilentlyContinue 6>$null
        Should -Invoke -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter { $Options.Mode -eq 'RevertCheck' -and $Options.RevertStamp -eq '20261210-100000' }
        Should -Invoke -ModuleName ServerGuard -CommandName Invoke-RemoteWorker -Times 0 -Exactly -ParameterFilter { $Options.Mode -eq 'Revert' }
    }
}
