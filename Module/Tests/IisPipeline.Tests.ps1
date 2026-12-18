# Pester 5 tests for the pipeline behaviour of the IIS commands. The remoting call (Invoke-RemoteWorker) is
# replaced with canned results, so the tests run anywhere without IIS or admin rights. What the workers do on a
# real server is covered by the IIS test scripts.

BeforeAll {
    $moduleManifest = Join-Path -Path $PSScriptRoot -ChildPath '..\WindowsAdminScripts\WindowsAdminScripts.psd1'
    Import-Module -Name $moduleManifest -Force -DisableNameChecking

    function New-Thumbprint([string]$Char) { return ($Char * 40) }
}

AfterAll {
    Remove-Module -Name WindowsAdminScripts -Force -ErrorAction SilentlyContinue
}

Describe 'Get-IisApplication' {
    BeforeAll {
        Mock -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -MockWith {
            $results = foreach ($c in @(if ($ComputerName) { $ComputerName } else { 'LOCAL' })) {
                [pscustomobject]@{
                    ComputerName = $c; Error = ''; Warnings = @()
                    Applications = @(
                        [pscustomobject]@{ Site = 'Shop'; SiteId = 1; Application = '/'; PhysicalPath = 'C:\inetpub\Shop'; WebConfig = 'C:\inetpub\Shop\web.config'; AppPool = 'ShopPool'; AppPoolAccount = 'IIS APPPOOL\ShopPool'; Bindings = @('https *:443:shop') }
                        [pscustomobject]@{ Site = 'Intranet'; SiteId = 2; Application = '/'; PhysicalPath = 'C:\inetpub\Intranet'; WebConfig = ''; AppPool = 'IntranetPool'; AppPoolAccount = 'CONTOSO\svc-intranet'; Bindings = @('http *:80:intranet') }
                    )
                }
            }
            [pscustomobject]@{ Results = @($results); Missing = @() }
        }
    }

    It 'returns one typed object per application with the server name' {
        $apps = @(Get-IisApplication -ComputerName WEB01, WEB02 -AcceptDisclaimer)
        $apps.Count | Should -Be 4
        $apps[0].PSObject.TypeNames[0] | Should -Be 'WindowsAdminScripts.IisApplication'
        @($apps | Where-Object ComputerName -EQ 'WEB02').Count | Should -Be 2
    }

    It 'makes one remoting call for all piped server names' {
        $null = 'WEB01', 'WEB02', 'WEB03' | Get-IisApplication -AcceptDisclaimer
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter { @($ComputerName).Count -eq 3 }
    }

    It 'filters by site with wildcards' {
        $apps = @(Get-IisApplication -ComputerName WEB01 -Site 'Sh*' -AcceptDisclaimer)
        $apps.Count | Should -Be 1
        $apps[0].Site | Should -Be 'Shop'
    }

    It 'reports servers that failed or did not answer as errors and still returns the rest' {
        Mock -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -MockWith {
            [pscustomobject]@{
                Results = @([pscustomobject]@{ ComputerName = 'WEB01'; Error = 'not admin'; Warnings = @(); Applications = @() })
                Missing = @('WEB02')
            }
        }
        $apps = @(Get-IisApplication -ComputerName WEB01, WEB02 -AcceptDisclaimer -ErrorAction SilentlyContinue -ErrorVariable errs)
        $apps.Count | Should -Be 0
        ($errs | ForEach-Object { "$_" }) -join ' ' | Should -Match 'WEB01: not admin'
        ($errs | ForEach-Object { "$_" }) -join ' ' | Should -Match 'WEB02 did not answer'
    }
}

Describe 'Get-IisBindingCertificate' {
    BeforeAll {
        Mock -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -MockWith {
            $results = foreach ($c in @(if ($ComputerName) { $ComputerName } else { 'LOCAL' })) {
                [pscustomobject]@{
                    ComputerName = $c; Error = ''; Warnings = @()
                    Bindings = @(
                        [pscustomobject]@{ Site = 'Shop'; Binding = '*:443:shop'; HostName = 'shop'; Sni = $true; Ccs = $false; Severity = 'Medium'; Thumbprint = ('A' * 40); Subject = 'CN=shop'; Issuer = 'CN=CA'; NotAfter = (Get-Date).AddDays(10); DaysLeft = 10; KeyAlgorithm = 'RSA'; KeySize = 2048; Signature = 'sha256RSA'; Findings = @('Medium: expires in 10 days') }
                        [pscustomobject]@{ Site = 'Intranet'; Binding = '*:443:'; HostName = ''; Sni = $false; Ccs = $false; Severity = ''; Thumbprint = ('B' * 40); Subject = 'CN=intranet'; Issuer = 'CN=CA'; NotAfter = (Get-Date).AddDays(300); DaysLeft = 300; KeyAlgorithm = 'RSA'; KeySize = 2048; Signature = 'sha256RSA'; Findings = @() }
                    )
                }
            }
            [pscustomobject]@{ Results = @($results); Missing = @() }
        }
    }

    It 'returns typed binding objects that keep their findings' {
        $b = @(Get-IisBindingCertificate -ComputerName WEB01 -AcceptDisclaimer)
        $b.Count | Should -Be 2
        $b[0].PSObject.TypeNames[0] | Should -Be 'WindowsAdminScripts.IisBindingCertificate'
        $b[0].ComputerName | Should -Be 'WEB01'
        @($b | Where-Object Site -EQ 'Shop')[0].Findings | Should -Contain 'Medium: expires in 10 days'
    }

    It 'checks only the sites piped in from Get-IisApplication, per server' {
        $apps = @(
            [pscustomobject]@{ ComputerName = 'WEB01'; Site = 'Shop' }
            [pscustomobject]@{ ComputerName = 'WEB02'; Site = 'Intranet' }
        )
        $b = @($apps | Get-IisBindingCertificate -AcceptDisclaimer)
        $b.Count | Should -Be 2
        ($b | Where-Object ComputerName -EQ 'WEB01').Site | Should -Be 'Shop'
        ($b | Where-Object ComputerName -EQ 'WEB02').Site | Should -Be 'Intranet'
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter { @($ComputerName).Count -eq 2 }
    }

    It 'writes a CSV only when -LogFolder is given' {
        $folder = Join-Path -Path $TestDrive -ChildPath 'logs'
        $null = Get-IisBindingCertificate -ComputerName WEB01 -LogFolder $folder -AcceptDisclaimer
        @(Get-ChildItem -Path $folder -Filter '*.csv').Count | Should -Be 1
    }

    It 'writes JSON when -LogFolder ends in .json, with the findings as a list' {
        $file = Join-Path -Path $TestDrive -ChildPath 'out\certs.JSON'
        $null = Get-IisBindingCertificate -ComputerName WEB01 -LogFolder $file -AcceptDisclaimer
        $text = Get-Content -LiteralPath $file -Raw
        $data = @(ConvertFrom-Json -InputObject $text | ForEach-Object { $_ })
        $data.Count | Should -Be 2
        @($data | Where-Object Site -EQ 'Shop')[0].Findings | Should -Contain 'Medium: expires in 10 days'
        $text | Should -Match '"NotAfter":\s*"\d{4}-\d{2}-\d{2}T'
    }

    It 'still accepts -PassThru' {
        @(Get-IisBindingCertificate -ComputerName WEB01 -PassThru -AcceptDisclaimer).Count | Should -Be 2
    }
}

Describe 'Update-IisBindingCertificate' {
    BeforeAll {
        # Discover finds every binding the filter allows that uses the old certificate. Apply reports it updated.
        Mock -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -MockWith {
            $results = foreach ($c in @(if ($ComputerName) { $ComputerName } else { 'LOCAL' })) {
                $action = if ($Options.Mode -eq 'Apply') { 'Updated' } else { 'Will update' }
                $rows = foreach ($b in @('Shop|*:443:shop', 'Intranet|*:443:')) {
                    if (@($Options.Bindings).Count -gt 0 -and @($Options.Bindings) -notcontains $b) { continue }
                    $site, $binding = $b -split '\|'
                    if (@($Options.Sites).Count -gt 0 -and @($Options.Sites) -notcontains $site) { continue }
                    [pscustomobject]@{ Server = $c; Site = $site; Binding = $binding; HostName = ''; Action = $action; Before = $Options.Old; Now = $(if ($Options.Mode -eq 'Apply') { $Options.New } else { '' }) }
                }
                [pscustomobject]@{ ComputerName = $c; Error = ''; Warnings = @(); Bindings = @($rows); Certificate = 'CN=new'; Imported = $false; Backup = 'C:\ProgramData\x' }
            }
            [pscustomobject]@{ Results = @($results); Missing = @() }
        }
        $script:old = New-Thumbprint 'A'
        $script:new = New-Thumbprint 'C'
    }

    It 'keeps working with parameters only' {
        $rows = @(Update-IisBindingCertificate -ComputerName WEB01 -OldThumbprint $old -NewThumbprint $new -LogFolder $TestDrive -Confirm:$false -AcceptDisclaimer 6>$null)
        $rows.Count | Should -Be 2
        $rows[0].PSObject.TypeNames[0] | Should -Be 'WindowsAdminScripts.IisBindingUpdate'
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter { $Options.Mode -eq 'Discover' }
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter { $Options.Mode -eq 'Apply' }
    }

    It 'writes its log as JSON when -LogFolder ends in .json' {
        $file = Join-Path -Path $TestDrive -ChildPath 'update.json'
        $null = Update-IisBindingCertificate -ComputerName WEB01 -OldThumbprint $old -NewThumbprint $new -LogFolder $file -Confirm:$false -AcceptDisclaimer 6>$null
        @(ConvertFrom-Json -InputObject (Get-Content -LiteralPath $file -Raw) | ForEach-Object { $_ }).Count | Should -Be 2
    }

    It 'changes nothing with -WhatIf' {
        $null = Update-IisBindingCertificate -ComputerName WEB01 -OldThumbprint $old -NewThumbprint $new -WhatIf -AcceptDisclaimer 6>$null
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 0 -Exactly -ParameterFilter { $Options.Mode -eq 'Apply' }
    }

    It 'returns the bindings that would change with -WhatIf -PassThru' {
        $rows = @(Update-IisBindingCertificate -ComputerName WEB01 -OldThumbprint $old -NewThumbprint $new -WhatIf -PassThru -AcceptDisclaimer 6>$null)
        $rows.Count | Should -Be 2
        $rows[0].Action | Should -Be 'Will update'
    }

    It 'changes only the piped bindings, with one call per mode for the whole farm' {
        $piped = @(
            [pscustomobject]@{ ComputerName = 'WEB01'; Site = 'Shop'; Binding = '*:443:shop'; Thumbprint = $old }
            [pscustomobject]@{ ComputerName = 'WEB02'; Site = 'Shop'; Binding = '*:443:shop'; Thumbprint = $old }
        )
        $rows = @($piped | Update-IisBindingCertificate -NewThumbprint $new -LogFolder $TestDrive -Confirm:$false -AcceptDisclaimer 6>$null)
        $rows.Count | Should -Be 2
        @($rows | Where-Object Site -EQ 'Intranet').Count | Should -Be 0
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 1 -Exactly -ParameterFilter {
            $Options.Mode -eq 'Discover' -and @($ComputerName).Count -eq 2 -and @($Options.Bindings) -contains 'Shop|*:443:shop'
        }
    }

    It 'handles piped bindings that use different old certificates in one run' {
        $other = New-Thumbprint 'B'
        $piped = @(
            [pscustomobject]@{ ComputerName = 'WEB01'; Site = 'Shop'; Binding = '*:443:shop'; Thumbprint = $old }
            [pscustomobject]@{ ComputerName = 'WEB01'; Site = 'Intranet'; Binding = '*:443:'; Thumbprint = $other }
        )
        $rows = @($piped | Update-IisBindingCertificate -NewThumbprint $new -LogFolder $TestDrive -Confirm:$false -AcceptDisclaimer 6>$null)
        $rows.Count | Should -Be 2
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 2 -Exactly -ParameterFilter { $Options.Mode -eq 'Discover' }
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 2 -Exactly -ParameterFilter { $Options.Mode -eq 'Apply' }
    }

    It 'skips piped bindings that already use the new certificate' {
        $piped = [pscustomobject]@{ ComputerName = 'WEB01'; Site = 'Shop'; Binding = '*:443:shop'; Thumbprint = $new }
        $null = $piped | Update-IisBindingCertificate -NewThumbprint $new -Confirm:$false -AcceptDisclaimer -WarningVariable w -WarningAction SilentlyContinue 6>$null
        @($w).Count | Should -Be 1
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 0 -Exactly
    }

    It 'changes nothing anywhere when one server fails the check' {
        Mock -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -MockWith {
            [pscustomobject]@{
                Results = @(
                    [pscustomobject]@{ ComputerName = 'WEB01'; Error = ''; Warnings = @(); Bindings = @([pscustomobject]@{ Site = 'Shop'; Binding = '*:443:shop'; HostName = ''; Action = 'Will update'; Before = ''; Now = '' }); Certificate = ''; Imported = $false; Backup = '' }
                    [pscustomobject]@{ ComputerName = 'WEB02'; Error = 'The new certificate is not in the store.'; Warnings = @(); Bindings = @(); Certificate = ''; Imported = $false; Backup = '' }
                )
                Missing = @()
            }
        } -ParameterFilter { $Options.Mode -eq 'Discover' }
        { Update-IisBindingCertificate -ComputerName WEB01, WEB02 -OldThumbprint $old -NewThumbprint $new -Confirm:$false -AcceptDisclaimer 6>$null } | Should -Throw '*Nothing was changed*'
        Should -Invoke -ModuleName WindowsAdminScripts -CommandName Invoke-RemoteWorker -Times 0 -Exactly -ParameterFilter { $Options.Mode -eq 'Apply' }
    }
}

Describe 'Standalone scripts' {
    It 'are up to date with the module' {
        $build = Join-Path -Path $PSScriptRoot -ChildPath '..\build.ps1'
        { & $build -Check 6>$null } | Should -Not -Throw
    }

    It 'carry the table view for the objects they return' {
        $script = Join-Path -Path $PSScriptRoot -ChildPath '..\..\IIS\Get-IisBindingCertificate\Get-IisBindingCertificate.ps1'
        (Get-Content -LiteralPath $script -Raw) | Should -Match "'WindowsAdminScripts.IisBindingCertificate' = @'"
    }
}

Describe 'Register-OutputFormat in standalone scripts' {
    It 'loads the views of two scripts one after the other in the same session' {
        # Update-FormatData reads every view file loaded before, so the first script's file must still be there.
        $job = Start-Job -ScriptBlock {
            param($Root)
            foreach ($name in 'Get-IisBindingCertificate', 'Update-IisBindingCertificate') {
                $text = [IO.File]::ReadAllText((Join-Path -Path $Root -ChildPath "IIS\$name\$name.ps1"))
                $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$null)
                $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Register-OutputFormat' }, $true).Extent.Text
                $of = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$OutputFormats' }, $true).Extent.Text
                . ([scriptblock]::Create($fn + [Environment]::NewLine + $of))
                Register-OutputFormat -TypeName @($OutputFormats.Keys)
            }
            [bool](Get-FormatData -TypeName 'WindowsAdminScripts.IisBindingCertificate') -and [bool](Get-FormatData -TypeName 'WindowsAdminScripts.IisBindingUpdate')
        } -ArgumentList (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\..')).Path
        $result = $job | Wait-Job | Receive-Job
        $job | Remove-Job
        $result | Should -BeTrue
    }
}
