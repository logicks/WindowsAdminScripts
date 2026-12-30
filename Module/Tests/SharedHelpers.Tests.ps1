# Pester 5 tests for the shared helpers that several commands use: the parallel runner and the CA and AD helpers.

BeforeAll {
	Import-Module -Name (Join-Path -Path $PSScriptRoot -ChildPath '..\ServerGuard\ServerGuard.psd1') -Force -DisableNameChecking
}

Describe 'Command help' {
	It 'has a synopsis, examples and a description for every parameter' {
		# A help line that starts with a word like .NET is taken for a keyword, and then all of the help is dropped.
		$public = Join-Path -Path $PSScriptRoot -ChildPath '..\ServerGuard\Public'
		$problems = foreach ($file in (Get-ChildItem -Path $public -Filter '*.ps1' -File -Recurse))
		{
			$ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
			$help = $ast.GetHelpContent()
			if ($null -eq $help -or -not $help.Synopsis -or $help.Examples.Count -eq 0) { "$($file.BaseName) has no help"; continue }
			foreach ($parameter in $ast.ParamBlock.Parameters)
			{
				$name = $parameter.Name.VariablePath.UserPath
				if ($parameter.Extent.Text -match 'DontShow') { continue }
				if (-not $help.Parameters[$name.ToUpperInvariant()]) { "$($file.BaseName) -$name" }
			}
		}
		$problems | Should -BeNullOrEmpty
	}
}

Describe 'Invoke-Parallel' {
	It 'returns the output in the order of the parameter sets' {
		InModuleScope ServerGuard {
			$sets = @(@{ Value = 3; Wait = 300 }, @{ Value = 1; Wait = 0 }, @{ Value = 2; Wait = 100 })
			$out = @(Invoke-Parallel -ScriptBlock { param($Value, $Wait) Start-Sleep -Milliseconds $Wait; $Value * 10 } -Parameters $sets)
			$out | Should -Be @(30, 10, 20)
		}
	}

	It 'runs the script blocks at the same time' {
		InModuleScope ServerGuard {
			$sets = @(1..4 | ForEach-Object { @{ Wait = 1000 } })
			$timer = [Diagnostics.Stopwatch]::StartNew()
			$null = Invoke-Parallel -ScriptBlock { param($Wait) Start-Sleep -Milliseconds $Wait } -Parameters $sets
			$timer.ElapsedMilliseconds | Should -BeLessThan 3000
		}
	}

	It 'passes on warnings and verbose messages, and keeps verbose quiet without -Verbose' {
		InModuleScope ServerGuard {
			$script = { param($Value) Write-Verbose "verbose $Value"; Write-Warning "warning $Value" }
			$sets = @(@{ Value = 1 }, @{ Value = 2 })
			$loud = @(Invoke-Parallel -ScriptBlock $script -Parameters $sets -Verbose 4>&1 3>&1 | ForEach-Object { "$_" })
			$loud | Should -Be @('verbose 1', 'warning 1', 'verbose 2', 'warning 2')
			$quiet = @(Invoke-Parallel -ScriptBlock $script -Parameters $sets 4>&1 3>$null | ForEach-Object { "$_" })
			$quiet.Count | Should -Be 0
		}
	}

	It 'runs a single parameter set without a runspace, and nothing for none' {
		InModuleScope ServerGuard {
			Invoke-Parallel -ScriptBlock { param($Value) $Value + 1 } -Parameters @(@{ Value = 41 }) | Should -Be 42
			@(Invoke-Parallel -ScriptBlock { 'never' } -Parameters @()).Count | Should -Be 0
		}
	}
}

Describe 'Resolve-SidName' {
	It 'names well-known SIDs and keeps an unknown SID as it is' {
		InModuleScope ServerGuard {
			Set-StrictMode -Version Latest
			$script:SidNameCache = $null
			Resolve-SidName -Sid 'S-1-5-18' | Should -Match 'SYSTEM$'
			Resolve-SidName -Sid 'S-1-5-21-1-2-3-500' | Should -Be 'S-1-5-21-1-2-3-500'
			$script:SidNameCache.Count | Should -Be 2
		}
	}
}

Describe 'AD search result helpers' {
	It 'read single, multiple and integer values, and keep a byte array whole' {
		InModuleScope ServerGuard {
			$props = @{ name = @('WebServer'); flags = @(131680); sd = @(, [byte[]](1, 2, 3)); eku = @('1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2') }
			Get-AdValue -Properties $props -Name 'name' | Should -Be 'WebServer'
			Get-AdValue -Properties $props -Name 'missing' | Should -BeNullOrEmpty
			(Get-AdValue -Properties $props -Name 'sd').GetType().Name | Should -Be 'Byte[]'
			$ekus = Get-AdValues -Properties $props -Name 'eku'
			$ekus | Should -Be @('1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2')
			$none = Get-AdValues -Properties $props -Name 'missing'
			$none.Count | Should -Be 0
			Get-AdInt -Properties $props -Name 'flags' | Should -Be 131680
			Get-AdInt -Properties $props -Name 'missing' | Should -Be 0
		}
	}
}
