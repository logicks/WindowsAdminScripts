<#
.SYNOPSIS
    Builds the standalone scripts from the WindowsAdminScripts module.

.DESCRIPTION
    The module under Module\WindowsAdminScripts is the source for every script in this repository. Each file in
    Public\<Category>\<Name>.ps1 is written as a script: comment-based help, a param block and the body. The module
    turns each one into a command.

    This build writes each public file to <Category>\<Name>\<Name>.ps1 at the root of the repository, so admins
    can still download and run a single script with nothing to install. The private helpers that the script
    calls are copied in right after its param block, and a header says the file is generated. Before that, each
    "#@include <name>" line is replaced with Private\Include\<name>.ps1, shared code that runs inside remoting
    script blocks.

    With -Check nothing is written. The build compares what it would write with the files in the repository and
    ends with an error if any of them differ, so CI can catch a script that was edited by hand or not rebuilt.
    Line endings are ignored in the comparison.

    Output objects get their table views from Formats\<TypeName>.Format.ps1xml. The module loads them through
    FormatsToProcess. A standalone script gets the views for the types it outputs in an $OutputFormats table,
    which Register-OutputFormat loads when the script runs.

    It also checks that FunctionsToExport in the module manifest lists exactly the files in Public, and that
    FormatsToProcess lists exactly the files in Formats.

.PARAMETER Check
    Compare only. Ends with an error if a standalone script is out of date.

.EXAMPLE
    .\Module\build.ps1
    Rebuilds every standalone script after a change in the module.

.EXAMPLE
    .\Module\build.ps1 -Check
    Fails if any standalone script doesn't match the module. CI runs this on every push and pull request.
#>
[CmdletBinding()]
param(
    [switch]$Check
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$moduleRoot = Join-Path -Path $PSScriptRoot -ChildPath 'WindowsAdminScripts'
$repoRoot = Split-Path -Path $PSScriptRoot -Parent
$newLine = "`r`n"
. (Join-Path -Path $moduleRoot -ChildPath 'Private\Expand-Include.ps1')

function ConvertTo-Crlf([string]$Text) {
    return ($Text -replace "`r`n", "`n") -replace "`n", "`r`n"
}

function Get-ScriptAst([string]$File) {
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($File, [ref]$tokens, [ref]$errors)
    if ($errors) { throw "$File has syntax errors: $(($errors | ForEach-Object -Process { "line $($_.Extent.StartLineNumber): $($_.Message)" }) -join '; ')" }
    return $ast
}

function Get-CalledNames([System.Management.Automation.Language.Ast]$Ast) {
    $names = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, [StringComparer]::OrdinalIgnoreCase)
    foreach ($c in $Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
        $name = $c.GetCommandName()
        if ($name) { [void]$names.Add($name) }
    }
    return , $names
}

# ---- Private helpers: name -> definition text and the helpers it calls ----
$helpers = [ordered]@{}
foreach ($file in @(Get-ChildItem -Path (Join-Path -Path $moduleRoot -ChildPath 'Private') -Filter '*.ps1' -File | Sort-Object -Property Name)) {
    $ast = Get-ScriptAst -File $file.FullName
    $functions = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Parent -eq $ast.EndBlock }, $false))
    if ($functions.Count -eq 0) { throw "$($file.FullName) defines no function." }
    foreach ($f in @($functions | Where-Object -FilterScript { $_.Name -ne 'Expand-Include' })) {
        $helpers[$f.Name] = [pscustomobject]@{ Name = $f.Name; Text = ConvertTo-Crlf -Text $f.Extent.Text; Calls = Get-CalledNames -Ast $f.Body }
    }
}

function Get-NeededHelpers([System.Collections.Generic.HashSet[string]]$Calls) {
    # Every helper the script calls, and the helpers those call, in a stable order.
    $needed = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, [StringComparer]::OrdinalIgnoreCase)
    $queue = New-Object -TypeName 'System.Collections.Generic.Queue[string]'
    foreach ($c in $Calls) { if ($helpers.Contains($c)) { $queue.Enqueue($c) } }
    while ($queue.Count -gt 0) {
        $name = $queue.Dequeue()
        if (-not $needed.Add($name)) { continue }
        foreach ($c in $helpers[$name].Calls) { if ($helpers.Contains($c)) { $queue.Enqueue($c) } }
    }
    return @($helpers.Keys | Where-Object -FilterScript { $needed.Contains($_) })
}

# ---- Manifest check ----
$publicFiles = @(Get-ChildItem -Path (Join-Path -Path $moduleRoot -ChildPath 'Public') -Filter '*.ps1' -File -Recurse | Sort-Object -Property BaseName)
$manifest = Import-PowerShellDataFile -Path (Join-Path -Path $moduleRoot -ChildPath 'WindowsAdminScripts.psd1')
$listed = @($manifest.FunctionsToExport | Sort-Object)
$found = @($publicFiles | ForEach-Object -Process { $_.BaseName })
$problems = New-Object -TypeName 'System.Collections.Generic.List[string]'
if (Compare-Object -ReferenceObject $listed -DifferenceObject $found) {
    $problems.Add("FunctionsToExport in WindowsAdminScripts.psd1 ($($listed -join ', ')) doesn't match the files in Public ($($found -join ', ')).")
}
$formatFiles = @(Get-ChildItem -Path (Join-Path -Path $moduleRoot -ChildPath 'Formats') -Filter '*.Format.ps1xml' -File -ErrorAction SilentlyContinue | Sort-Object -Property Name)
$formats = @{}
foreach ($f in $formatFiles) { $formats[$f.Name -replace '\.Format\.ps1xml$', ''] = (ConvertTo-Crlf -Text ([IO.File]::ReadAllText($f.FullName))).Trim() }
$listedFormats = @($manifest['FormatsToProcess'] | Where-Object -FilterScript { $_ } | ForEach-Object -Process { Split-Path -Path $_ -Leaf } | Sort-Object)
if (Compare-Object -ReferenceObject $listedFormats -DifferenceObject @($formatFiles | ForEach-Object -Process { $_.Name })) {
    $problems.Add("FormatsToProcess in WindowsAdminScripts.psd1 doesn't match the files in Formats.")
}

# ---- Standalone scripts ----
foreach ($file in $publicFiles) {
    $category = Split-Path -Path (Split-Path -Path $file.FullName -Parent) -Leaf
    $name = $file.BaseName
    $source = ConvertTo-Crlf -Text (Expand-Include -Text ([IO.File]::ReadAllText($file.FullName)) -IncludeFolder (Join-Path -Path $moduleRoot -ChildPath 'Private\Include') -Source $file.Name)
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($source, [ref]$null, [ref]$null)
    if (-not $ast.ParamBlock) { throw "$($file.FullName) has no param block." }

    $insertAt = $ast.ParamBlock.Extent.EndOffset
    $namedBlocks = $ast.BeginBlock -or $ast.ProcessBlock -or $ast.DynamicParamBlock -or ($ast.EndBlock -and -not $ast.EndBlock.Unnamed)
    if ($namedBlocks) {
        # A script with begin, process and end blocks can't have code between them, so the helpers go at the start
        # of the begin block.
        if (-not $ast.BeginBlock) { throw "$($file.FullName) uses named blocks, so it needs a begin block for the shared helpers." }
        $insertAt = $source.IndexOf('{', $ast.BeginBlock.Extent.StartOffset) + 1
    }
    $needed = @(Get-NeededHelpers -Calls (Get-CalledNames -Ast $ast))
    $inline = ''
    if ($needed.Count -gt 0) {
        $inline = $newLine + $newLine + '#region Shared helpers (from Module/WindowsAdminScripts/Private)' + $newLine
        $inline += (($needed | ForEach-Object -Process { $helpers[$_].Text }) -join ($newLine + $newLine)) + $newLine
        if ($needed -contains 'Register-OutputFormat') {
            # The table views for the types this script outputs.
            $types = @([regex]::Matches($source, "(?:PSTypeName\s*=|Register-OutputFormat\s+-TypeName)\s*'([\w.]+)'") | ForEach-Object -Process { $_.Groups[1].Value } | Select-Object -Unique | Sort-Object)
            $inline += $newLine + '$OutputFormats = @{' + $newLine
            foreach ($type in $types) {
                if (-not $formats.ContainsKey($type)) { throw "$($file.FullName) outputs $type, but Formats has no $type.Format.ps1xml." }
                $inline += "    '$type' = @'" + $newLine + $formats[$type] + $newLine + "'@" + $newLine
            }
            $inline += '}' + $newLine
        }
        $inline += '#endregion'
    }

    $header = "# This file is generated from Module/WindowsAdminScripts/Public/$category/$name.ps1 by Module/build.ps1." + $newLine +
              "# Don't edit it here. Make the change in the module and run the build again." + $newLine + $newLine
    $output = $header + $source.Substring(0, $insertAt) + $inline + $source.Substring($insertAt)

    $target = Join-Path -Path $repoRoot -ChildPath "$category\$name\$name.ps1"
    $current = if (Test-Path -LiteralPath $target -PathType Leaf) { ConvertTo-Crlf -Text ([IO.File]::ReadAllText($target)) } else { $null }
    if ($current -ceq $output) {
        Write-Host -Object "Up to date: $category\$name\$name.ps1"
        continue
    }
    if ($Check) {
        $problems.Add("$category\$name\$name.ps1 doesn't match the module. Run Module\build.ps1 and commit the result.")
        continue
    }
    $folder = Split-Path -Path $target -Parent
    if (-not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder -Force | Out-Null }
    [IO.File]::WriteAllText($target, $output, (New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false))
    Write-Host -Object "Built: $category\$name\$name.ps1" -ForegroundColor Green
}

if ($problems.Count -gt 0) {
    foreach ($p in $problems) { Write-Host -Object $p -ForegroundColor Red }
    throw "The build check failed with $($problems.Count) problem(s)."
}
