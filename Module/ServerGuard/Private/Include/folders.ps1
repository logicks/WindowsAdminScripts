    function Read-Folder([string]$Path, [string[]]$Exclude = @()) {
        # Lists one folder: its files, and the subfolders to walk next. Subfolders named in $Exclude and reparse
        # points (junctions, symbolic links) are left out. [IO.DirectoryInfo] is many times faster than
        # Get-ChildItem on big trees. Returns $null when the folder can't be read.
        # .NET resolves a relative path from the process folder, not the PowerShell location, so resolve it here.
        if (-not [IO.Path]::IsPathRooted($Path)) { $Path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path) }
        try { $entries = (New-Object -TypeName System.IO.DirectoryInfo -ArgumentList $Path).GetFileSystemInfos() }
        catch { Write-Verbose -Message "Skipped $Path ($($_.Exception.Message))"; return $null }
        $files = New-Object -TypeName 'System.Collections.Generic.List[System.IO.FileInfo]'
        $folders = New-Object -TypeName 'System.Collections.Generic.List[string]'
        foreach ($e in $entries) {
            if ($e -is [System.IO.FileInfo]) { $files.Add($e); continue }
            if ($Exclude -contains $e.Name) { continue }
            if ($e.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
            $folders.Add($e.FullName)
        }
        return [pscustomobject]@{ Path = $Path; Files = $files.ToArray(); Folders = $folders.ToArray() }
    }

    function Get-FolderTree([string[]]$Root, [string[]]$Exclude = @()) {
        # Every folder under the roots, one Read-Folder result at a time, for scans that look at a folder's files
        # together. A folder is read once, also when the roots overlap.
        $stack = New-Object -TypeName 'System.Collections.Generic.Stack[string]'
        # Folder names ignore case on Windows only.
        $comparer = if ([IO.Path]::DirectorySeparatorChar -eq '\') { [StringComparer]::OrdinalIgnoreCase } else { [StringComparer]::Ordinal }
        $seen = New-Object -TypeName 'System.Collections.Generic.HashSet[string]' -ArgumentList @(, $comparer)
        foreach ($r in $Root) { $stack.Push($r) }
        while ($stack.Count -gt 0) {
            $path = $stack.Pop()
            if (-not $seen.Add($path.TrimEnd('\', '/'))) { continue }
            $folder = Read-Folder -Path $path -Exclude $Exclude
            if (-not $folder) { continue }
            foreach ($d in $folder.Folders) { $stack.Push($d) }
            $folder
        }
    }

    function Get-FolderFile([string[]]$Root, [string[]]$Exclude = @()) {
        # Every file under the roots.
        Get-FolderTree -Root $Root -Exclude $Exclude | ForEach-Object { $_.Files }
    }
