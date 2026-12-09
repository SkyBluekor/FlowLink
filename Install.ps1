$ErrorActionPreference = 'Stop'
$dest = Join-Path $env:LOCALAPPDATA 'FlowLink'
$exe = Join-Path $dest 'FlowLink.exe'
if (Get-Process -Name FlowLink -ErrorAction SilentlyContinue) { throw 'Use FlowLink Full Exit (or tray Exit) on this PC before installing or updating.' }
New-Item -ItemType Directory -Path $dest -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'FlowLink.exe') -Destination $exe -Force
$shell = New-Object -ComObject WScript.Shell
$programs = [Environment]::GetFolderPath('Programs')
$desktop = [Environment]::GetFolderPath('DesktopDirectory')
foreach ($dir in @($programs, $desktop)) {
    if ($dir -and (Test-Path -LiteralPath $dir)) {
        $shortcut = $shell.CreateShortcut((Join-Path $dir 'FlowLink.lnk'))
        $shortcut.TargetPath = $exe
        $shortcut.WorkingDirectory = $dest
        $shortcut.Description = 'FlowLink - PC input and clipboard sharing'
        $shortcut.IconLocation = $exe + ',0'
        $shortcut.Save()
    }
}
Start-Process -FilePath $exe
