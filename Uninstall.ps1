$ErrorActionPreference = 'Stop'
if (Get-Process -Name FlowLink -ErrorAction SilentlyContinue) { throw 'Close FlowLink before uninstalling.' }
foreach ($dir in @([Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('DesktopDirectory'))) {
    if ($dir) { $link = Join-Path $dir 'FlowLink.lnk'; if (Test-Path -LiteralPath $link) { Remove-Item -LiteralPath $link -Force } }
}
$exe = Join-Path (Join-Path $env:LOCALAPPDATA 'FlowLink') 'FlowLink.exe'
if (Test-Path -LiteralPath $exe) { Remove-Item -LiteralPath $exe -Force }

Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'FlowLink' -ErrorAction SilentlyContinue
