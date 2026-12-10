$ErrorActionPreference = 'Stop'
$serviceName = 'FlowLinkService'
$source = $PSScriptRoot
$appSource = Join-Path $source 'FlowLink.exe'
$serviceSource = Join-Path $source 'FlowLinkService.exe'
$updaterSource = Join-Path $source 'FlowLinkUpdate.ps1'
$registrationSource = Join-Path $source 'ServiceRegistration.ps1'
foreach ($file in @($appSource, $serviceSource, $updaterSource, $registrationSource)) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing package file: $file" }
    $item = Get-Item -LiteralPath $file -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Reparse-point package file rejected: $file" }
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $args = '-NoProfile -ExecutionPolicy Bypass -File "' + $PSCommandPath + '"'
    $elevated = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $args -Wait -PassThru
    exit $elevated.ExitCode
}
if (Get-Process -Name FlowLink -ErrorAction SilentlyContinue) {
    throw 'Close FlowLink on this PC before installing service mode. Use tray > Full Exit.'
}
$dest = Join-Path $env:ProgramFiles 'FlowLink'
. $registrationSource
$serviceExe = Join-Path $dest 'FlowLinkService.exe'
$registered = Get-ServiceRegistration $serviceName
if ($registered) { Assert-KnownServiceRegistration $registered $serviceExe -AllowLegacyUnquoted }
if (Test-Path -LiteralPath $dest) {
    $existing = Get-Item -LiteralPath $dest -Force
    if (($existing.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Existing FlowLink install path is a reparse point.' }
}
New-Item -ItemType Directory -Path $dest -Force | Out-Null
# Remove stale explicit grants from any previous machine install before granting the protected ACL.
& icacls.exe $dest /reset /T /C | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not reset stale FlowLink install permissions.' }
& icacls.exe $dest /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not protect the FlowLink install directory.' }
$service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($service) {
    if ($service.Status -ne 'Stopped') {
        Stop-Service -Name $serviceName -Force
        (Get-Service -Name $serviceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20))
    }
}
Copy-Item -LiteralPath $appSource -Destination (Join-Path $dest 'FlowLink.exe') -Force
Copy-Item -LiteralPath $serviceSource -Destination (Join-Path $dest 'FlowLinkService.exe') -Force
Copy-Item -LiteralPath $updaterSource -Destination (Join-Path $dest 'FlowLinkUpdate.ps1') -Force
Copy-Item -LiteralPath $registrationSource -Destination (Join-Path $dest 'ServiceRegistration.ps1') -Force
$registryPath = 'HKLM:\SOFTWARE\FlowLink\SecureInput'
New-Item -Path $registryPath -Force | Out-Null
foreach ($name in @('Enabled','ElevatedWindows','UAC','LockScreen','Revision')) {
    if ($null -eq (Get-ItemProperty -Path $registryPath -Name $name -ErrorAction SilentlyContinue)) {
        New-ItemProperty -Path $registryPath -Name $name -PropertyType DWord -Value $(if ($name -eq 'Revision') { 1 } else { 0 }) -Force | Out-Null
    }
}
$binPath = Get-ExpectedServiceCommand $serviceExe
if (-not $service) {
    New-Service -Name $serviceName -BinaryPathName $binPath -StartupType Automatic -DisplayName 'FlowLink Privileged Input Service' -Description 'Optional, consent-controlled local input broker for FlowLink.' -ErrorAction Stop | Out-Null
}
Repair-KnownServiceRegistration $serviceName $serviceExe
Start-Service -Name $serviceName
(Get-Service -Name $serviceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(20))
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
New-Item -Path $runKey -Force | Out-Null
Set-ItemProperty -Path $runKey -Name 'FlowLink' -Value ('"' + (Join-Path $dest 'FlowLink.exe') + '"')
$shell = New-Object -ComObject WScript.Shell
$programs = [Environment]::GetFolderPath('Programs')
$shortcut = $shell.CreateShortcut((Join-Path $programs 'FlowLink.lnk'))
$shortcut.TargetPath = Join-Path $dest 'FlowLink.exe'
$shortcut.WorkingDirectory = $dest
$shortcut.Description = 'FlowLink - PC input and clipboard sharing'
$shortcut.IconLocation = (Join-Path $dest 'FlowLink.exe') + ',0'
$shortcut.Save()
$appExe = Join-Path $dest 'FlowLink.exe'
# Launch through the existing medium-integrity Explorer shell, not from this elevated installer.
Start-Process -FilePath (Join-Path $env:WINDIR 'explorer.exe') -ArgumentList ('"' + $appExe + '"')
Write-Host 'FlowLink machine install completed. Elevated-window, UAC and lock-screen scopes remain OFF until explicitly enabled in Advanced Input settings.'
