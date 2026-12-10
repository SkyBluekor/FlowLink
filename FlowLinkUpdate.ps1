param(
    [Parameter(Mandatory=$true)][int]$ParentPid,
    [Parameter(Mandatory=$true)][string]$ExpectedVersion
)
$ErrorActionPreference = 'Stop'
$repo = 'SkyBluekor/FlowLink'
$installDir = Join-Path $env:ProgramFiles 'FlowLink'
$scriptPath = Join-Path $installDir 'FlowLinkUpdate.ps1'
if (-not [string]::Equals([IO.Path]::GetFullPath($PSCommandPath), [IO.Path]::GetFullPath($scriptPath), [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Updater must run from the protected FlowLink installation directory.'
}
$dirItem = Get-Item -LiteralPath $installDir -Force
if (($dirItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Install directory reparse point rejected.' }
$registrationHelper = Join-Path $installDir 'ServiceRegistration.ps1'
$helperItem = Get-Item -LiteralPath $registrationHelper -Force
if (($helperItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Registration helper reparse point rejected.' }
. $registrationHelper
$serviceExe = Join-Path $installDir 'FlowLinkService.exe'
$log = Join-Path $installDir 'update.log'
function Note([string]$message) { try { Add-Content -LiteralPath $log -Value ((Get-Date -Format o) + ' ' + $message) } catch {} }
function Wait-Service([string]$wanted) {
    $svc = Get-Service -Name 'FlowLinkService' -ErrorAction Stop
    $svc.WaitForStatus($wanted, [TimeSpan]::FromSeconds(30))
}
$guid = [guid]::NewGuid().ToString('N')
$stage = Join-Path $installDir ('.update-' + $guid)
$backup = Join-Path $installDir ('.backup-' + $guid)
$swapped = $false
$serviceStopped = $false
$appStarted = $false
try {
    $parent = Get-Process -Id $ParentPid -ErrorAction SilentlyContinue
    if ($parent -and -not $parent.WaitForExit(30000)) { throw 'FlowLink did not close before update.' }
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -Headers @{ 'User-Agent'='FlowLink-Updater'; 'Accept'='application/vnd.github+json' } -TimeoutSec 45
    if ($release.draft -or $release.prerelease -or $release.tag_name -ne ('v' + $ExpectedVersion)) {
        throw 'The requested release is no longer the latest stable release.'
    }
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    New-Item -ItemType Directory -Path $backup -Force | Out-Null
    $assets = @{}
    foreach ($name in @('FlowLink.exe','FlowLinkService.exe')) {
        $matches = @($release.assets | Where-Object { $_.name -eq $name })
        if ($matches.Count -ne 1) { throw "Release asset missing or duplicated: $name" }
        $asset = $matches[0]
        $expectedUrl = "https://github.com/$repo/releases/download/$($release.tag_name)/$name"
        if ($asset.browser_download_url -ne $expectedUrl -or $asset.size -le 0 -or $asset.size -gt 33554432 -or $asset.digest -notmatch '^sha256:[0-9a-fA-F]{64}$') {
            throw "Release asset metadata rejected: $name"
        }
        $dest = Join-Path $stage $name
        Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $dest -Headers @{ 'User-Agent'='FlowLink-Updater' } -TimeoutSec 90
        if ((Get-Item -LiteralPath $dest).Length -ne $asset.size) { throw "Size mismatch: $name" }
        $hash = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($hash -ne $asset.digest.Substring(7).ToLowerInvariant()) { throw "SHA256 mismatch: $name" }
        $assets[$name] = $dest
    }
    foreach ($name in @('FlowLink.exe','FlowLinkService.exe')) {
        $target = Join-Path $installDir $name
        if (-not (Test-Path -LiteralPath $target -PathType Leaf)) { throw "Installed file missing: $name" }
        $item = Get-Item -LiteralPath $target -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Installed file reparse point rejected: $name" }
        Copy-Item -LiteralPath $target -Destination (Join-Path $backup $name) -Force
    }
    Assert-KnownServiceRegistration (Get-ServiceRegistration 'FlowLinkService') $serviceExe -AllowLegacyUnquoted
    $svc = Get-Service -Name 'FlowLinkService' -ErrorAction Stop
    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name 'FlowLinkService' -Force
        Wait-Service 'Stopped'
    }
    $serviceStopped = $true
    Repair-KnownServiceRegistration 'FlowLinkService' $serviceExe
    $left = @(Get-Process -Name FlowLink -ErrorAction SilentlyContinue)
    if ($left.Count -gt 0) { throw 'Another FlowLink process is still running. Close it and retry.' }
    foreach ($name in @('FlowLink.exe','FlowLinkService.exe')) {
        Copy-Item -LiteralPath $assets[$name] -Destination (Join-Path $installDir ($name + '.incoming')) -Force
        $stagedHash = (Get-FileHash -LiteralPath (Join-Path $installDir ($name + '.incoming')) -Algorithm SHA256).Hash
        $sourceHash = (Get-FileHash -LiteralPath $assets[$name] -Algorithm SHA256).Hash
        if ($stagedHash -ne $sourceHash) { throw "Staging verification failed: $name" }
    }
    foreach ($name in @('FlowLink.exe','FlowLinkService.exe')) {
        Move-Item -LiteralPath (Join-Path $installDir $name) -Destination (Join-Path $backup $name) -Force
        Move-Item -LiteralPath (Join-Path $installDir ($name + '.incoming')) -Destination (Join-Path $installDir $name) -Force
    }
    $swapped = $true
    Start-Service -Name 'FlowLinkService'
    Wait-Service 'Running'
    $appExe = Join-Path $installDir 'FlowLink.exe'
    Start-Process -FilePath (Join-Path $env:WINDIR 'explorer.exe') -ArgumentList ('"' + $appExe + '"')
    Start-Sleep -Seconds 5
    $app = Get-Process -Name FlowLink -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $app) { throw 'Updated FlowLink did not start.' }
    Start-Sleep -Seconds 5
    $app.Refresh()
    if ($app.HasExited) { throw 'Updated FlowLink exited during startup.' }
    $appStarted = $true
    Note "Updated to $ExpectedVersion; service and app startup verified."
    Remove-Item -LiteralPath $backup -Recurse -Force
    Remove-Item -LiteralPath $stage -Recurse -Force
    exit 0
} catch {
    Note ('Update failed: ' + $_.Exception.Message)
    if ($appStarted) {
        Get-Process -Name FlowLink -ErrorAction SilentlyContinue | Stop-Process -Force
        Start-Sleep -Milliseconds 500
    }
    if ($swapped) {
        try {
            if ((Get-Service -Name 'FlowLinkService').Status -ne 'Stopped') { Stop-Service -Name 'FlowLinkService' -Force; Wait-Service 'Stopped' }
        } catch {}
        foreach ($name in @('FlowLink.exe','FlowLinkService.exe')) {
            $target = Join-Path $installDir $name
            if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Force }
            Move-Item -LiteralPath (Join-Path $backup $name) -Destination $target -Force
        }
    }
    if ($serviceStopped) {
        try { Assert-KnownServiceRegistration (Get-ServiceRegistration 'FlowLinkService') $serviceExe; Start-Service -Name 'FlowLinkService'; Wait-Service 'Running' } catch { Note ('Service rollback restart failed: ' + $_.Exception.Message) }
    }
    if (-not (Get-Process -Name FlowLink -ErrorAction SilentlyContinue)) {
        try { Start-Process -FilePath (Join-Path $env:WINDIR 'explorer.exe') -ArgumentList ('"' + (Join-Path $installDir 'FlowLink.exe') + '"') } catch {}
    }
    Note 'Rollback attempted; previous app and service binaries restored where possible.'
    exit 1
} finally {
    Remove-Item -LiteralPath (Join-Path $installDir 'FlowLink.exe.incoming') -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path $installDir 'FlowLinkService.exe.incoming') -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $backup) {
        # Preserve backups on failure for recovery; remove only after success above.
    }
}
