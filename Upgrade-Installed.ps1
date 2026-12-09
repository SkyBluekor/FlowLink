$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$target = Join-Path $env:LOCALAPPDATA 'FlowLink\FlowLink.exe'
if (-not (Test-Path -LiteralPath $target -PathType Leaf)) { throw 'Existing FlowLink installation not found.' }
if (Get-Process -Name FlowLink -ErrorAction SilentlyContinue) { throw 'Use the tray Full Exit command, then run this script again. Do not uninstall.' }
$versionLine = Get-Content -LiteralPath version.go | Where-Object { $_ -match '^const appVersion = "[0-9]+\.[0-9]+\.[0-9]+"$' }
if ($versionLine -notmatch '"([0-9]+\.[0-9]+\.[0-9]+)"') { throw 'Cannot read repository version.' }
$tag = 'v' + $Matches[1]
$dir = Join-Path (Split-Path -Parent $target) ('update-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
$payload = Join-Path $dir 'FlowLink.exe'
$ready = Join-Path $dir 'ready'
$backup = $target + '.previous'
$child = $null
$swapped = $false
try {
  $release = $null
  try { $release = Invoke-RestMethod -Uri ('https://api.github.com/repos/SkyBluekor/FlowLink/releases/tags/' + $tag) -Headers @{ 'User-Agent' = 'FlowLink-bootstrap' } -TimeoutSec 20 } catch {
    if (-not (Get-Command go -ErrorAction SilentlyContinue)) { throw 'No published release available. Go is required for the one-time local build, or retry after the GitHub release is published.' }
  }
  if ($release) {
    $asset = @($release.assets | Where-Object { $_.name -eq 'FlowLink.exe' })
    $url = 'https://github.com/SkyBluekor/FlowLink/releases/download/' + $tag + '/FlowLink.exe'
    if ($release.draft -or $release.prerelease -or $asset.Count -ne 1 -or $asset[0].browser_download_url -ne $url -or $asset[0].digest -notmatch '^sha256:[a-fA-F0-9]{64}$' -or $asset[0].size -le 0 -or $asset[0].size -gt 32MB) { throw 'Release asset validation failed.' }
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $payload -TimeoutSec 90
    if ((Get-Item -LiteralPath $payload).Length -ne $asset[0].size -or (Get-FileHash -LiteralPath $payload -Algorithm SHA256).Hash -ne $asset[0].digest.Substring(7)) { throw 'Downloaded EXE failed verification.' }
  } else {
    Write-Host 'Building the checked-out source locally.'
    $env:GOOS='windows'; $env:GOARCH='amd64'; $env:CGO_ENABLED='0'
    go test ./...
    if ($LASTEXITCODE -ne 0) { throw 'Tests failed.' }
    go build -trimpath '-ldflags=-H=windowsgui -s -w' -o $payload .
    if ($LASTEXITCODE -ne 0) { throw 'Build failed.' }
  }
  if (Get-Process -Name FlowLink -ErrorAction SilentlyContinue) { throw 'FlowLink was started during preparation; exit it and retry.' }
  if (Test-Path -LiteralPath $backup) { Remove-Item -LiteralPath $backup -Force }
  Move-Item -LiteralPath $target -Destination $backup
  $swapped=$true
  Move-Item -LiteralPath $payload -Destination $target
  $child=Start-Process -FilePath $target -ArgumentList @('--update-health', ('"'+$ready+'"')) -PassThru
  $deadline=(Get-Date).AddSeconds(30)
  while ((Get-Date) -lt $deadline) {
    $child.Refresh()
    if ($child.HasExited) { throw 'New app exited unexpectedly.' }
    if (Test-Path -LiteralPath $ready) {
      Start-Sleep -Seconds 2
      $child.Refresh()
      if ($child.HasExited) { throw 'New app exited after initialization.' }
      Write-Host "FlowLink $tag updated; existing settings and shortcuts preserved."
      return
    }
    Start-Sleep -Milliseconds 250
  }
  throw 'Startup health check timed out.'
} catch {
  if ($swapped) {
    if ($child -and -not $child.HasExited) { Stop-Process -Id $child.Id -Force; $child.WaitForExit(5000) | Out-Null }
    if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Force }
    Move-Item -LiteralPath $backup -Destination $target
    Start-Process -FilePath $target
  }
  throw
} finally {
  Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
}
