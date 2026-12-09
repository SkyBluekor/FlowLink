$ErrorActionPreference = 'Stop'
$check = Join-Path $PSScriptRoot 'Test-ServiceArtifact.ps1'
$dir = Join-Path ([System.IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
function Assert-Rejected([scriptblock]$Action) {
    $rejected = $false
    try { & $Action | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Artifact unexpectedly accepted.' }
}
try {
    $file = Join-Path $dir 'FlowLinkService.exe'
    [IO.File]::WriteAllText($file, 'not a signed executable')
    $digest = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    $pin = 'A' * 40
    Assert-Rejected { & $check -Path $file -ExpectedSha256 $digest -ExpectedSignerThumbprint $pin }
    Assert-Rejected { & $check -Path $file -ExpectedSha256 ('B'*64) -ExpectedSignerThumbprint $pin }
    Assert-Rejected { & $check -Path $file -ExpectedSha256 $digest -ExpectedSignerThumbprint 'invalid' }
    Assert-Rejected { & $check -Path $dir -ExpectedSha256 $digest -ExpectedSignerThumbprint $pin }
    Write-Host 'Service artifact rejection checks passed.'
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force
}
