# CI-only isolated smoke test; never install a preview on a user's PC.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows') {
    throw 'Service lifecycle smoke test is limited to the disposable Windows CI runner.'
}
$name = 'FlowLinkServicePreview'
$exe = (Get-Item -LiteralPath (Join-Path (Get-Location) 'FlowLinkService.exe')).FullName
if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
    throw 'Unexpected existing preview service; refusing to modify it.'
}
function Wait-State([string]$wanted) {
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    do {
        $state = (Get-Service -Name $name -ErrorAction Stop).Status.ToString()
        if ($state -eq $wanted) { return }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Expected $wanted; got $state"
}
$probe = (Get-Item -LiteralPath (Join-Path (Get-Location) 'FlowLinkServiceStatus.exe')).FullName
function Assert-Probe([string]$wanted) {
    $actual = (& $probe | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $actual -ne $wanted) {
        throw "Service status probe expected $wanted; got $actual"
    }
}
Assert-Probe 'unavailable'
$created = $false
try {
    # Low-privilege account, demand start, isolated temporary runner only.
    & sc.exe create $name binPath= ('"' + $exe + '"') start= demand obj= 'NT AUTHORITY\LocalService'
    if ($LASTEXITCODE -ne 0) { throw 'SCM create failed' }
    $created = $true
    & sc.exe start $name
    if ($LASTEXITCODE -ne 0) { throw 'SCM start failed' }
    Wait-State 'Running'
    Assert-Probe 'running'
    & sc.exe stop $name
    if ($LASTEXITCODE -ne 0) { throw 'SCM stop failed' }
    Wait-State 'Stopped'
    Assert-Probe 'stopped'
    & sc.exe start $name
    if ($LASTEXITCODE -ne 0) { throw 'SCM restart failed' }
    Wait-State 'Running'
    Assert-Probe 'running'
    & sc.exe stop $name
    if ($LASTEXITCODE -ne 0) { throw 'SCM second stop failed' }
    Wait-State 'Stopped'
    Assert-Probe 'stopped'
    Write-Host 'Preview service lifecycle and status probe passed.'
} finally {
    if ($created) {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Stopped') {
            & sc.exe stop $name
            Wait-State 'Stopped'
        }
        & sc.exe delete $name
        if ($LASTEXITCODE -ne 0) { throw 'CI service cleanup failed' }
    }
}
