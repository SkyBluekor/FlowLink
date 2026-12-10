# Disposable disabled service; the fixture is never started.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\ServiceRegistration.ps1')
$name = 'FlowLinkPathTest_' + [guid]::NewGuid().ToString('N')
$exe = Join-Path $env:ProgramFiles 'FlowLink Path Test\NotExecuted.exe'
$expected = '"' + $exe + '"'
try {
    # Direct PowerShell cmdlet must preserve quotes even under Windows PS 5.1.
    New-Service -Name $name -BinaryPathName $expected -StartupType Disabled | Out-Null
    Repair-KnownServiceRegistration $name $exe
    # A legacy unquoted registration is reproduced on a disabled, never-run fixture.
    $legacy = Invoke-CimMethod -InputObject (Get-ServiceRegistration $name) -MethodName Change -Arguments @{PathName=$exe}
    if ($legacy.ReturnValue -ne 0) { throw 'Could not set disabled legacy fixture.' }
    if ((Get-ServiceRegistration $name).PathName -cne $exe) { throw 'Legacy fixture not reproduced.' }
    Repair-KnownServiceRegistration $name $exe
    $actual = Get-ServiceRegistration $name
    if ($actual.PathName -cne $expected -or $actual.StartMode -ne 'Disabled') { throw 'Path repair or startup-mode preservation failed.' }
    $rejected = $false
    try { Repair-KnownServiceRegistration $name ($exe + '.other') } catch { $rejected = $true }
    if (-not $rejected -or (Get-ServiceRegistration $name).PathName -cne $expected) { throw 'Unexpected path not rejected.' }
    Write-Host "Service path checks passed under PowerShell $($PSVersionTable.PSVersion); no fixture executed."
} finally {
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
        & sc.exe delete $name | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Could not remove disabled test fixture.' }
    }
}
