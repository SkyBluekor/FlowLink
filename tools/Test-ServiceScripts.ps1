$ErrorActionPreference = 'Stop'
$files = @(
    'Install.ps1',
    'Uninstall.ps1',
    'Install-ServiceMode.ps1',
    'Remove-ServiceMode.ps1',
    'FlowLinkUpdate.ps1',
    'ServiceRegistration.ps1',
    'tools\Test-ServiceRegistration.ps1'
)
foreach ($name in $files) {
    $path = Join-Path $PSScriptRoot ('..\' + $name)
    $tokens = $null
    $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors) | Out-Null
    if ($errors.Count -gt 0) {
        $details = ($errors | ForEach-Object { $_.Message + ' at ' + $_.Extent.StartLineNumber }) -join '; '
        throw "PowerShell syntax error in $name : $details"
    }
}
Write-Host 'All install, remove and update scripts parsed successfully.'
