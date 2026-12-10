# Service registration helpers used only by the explicitly approved machine
# installer/updater. Never relax the service account, ACL or input permissions.
function Get-ExpectedServiceCommand([string]$Executable) {
    if (-not [IO.Path]::IsPathRooted($Executable) -or $Executable.Contains('"')) {
        throw 'Invalid expected executable path.'
    }
    return '"' + $Executable + '"'
}

function Get-ServiceRegistration([string]$Name) {
    if ($Name -notmatch '^[A-Za-z0-9_-]+$') { throw 'Invalid service name.' }
    return Get-CimInstance -ClassName Win32_Service -Filter ("Name='" + $Name + "'") -ErrorAction Stop
}

function Assert-KnownServiceRegistration($Registration, [string]$Executable, [switch]$AllowLegacyUnquoted) {
    if (-not $Registration) { throw 'Service registration missing.' }
    if ($Registration.StartName -notin @('LocalSystem', 'NT AUTHORITY\SYSTEM') -or $Registration.ServiceType -ne 'Own Process') {
        throw 'Unexpected existing service account or type. No changes made.'
    }
    $expected = Get-ExpectedServiceCommand $Executable
    if ($Registration.PathName -ceq $expected) { return }
    if ($AllowLegacyUnquoted -and $Registration.PathName -ceq $Executable) { return }
    throw 'Unexpected existing service executable or arguments. No changes made.'
}

function Repair-KnownServiceRegistration([string]$Name, [string]$Executable) {
    $registration = Get-ServiceRegistration $Name
    Assert-KnownServiceRegistration $registration $Executable -AllowLegacyUnquoted
    if ($registration.State -ne 'Stopped') { throw 'Stop the service before repairing its registration.' }
    $expected = Get-ExpectedServiceCommand $Executable
    if ($registration.PathName -cne $expected) {
        # CIM passes the path as a string, not as a native sc.exe argument.
        # Only the known legacy unquoted path is repaired; all other settings
        # remain unchanged.
        $result = Invoke-CimMethod -InputObject $registration -MethodName Change -Arguments @{ PathName = $expected } -ErrorAction Stop
        if ($result.ReturnValue -ne 0) { throw ("Service registration change failed: " + $result.ReturnValue) }
    }
    $actual = Get-ServiceRegistration $Name
    Assert-KnownServiceRegistration $actual $Executable
    $raw = (Get-ItemProperty -LiteralPath ("HKLM:\SYSTEM\CurrentControlSet\Services\" + $Name) -Name ImagePath -ErrorAction Stop).ImagePath
    if ($raw -cne $expected) { throw 'Service ImagePath verification failed; refusing to start.' }
}
