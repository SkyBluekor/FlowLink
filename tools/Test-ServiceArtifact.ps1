# Read-only release artifact validation. Does NOT install, elevate or run it.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Path,
    [Parameter(Mandatory=$true)][string]$ExpectedSha256,
    [Parameter(Mandatory=$true)][string]$ExpectedSignerThumbprint
)
$ErrorActionPreference = 'Stop'
if ($ExpectedSha256 -notmatch '^[0-9A-Fa-f]{64}$' -or
    $ExpectedSignerThumbprint -notmatch '^[0-9A-Fa-f]{40}$') {
    throw 'A trusted SHA-256 digest and signer certificate thumbprint are required.'
}
$item = Get-Item -LiteralPath $Path -Force
if ($item.PSProvider.Name -ne 'FileSystem' -or $item.PSIsContainer -or
    ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or
    $item.Name -ne 'FlowLinkService.exe') {
    throw 'Expected a regular FlowLinkService.exe artifact.'
}
if ($item.FullName.StartsWith('\\')) {
    throw 'Network paths are not accepted.'
}
# Reject reparse-point ancestors. This is an artifact check only, not a
# proof of ownership/ACLs or a substitute for an atomic protected installer.
$parent = $item.Directory
while ($null -ne $parent) {
    if (($parent.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Artifact ancestors must not be reparse points.'
    }
    $parent = $parent.Parent
}
$actual = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
if ($actual -ne $ExpectedSha256) { throw 'Artifact hash mismatch.' }
$sig = Get-AuthenticodeSignature -LiteralPath $item.FullName
if ($sig.Status -ne 'Valid' -or $null -eq $sig.SignerCertificate) {
    throw 'No valid Authenticode signature.'
}
if ($sig.SignerCertificate.Thumbprint -ne $ExpectedSignerThumbprint) {
    throw 'Unexpected publisher certificate.'
}
[pscustomobject]@{
    Artifact = $item.Name
    SHA256 = $actual
    Signer = $sig.SignerCertificate.Thumbprint
    Result = 'ArtifactVerifiedOnly'
}
