param(
    [Parameter(Mandatory = $true)][string] $ZipPath
)

# Review changes to public-core-files.txt separately. Never regenerate it from a candidate.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$source = (Resolve-Path (Join-Path $PSScriptRoot '../src/plugin')).Path
$expected = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($path in [IO.File]::ReadAllLines((Join-Path $PSScriptRoot 'public-core-files.txt'))) {
    if ($path -cnotmatch '^(?:(?:assets|includes|resources|languages)/[A-Za-z0-9_./-]+|CHANGELOG\.md|LICENSE|readme\.txt|SECURITY\.md|shield-x\.php|THIRD_PARTY\.txt|uninstall\.php)$' -or
        $path -match '(^|/)(\.|addons/|extensions/|update-server/)|\.(zip|key|sql|log|bak)$' -or
        !$expected.Add("xerotact-shield-x-security/$path")) {
        throw "Invalid public Core allowlist entry: $path"
    }
}
$private = @{}
$privateRoot = Join-Path $source 'addons'
foreach ($file in Get-ChildItem -LiteralPath $privateRoot -Recurse -Force -File) {
    # Core and the updater must share this public verification key.
    if ($file.FullName -eq (Join-Path $privateRoot 'shieldx-updates/keys/package-signing-public.pem')) { continue }
    $private[(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash] = $true
}
if ($private.Count -eq 0) { throw 'No commercial sources available for comparison.' }

$archive = [IO.Compression.ZipFile]::OpenRead($ZipPath)
$sha = [Security.Cryptography.SHA256]::Create()
try {
    foreach ($entry in $archive.Entries) {
        $name = $entry.FullName
        if (!$expected.Remove($name)) { throw "Unapproved or duplicate public Core path: $name" }
        $original = Get-Item -LiteralPath (Join-Path $source $name.Substring($name.IndexOf('/') + 1))
        if ($original.Length -ne $entry.Length -or ($original.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Unexpected Core source or size: $name"
        }
        $stream = $entry.Open()
        try { $hash = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') }
        finally { $stream.Dispose() }
        if ($private.ContainsKey($hash) -or $hash -ne (Get-FileHash -LiteralPath $original.FullName -Algorithm SHA256).Hash) {
            throw "Private or modified content in public Core package: $name"
        }
        $text = [IO.File]::ReadAllText($original.FullName)
        if ($text -match '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|namespace\s+ShieldX[A-Za-z]+(?:\\|;)|Module ID:\s*shieldx-|SHIELDX_(?:LICENSE_KEY|UPDATE_SECRET)\s*=\s*\S+') {
            throw "Commercial module or secret marker in public Core package: $name"
        }
    }
    if ($expected.Count -ne 0) { throw 'Public Core package is incomplete.' }
    Write-Host "Verified $($archive.Entries.Count) approved public Core files."
} finally {
    $sha.Dispose()
    $archive.Dispose()
}
