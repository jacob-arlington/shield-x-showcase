# Offline regression cases. Only synthetic content enters the disposable ZIPs.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$fixture = Join-Path $temp ('shieldx-public-check-' + [Guid]::NewGuid().ToString('N'))
$source = Join-Path $fixture 'src/plugin'
$scripts = Join-Path $fixture 'scripts'
$guard = Join-Path $scripts 'verify-public-core.ps1'
$zip = Join-Path $fixture 'candidate.zip'
$root = 'xerotact-shield-x-security'
try {
    New-Item -Type Directory -Path $scripts,(Join-Path $source 'addons/sample') -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'verify-public-core.ps1') -Destination $guard
    'shield-x.php' | Set-Content (Join-Path $scripts 'public-core-files.txt') -Encoding ASCII
    [IO.File]::WriteAllText((Join-Path $source 'addons/sample/module.js'), 'syntheticPrivateCode()')
    foreach ($case in 'clean','renamed','embedded','key','extra','duplicate','missing','modified') {
        $path = Join-Path $source 'shield-x.php'
        $payload = switch ($case) {
            'renamed' { 'syntheticPrivateCode()' }
            'embedded' { '<?php namespace ShieldXSample; class Sample {}' }
            'key' { '-----BEGIN PRIVATE KEY-----' }
            default { '<?php // public' }
        }
        [IO.File]::WriteAllText($path, $payload)
        $archive = [IO.Compression.ZipFile]::Open($zip, [IO.Compression.ZipArchiveMode]::Create)
        try {
            if ($case -ne 'missing') {
                [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $path, "$root/shield-x.php") | Out-Null
            }
            if ($case -eq 'extra') { $archive.CreateEntry("$root/includes/unreviewed.php") | Out-Null }
            if ($case -eq 'duplicate') { $archive.CreateEntry("$root/shield-x.php") | Out-Null }
        } finally { $archive.Dispose() }
        if ($case -eq 'modified') { [IO.File]::WriteAllText($path, '<?php // changed') }
        $rejected = $false
        try { & $guard -ZipPath $zip }
        catch {
            if ($_.Exception.Message -notmatch 'public Core|Core source') { throw }
            $rejected = $true
        }
        if ($rejected -ne ($case -ne 'clean')) { throw "Incorrect Core package decision for $case" }
        Remove-Item -LiteralPath $zip
        Write-Host "Passed $case"
    }
} finally {
    if ((Test-Path -LiteralPath $fixture) -and (Split-Path (Resolve-Path -LiteralPath $fixture).Path -Parent) -eq $temp.TrimEnd('\','/')) {
        Remove-Item -LiteralPath $fixture -Recurse -Force
    }
}
