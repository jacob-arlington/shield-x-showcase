Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
$dist = Join-Path $root 'dist'
$pluginSlug = 'xerotact-shield-x-security'
$zipPath = Join-Path $dist "$pluginSlug.zip"
$validationPath = Join-Path $dist 'wordpress-org-validation.json'
$screenshotsPath = Join-Path $root 'screenshot'
$iconSourcePath = Join-Path $root 'src/plugin/assets/images'
$stageRoot = Join-Path $dist 'wordpress-org-svn'
$temporaryExtraction = Join-Path $dist 'wordpress-org-svn-extract'

function Get-Sha256FileHash {
    param([Parameter(Mandatory = $true)][string] $Path)

    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        try {
            return ([System.BitConverter]::ToString($sha256.ComputeHash($stream))).Replace('-', '').ToLowerInvariant()
        } finally {
            $sha256.Dispose()
        }
    } finally {
        $stream.Dispose()
    }
}

function Get-PluginVersion {
    $source = Get-Content -Raw -LiteralPath (Join-Path $root 'src/plugin/shield-x.php')
    $match = [regex]::Match($source, '(?m)^\s*\*\s*Version:\s*([0-9]+\.[0-9]+\.[0-9]+)\s*$')
    if (-not $match.Success) {
        throw 'Could not determine the SHIELD-X core version.'
    }

    return $match.Groups[1].Value
}

function Assert-WithinDist {
    param([Parameter(Mandatory = $true)][string] $Path)

    $resolvedDist = [System.IO.Path]::GetFullPath($dist).TrimEnd('\', '/')
    $resolvedPath = [System.IO.Path]::GetFullPath($Path)
    if (-not $resolvedPath.StartsWith($resolvedDist + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to modify a path outside dist: $Path"
    }
}

function Copy-ArchiveRoot {
    param([Parameter(Mandatory = $true)][string] $Destination)

    [System.IO.Compression.ZipFile]::ExtractToDirectory($zipPath, $temporaryExtraction)
    $extractedRoot = Join-Path $temporaryExtraction $pluginSlug
    if (-not (Test-Path -LiteralPath (Join-Path $extractedRoot 'shield-x.php') -PathType Leaf)) {
        throw 'The generated ZIP does not contain the expected plugin root.'
    }
    Get-ChildItem -LiteralPath $extractedRoot -Force | Copy-Item -Destination $Destination -Recurse -Force
}

if (-not (Test-Path -LiteralPath $zipPath -PathType Leaf)) {
    throw "WordPress.org core package is missing: $zipPath"
}
if (-not (Test-Path -LiteralPath $validationPath -PathType Leaf)) {
    throw "WordPress.org validation record is missing: $validationPath"
}

$version = Get-PluginVersion
$validation = Get-Content -Raw -LiteralPath $validationPath | ConvertFrom-Json
if ([string] $validation.version -ne $version) {
    throw "Validation record version $($validation.version) does not match package version $version."
}

$expectedScreenshots = 1..6 | ForEach-Object { "screenshot-$_.png" }
$expectedIcons = [ordered]@{
    'icon-128x128.png' = @{ source = 'shield-x-app-icon-128.png'; size = 128 }
    'icon-256x256.png' = @{ source = 'shield-x-app-icon-256.png'; size = 256 }
}
Add-Type -AssemblyName System.Drawing
foreach ($screenshot in $expectedScreenshots) {
    $sourcePath = Join-Path $screenshotsPath $screenshot
    if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) {
        throw "Required WordPress.org screenshot is missing: $sourcePath"
    }
    $image = [System.Drawing.Image]::FromFile($sourcePath)
    try {
        if ($image.Width -ne 1200 -or $image.Height -ne 900) {
            throw "Screenshot must be 1200x900: $screenshot"
        }
    } finally {
        $image.Dispose()
    }
}

foreach ($asset in $expectedIcons.GetEnumerator()) {
    $sourcePath = Join-Path $iconSourcePath ([string] $asset.Value['source'])
    if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) {
        throw "Required WordPress.org icon is missing: $sourcePath"
    }
    $image = [System.Drawing.Image]::FromFile($sourcePath)
    try {
        $expectedSize = [int] $asset.Value['size']
        if ($image.Width -ne $expectedSize -or $image.Height -ne $expectedSize) {
            throw "Icon must be ${expectedSize}x${expectedSize}: $($asset.Value['source'])"
        }
    } finally {
        $image.Dispose()
    }
}

Assert-WithinDist -Path $stageRoot
Assert-WithinDist -Path $temporaryExtraction
if (Test-Path -LiteralPath $stageRoot) { Remove-Item -LiteralPath $stageRoot -Recurse -Force }
if (Test-Path -LiteralPath $temporaryExtraction) { Remove-Item -LiteralPath $temporaryExtraction -Recurse -Force }

New-Item -ItemType Directory -Force -Path $stageRoot | Out-Null
try {
    $trunk = Join-Path $stageRoot 'trunk'
    $tag = Join-Path (Join-Path $stageRoot 'tags') $version
    $assets = Join-Path $stageRoot 'assets'
    New-Item -ItemType Directory -Force -Path $trunk, $tag, $assets | Out-Null

    Copy-ArchiveRoot -Destination $trunk
    Remove-Item -LiteralPath $temporaryExtraction -Recurse -Force
    Copy-ArchiveRoot -Destination $tag
    Remove-Item -LiteralPath $temporaryExtraction -Recurse -Force

    foreach ($screenshot in $expectedScreenshots) {
        Copy-Item -LiteralPath (Join-Path $screenshotsPath $screenshot) -Destination (Join-Path $assets $screenshot) -Force
    }
    foreach ($asset in $expectedIcons.GetEnumerator()) {
        Copy-Item -LiteralPath (Join-Path $iconSourcePath ([string] $asset.Value['source'])) -Destination (Join-Path $assets $asset.Key) -Force
    }

    $zipHash = Get-Sha256FileHash -Path $zipPath
    $inventory = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        $entryCount = @($inventory.Entries).Count
    } finally {
        $inventory.Dispose()
    }
    $playwrightResultPath = Join-Path $root 'output/release-playwright-result.json'
    $playwrightStatus = if (Test-Path -LiteralPath $playwrightResultPath -PathType Leaf) { 'passed' } else { 'not recorded by this staging command' }

    $reviewPath = Join-Path $stageRoot 'READY-FOR-REVIEW.md'
    @"
# Xerotact SHIELD-X Security WordPress.org Readiness

Version: $version
Core ZIP: dist/$pluginSlug.zip
SHA-256: $zipHash
ZIP entries: $entryCount
Core validation: passed at $($validation.validated_at)
Playwright release campaign: $playwrightStatus
Screenshots: $($expectedScreenshots -join ', ')
Icons: $($expectedIcons.Keys -join ', ')

This directory is staging only. It has not been committed or uploaded.

## Review before publishing

```powershell
cd '$stageRoot'
svn status
svn add --force trunk tags/$version assets
svn status
```

Do not run `svn commit` until the release files and screenshots are approved.
"@ | Set-Content -LiteralPath $reviewPath -Encoding UTF8
} finally {
    if (Test-Path -LiteralPath $temporaryExtraction) {
        Remove-Item -LiteralPath $temporaryExtraction -Recurse -Force
    }
}

Write-Host "Prepared WordPress.org SVN staging at $stageRoot"
