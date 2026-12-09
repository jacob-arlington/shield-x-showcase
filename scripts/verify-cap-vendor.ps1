Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
$capDir = Join-Path $root 'src/plugin/assets/vendor/cap'
$workDir = Join-Path ([System.IO.Path]::GetTempPath()) ('shieldx-cap-vendor-' + [guid]::NewGuid().ToString('N'))

$expected = @{
    CAP_MIN_PATCHED_SHA256 = '64A29FFC4C3A567724127F9F1D5E133BF693075ED70E9E48F6CCFF6B0BE574FE'
}

function Get-NpmPackageTarball {
    param(
        [Parameter(Mandatory = $true)][string] $PackageName,
        [Parameter(Mandatory = $true)][string] $Version
    )

    $encoded = [uri]::EscapeDataString($PackageName)
    $metadataUri = "https://registry.npmjs.org/$encoded/$Version"
    $metadata = Invoke-RestMethod -Uri $metadataUri -UseBasicParsing
    $tarball = [string] $metadata.dist.tarball
    if ($tarball -eq '') {
        throw "npm metadata did not include a tarball URL for $PackageName@$Version"
    }

    return $tarball
}

function Expand-TarGz {
    param(
        [Parameter(Mandatory = $true)][string] $Archive,
        [Parameter(Mandatory = $true)][string] $Destination
    )

    New-Item -ItemType Directory -Force -Path $Destination | Out-Null
    & tar -xzf $Archive -C $Destination
    if ($LASTEXITCODE -ne 0) {
        throw "tar extraction failed for $Archive"
    }
}

function Get-Sha256 {
    param([Parameter(Mandatory = $true)][string] $Path)

    $getFileHash = Get-Command -Name Get-FileHash -ErrorAction SilentlyContinue
    if ($null -ne $getFileHash) {
        return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToUpperInvariant()
    }

    $algorithm = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        return ([System.BitConverter]::ToString($algorithm.ComputeHash($stream))).Replace('-', '')
    } finally {
        $stream.Dispose()
        $algorithm.Dispose()
    }
}

function Assert-Hash {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $ExpectedHash,
        [Parameter(Mandatory = $true)][string] $Label
    )

    $actual = Get-Sha256 $Path
    if ($actual -ne $ExpectedHash.ToUpperInvariant()) {
        throw "$Label hash mismatch. Expected $ExpectedHash, got $actual."
    }

    Write-Host "OK $Label $actual"
}

function Assert-ExactUpstreamFile {
    param(
        [Parameter(Mandatory = $true)][string] $LocalPath,
        [Parameter(Mandatory = $true)][string] $UpstreamPath,
        [Parameter(Mandatory = $true)][string] $Label
    )

    $local = Get-Sha256 $LocalPath
    $upstream = Get-Sha256 $UpstreamPath
    if ($local -ne $upstream) {
        throw "$Label differs from the upstream npm tarball. Local $local, upstream $upstream."
    }

    Write-Host "OK $Label $local"
}

function Download-NpmPackage {
    param(
        [Parameter(Mandatory = $true)][string] $PackageName,
        [Parameter(Mandatory = $true)][string] $Version,
        [Parameter(Mandatory = $true)][string] $Destination
    )

    $tarball = Get-NpmPackageTarball -PackageName $PackageName -Version $Version
    $archive = Join-Path $Destination (($PackageName -replace '[^A-Za-z0-9_.-]', '_') + "-$Version.tgz")
    Invoke-WebRequest -Uri $tarball -OutFile $archive -UseBasicParsing

    $extractDir = Join-Path $Destination (($PackageName -replace '[^A-Za-z0-9_.-]', '_') + "-$Version")
    Expand-TarGz -Archive $archive -Destination $extractDir

    return Join-Path $extractDir 'package'
}

try {
    New-Item -ItemType Directory -Force -Path $workDir | Out-Null

    $capWidget = Download-NpmPackage -PackageName 'cap-widget' -Version '0.1.56' -Destination $workDir
    foreach ($file in @('cap.js', 'cap.css', 'cap-floating.js', 'worker.js')) {
        Assert-ExactUpstreamFile `
            -LocalPath (Join-Path $capDir "cap-widget-src/$file") `
            -UpstreamPath (Join-Path $capWidget "src/$file") `
            -Label "cap-widget@$file"
    }
    Assert-ExactUpstreamFile `
        -LocalPath (Join-Path $capDir 'cap-widget-src/i18n/translations.js') `
        -UpstreamPath (Join-Path $capWidget 'src/i18n/translations.js') `
        -Label 'cap-widget@i18n/translations.js'
    foreach ($file in @('README.md', 'package.json')) {
        Assert-ExactUpstreamFile `
            -LocalPath (Join-Path $capDir "cap-widget-src/$file") `
            -UpstreamPath (Join-Path $capWidget $file) `
            -Label "cap-widget@$file"
    }

    Assert-Hash -Path (Join-Path $capDir 'cap.min.js') -ExpectedHash $expected.CAP_MIN_PATCHED_SHA256 -Label 'CAP_MIN_PATCHED_SHA256'

    $capMin = Get-Content -LiteralPath (Join-Path $capDir 'cap.min.js') -Raw
    foreach ($marker in @(
        'Cap.js vendored browser bundle for SHIELD-X',
        'Copyright 2025 Tiago',
        'https://github.com/tiagozip/cap',
        'SHIELD-X local patch preserves attribution and disables remote CDN fallbacks',
        'setAttribute("href","https://trycap.dev")'
    )) {
        if ($capMin -notlike "*$marker*") {
            throw "cap.min.js is missing expected attribution or patch marker: $marker"
        }
    }

    Write-Host 'Cap.js vendor verification passed.'
} finally {
    if (Test-Path -LiteralPath $workDir) {
        Remove-Item -LiteralPath $workDir -Recurse -Force
    }
}
