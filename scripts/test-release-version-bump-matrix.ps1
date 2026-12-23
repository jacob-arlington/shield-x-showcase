param(
    [string] $Root = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($Root)) {
    $Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
} else {
    $Root = (Resolve-Path $Root).Path
}

$temporaryRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('shieldx-release-version-matrix-' + [guid]::NewGuid().ToString('N'))
$productIds = @(
    'shield-x',
    'shieldx-ai',
    'shieldx-cloudflare',
    'shieldx-notifications',
    'shieldx-pulse',
    'shieldx-recovery',
    'shieldx-scheduler',
    'shieldx-threat-intelligence',
    'shieldx-updates'
)

function Assert-Contains {
    param(
        [Parameter(Mandatory = $true)][string] $Needle,
        [Parameter(Mandatory = $true)][string] $Haystack,
        [Parameter(Mandatory = $true)][string] $Label
    )

    if ($Haystack.IndexOf($Needle, [System.StringComparison]::Ordinal) -lt 0) {
        throw "$Label did not contain: $Needle`n$Haystack"
    }
}

function Assert-NotContains {
    param(
        [Parameter(Mandatory = $true)][string] $Needle,
        [Parameter(Mandatory = $true)][string] $Haystack,
        [Parameter(Mandatory = $true)][string] $Label
    )

    if ($Haystack.IndexOf($Needle, [System.StringComparison]::Ordinal) -ge 0) {
        throw "$Label unexpectedly contained: $Needle`n$Haystack"
    }
}

function Invoke-DryRun {
    try {
        $output = @(& (Join-Path $temporaryRoot 'scripts\bump-update-release.ps1') -Root $temporaryRoot -DryRun 2>&1 6>&1)
    } catch {
        throw "Release bump dry run failed: $($_.Exception.Message)"
    }

    return $output -join "`n"
}

function Invoke-WithMutation {
    param(
        [Parameter(Mandatory = $true)][string] $RelativePath,
        [Parameter(Mandatory = $true)][scriptblock] $Assertions
    )

    $path = Join-Path $temporaryRoot $RelativePath
    $originalBytes = [System.IO.File]::ReadAllBytes($path)
    try {
        [System.IO.File]::AppendAllText($path, "`n/* SHIELD-X release version matrix fixture */`n", [System.Text.Encoding]::UTF8)
        $output = Invoke-DryRun
        & $Assertions $output
    } finally {
        [System.IO.File]::WriteAllBytes($path, $originalBytes)
    }
}

try {
    New-Item -ItemType Directory -Force -Path $temporaryRoot | Out-Null
    foreach ($relativePath in @('src', 'scripts', 'readme.txt', 'SUBMISSION-NOTES.md')) {
        $source = Join-Path $Root $relativePath
        if (-not (Test-Path -LiteralPath $source)) {
            throw "Release matrix source is missing: $source"
        }

        Copy-Item -LiteralPath $source -Destination (Join-Path $temporaryRoot $relativePath) -Recurse -Force
    }

    # The bump script only needs the public, signed feed artifact to identify
    # published versions. Never copy upload-ready deployment material into the
    # temporary test workspace.
    $publishedArtifact = Join-Path $Root 'dist\update-server\shield-x'
    if (-not (Test-Path -LiteralPath $publishedArtifact -PathType Container)) {
        throw "Release matrix published artifact is missing: $publishedArtifact"
    }
    $temporaryDist = Join-Path $temporaryRoot 'dist\update-server'
    New-Item -ItemType Directory -Force -Path $temporaryDist | Out-Null
    $temporaryFeed = Join-Path $temporaryDist 'shield-x'
    New-Item -ItemType Directory -Path $temporaryFeed | Out-Null
    Get-ChildItem -LiteralPath $publishedArtifact -File -Filter '*.zip' | Copy-Item -Destination $temporaryFeed
    Copy-Item -LiteralPath (Join-Path $publishedArtifact 'version.php') -Destination $temporaryFeed

    $noChangeOutput = Invoke-DryRun
    foreach ($productId in $productIds) {
        Assert-Contains -Needle ("Unchanged {0}: keeping" -f $productId) -Haystack $noChangeOutput -Label 'No-change release matrix'
    }
    Assert-Contains -Needle 'Unchanged update-server content: keeping' -Haystack $noChangeOutput -Label 'No-change release matrix'
    Assert-NotContains -Needle 'Would advance ' -Haystack $noChangeOutput -Label 'No-change release matrix'

    Invoke-WithMutation -RelativePath 'src\plugin\includes\Core\AddonRegistry.php' -Assertions {
        param([string] $output)
        Assert-Contains -Needle 'Would advance shield-x:' -Haystack $output -Label 'Core-only release matrix'
        Assert-Contains -Needle 'Would advance update-server build:' -Haystack $output -Label 'Core-only release matrix'
        Assert-NotContains -Needle 'Would advance shieldx-ai:' -Haystack $output -Label 'Core-only release matrix'
    }

    Invoke-WithMutation -RelativePath 'src\plugin\addons\shieldx-ai\assets\ai-admin.js' -Assertions {
        param([string] $output)
        Assert-Contains -Needle 'Would advance shieldx-ai:' -Haystack $output -Label 'Add-on-only release matrix'
        Assert-Contains -Needle 'Would advance update-server build:' -Haystack $output -Label 'Add-on-only release matrix'
        Assert-NotContains -Needle 'Would advance shield-x:' -Haystack $output -Label 'Add-on-only release matrix'
        Assert-NotContains -Needle 'Would advance shieldx-cloudflare:' -Haystack $output -Label 'Add-on-only release matrix'
    }

    Invoke-WithMutation -RelativePath 'scripts\threat-intelligence\release.json' -Assertions {
        param([string] $output)
        Assert-Contains -Needle 'Would advance update-server build:' -Haystack $output -Label 'Feed-only release matrix'
        Assert-NotContains -Needle 'Would advance shield-x:' -Haystack $output -Label 'Feed-only release matrix'
        Assert-NotContains -Needle 'Would advance shieldx-ai:' -Haystack $output -Label 'Feed-only release matrix'
    }

    $baseline = Get-Content -LiteralPath (Join-Path $temporaryRoot 'scripts\release-fingerprints.json') -Raw | ConvertFrom-Json
    $oldVersion = [string] $baseline.products.'shieldx-scheduler'.version
    $scheduler = Join-Path $temporaryRoot 'src\plugin\addons\shieldx-scheduler\includes\SchedulerPlugin.php'
    $comparison = "version_compare(SHIELDX_UPDATES_VERSION, '$oldVersion', '>=')"
    [IO.File]::AppendAllText($scheduler, [Environment]::NewLine + "if (defined('SHIELDX_UPDATES_VERSION')) { $comparison; }")
    & (Join-Path $temporaryRoot 'scripts\bump-update-release.ps1') -Root $temporaryRoot -ProductIds 'shieldx-scheduler'
    $stamp = Get-Content -LiteralPath (Join-Path $temporaryRoot 'dist\.update-release-bump.json') -Raw | ConvertFrom-Json
    $newVersion = [string] $stamp.products.'shieldx-scheduler'
    if ([version]$newVersion -le [version]$oldVersion) { throw 'Scheduler fixture version did not advance.' }
    $updated = [IO.File]::ReadAllText($scheduler)
    Assert-Contains -Needle $comparison -Haystack $updated -Label 'Cross-product compatibility floor'
    Assert-Contains -Needle "SHIELDX_SCHEDULER_VERSION : '$newVersion'" -Haystack $updated -Label 'Scheduler version fallback'
    Assert-NotContains -Needle "SHIELDX_SCHEDULER_VERSION : '$oldVersion'" -Haystack $updated -Label 'Stale Scheduler fallback'

    Write-Host 'Release version bump matrix passed: no-change, core-only, add-on-only, feed-only, and cross-product compatibility.'
} finally {
    if (Test-Path -LiteralPath $temporaryRoot) {
        Remove-Item -LiteralPath $temporaryRoot -Recurse -Force
    }
}
