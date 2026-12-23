param(
    [string] $Root = '',
    [string] $OutputPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($Root)) {
    $Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
} else {
    $Root = (Resolve-Path $Root).Path
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Get-RepositoryRelativePath {
    param([Parameter(Mandatory = $true)][string] $Path)

    $fullPath = [System.IO.Path]::GetFullPath($Path)
    $rootPrefix = [System.IO.Path]::GetFullPath($Root).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    if (-not $fullPath.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Release fingerprint path is outside the repository: $fullPath"
    }

    return $fullPath.Substring($rootPrefix.Length).Replace('\', '/')
}

function Get-FileSha256 {
    param([Parameter(Mandatory = $true)][string] $Path)

    $stream = [System.IO.File]::OpenRead($Path)
    $hasher = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = $hasher.ComputeHash($stream)
    } finally {
        $hasher.Dispose()
        $stream.Dispose()
    }

    return ([System.BitConverter]::ToString($digest)).Replace('-', '').ToLowerInvariant()
}

function Get-ContentFingerprint {
    param(
        [Parameter(Mandatory = $true)][string[]] $InputPaths,
        [string[]] $ExcludedPrefixes = @()
    )

    $recordsByPath = @{}
    foreach ($inputPath in $InputPaths) {
        if (-not (Test-Path -LiteralPath $inputPath)) {
            throw "Release fingerprint input was not found: $inputPath"
        }

        $inputItem = Get-Item -LiteralPath $inputPath -Force
        $files = if ($inputItem.PSIsContainer) {
            @(Get-ChildItem -LiteralPath $inputItem.FullName -Recurse -Force -File)
        } else {
            @($inputItem)
        }

        foreach ($file in $files) {
            if (($file.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                continue
            }

            $relativePath = Get-RepositoryRelativePath -Path $file.FullName
            $excluded = $false
            foreach ($prefix in $ExcludedPrefixes) {
                $normalizedPrefix = $prefix.Replace('\', '/').TrimStart('/')
                if ($relativePath.StartsWith($normalizedPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $excluded = $true
                    break
                }
            }
            if ($excluded) {
                continue
            }

            $fileHash = Get-FileSha256 -Path $file.FullName
            $recordsByPath[$relativePath] = $relativePath + [char] 0 + $fileHash
        }
    }

    $records = @($recordsByPath.Values)
    [Array]::Sort($records, [System.StringComparer]::Ordinal)
    $canonical = $records -join "`n"
    $hasher = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = $hasher.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($canonical))
    } finally {
        $hasher.Dispose()
    }

    return ([System.BitConverter]::ToString($digest)).Replace('-', '').ToLowerInvariant()
}

function Get-ManifestVersion {
    param([Parameter(Mandatory = $true)][string] $Path)

    $contents = [System.IO.File]::ReadAllText($Path)
    $match = [regex]::Match(
        $contents,
        '^\s*\*\s*Version:\s*([0-9]+\.[0-9]+\.[0-9]+)\s*$',
        [System.Text.RegularExpressions.RegexOptions]::Multiline
    )
    if (-not $match.Success) {
        throw "Could not read a stable three-part Version header from $Path"
    }

    return $match.Groups[1].Value
}

function Get-UpdateServerBuild {
    param([Parameter(Mandatory = $true)][string] $Path)

    $contents = [System.IO.File]::ReadAllText($Path)
    $match = [regex]::Match($contents, "SHIELDX_UPDATE_SERVER_BUILD\s*=\s*'([0-9]{8}\.[0-9]+)'")
    if (-not $match.Success) {
        throw "Could not read SHIELDX_UPDATE_SERVER_BUILD from $Path"
    }

    return $match.Groups[1].Value
}

function Test-SnapshotEquivalent {
    param(
        [Parameter(Mandatory = $true)][object] $Left,
        [Parameter(Mandatory = $true)][object] $Right
    )

    try {
        $leftCopy = ($Left | ConvertTo-Json -Depth 6) | ConvertFrom-Json
        $rightCopy = ($Right | ConvertTo-Json -Depth 6) | ConvertFrom-Json
        $leftCopy.generated_at = ''
        $rightCopy.generated_at = ''
        $leftComparable = $leftCopy | ConvertTo-Json -Depth 6 -Compress
        $rightComparable = $rightCopy | ConvertTo-Json -Depth 6 -Compress
        return $leftComparable -ceq $rightComparable
    } catch {
        return $false
    }
}

$pluginRoot = Join-Path $Root 'src\plugin'
$addonRoot = Join-Path $pluginRoot 'addons'
$products = [ordered]@{}
$products['shield-x'] = [ordered]@{
    version = Get-ManifestVersion -Path (Join-Path $pluginRoot 'shield-x.php')
    fingerprint = Get-ContentFingerprint `
        -InputPaths @($pluginRoot) `
        -ExcludedPrefixes @('src/plugin/addons/', 'src/plugin/.pcpignore', 'src/plugin/.claude/')
}

$addonDirectories = @(Get-ChildItem -LiteralPath $addonRoot -Directory -Force | Sort-Object -Property Name)
foreach ($addonDirectory in $addonDirectories) {
    $manifestPath = Join-Path $addonDirectory.FullName 'addon.php'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        continue
    }

    $products[$addonDirectory.Name] = [ordered]@{
        version = Get-ManifestVersion -Path $manifestPath
        fingerprint = Get-ContentFingerprint -InputPaths @($addonDirectory.FullName)
    }
}

$serverVersionPath = Join-Path $Root 'scripts\update-server\version.php'
$serverInputs = @(
    (Join-Path $Root 'scripts\update-server'),
    (Join-Path $Root 'scripts\threat-intelligence\published'),
    (Join-Path $Root 'scripts\threat-intelligence\release.json'),
    (Join-Path $Root 'src\plugin\assets\images\shield-x-app-icon-128.png'),
    (Join-Path $Root 'src\plugin\assets\images\shield-x-app-icon-256.png')
)
$snapshot = [ordered]@{
    schema = 1
    generated_at = (Get-Date).ToUniversalTime().ToString('o')
    products = $products
    update_server = [ordered]@{
        build = Get-UpdateServerBuild -Path $serverVersionPath
        fingerprint = Get-ContentFingerprint -InputPaths $serverInputs
    }
}
$json = ($snapshot | ConvertTo-Json -Depth 6) + "`n"

if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    $resolvedOutputPath = if ([System.IO.Path]::IsPathRooted($OutputPath)) {
        [System.IO.Path]::GetFullPath($OutputPath)
    } else {
        [System.IO.Path]::GetFullPath((Join-Path $Root $OutputPath))
    }
    $outputDirectory = Split-Path -Parent $resolvedOutputPath
    if (-not (Test-Path -LiteralPath $outputDirectory -PathType Container)) {
        New-Item -ItemType Directory -Force -Path $outputDirectory | Out-Null
    }

    $writeSnapshot = $true
    if (Test-Path -LiteralPath $resolvedOutputPath -PathType Leaf) {
        try {
            $existingSnapshot = Get-Content -LiteralPath $resolvedOutputPath -Raw | ConvertFrom-Json
            $writeSnapshot = -not (Test-SnapshotEquivalent -Left $snapshot -Right $existingSnapshot)
        } catch {
            $writeSnapshot = $true
        }
    }

    if ($writeSnapshot) {
        $temporaryPath = $resolvedOutputPath + '.tmp-' + [guid]::NewGuid().ToString('N')
        try {
            [System.IO.File]::WriteAllText($temporaryPath, $json, $utf8NoBom)
            Move-Item -LiteralPath $temporaryPath -Destination $resolvedOutputPath -Force
        } finally {
            if (Test-Path -LiteralPath $temporaryPath -PathType Leaf) {
                Remove-Item -LiteralPath $temporaryPath -Force
            }
        }
    }
}

Write-Output $json.TrimEnd()
