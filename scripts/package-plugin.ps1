param(
    [switch] $WordPressOrgOnly,
    [string] $PackageSigningPrivateKey = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
$dist = Join-Path $root 'dist'
$stage = Join-Path $dist 'package-stage'
$pluginSource = Join-Path $root 'src\plugin'
$pluginSlug = 'xerotact-shield-x-security'
$extensionsSlug = 'xerotact-shield-x-extensions'
$pluginTarget = Join-Path $stage $pluginSlug
$extensionsTarget = Join-Path $stage $extensionsSlug
$pluginZip = Join-Path $dist "$pluginSlug.zip"
$extensionsZip = Join-Path $dist "$extensionsSlug.zip"
$dockerExtensionsSyncScript = Join-Path $root 'scripts\sync-docker-extensions.ps1'
$dockerExtensionsRoot = Join-Path $root 'docker\extensions-plugin'
$addonSourceRoot = Join-Path $pluginSource 'addons'
$potFile = Join-Path $pluginSource "languages\$pluginSlug.pot"
$pluginMainFile = Join-Path $pluginSource 'shield-x.php'
$pluginReadme = Join-Path $pluginSource 'readme.txt'
$pluginLicense = Join-Path $pluginSource 'LICENSE'
$pluginThirdParty = Join-Path $pluginSource 'THIRD_PARTY.txt'
$rootReadme = Join-Path $root 'readme.txt'
$addonPackageSigningScript = Join-Path $root 'scripts\sign-addon-package.php'
$packageSigningPublicKey = Join-Path $root 'src\plugin\resources\addon-package-signing-public.pem'
$defaultPackageSigningPrivateKey = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.shieldx-secrets\package-signing-private.pem'

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
. (Join-Path $PSScriptRoot 'package-compression.ps1')

function Get-RootRelativePath {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $RootPath
    )

    $absolute = [System.IO.Path]::GetFullPath($Path)
    $rootAbsolute = [System.IO.Path]::GetFullPath($RootPath).TrimEnd('\', '/')
    if (-not $absolute.StartsWith($rootAbsolute + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Path is outside the package workspace: $absolute"
    }

    return $absolute.Substring($rootAbsolute.Length + 1).Replace('\', '/')
}

function New-ZipFromDirectory {
    param(
        [Parameter(Mandatory = $true)][string] $SourceDirectory,
        [Parameter(Mandatory = $true)][string] $RootName,
        [Parameter(Mandatory = $true)][string] $DestinationPath
    )

    $sourceRoot = [System.IO.Path]::GetFullPath($SourceDirectory).TrimEnd('\', '/')
    $archive = [System.IO.Compression.ZipFile]::Open($DestinationPath, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        Get-ChildItem -LiteralPath $sourceRoot -Recurse -File | ForEach-Object {
            $relative = $_.FullName.Substring($sourceRoot.Length).TrimStart('\', '/').Replace('\', '/')
            $entryName = "$RootName/$relative"
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $archive,
                $_.FullName,
                $entryName,
                (Get-PackageCompressionLevel -Path $_.FullName)
            ) | Out-Null
        }
    } finally {
        $archive.Dispose()
    }

    $zipBytes = [System.Text.Encoding]::GetEncoding(28591).GetString([System.IO.File]::ReadAllBytes($DestinationPath))
    if ($zipBytes.Contains('../') -or $zipBytes.Contains('..\')) {
        throw "ZIP contains traversal-like bytes that can block a WordPress upload: $DestinationPath"
    }
}

function Assert-MainPackageExclusions {
    param(
        [Parameter(Mandatory = $true)][string] $PackageRoot
    )

    $forbiddenRoots = @(
        'addons',
        'security-review',
        '.tmp',
        'screenshot',
        'tests',
        'scripts',
        '.git',
        '.github',
        '.claude'
    )

    foreach ($forbiddenRoot in $forbiddenRoots) {
        $candidate = Join-Path $PackageRoot $forbiddenRoot
        if (Test-Path $candidate) {
            throw "WordPress.org package staging contains forbidden path: $forbiddenRoot"
        }
    }

    foreach ($forbiddenFile in @('docker-compose.yml', 'compose.yml', '.gitignore', '.gitattributes', '.pcpignore')) {
        $candidate = Join-Path $PackageRoot $forbiddenFile
        if (Test-Path $candidate) {
            throw "WordPress.org package staging contains forbidden file: $forbiddenFile"
        }
    }

    $fixListFiles = @(Get-ChildItem -LiteralPath $PackageRoot -Recurse -File -Filter '*-fix-list.md' -ErrorAction SilentlyContinue)
    if ($fixListFiles.Count -gt 0) {
        throw "WordPress.org package staging contains an internal fix-list file: $($fixListFiles[0].FullName)"
    }
}

function Assert-MainZipExclusions {
    param(
        [Parameter(Mandatory = $true)][string] $ZipPath,
        [Parameter(Mandatory = $true)][string] $RootName
    )

    $archive = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        $forbiddenRoots = @(
            'addons',
            'security-review',
            '.tmp',
            'screenshot',
            'tests',
            'scripts',
            '.git',
            '.github',
            '.claude'
        )
        $forbiddenFiles = @('docker-compose.yml', 'compose.yml', '.gitignore', '.gitattributes', '.pcpignore')

        foreach ($entry in $archive.Entries) {
            $name = $entry.FullName.Replace('\', '/')
            $relative = $name
            $prefix = "$RootName/"
            if ($relative.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                $relative = $relative.Substring($prefix.Length)
            }

            foreach ($forbiddenRoot in $forbiddenRoots) {
                if ($relative -eq $forbiddenRoot -or $relative.StartsWith("$forbiddenRoot/", [System.StringComparison]::OrdinalIgnoreCase)) {
                    throw "WordPress.org package zip contains forbidden path: $relative"
                }
            }

            foreach ($forbiddenFile in $forbiddenFiles) {
                if ($relative -eq $forbiddenFile) {
                    throw "WordPress.org package zip contains forbidden file: $relative"
                }
            }

            if ($relative -like '*-fix-list.md') {
                throw "WordPress.org package zip contains an internal fix-list file: $relative"
            }
        }
    } finally {
        $archive.Dispose()
    }
}

function Get-RequiredRegexValue {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Pattern,
        [Parameter(Mandatory = $true)][string] $Label
    )

    if (-not (Test-Path $Path)) {
        throw "$Label source file not found: $Path"
    }

    $content = Get-Content -Raw -Path $Path
    $match = [regex]::Match($content, $Pattern, [System.Text.RegularExpressions.RegexOptions]::Multiline)
    if (-not $match.Success -or $match.Groups.Count -lt 2) {
        throw "$Label was not found in $Path"
    }

    return $match.Groups[1].Value.Trim()
}

function Set-Utf8NoBomContent {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Value
    )

    $encoding = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Value, $encoding)
}

function Invoke-VersionReminder {
    $headerVersion = Get-RequiredRegexValue -Path $pluginMainFile -Pattern '^\s*\*\s*Version:\s*([0-9]+(?:\.[0-9]+){1,3}(?:[-+][A-Za-z0-9.\-]+)?)\s*$' -Label 'Plugin header Version'
    $constantVersion = Get-RequiredRegexValue -Path $pluginMainFile -Pattern "^\s*define\(\s*'SHIELDX_VERSION'\s*,\s*'([^']+)'\s*\)\s*;" -Label 'SHIELDX_VERSION constant'
    $stableTag = Get-RequiredRegexValue -Path $pluginReadme -Pattern '^\s*Stable tag:\s*([^\s]+)\s*$' -Label 'Plugin readme Stable tag'
    $versions = @($headerVersion, $constantVersion, $stableTag)

    if (Test-Path $rootReadme) {
        $rootStableTag = Get-RequiredRegexValue -Path $rootReadme -Pattern '^\s*Stable tag:\s*([^\s]+)\s*$' -Label 'Root readme Stable tag'
        $versions += $rootStableTag
    }

    $uniqueVersions = @($versions | Select-Object -Unique)
    if ($uniqueVersions.Count -ne 1) {
        throw "Version mismatch before packaging. Keep Version, SHIELDX_VERSION, and Stable tag aligned. Found: $($uniqueVersions -join ', ')"
    }

    Write-Host ''
    Write-Host '== Version reminder =='
    Write-Host "Current package version: $headerVersion"
    Write-Host 'Before generating a release zip, bump the version when behavior changed:'
    Write-Host '  PATCH: bug fixes, copy/style polish, packaging-only cleanup.'
    Write-Host '  MINOR: new features, settings, UI cards/widgets, integrations, or workflows.'
    Write-Host '  MAJOR: breaking changes, storage/schema migrations, or minimum compatibility changes.'
    Write-Host 'Update these together:'
    Write-Host '  src/plugin/shield-x.php header Version'
    Write-Host '  src/plugin/shield-x.php SHIELDX_VERSION'
    Write-Host '  src/plugin/readme.txt Stable tag'
    if (Test-Path $rootReadme) {
        Write-Host '  readme.txt Stable tag'
    }
    Write-Host 'Then regenerate the POT before packaging.'
    Write-Host 'For WordPress.org submissions, upload only the main plugin zip.'
    Write-Host 'The private Extensions zip is generated separately and is not for WordPress.org upload.'
    Write-Host ''
}

if (-not (Test-Path $pluginSource)) {
    throw "Plugin source not found: $pluginSource"
}

Invoke-VersionReminder

$requiredExtensionIds = @(
    'shieldx-ai',
    'shieldx-cloudflare',
    'shieldx-notifications',
    'shieldx-pulse',
    'shieldx-recovery',
    'shieldx-scheduler',
    'shieldx-threat-intelligence',
    'shieldx-updates'
)
if (-not $WordPressOrgOnly) {
    if (-not (Test-Path $addonSourceRoot)) {
        throw "Private extension source root not found: $addonSourceRoot"
    }

    $extensionSources = @(Get-ChildItem -LiteralPath $addonSourceRoot -Directory | Where-Object {
        Test-Path (Join-Path $_.FullName 'addon.php')
    } | Sort-Object Name)

    foreach ($requiredExtensionId in $requiredExtensionIds) {
        if (-not (Test-Path (Join-Path (Join-Path $addonSourceRoot $requiredExtensionId) 'addon.php'))) {
            throw "Required private extension source was not found: $requiredExtensionId"
        }
    }

    if ($extensionSources.Count -eq 0) {
        throw "No private extension sources found under: $addonSourceRoot"
    }

    if ([string]::IsNullOrWhiteSpace($PackageSigningPrivateKey)) {
        $PackageSigningPrivateKey = [string] $env:SHIELDX_PACKAGE_SIGNING_PRIVATE_KEY
    }
    if ([string]::IsNullOrWhiteSpace($PackageSigningPrivateKey) -and (Test-Path -LiteralPath $defaultPackageSigningPrivateKey -PathType Leaf)) {
        $PackageSigningPrivateKey = $defaultPackageSigningPrivateKey
    }
    if ([string]::IsNullOrWhiteSpace($PackageSigningPrivateKey) -or -not (Test-Path -LiteralPath $PackageSigningPrivateKey -PathType Leaf)) {
        throw 'A SHIELDX_PACKAGE_SIGNING_PRIVATE_KEY is required to generate the private Extensions package.'
    }
    if (-not (Test-Path -LiteralPath $addonPackageSigningScript -PathType Leaf) -or -not (Test-Path -LiteralPath $packageSigningPublicKey -PathType Leaf)) {
        throw 'The add-on package signing script or trusted public key is missing.'
    }
}

if (-not (Test-Path $potFile)) {
    throw "Translation template not found: $potFile. Run wp i18n make-pot before packaging."
}

foreach ($requiredSourceFile in @($pluginLicense, $pluginThirdParty)) {
    if (-not (Test-Path $requiredSourceFile)) {
        throw "Required package source file not found: $requiredSourceFile"
    }
}

New-Item -ItemType Directory -Force -Path $dist | Out-Null

$resolvedDist = [System.IO.Path]::GetFullPath($dist)
$resolvedStage = [System.IO.Path]::GetFullPath($stage)
if (-not $resolvedStage.StartsWith($resolvedDist, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing to clean staging path outside dist: $resolvedStage"
}

if (Test-Path $stage) {
    Remove-Item -LiteralPath $stage -Recurse -Force
}

New-Item -ItemType Directory -Force -Path $pluginTarget | Out-Null

Copy-Item -Path (Join-Path $pluginSource '*') -Destination $pluginTarget -Recurse -Force
foreach ($requiredPackageFile in @('LICENSE', 'THIRD_PARTY.txt')) {
    if (-not (Test-Path (Join-Path $pluginTarget $requiredPackageFile))) {
        throw "Required package file was not staged: $requiredPackageFile"
    }
}
$mainPackageAddonDir = Join-Path $pluginTarget 'addons'
if (Test-Path $mainPackageAddonDir) {
    Remove-Item -LiteralPath $mainPackageAddonDir -Recurse -Force
}
$mainPackageForbiddenRoots = @(
    'security-review',
    '.tmp',
    'screenshot',
    'tests',
    'scripts',
    '.git',
    '.github',
    '.claude'
)
foreach ($forbiddenRoot in $mainPackageForbiddenRoots) {
    $forbiddenPath = Join-Path $pluginTarget $forbiddenRoot
    if (Test-Path $forbiddenPath) {
        Remove-Item -LiteralPath $forbiddenPath -Recurse -Force
    }
}
foreach ($forbiddenFile in @('docker-compose.yml', 'compose.yml', '.gitignore', '.gitattributes', '.pcpignore')) {
    $forbiddenPath = Join-Path $pluginTarget $forbiddenFile
    if (Test-Path $forbiddenPath) {
        Remove-Item -LiteralPath $forbiddenPath -Force
    }
}
$mainPackageFixListFiles = @(Get-ChildItem -LiteralPath $pluginTarget -Recurse -File -Filter '*-fix-list.md' -ErrorAction SilentlyContinue)
foreach ($fixListFile in $mainPackageFixListFiles) {
    Remove-Item -LiteralPath $fixListFile.FullName -Force
}
$mainPackageDistignore = Join-Path $pluginTarget '.distignore'
if (Test-Path $mainPackageDistignore) {
    Remove-Item -LiteralPath $mainPackageDistignore -Force
}
$mainPackageCapWasmFiles = @(Get-ChildItem -LiteralPath (Join-Path $pluginTarget 'assets\vendor\cap') -Filter 'cap_wasm_bg.wasm' -Recurse -File -ErrorAction SilentlyContinue)
foreach ($wasmFile in $mainPackageCapWasmFiles) {
    Remove-Item -LiteralPath $wasmFile.FullName -Force
}
$stagedAddonFiles = @(Get-ChildItem -LiteralPath $pluginTarget -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
    $_.FullName.Replace('\', '/') -like '*/addons/*'
})
if ($stagedAddonFiles.Count -gt 0) {
    throw "Paid extension code must not be staged in the WordPress.org package. Found: $($stagedAddonFiles[0].FullName)"
}
Assert-MainPackageExclusions -PackageRoot $pluginTarget

$zipsToRemove = @($pluginZip)
if (-not $WordPressOrgOnly) {
    $zipsToRemove += $extensionsZip
}
foreach ($zip in $zipsToRemove) {
    $resolvedZip = [System.IO.Path]::GetFullPath($zip)
    if (-not $resolvedZip.StartsWith($resolvedDist, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to overwrite zip outside dist: $resolvedZip"
    }

    if (Test-Path $zip) {
        Remove-Item -LiteralPath $zip -Force
    }
}

New-ZipFromDirectory -SourceDirectory $pluginTarget -RootName $pluginSlug -DestinationPath $pluginZip
Assert-MainZipExclusions -ZipPath $pluginZip -RootName $pluginSlug

if ($WordPressOrgOnly) {
    if (Test-Path $stage) {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }

    Write-Host "Created $pluginZip"
    Write-Host 'Created WordPress.org core package only. No private Extensions package was generated.'
    return
}

New-Item -ItemType Directory -Force -Path $extensionsTarget | Out-Null
Copy-Item -LiteralPath $addonSourceRoot -Destination (Join-Path $extensionsTarget 'addons') -Recurse -Force
Copy-Item -LiteralPath $pluginLicense -Destination (Join-Path $extensionsTarget 'LICENSE') -Force
Copy-Item -LiteralPath $pluginThirdParty -Destination (Join-Path $extensionsTarget 'THIRD_PARTY.txt') -Force

$packageVersion = Get-RequiredRegexValue -Path $pluginMainFile -Pattern '^\s*\*\s*Version:\s*([0-9]+(?:\.[0-9]+){1,3}(?:[-+][A-Za-z0-9.\-]+)?)\s*$' -Label 'Plugin header Version'
$extensionsAddonRegistry = [ordered]@{
    schema = 1
    addons = @($requiredExtensionIds | Sort-Object)
}
Set-Utf8NoBomContent -Path (Join-Path (Join-Path $extensionsTarget 'addons') '.shieldx-addons.json') -Value ($extensionsAddonRegistry | ConvertTo-Json -Compress)

$extensionsReadme = @"
=== Xerotact SHIELD-X Extensions ===
Version: $packageVersion
Requires: Xerotact SHIELD-X Security $packageVersion or newer
Requires PHP: 7.4
License: GPLv3

Xerotact SHIELD-X Extensions is the private companion package for licensed
SHIELD-X extension functionality. It is not the WordPress.org submission
package and should not be uploaded to WordPress.org.

Included extensions:

* SHIELD-X AI Gateway: explicitly confirmed, advisory OpenRouter review of
  scanner-flagged text files.
* SHIELD-X Notifications: email alert profiles, immediate delivery, and
  accumulated digest delivery.
* SHIELD-X Pulse: uptime, traffic, mail, cron, and early-WAF health signals.
* SHIELD-X Recovery: recovery vault workflows, rollback notifications, and
  emergency recovery helpers.
* SHIELD-X Scheduler: central scheduling plus WordPress cron and system cron
  guidance.
* SHIELD-X Updates: licensed private update feed checks and package updates.

Runtime rules:

* The main Xerotact SHIELD-X Security plugin must be active.
* The current WordPress admin session must have a live active SHIELD-X license
  with a stored key before extensions load.
* Extensions are updated through the licensed private update channel or a
  package supplied by Xerotact.
* This package does not install into or modify the WordPress.org SHIELD-X
  package.
"@
Set-Utf8NoBomContent -Path (Join-Path $extensionsTarget 'README.txt') -Value $extensionsReadme

$extensionsChangelog = @"
=== Xerotact SHIELD-X Extensions Changelog ===

= $packageVersion =

* Added package-level release notes and security guidance to the private
  companion ZIP.
* Updated bundled AI Gateway, Pulse, Recovery, Scheduler, and Updates extensions for the
  current SHIELD-X release.
* Refined extension admin workflows, scheduling, recovery safeguards, and
  private update behavior.
"@
Set-Utf8NoBomContent -Path (Join-Path $extensionsTarget 'CHANGELOG.txt') -Value $extensionsChangelog

$extensionsSecurity = @"
=== Xerotact SHIELD-X Extensions Security Notes ===

Report suspected vulnerabilities privately to security@xerotact.com.

Do not send license keys, recovery tokens, database backups, restore-point
archives, recovery secret.key files, or private logs in screenshots or shared
diagnostics. Rotate exposed external tokens after any disclosure.

The Recovery extension stores sensitive recovery material in SHIELD-X private
storage. Keep recovery secret.key and vault files outside public web access and
restricted to the web-server user whenever possible.

The Scheduler extension may show a suggested system-cron command. System cron
should invoke WordPress cron, for example wp-cron.php, and should not run
arbitrary shell commands supplied by visitors.

The full public security policy for the main SHIELD-X plugin is included in the
WordPress.org package as SECURITY.md.
"@
Set-Utf8NoBomContent -Path (Join-Path $extensionsTarget 'SECURITY.txt') -Value $extensionsSecurity

$extensionsBootstrap = @'
<?php
/**
 * Plugin Name: Xerotact SHIELD-X Extensions
 * Plugin URI: https://xerotact.com/
 * Description: Private companion plugin that loads licensed SHIELD-X extensions.
 * Version: @@VERSION@@
 * Author: Xerotact
 * Author URI: https://xerotact.com/
 * License: GPLv3
 * License URI: https://www.gnu.org/licenses/gpl-3.0.html
 * Requires at least: 6.4
 * Tested up to: 7.0
 * Requires PHP: 7.4
 * Requires Plugins: xerotact-shield-x-security
 * Text Domain: xerotact-shield-x-security
 */

declare(strict_types=1);

defined('ABSPATH') || exit;

if (!defined('SHIELDX_EXTENSIONS_VERSION')) {
    define('SHIELDX_EXTENSIONS_VERSION', '@@VERSION@@');
}

if (!defined('SHIELDX_EXTENSIONS_DIR')) {
    define('SHIELDX_EXTENSIONS_DIR', plugin_dir_path(__FILE__));
}

if (!defined('SHIELDX_EXTENSIONS_PACKAGE_SIGNATURES_REQUIRED')) {
    define('SHIELDX_EXTENSIONS_PACKAGE_SIGNATURES_REQUIRED', true);
}

add_action('init', static function (): void {
    if (!defined('SHIELDX_VERSION')) {
        return;
    }

    if (!class_exists('ShieldX\\Licensing\\LicenseSettings')) {
        return;
    }

    $licenseSummary = [];
    if (class_exists('ShieldX\\Licensing\\LicenseManager')) {
        $licenseSummary = \ShieldX\Licensing\LicenseManager::fromWordPress()->summaryForCurrentSession();
    } else {
        $licenseSummary = \ShieldX\Licensing\LicenseSettings::fromWordPress()->summary();
    }

    if ((string) ($licenseSummary['status'] ?? '') !== \ShieldX\Licensing\LicenseSettings::STATUS_ACTIVE || empty($licenseSummary['has_stored_key'])) {
        return;
    }

    if (!class_exists('ShieldX\\Core\\AddonRegistry')) {
        return;
    }

    $addonsDir = realpath(SHIELDX_EXTENSIONS_DIR . 'addons');
    $registryPath = is_string($addonsDir) ? $addonsDir . DIRECTORY_SEPARATOR . '.shieldx-addons.json' : '';
    $registryRaw = $registryPath !== '' && is_readable($registryPath) ? file_get_contents($registryPath) : false;
    $registry = is_string($registryRaw) ? json_decode($registryRaw, true) : null;
    $extensions = is_array($registry) && isset($registry['addons']) && is_array($registry['addons']) ? $registry['addons'] : [];
    if (!is_string($addonsDir) || !is_array($extensions)) {
        return;
    }

    $addonsBase = rtrim(str_replace('\\', '/', $addonsDir), '/') . '/';
    foreach ($extensions as $extension) {
        if (!is_string($extension) || preg_match('/^[a-z0-9][a-z0-9_-]{1,80}$/', $extension) !== 1) {
            continue;
        }

        $file = $addonsDir . DIRECTORY_SEPARATOR . $extension . DIRECTORY_SEPARATOR . 'addon.php';
        $realFile = realpath($file);
        $normalizedFile = is_string($realFile) ? str_replace('\\', '/', $realFile) : '';
        if ($normalizedFile !== '' && strpos($normalizedFile, $addonsBase) === 0 && basename($normalizedFile) === 'addon.php' && is_readable($realFile)) {
            \ShieldX\Core\AddonRegistry::requireVerifiedAddonFile(dirname($realFile), $realFile);
        }
    }

    if (class_exists('ShieldX\\Core\\AddonRegistry')) {
        \ShieldX\Core\AddonRegistry::fromWordPress()->refreshRuntimeCaches();
    }
}, -20);

add_action('admin_notices', static function (): void {
    if (defined('SHIELDX_VERSION') || (function_exists('current_user_can') && !current_user_can('activate_plugins'))) {
        return;
    }

    echo '<div class="notice notice-error"><p>' . esc_html__('Xerotact SHIELD-X Extensions requires Xerotact SHIELD-X Security to be installed and active.', 'xerotact-shield-x-security') . '</p></div>';
});
'@.Replace('@@VERSION@@', $packageVersion)

Set-Utf8NoBomContent -Path (Join-Path $extensionsTarget "$extensionsSlug.php") -Value $extensionsBootstrap
New-Item -ItemType Directory -Force -Path $dockerExtensionsRoot | Out-Null
Set-Utf8NoBomContent -Path (Join-Path $dockerExtensionsRoot "$extensionsSlug.php") -Value $extensionsBootstrap

foreach ($requiredExtensionId in $requiredExtensionIds) {
    $extensionStage = Join-Path (Join-Path $extensionsTarget 'addons') $requiredExtensionId
    if (-not (Test-Path (Join-Path $extensionStage 'addon.php'))) {
        throw "Private Extensions package is missing: $requiredExtensionId"
    }

    $resolvedSigningKey = (Resolve-Path -LiteralPath $PackageSigningPrivateKey).Path
    $stageRelative = Get-RootRelativePath -Path $extensionStage -RootPath $root
    $signerRelative = Get-RootRelativePath -Path $addonPackageSigningScript -RootPath $root
    $publicKeyRelative = Get-RootRelativePath -Path $packageSigningPublicKey -RootPath $root
    $keyMount = "$resolvedSigningKey`:/run/secrets/shieldx-addon-private.pem:ro"
    & docker compose --project-directory $root run --rm --volume $keyMount --entrypoint php composer `
        $signerRelative $stageRelative $requiredExtensionId '/run/secrets/shieldx-addon-private.pem' $publicKeyRelative
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $extensionStage 'shieldx-signature.json') -PathType Leaf)) {
        throw "Private extension package signing failed: $requiredExtensionId"
    }
}

New-ZipFromDirectory -SourceDirectory $extensionsTarget -RootName $extensionsSlug -DestinationPath $extensionsZip

if (Test-Path $stage) {
    Remove-Item -LiteralPath $stage -Recurse -Force
}

if (-not (Test-Path -LiteralPath $dockerExtensionsSyncScript -PathType Leaf)) {
    throw "Docker Extensions synchronization script was not found: $dockerExtensionsSyncScript"
}

& $dockerExtensionsSyncScript -ExtensionsZip $extensionsZip -ExpectedVersion $packageVersion
if ($LASTEXITCODE -ne 0) {
    throw 'Docker Extensions synchronization failed.'
}

Write-Host "Created $pluginZip"
Write-Host "Created $extensionsZip"
Write-Host 'Main package excludes paid extension code. Private Extensions package includes all extensions, including Updates.'
