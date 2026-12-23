param(
    [switch] $WordPressOrgOnly,
    [string] $PreviousReleaseDist = ''
)

if ($WordPressOrgOnly) {
    & powershell -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'submission-check-wordpress-org.ps1')
    exit $LASTEXITCODE
}

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Docker Compose writes normal container-status progress lines to stderr on some
# Windows PowerShell hosts. With ErrorActionPreference=Stop, those benign lines
# can be promoted to NativeCommandError and stop the release gate before the
# underlying command has failed. Keep Compose status/progress on stdout so only
# real non-zero exits fail the gate below.
$env:COMPOSE_STATUS_STDOUT = '1'

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
Set-Location $root
$pluginSlug = 'xerotact-shield-x-security'
$extensionsSlug = 'xerotact-shield-x-extensions'
$pluginPath = "wp-content/plugins/$pluginSlug"
$pluginZipName = "$pluginSlug.zip"
$extensionsZipName = "$extensionsSlug.zip"
$pluginPot = "languages/$pluginSlug.pot"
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

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Invoke-Step {
    param(
        [Parameter(Mandatory = $true)][string] $Name,
        [Parameter(Mandatory = $true)][scriptblock] $Body
    )

    Write-Host ""
    Write-Host "== $Name =="
    & $Body
}

function Invoke-Compose {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]] $ComposeArgs)

    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & docker compose @ComposeArgs 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }

    foreach ($line in @($output)) {
        Write-Host "$line"
    }

    if ($exitCode -ne 0) {
        throw "docker compose $($ComposeArgs -join ' ') failed with exit code $exitCode"
    }
}

function Invoke-ComposeCapture {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]] $ComposeArgs)

    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & docker compose @ComposeArgs 2>&1
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
    if ($LASTEXITCODE -ne 0) {
        throw "docker compose $($ComposeArgs -join ' ') failed with exit code $LASTEXITCODE`n$output"
    }

    return @($output | ForEach-Object { "$_" })
}

function Get-WordPressRuntimeIdentity {
    $identityLines = Invoke-ComposeCapture run --rm '--entrypoint' 'stat' wpcli '-c' '%u:%g' '/var/www/html/wp-content'
    $identity = @($identityLines | Where-Object { $_ -match '^[1-9][0-9]*:[1-9][0-9]*$' } | Select-Object -Last 1)
    if ($identity.Count -ne 1) {
        throw 'The WordPress content runtime identity could not be derived safely.'
    }

    return [string] $identity[0]
}

function Invoke-PowerShellScript {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [string[]] $Arguments = @()
    )

    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & powershell -ExecutionPolicy Bypass -File $Path @Arguments 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }

    foreach ($line in @($output)) {
        Write-Host "$line"
    }

    if ($exitCode -ne 0) {
        throw "$Path $($Arguments -join ' ') failed with exit code $exitCode"
    }
}

function Enable-ShieldXRuntimePlugins {
    # The admin smoke suite uses -SkipSetup and therefore requires both
    # installed SHIELD-X plugins to be active before it opens wp-admin.
    # Keep this explicit because Plugin Check and uninstall smoke can alter
    # the local plugin state during the release workflow.
    $runtimeIdentity = Get-WordPressRuntimeIdentity
    Invoke-Compose run --rm '--user' $runtimeIdentity '-e' 'SHIELDX_MU_HELPER_ACTIVATION_CONSENT=1' wpcli plugin activate $pluginSlug
    Invoke-Compose run --rm '--user' $runtimeIdentity '-e' 'SHIELDX_MU_HELPER_ACTIVATION_CONSENT=1' wpcli plugin activate $extensionsSlug

    $runtimePluginOrder = @"
`$mainPlugin = '$pluginSlug/shield-x.php';
`$extensionsPlugin = '$extensionsSlug/$extensionsSlug.php';
`$activePlugins = get_option('active_plugins', []);
if (!is_array(`$activePlugins)) {
    `$activePlugins = [];
}
`$activePlugins = array_values(array_filter(`$activePlugins, static function (`$plugin) use (`$mainPlugin, `$extensionsPlugin): bool {
    return `$plugin !== `$mainPlugin && `$plugin !== `$extensionsPlugin;
}));
array_unshift(`$activePlugins, `$extensionsPlugin);
array_unshift(`$activePlugins, `$mainPlugin);
update_option('active_plugins', `$activePlugins, false);
"@
    Invoke-Compose run --rm '--user' $runtimeIdentity wpcli eval $runtimePluginOrder
}

function Export-ShieldXLocalState {
    param([Parameter(Mandatory = $true)][string] $Path)

    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Path) | Out-Null
    $evalFileLocal = Join-Path $root 'src/plugin/.submission-state-export.php'
    $evalFileWp = "$pluginPath/.submission-state-export.php"

    $code = @'
<?php
global $wpdb;
$rows = $wpdb->get_results(
    "SELECT option_name, option_value, autoload FROM {$wpdb->options} WHERE option_name LIKE 'shieldx%' OR option_name LIKE '_transient_shieldx%' OR option_name LIKE '_transient_timeout_shieldx%' OR option_name LIKE '_site_transient_shieldx%' OR option_name LIKE '_site_transient_timeout_shieldx%'",
    ARRAY_A
);
echo base64_encode((string) wp_json_encode(is_array($rows) ? $rows : []));
'@

    try {
        Set-Content -Path $evalFileLocal -Value $code -Encoding UTF8
        $runtimeIdentity = Get-WordPressRuntimeIdentity
        $encoded = Invoke-ComposeCapture run --rm '--user' $runtimeIdentity wpcli eval-file $evalFileWp |
            Where-Object { $_ -match '^[A-Za-z0-9+/]+={0,2}$' } |
            Select-Object -Last 1
        if ([string]::IsNullOrWhiteSpace($encoded)) {
            throw 'Could not capture SHIELD-X local state before uninstall smoke.'
        }
        Set-Content -Path $Path -Value $encoded.Trim() -Encoding ASCII
    } finally {
        if (Test-Path $evalFileLocal) {
            Remove-Item -LiteralPath $evalFileLocal -Force
        }
    }
}

function Restore-ShieldXLocalState {
    param([Parameter(Mandatory = $true)][string] $Path)

    if (-not (Test-Path $Path)) {
        return
    }

    $encoded = (Get-Content -Raw -Path $Path).Trim()
    if ($encoded -eq '') {
        return
    }

    $evalFileLocal = Join-Path $root 'src/plugin/.submission-state-restore.php'
    $evalFileWp = "$pluginPath/.submission-state-restore.php"
    $code = @"
<?php
global `$wpdb;
`$rows = json_decode((string) base64_decode('$encoded'), true);
if (!is_array(`$rows)) {
    return;
}
foreach (`$rows as `$row) {
    if (!is_array(`$row) || empty(`$row['option_name'])) {
        continue;
    }
    `$wpdb->replace(
        `$wpdb->options,
        [
            'option_name' => (string) `$row['option_name'],
            'option_value' => (string) (`$row['option_value'] ?? ''),
            'autoload' => (string) (`$row['autoload'] ?? 'off'),
        ],
        ['%s', '%s', '%s']
    );
}
"@

    try {
        Set-Content -Path $evalFileLocal -Value $code -Encoding UTF8
        $runtimeIdentity = Get-WordPressRuntimeIdentity
        Invoke-Compose run --rm '--user' $runtimeIdentity wpcli eval-file $evalFileWp
    } finally {
        if (Test-Path $evalFileLocal) {
            Remove-Item -LiteralPath $evalFileLocal -Force
        }
    }
}

$checkedFeed = & (Join-Path $PSScriptRoot 'threat-intelligence\before-build.ps1')

Invoke-Step 'Advance update release versions' {
    Invoke-PowerShellScript 'scripts/bump-update-release.ps1'
}

Invoke-Step 'Generate translation template' {
    New-Item -ItemType Directory -Force -Path 'src/plugin/languages' | Out-Null
    Invoke-Compose run --rm wpcli i18n make-pot $pluginPath "$pluginPath/$pluginPot" "--domain=$pluginSlug" "--exclude=assets/icons,assets/vendor/cap,addons"
}

Invoke-Step 'PHP lint' {
    Invoke-Compose exec -T wordpress sh -lc "find /var/www/html/wp-content/plugins/$pluginSlug /var/www/html/wp-content/mu-plugins -name '*.php' -print0 2>/dev/null | xargs -0 -n1 php -l >/tmp/shieldx-lint.log && tail -n 1 /tmp/shieldx-lint.log"
}

Invoke-Step 'Unit tests' {
    Invoke-Compose run --rm composer test
}

Invoke-Step 'PHP 7.4 compatibility' {
    Invoke-Compose run --rm composer phpcompat
}

Invoke-Step 'PHPStan WordPress static analysis' {
    Invoke-Compose run --rm composer phpstan
}

Invoke-Step 'Direct WPCS security PHPCS' {
    Invoke-Compose run --rm composer phpcs
}

Invoke-Step 'Package plugin' {
    Invoke-PowerShellScript 'scripts/test-package-compression.ps1'
    Invoke-PowerShellScript 'scripts/package-plugin.ps1' @('-CheckedFeed', $checkedFeed)
}

Invoke-Step 'Install current Extensions package for integration checks' {
    $extensionsZip = Join-Path $root "dist\$extensionsZipName"
    if (-not (Test-Path -LiteralPath $extensionsZip)) {
        throw "Private Extensions package not found: $extensionsZip"
    }

    $runtimeIdentity = Get-WordPressRuntimeIdentity
    $containerZip = "/tmp/$extensionsZipName"
    $zipMount = "$extensionsZip`:$containerZip`:ro"
    Invoke-Compose run --rm '--user' $runtimeIdentity '--volume' $zipMount wpcli --skip-plugins plugin install $containerZip --force
    Invoke-Compose run --rm '--user' $runtimeIdentity '-e' 'SHIELDX_MU_HELPER_ACTIVATION_CONSENT=1' wpcli plugin activate $extensionsSlug
}

Invoke-Step 'WordPress Plugin Check on the Core ZIP' {
    Invoke-PowerShellScript 'scripts/verify-wordpress-org-package.ps1' @('-PluginCheckOnly')
}

Invoke-Step 'Activate SHIELD-X runtime plugins for browser smoke' {
    Enable-ShieldXRuntimePlugins
}

Invoke-Step 'Playwright admin smoke' {
    Invoke-PowerShellScript 'scripts/test-playwright.ps1' @('-SkipSetup', 'tests/e2e/shieldx-admin.spec.js')
}

Invoke-Step 'PHPCS waiver justification audit' {
    $phpFiles = Get-ChildItem -Path 'src/plugin' -Filter '*.php' -Recurse
    $missingJustification = @()

    foreach ($file in $phpFiles) {
        $lineNumber = 0
        foreach ($line in Get-Content -Path $file.FullName) {
            $lineNumber++
            if ($line -match 'phpcs:(disable|ignore)' -and $line -notmatch '\s--\s\S') {
                $relative = Resolve-Path -Path $file.FullName -Relative
                $missingJustification += "$relative`:$lineNumber $line"
            }
        }
    }

    if ($missingJustification.Count -gt 0) {
        throw "PHPCS waiver(s) missing a tight justification:`n$($missingJustification -join "`n")"
    }
}

Invoke-Step 'Validate package contents' {
    $zip = Join-Path $root "dist\$pluginZipName"
    $extensionsZip = Join-Path $root "dist\$extensionsZipName"
    if (-not (Test-Path $zip)) {
        throw "Package not found: $zip"
    }
    if (-not (Test-Path $extensionsZip)) {
        throw "Private Extensions package not found: $extensionsZip"
    }

    $archive = [System.IO.Compression.ZipFile]::OpenRead($zip)
    try {
        $names = @($archive.Entries | ForEach-Object { $_.FullName.Replace('\', '/') })
        $potEntryName = "$pluginSlug/languages/$pluginSlug.pot"
        $potEntry = $archive.Entries | Where-Object { $_.FullName -eq $potEntryName } | Select-Object -First 1
        if ($null -eq $potEntry) {
            throw "Main SHIELD-X package is missing $potEntryName."
        }

        $reader = [System.IO.StreamReader]::new($potEntry.Open())
        try {
            $potContents = $reader.ReadToEnd()
        } finally {
            $reader.Dispose()
        }

        $packagePhpSource = ''
        foreach ($entry in @($archive.Entries | Where-Object { $_.FullName -like "$pluginSlug/*.php" -or $_.FullName -like "$pluginSlug/**/*.php" })) {
            $sourceReader = [System.IO.StreamReader]::new($entry.Open())
            try {
                $packagePhpSource += "`n/* $($entry.FullName) */`n"
                $packagePhpSource += $sourceReader.ReadToEnd()
            } finally {
                $sourceReader.Dispose()
            }
        }
    } finally {
        $archive.Dispose()
    }

    if (-not ($names | Where-Object { $_ -eq "$pluginSlug/shield-x.php" })) {
        throw "Package root is invalid: $pluginSlug/shield-x.php was not found."
    }

    $privateExtensionFiles = $names | Where-Object {
        $_ -like "$pluginSlug/addons/*" -or
        $_ -like "$pluginSlug/**/shieldx-signature.json"
    }
    if ($privateExtensionFiles) {
        throw "WordPress.org package must not bundle private extension/add-on package artifacts. Found:`n$($privateExtensionFiles -join "`n")"
    }

    $capDevArtifacts = $names | Where-Object {
        $_ -like "$pluginSlug/assets/vendor/cap/*cap_wasm_bg.wasm" -or
        $_ -like "$pluginSlug/assets/vendor/cap/**/cap_wasm_bg.wasm" -or
        $_ -like "$pluginSlug/assets/vendor/cap/*.map" -or
        $_ -like "$pluginSlug/assets/vendor/cap/*.ts"
    }
    if ($capDevArtifacts) {
        throw "Main SHIELD-X package must not bundle Cap.js wasm, map, or TypeScript build artifacts. Found:`n$($capDevArtifacts -join "`n")"
    }

    if ($potContents -match '(?m)^#:\s+addons/') {
        throw "Main SHIELD-X package POT must not reference private extension source files."
    }

    foreach ($forbiddenSource in @(
        'installLocalAddonZip',
        'shieldx_install_addon',
        'shieldx_uninstall_addon',
        'shieldx_toggle_addon',
        'pre_set_site_transient_update_plugins',
        'site_transient_update_plugins',
        'auto_update_plugin'
    )) {
        if ($packagePhpSource -like "*$forbiddenSource*") {
            throw "WordPress.org package contains forbidden add-on/updater installer surface: $forbiddenSource"
        }
    }

    $blocked = $names | Where-Object {
        ($_ -match '(^|/)(vendor|tests|docker)(/|$)' -and $_ -notmatch "^$pluginSlug/assets/vendor/cap/") -or
        $_ -match '\.(env|sql|sqlite|db|log)$' -or
        $_ -match '(^|/)composer\.(json|lock)$' -or
        $_ -match '(^|/)phpunit\.xml'
    }

    if ($blocked) {
        throw "Package contains development or local artifacts:`n$($blocked -join "`n")"
    }

    foreach ($required in @(
        "$pluginSlug/readme.txt",
        "$pluginSlug/LICENSE",
        "$pluginSlug/THIRD_PARTY.txt",
        "$pluginSlug/languages/$pluginSlug.pot",
        "$pluginSlug/assets/css/admin.css",
        "$pluginSlug/assets/css/admin.min.css",
        "$pluginSlug/assets/js/admin.js",
        "$pluginSlug/assets/js/admin.min.js",
        "$pluginSlug/assets/js/dashboard-widget-loader.min.js",
        "$pluginSlug/assets/vendor/cap/cap.min.js",
        "$pluginSlug/assets/vendor/cap/cap-widget-src/README.md",
        "$pluginSlug/assets/vendor/cap/cap-widget-src/package.json",
        "$pluginSlug/assets/vendor/cap/cap-widget-src/cap.js",
        "$pluginSlug/assets/vendor/cap/NOTICE.md",
        "$pluginSlug/assets/vendor/cap/LICENSE-APACHE-2.0.txt",
        "$pluginSlug/assets/vendor/cap/LICENSE-CAP-WIDGET.txt"
    )) {
        if (-not ($names | Where-Object { $_ -eq $required })) {
            throw "Package missing required file: $required"
        }
    }

    $extensionsArchive = [System.IO.Compression.ZipFile]::OpenRead($extensionsZip)
    try {
        $extensionNames = @($extensionsArchive.Entries | ForEach-Object { $_.FullName.Replace('\', '/') })
    } finally {
        $extensionsArchive.Dispose()
    }

    if (-not ($extensionNames | Where-Object { $_ -eq "$extensionsSlug/$extensionsSlug.php" })) {
        throw "Private Extensions package root is invalid: $extensionsSlug/$extensionsSlug.php was not found."
    }

    foreach ($requiredExtensionId in $requiredExtensionIds) {
        $requiredExtensionFile = "$extensionsSlug/addons/$requiredExtensionId/addon.php"
        if (-not ($extensionNames | Where-Object { $_ -eq $requiredExtensionFile })) {
            throw "Private Extensions package missing required extension: $requiredExtensionFile"
        }
    }
}

Invoke-Step 'Package update server' {
    Invoke-PowerShellScript 'scripts/test-release-addon-archive.ps1'
    $packageArguments = @('-CheckedFeed', $checkedFeed)
    if ($PreviousReleaseDist -ne '') {
        $packageArguments += @('-PreviousReleaseDist', $PreviousReleaseDist)
    }
    Invoke-PowerShellScript 'scripts/package-update-server.ps1' $packageArguments
}

Invoke-Step 'Validate update-server contents' {
    $updateServerPath = Join-Path $root 'dist\update-server\shield-x'
    if (-not (Test-Path -LiteralPath $updateServerPath)) {
        throw "Update-server package was not generated: $updateServerPath"
    }

    foreach ($required in @(
        'version.php',
        '.htaccess',
        'web.config'
    )) {
        if (-not (Test-Path -LiteralPath (Join-Path $updateServerPath $required))) {
            throw "Update-server package missing required file: $required"
        }
    }

    foreach ($requiredExtensionId in $requiredExtensionIds) {
        $addonPackages = @(Get-ChildItem -LiteralPath $updateServerPath -File -Filter "${requiredExtensionId}_*.zip" -ErrorAction SilentlyContinue)
        if ($addonPackages.Count -ne 1) {
            throw "Update-server package must contain exactly one signed add-on ZIP for $requiredExtensionId"
        }
    }

    $mainPackage = Join-Path $updateServerPath "$pluginSlug.zip"
    $mainSignature = $mainPackage + '.signature.json'
    if (-not (Test-Path -LiteralPath $mainPackage -PathType Leaf) -or -not (Test-Path -LiteralPath $mainSignature -PathType Leaf)) {
        throw 'Update-server package is missing the signed WordPress.org core ZIP.'
    }

    $allPackages = @(Get-ChildItem -LiteralPath $updateServerPath -File -Filter '*.zip' -ErrorAction SilentlyContinue)
    if ($allPackages.Count -ne ($requiredExtensionIds.Count + 1)) {
        throw 'Update-server package contains an unexpected or stale ZIP.'
    }
    foreach ($unsupportedPattern in @(
        'shield-x_*.zip*',
        '*.signatures.json',
        '*.next.signature.json'
    )) {
        $unsupportedFiles = @(Get-ChildItem -LiteralPath $updateServerPath -File -Filter $unsupportedPattern -ErrorAction SilentlyContinue)
        if ($unsupportedFiles.Count -gt 0) {
            throw "Update-server package contains an unsupported artifact: $($unsupportedFiles[0].Name)"
        }
    }
}

Invoke-Step 'Uninstall cleanup smoke' {
    $statePath = Join-Path $root '.tmp\submission-check-shieldx-options.b64'
    $runtimeIdentity = Get-WordPressRuntimeIdentity
    $extensionsZip = Join-Path $root "dist\$extensionsZipName"
    $containerZip = "/tmp/$extensionsZipName"
    $zipMount = "$extensionsZip`:$containerZip`:ro"
    Export-ShieldXLocalState $statePath

    try {
        Invoke-PowerShellScript 'scripts/test-uninstall.ps1'
        Invoke-Compose run --rm '--user' $runtimeIdentity wpcli plugin activate $pluginSlug
        Invoke-Compose run --rm '--user' $runtimeIdentity '--volume' $zipMount wpcli --skip-plugins plugin install $containerZip --force
        Invoke-Compose run --rm '--user' $runtimeIdentity '-e' 'SHIELDX_MU_HELPER_ACTIVATION_CONSENT=1' wpcli plugin activate $extensionsSlug
        Enable-ShieldXRuntimePlugins
    } finally {
        try {
            Invoke-Compose run --rm '--user' $runtimeIdentity wpcli plugin activate $pluginSlug
            Invoke-Compose run --rm '--user' $runtimeIdentity '--volume' $zipMount wpcli --skip-plugins plugin install $containerZip --force
            Invoke-Compose run --rm '--user' $runtimeIdentity '-e' 'SHIELDX_MU_HELPER_ACTIVATION_CONSENT=1' wpcli plugin activate $extensionsSlug
            Enable-ShieldXRuntimePlugins
            Restore-ShieldXLocalState $statePath
        } catch {
            Write-Warning "Could not restore local SHIELD-X state after uninstall smoke: $_"
        }
    }
}

Invoke-Step 'Playwright notification smoke' {
    Invoke-PowerShellScript 'scripts/test-playwright.ps1' @('-SkipSetup', 'tests/e2e/shieldx-notification-actions.spec.js', '--workers=1', '--timeout=600000')
}

Write-Host ""
$contributors = ((Get-Content 'src/plugin/readme.txt' | Where-Object { $_ -match '^Contributors:' } | Select-Object -First 1) -replace '^Contributors:\s*', '')
Write-Host "Submission check passed. Upload dist\$pluginZipName with Contributors: $contributors"
