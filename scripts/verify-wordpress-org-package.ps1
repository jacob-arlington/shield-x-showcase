param(
    [switch] $PluginCheckOnly,
    [switch] $EnableAiAnalysis
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$env:COMPOSE_STATUS_STDOUT = '1'

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
Set-Location $root
$pluginSlug = 'xerotact-shield-x-security'
$extensionsSlug = 'xerotact-shield-x-extensions'
$packageSlug = "$pluginSlug-package-check"
$zip = Join-Path $root "dist\$pluginSlug.zip"
$containerZip = '/tmp/shieldx-wordpress-org-package.zip'
$containerExtract = '/var/www/html/wp-content/.shieldx-wordpress-org-package'
$containerPluginDir = "/var/www/html/wp-content/plugins/$packageSlug"

function Invoke-Compose {
    $ComposeArgs = @($args)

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
    $ComposeArgs = @($args)

    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & docker compose @ComposeArgs 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
    if ($exitCode -ne 0) {
        throw "docker compose $($ComposeArgs -join ' ') failed with exit code $exitCode`n$output"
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

if (-not (Test-Path -LiteralPath $zip -PathType Leaf)) {
    throw "WordPress.org package is missing: $zip"
}

if ($PluginCheckOnly) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $dist = (Resolve-Path -LiteralPath (Split-Path -Parent $zip)).Path
    $checkDirectory = Join-Path $dist ('wordpress-org-check-' + [guid]::NewGuid().ToString('N'))
    try {
        [System.IO.Compression.ZipFile]::ExtractToDirectory($zip, $checkDirectory)
        $checkMount = $checkDirectory + ':/tmp/shieldx-wordpress-org-check:ro'
        $runtimeIdentity = Get-WordPressRuntimeIdentity
        $checkArgs = @(
            'run', '--rm', '--user', $runtimeIdentity, '--volume', $checkMount, 'wpcli',
            'plugin', 'check', "/tmp/shieldx-wordpress-org-check/$pluginSlug",
            "--slug=$pluginSlug", '--mode=new', '--format=strict-json',
            '--categories=general,plugin_repo,security,performance,accessibility', '--use-pcpignore'
        )
        if ($EnableAiAnalysis) {
            $checkArgs += '--ai'
        }
        $checkOutput = @(Invoke-ComposeCapture @checkArgs)
        foreach ($line in $checkOutput) { Write-Host $line }
        $payloads = @($checkOutput | Where-Object { $_ -match '^\s*\[\s*(\{|\])' })
        $cleanCheck = @($checkOutput | Where-Object { $_.Trim() -eq 'Success: Checks complete. No errors found.' })
        if ($payloads.Count -eq 0 -and $cleanCheck.Count -eq 0) {
            throw 'Plugin Check did not return a verifiable result.'
        }
        $errors = 0
        $warnings = 0
        foreach ($payload in $payloads) {
            $issues = ConvertFrom-Json -InputObject $payload
            foreach ($issue in @($issues)) {
                if ($null -eq $issue) { continue }
                if ($null -eq $issue.PSObject.Properties['type']) {
                    throw 'Plugin Check returned an unknown issue schema.'
                }
                if ($issue.type -eq 'ERROR') { $errors++ }
                elseif ($issue.type -eq 'WARNING') { $warnings++ }
            }
        }
        if ($errors -gt 0 -or $warnings -gt 0) {
            throw "Plugin Check reported $errors errors and $warnings warnings in the WordPress.org Core ZIP."
        }
    } finally {
        if (Test-Path -LiteralPath $checkDirectory) {
            $resolvedDirectory = (Resolve-Path -LiteralPath $checkDirectory).Path
            if ((Split-Path -Parent $resolvedDirectory) -ne $dist -or $resolvedDirectory -ne $checkDirectory) {
                throw 'Plugin Check temporary directory is outside dist.'
            }
            Remove-Item -LiteralPath $resolvedDirectory -Recurse -Force
        }
    }
    return
}

$extractScript = Join-Path $root 'output\wordpress-org-package-extract.php'
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $extractScript) | Out-Null
@"
<?php
`$zip = new ZipArchive();
if (`$zip->open('$containerZip') !== true) { fwrite(STDERR, "Could not open package zip.\\n"); exit(1); }
`$target = '$containerExtract';
if (is_dir(`$target)) { exec('rm -rf ' . escapeshellarg(`$target)); }
if (!mkdir(`$target, 0775, true) && !is_dir(`$target)) { fwrite(STDERR, "Could not create extraction directory.\\n"); exit(1); }
if (!`$zip->extractTo(`$target)) { fwrite(STDERR, "Could not extract package zip.\\n"); exit(1); }
`$zip->close();
`$source = `$target . '/$pluginSlug';
`$destination = '$containerPluginDir';
if (!is_dir(`$source)) { fwrite(STDERR, "Package root is missing.\\n"); exit(1); }
if (is_dir(`$destination)) { exec('rm -rf ' . escapeshellarg(`$destination)); }
`$iterator = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator(`$source, FilesystemIterator::SKIP_DOTS),
    RecursiveIteratorIterator::SELF_FIRST
);
foreach (`$iterator as `$item) {
    `$relative = substr(`$item->getPathname(), strlen(`$source) + 1);
    `$destinationPath = `$destination . '/' . `$relative;
    if (`$item->isDir()) {
        if (!mkdir(`$destinationPath, 0775, true) && !is_dir(`$destinationPath)) { fwrite(STDERR, "Could not create package directory.\\n"); exit(1); }
        continue;
    }
    `$parent = dirname(`$destinationPath);
    if (!is_dir(`$parent) && !mkdir(`$parent, 0775, true) && !is_dir(`$parent)) { fwrite(STDERR, "Could not create package parent directory.\\n"); exit(1); }
    if (!copy(`$item->getPathname(), `$destinationPath)) { fwrite(STDERR, "Could not copy package file.\\n"); exit(1); }
}
"@ | Set-Content -LiteralPath $extractScript -Encoding UTF8

$runtimeIdentity = Get-WordPressRuntimeIdentity
$zipMount = "$zip`:$containerZip`:ro"
$extractMount = "$extractScript`:/tmp/shieldx-wordpress-org-package-extract.php`:ro"

try {
    Invoke-Compose run --rm '--user' $runtimeIdentity wpcli --skip-plugins plugin deactivate $pluginSlug
    Invoke-Compose run --rm '--user' $runtimeIdentity wpcli --skip-plugins plugin deactivate $extensionsSlug
    Invoke-Compose run --rm '--user' $runtimeIdentity '--volume' $zipMount '--volume' $extractMount '--entrypoint' php wpcli /tmp/shieldx-wordpress-org-package-extract.php
    Invoke-Compose run --rm '--user' $runtimeIdentity wpcli --skip-plugins eval "require_once ABSPATH . 'wp-admin/includes/plugin.php'; wp_clean_plugins_cache(true);"
    Invoke-Compose run --rm '--user' $runtimeIdentity '-e' 'SHIELDX_MU_HELPER_ACTIVATION_CONSENT=1' wpcli plugin activate "$packageSlug/shield-x.php"

    Invoke-Compose run --rm wpcli plugin is-active "$packageSlug/shield-x.php"

    $previousCorePackageFlag = $env:SHIELDX_E2E_CORE_PACKAGE
    try {
        $env:SHIELDX_E2E_CORE_PACKAGE = '1'
        & powershell -ExecutionPolicy Bypass -File 'scripts/test-playwright.ps1' -SkipSetup 'tests/e2e/shieldx-core-package.spec.js' '--workers=1'
        if ($LASTEXITCODE -ne 0) {
            throw 'Core ZIP Playwright smoke failed.'
        }
    } finally {
        if ($null -eq $previousCorePackageFlag) {
            Remove-Item Env:SHIELDX_E2E_CORE_PACKAGE -ErrorAction SilentlyContinue
        } else {
            $env:SHIELDX_E2E_CORE_PACKAGE = $previousCorePackageFlag
        }
    }
} finally {
    try {
        Invoke-Compose run --rm '--user' $runtimeIdentity wpcli --skip-plugins plugin deactivate "$packageSlug/shield-x.php"
    } catch {
        Write-Warning "Could not deactivate extracted package: $_"
    }
    try {
        Invoke-Compose exec -T '--user' $runtimeIdentity wordpress sh -lc "rm -rf '$containerPluginDir' '$containerExtract'"
    } catch {
        Write-Warning "Could not remove extracted package: $_"
    }
    try {
        Invoke-Compose run --rm '--user' $runtimeIdentity '-e' 'SHIELDX_MU_HELPER_ACTIVATION_CONSENT=1' wpcli plugin activate $pluginSlug
        Invoke-Compose run --rm '--user' $runtimeIdentity '-e' 'SHIELDX_MU_HELPER_ACTIVATION_CONSENT=1' wpcli plugin activate $extensionsSlug
    } catch {
        Write-Warning "Could not restore source runtime plugins: $_"
    }
    Remove-Item -LiteralPath $extractScript -Force -ErrorAction SilentlyContinue
}
