param(
    [switch] $SkipVersionBump
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$env:COMPOSE_STATUS_STDOUT = '1'

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
Set-Location $root
$pluginSlug = 'xerotact-shield-x-security'
$pluginPath = "wp-content/plugins/$pluginSlug"
$pluginPot = "languages/$pluginSlug.pot"

function Invoke-Step {
    param([Parameter(Mandatory = $true)][string] $Name, [Parameter(Mandatory = $true)][scriptblock] $Body)

    Write-Host "`n== $Name =="
    & $Body
}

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

function Invoke-PowerShellScript {
    param([Parameter(Mandatory = $true)][string] $Path, [string[]] $Arguments = @())

    & powershell -ExecutionPolicy Bypass -File $Path @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Path $($Arguments -join ' ') failed with exit code $LASTEXITCODE"
    }
}

function Enable-SourceRuntimePlugins {
    $runtimeIdentity = Get-WordPressRuntimeIdentity
    $mainPlugin = "$pluginSlug/shield-x.php"
    $extensionsPlugin = 'xerotact-shield-x-extensions/xerotact-shield-x-extensions.php'
    $runtimePluginOrder = @"
`$mainPlugin = '$mainPlugin';
`$extensionsPlugin = '$extensionsPlugin';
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
    Invoke-Compose run --rm '--user' $runtimeIdentity '-e' 'SHIELDX_MU_HELPER_ACTIVATION_CONSENT=1' wpcli plugin activate $pluginSlug
    Invoke-Compose run --rm '--user' $runtimeIdentity '-e' 'SHIELDX_MU_HELPER_ACTIVATION_CONSENT=1' wpcli plugin activate xerotact-shield-x-extensions
    Invoke-Compose run --rm '--user' $runtimeIdentity wpcli eval $runtimePluginOrder
}

$checkedFeed = & (Join-Path $PSScriptRoot 'threat-intelligence\before-build.ps1')

if ($SkipVersionBump) {
    Write-Host '== Reusing the already-bumped WordPress.org core version =='
} else {
    Invoke-Step 'Advance WordPress.org core version only' {
        Invoke-PowerShellScript 'scripts/bump-update-release.ps1' @('-ProductIds', 'shield-x', '-SkipUpdateServerBuild')
    }
}

Invoke-Step 'Generate translation template' {
    Invoke-Compose run --rm wpcli i18n make-pot $pluginPath "$pluginPath/$pluginPot" "--domain=$pluginSlug" '--exclude=assets/icons,assets/vendor/cap,addons'
}

Invoke-Step 'PHP lint' {
    Invoke-Compose exec -T wordpress sh -lc "find /var/www/html/wp-content/plugins/$pluginSlug /var/www/html/wp-content/mu-plugins -name '*.php' -print0 2>/dev/null | xargs -0 -n1 php -l >/tmp/shieldx-lint.log && tail -n 1 /tmp/shieldx-lint.log"
}

Invoke-Step 'Unit tests' { Invoke-Compose run --rm composer test }
Invoke-Step 'PHP 7.4 compatibility' { Invoke-Compose run --rm composer phpcompat }
Invoke-Step 'PHPStan WordPress static analysis' { Invoke-Compose run --rm composer phpstan }
Invoke-Step 'Direct WPCS security PHPCS' { Invoke-Compose run --rm composer phpcs }

Invoke-Step 'Playwright coverage inventory' {
    Invoke-PowerShellScript 'scripts/test-playwright-coverage.ps1' @('-PublicCoreOnly')
}

Invoke-Step 'Package WordPress.org core plugin' {
    Invoke-PowerShellScript 'scripts/package-plugin.ps1' @('-WordPressOrgOnly', '-CheckedFeed', $checkedFeed)
}

Invoke-Step 'WordPress Plugin Check on the Core ZIP' {
    Invoke-PowerShellScript 'scripts/verify-wordpress-org-package.ps1' @('-PluginCheckOnly')
}

Invoke-Step 'Install and smoke-test generated core ZIP without Extensions' {
    Invoke-PowerShellScript 'scripts/verify-wordpress-org-package.ps1'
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

Invoke-Step 'Uninstall cleanup smoke' {
    Invoke-PowerShellScript 'scripts/test-uninstall.ps1'
    $runtimeIdentity = Get-WordPressRuntimeIdentity
    Invoke-Compose run --rm '--user' $runtimeIdentity '-e' 'SHIELDX_MU_HELPER_ACTIVATION_CONSENT=1' wpcli plugin activate $pluginSlug
}

Invoke-Step 'Restore source runtime plugins' { Enable-SourceRuntimePlugins }

Invoke-Step 'Write WordPress.org validation record' {
    $versionSource = Get-Content -Raw -LiteralPath 'src/plugin/shield-x.php'
    $versionMatch = [regex]::Match($versionSource, '(?m)^\s*\*\s*Version:\s*([0-9]+\.[0-9]+\.[0-9]+)\s*$')
    if (-not $versionMatch.Success) {
        throw 'Could not determine the packaged core version.'
    }
    @{
        schema = 1
        version = $versionMatch.Groups[1].Value
        validated_at = (Get-Date).ToUniversalTime().ToString('o')
        checks = @(
            'PHP lint',
            'PHPUnit',
            'PHP 7.4 compatibility',
            'PHPStan',
            'WPCS',
            'Playwright coverage inventory',
            'WordPress Plugin Check strict new-submission mode',
            'Generated core ZIP installation and Playwright smoke',
            'Uninstall cleanup smoke'
        )
        package = "dist/$pluginSlug.zip"
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath 'dist/wordpress-org-validation.json' -Encoding UTF8
}

Write-Host "`nWordPress.org core submission check passed. Upload only dist\\$pluginSlug.zip after reviewing the staged SVN files."
