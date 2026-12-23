param(
    [ValidateRange(1, 3)][int] $Passes = 2
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$env:COMPOSE_STATUS_STDOUT = '1'

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
Set-Location $root
$outputRoot = Join-Path $root 'output'
$snapshotToken = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$snapshotRoot = Join-Path $outputRoot ('release-playwright-snapshot-' + $snapshotToken)
$baseComposeFile = Join-Path $root 'docker-compose.yml'
$recoveryOverride = Join-Path $snapshotRoot 'docker-compose.release.yml'
$isolatedDatabaseVolume = 'shield-x_release_playwright_database_' + $snapshotToken.ToLowerInvariant()
$isolatedWordPressVolume = 'shield-x_release_playwright_wordpress_' + $snapshotToken.ToLowerInvariant()
$isolatedRecoveryVolume = 'shield-x_release_playwright_recovery_' + $snapshotToken.ToLowerInvariant()
$snapshotVolumeImage = 'wordpress:cli-php8.3'
$isolatedVolumes = @($isolatedDatabaseVolume, $isolatedWordPressVolume, $isolatedRecoveryVolume)
$databaseDump = Join-Path $snapshotRoot 'database.sql'
$databaseErrorLog = Join-Path $snapshotRoot 'database-dump.stderr.log'
$snapshotCreated = $false
$restored = $false
$composeOverrideActive = $false
$previousPlaywrightBaseUrl = $env:PLAYWRIGHT_BASE_URL
$previousComposeFile = $env:COMPOSE_FILE
$previousComposePathSeparator = $env:COMPOSE_PATH_SEPARATOR
$childComposeOverrideActive = $false

function Get-ComposePrefix {
    $prefix = @('-f', [string] $baseComposeFile)
    if ($script:composeOverrideActive) {
        $prefix += @('-f', [string] $recoveryOverride)
    }

    return $prefix
}

function Enable-ChildComposeOverride {
    $env:COMPOSE_PATH_SEPARATOR = ';'
    $env:COMPOSE_FILE = "$baseComposeFile;$recoveryOverride"
    $script:childComposeOverrideActive = $true
}

function Disable-ChildComposeOverride {
    if (-not $script:childComposeOverrideActive) {
        return
    }

    if ($null -eq $previousComposeFile) {
        Remove-Item Env:COMPOSE_FILE -ErrorAction SilentlyContinue
    } else {
        $env:COMPOSE_FILE = $previousComposeFile
    }
    if ($null -eq $previousComposePathSeparator) {
        Remove-Item Env:COMPOSE_PATH_SEPARATOR -ErrorAction SilentlyContinue
    } else {
        $env:COMPOSE_PATH_SEPARATOR = $previousComposePathSeparator
    }
    $script:childComposeOverrideActive = $false
}

function Invoke-Checked {
    param([Parameter(Mandatory = $true)][string] $FilePath, [Parameter(ValueFromRemainingArguments = $true)][string[]] $Arguments)

    & $FilePath @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$FilePath $($Arguments -join ' ') failed with exit code $LASTEXITCODE"
    }
}

function Invoke-PowerShellScript {
    param(
        [Parameter(Mandatory = $true)][string] $ScriptPath,
        [Parameter(ValueFromRemainingArguments = $true)][string[]] $ScriptArguments
    )

    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & powershell -NoProfile -ExecutionPolicy Bypass -File $ScriptPath @ScriptArguments 2>&1 |
            ForEach-Object { Write-Host ([string] $_) }
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }

    if ($exitCode -ne 0) {
        throw "PowerShell script $ScriptPath failed with exit code $exitCode."
    }
}

function Invoke-Compose {
    $ComposeArgs = @((Get-ComposePrefix) + @($args))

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
    $ComposeArgs = @((Get-ComposePrefix) + @($args))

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

function Assert-ExpectedVolume {
    param([Parameter(Mandatory = $true)][string] $Volume)

    $knownVolumes = @(& docker volume ls --format '{{.Name}}')
    if ($Volume -notin $knownVolumes) {
        throw "Required project Docker volume was not found: $Volume"
    }
}

function Get-VolumeRuntimeIdentity {
    param([Parameter(Mandatory = $true)][string] $Volume)

    Assert-ExpectedVolume -Volume $Volume
    $probePath = if ($Volume -eq 'shield-x_wordpress_data') { '/source/wp-content' } else { '/source' }
    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & docker run --rm --entrypoint stat -v "${Volume}:/source:ro" $snapshotVolumeImage '-c' '%u:%g' $probePath 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
    $identity = @($output | ForEach-Object { "$_" } | Where-Object { $_ -match '^[1-9][0-9]*:[1-9][0-9]*$' } | Select-Object -Last 1)
    if ($exitCode -ne 0 -or $identity.Count -ne 1) {
        throw "The runtime identity for Docker volume $Volume could not be derived safely."
    }

    return [string] $identity[0]
}

function Initialize-IsolatedVolume {
    param(
        [Parameter(Mandatory = $true)][string] $Volume,
        [Parameter(Mandatory = $true)][string] $Image,
        [Parameter(Mandatory = $true)][string] $Target,
        [Parameter(Mandatory = $true)][string] $RuntimeIdentity
    )

    Invoke-Checked -FilePath 'docker' -Arguments @('volume', 'create', $Volume)
    Invoke-Checked -FilePath 'docker' -Arguments @(
        'run', '--rm', '--user', $RuntimeIdentity, '--entrypoint', 'sh',
        '-v', "${Volume}:${Target}",
        $Image,
        '-lc', "test -w $Target"
    )
}

function Clone-ProjectVolume {
    param(
        [Parameter(Mandatory = $true)][string] $SourceVolume,
        [Parameter(Mandatory = $true)][string] $TargetVolume,
        [Parameter(Mandatory = $true)][string] $Image,
        [Parameter(Mandatory = $true)][string] $TargetPath
    )

    $runtimeIdentity = Get-VolumeRuntimeIdentity -Volume $SourceVolume
    Initialize-IsolatedVolume -Volume $TargetVolume -Image $Image -Target $TargetPath -RuntimeIdentity $runtimeIdentity
    Invoke-Checked -FilePath 'docker' -Arguments @(
        'run', '--rm', '--user', $runtimeIdentity, '--entrypoint', 'sh',
        '-v', "${SourceVolume}:/source:ro",
        '-v', "${TargetVolume}:${TargetPath}",
        $Image,
        '-lc', "cd /source && find . -mindepth 1 -maxdepth 1 -print0 | tar --null -T - -cf - | tar -C $TargetPath -xf -"
    )
}

function Save-DatabaseDump {
    $composeArgs = @((Get-ComposePrefix) + @('exec', '-T', 'db', 'sh', '-lc', 'exec mysqldump --no-tablespaces --single-transaction --add-drop-table -u"$MYSQL_USER" -p"$MYSQL_PASSWORD" "$MYSQL_DATABASE"'))
    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & docker compose @composeArgs 1> $databaseDump 2> $databaseErrorLog
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }

    if ($exitCode -ne 0) {
        throw "Could not snapshot the project database. See $databaseErrorLog"
    }
    if (-not (Test-Path -LiteralPath $databaseDump -PathType Leaf) -or (Get-Item -LiteralPath $databaseDump).Length -eq 0) {
        throw 'Database snapshot is empty.'
    }
}

function Enable-IsolatedRecoveryRuntime {
    $override = @"
services:
  db:
    volumes:
      - ${isolatedDatabaseVolume}:/var/lib/mysql
  wordpress:
    volumes:
      - ${isolatedWordPressVolume}:/var/www/html
      - ${isolatedRecoveryVolume}:/var/www/shieldx-recovery
  wpcli:
    volumes:
      - ${isolatedWordPressVolume}:/var/www/html
      - ${isolatedRecoveryVolume}:/var/www/shieldx-recovery
volumes:
  ${isolatedDatabaseVolume}:
    name: ${isolatedDatabaseVolume}
  ${isolatedWordPressVolume}:
    name: ${isolatedWordPressVolume}
  ${isolatedRecoveryVolume}:
    name: ${isolatedRecoveryVolume}
"@
    Set-Content -LiteralPath $recoveryOverride -Value $override -Encoding UTF8
    $script:composeOverrideActive = $true
    try {
        Clone-ProjectVolume -SourceVolume 'shield-x_db_data' -TargetVolume $isolatedDatabaseVolume -Image 'mysql:8.4' -TargetPath '/var/lib/mysql'
        Clone-ProjectVolume -SourceVolume 'shield-x_wordpress_data' -TargetVolume $isolatedWordPressVolume -Image $snapshotVolumeImage -TargetPath '/var/www/html'
        Initialize-IsolatedVolume -Volume $isolatedRecoveryVolume -Image $snapshotVolumeImage -Target '/var/www/html' -RuntimeIdentity (Get-VolumeRuntimeIdentity -Volume 'shield-x_wordpress_data')
    } catch {
        Disable-IsolatedRecoveryRuntime
        throw
    }
}

function Disable-IsolatedRecoveryRuntime {
    if (-not $script:composeOverrideActive) {
        return
    }

    try {
        Invoke-Compose stop wordpress db
        Invoke-Compose rm -f wordpress db
    } finally {
        $script:composeOverrideActive = $false
    }

    $knownVolumes = @(& docker volume ls --format '{{.Name}}')
    foreach ($volume in $isolatedVolumes) {
        if ($volume -in $knownVolumes) {
            Invoke-Checked -FilePath 'docker' -Arguments @('volume', 'rm', $volume)
        }
    }
}

function Restore-DatabaseDump {
    if (-not (Test-Path -LiteralPath $databaseDump -PathType Leaf)) {
        throw "Database snapshot is missing: $databaseDump"
    }

    Invoke-Compose cp $databaseDump 'db:/tmp/shieldx-release-playwright.sql'
    try {
        Invoke-Compose exec -T db sh -lc 'exec mysql -u"$MYSQL_USER" -p"$MYSQL_PASSWORD" "$MYSQL_DATABASE" < /tmp/shieldx-release-playwright.sql'
    } finally {
        Invoke-Compose exec -T db sh -lc 'rm -f /tmp/shieldx-release-playwright.sql'
    }
}

function Enable-SourceRuntimePlugins {
    $runtimeIdentity = Get-WordPressRuntimeIdentity
    $mainPlugin = 'xerotact-shield-x-security/shield-x.php'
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
    Invoke-Compose run --rm '--user' $runtimeIdentity '-e' 'SHIELDX_MU_HELPER_ACTIVATION_CONSENT=1' wpcli plugin activate xerotact-shield-x-security
    Invoke-Compose run --rm '--user' $runtimeIdentity '-e' 'SHIELDX_MU_HELPER_ACTIVATION_CONSENT=1' wpcli plugin activate xerotact-shield-x-extensions
    Invoke-Compose run --rm '--user' $runtimeIdentity wpcli eval $runtimePluginOrder
    Invoke-Compose run --rm '--user' $runtimeIdentity wpcli plugin is-active xerotact-shield-x-security
    Invoke-Compose run --rm '--user' $runtimeIdentity wpcli plugin is-active xerotact-shield-x-extensions
}

function Get-DotEnvValue {
    param([Parameter(Mandatory = $true)][string] $Name)

    $envPath = Join-Path $root '.env'
    if (-not (Test-Path -LiteralPath $envPath -PathType Leaf)) {
        return ''
    }

    foreach ($line in Get-Content -LiteralPath $envPath) {
        if ($line -match ('^\s*' + [regex]::Escape($Name) + '\s*=\s*(.*)\s*$')) {
            return $Matches[1].Trim().Trim('"').Trim("'")
        }
    }

    return ''
}

function Verify-LiveLicense {
    $runtimeIdentity = Get-WordPressRuntimeIdentity
    $licenseKey = Get-DotEnvValue -Name 'SHIELDX_LICENSE_KEY'
    if ([string]::IsNullOrWhiteSpace($licenseKey)) {
        throw 'SHIELDX_LICENSE_KEY is unavailable in .env for final runtime verification.'
    }

    $previousLicenseKey = $env:SHIELDX_LICENSE_KEY
    try {
        $env:SHIELDX_LICENSE_KEY = $licenseKey
        Invoke-Compose run --rm '--user' $runtimeIdentity '-e' 'SHIELDX_LICENSE_KEY' wpcli eval-file wp-content/shield-x-fixtures/live-license-runtime-probe.php
    } finally {
        if ($null -eq $previousLicenseKey) {
            Remove-Item Env:SHIELDX_LICENSE_KEY -ErrorAction SilentlyContinue
        } else {
            $env:SHIELDX_LICENSE_KEY = $previousLicenseKey
        }
    }
}

function Verify-RestoredRuntime {
    Invoke-Compose up -d db wordpress
    $runtimeIdentity = Get-WordPressRuntimeIdentity
    Invoke-Compose run --rm '--user' $runtimeIdentity wpcli core is-installed
    Enable-SourceRuntimePlugins
    Verify-LiveLicense
}

New-Item -ItemType Directory -Force -Path $snapshotRoot | Out-Null
try {
    # Release probes include raw HTTP requests and must not exercise the public
    # tunnel or any CDN edge. Keep the complete browser campaign on Docker's
    # local WordPress origin even when an interactive development tunnel is set.
    $env:PLAYWRIGHT_BASE_URL = 'http://localhost:8080'
    Write-Host "== Snapshot project Docker state =="
    & git status --short | Set-Content -LiteralPath (Join-Path $snapshotRoot 'git-status-before.txt') -Encoding UTF8
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not record the pre-release git worktree baseline.'
    }
    Invoke-Compose up -d db
    Save-DatabaseDump
    Invoke-Compose stop wordpress db
    Enable-IsolatedRecoveryRuntime
    Enable-ChildComposeOverride
    $snapshotCreated = $true
    Get-ChildItem -LiteralPath $snapshotRoot -File | Get-FileHash -Algorithm SHA256 | Format-Table -AutoSize

    Invoke-Compose up -d db wordpress
    Enable-SourceRuntimePlugins
    Invoke-PowerShellScript 'scripts/test-playwright-coverage.ps1'

    for ($pass = 1; $pass -le $Passes; $pass++) {
        Write-Host "`n== Full Playwright release pass $pass of $Passes =="
        Invoke-PowerShellScript 'scripts/test-playwright.ps1' '-SkipSetup' '--workers=1'
    }
} finally {
    Disable-ChildComposeOverride
    if ($null -eq $previousPlaywrightBaseUrl) {
        Remove-Item Env:PLAYWRIGHT_BASE_URL -ErrorAction SilentlyContinue
    } else {
        $env:PLAYWRIGHT_BASE_URL = $previousPlaywrightBaseUrl
    }
    if ($snapshotCreated) {
        Write-Host "`n== Restore project Docker state =="
        try {
            if ($composeOverrideActive) {
                Disable-IsolatedRecoveryRuntime
            } else {
                Invoke-Compose stop wordpress db
            }
            Verify-RestoredRuntime
            $restored = $true
        } finally {
            if ($restored) {
                Remove-Item -LiteralPath $snapshotRoot -Recurse -Force
            } else {
                Write-Warning "The release-test snapshot was retained for recovery: $snapshotRoot"
            }
        }
    } else {
        try {
            Invoke-Compose up -d db wordpress
        } catch {
            Write-Warning "Could not restart Docker services after the pre-test snapshot failure: $_"
        }
    }
}

if (-not $restored) {
    throw 'Release Playwright state restoration did not complete.'
}

$resultPath = Join-Path $outputRoot 'release-playwright-result.json'
@{
    schema = 1
    completed_at = (Get-Date).ToUniversalTime().ToString('o')
    passes = $Passes
    restored = $restored
    coverage_manifest = 'tests/e2e/coverage-manifest.json'
    runtime = 'project-owned Docker volumes'
} | ConvertTo-Json | Set-Content -LiteralPath $resultPath -Encoding UTF8

Write-Host 'Playwright release campaign passed and the Docker runtime was restored.'
