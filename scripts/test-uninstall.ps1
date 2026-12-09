Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
Set-Location $root

if (Test-Path '.env') {
    Get-Content '.env' | ForEach-Object {
        if ($_ -match '^\s*#' -or $_ -notmatch '=') {
            return
        }

        $parts = $_ -split '=', 2
        [Environment]::SetEnvironmentVariable($parts[0].Trim(), $parts[1].Trim(), 'Process')
    }
}

$dbName = $env:WORDPRESS_DB_NAME
if (-not $dbName) { $dbName = 'shieldx' }
$dbUser = $env:WORDPRESS_DB_USER
if (-not $dbUser) { $dbUser = 'shieldx' }
$dbPassword = $env:WORDPRESS_DB_PASSWORD
if (-not $dbPassword) { $dbPassword = 'shieldx' }
$tablePrefix = $env:WORDPRESS_TABLE_PREFIX
if (-not $tablePrefix) { $tablePrefix = 'wp_' }

function Invoke-Compose {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]] $ComposeArgs)

    $oldPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & docker compose @ComposeArgs
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $oldPreference
    }

    if ($code -ne 0) {
        throw "docker compose $($ComposeArgs -join ' ') failed with exit code $code"
    }
}

function Invoke-ComposeCapture {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]] $ComposeArgs)

    $oldPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & docker compose @ComposeArgs 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $oldPreference
    }

    if ($code -ne 0) {
        throw "docker compose $($ComposeArgs -join ' ') failed with exit code $code`n$output"
    }

    return $output
}

function Test-Compose {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]] $ComposeArgs)

    $oldPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & docker compose @ComposeArgs *> $null
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $oldPreference
    }

    return $code -eq 0
}

function Get-WordPressRuntimeIdentity {
    $identityLines = Invoke-ComposeCapture run --rm '--entrypoint' 'stat' wpcli '-c' '%u:%g' '/var/www/html/wp-content'
    $identity = @($identityLines | Where-Object { $_ -match '^[1-9][0-9]*:[1-9][0-9]*$' } | Select-Object -Last 1)
    if ($identity.Count -ne 1) {
        throw 'The WordPress content runtime identity could not be derived safely.'
    }

    return [string] $identity[0]
}

$runtimeIdentity = Get-WordPressRuntimeIdentity

function Get-WordPressStoragePath {
    param([string[]] $Output)

    $storageLine = @($Output | Where-Object {
        $_ -match '^storage=(?:/var/www/html(?:/|$)|/var/www/shieldx-private/shield-x-storage$)'
    } | Select-Object -Last 1)
    if ($storageLine.Count -ne 1) {
        throw 'The uninstall fixture did not return an expected local Docker storage path.'
    }

    return ([string] $storageLine[0]).Substring('storage='.Length).TrimEnd('/')
}

if (Test-Compose run --rm '--user' $runtimeIdentity wpcli plugin is-active xerotact-shield-x-security) {
    Invoke-Compose run --rm '--user' $runtimeIdentity wpcli plugin deactivate xerotact-shield-x-security
}

$defaultUninstallOutput = @(Invoke-ComposeCapture run --rm '--user' $runtimeIdentity wpcli eval-file wp-content/shield-x-fixtures/uninstall-smoke.php)
$storagePath = Get-WordPressStoragePath -Output $defaultUninstallOutput

$preservedOptionSql = "SELECT option_name FROM wp_options WHERE option_name = 'shieldx_waf_settings';"
$preservedOptionArgs = @('exec', '-T', 'db', 'mysql', "-u$dbUser", "-p$dbPassword", $dbName, '--batch', '--skip-column-names', '-e', $preservedOptionSql)
$preservedOption = Invoke-ComposeCapture -ComposeArgs $preservedOptionArgs
$preservedOptionText = $preservedOption -join "`n"
if ($preservedOptionText -notmatch 'shieldx_waf_settings') {
    throw "Default uninstall removed SHIELD-X options; upload/replace must preserve customer settings."
}

if (-not (Test-Compose -ComposeArgs @('run', '--rm', '--user', $runtimeIdentity, '--entrypoint', 'test', 'wpcli', '-f', "$storagePath/uninstall-probe.log"))) {
    throw "Default uninstall did not preserve the current storage probe: $storagePath/uninstall-probe.log"
}
if (Test-Compose -ComposeArgs @('run', '--rm', '--user', $runtimeIdentity, '--entrypoint', 'test', 'wpcli', '-e', "$storagePath/lockdown/disable.json")) {
    throw "Default uninstall left a lockdown artifact behind: $storagePath/lockdown/disable.json"
}
if (Test-Compose -ComposeArgs @('run', '--rm', '--user', $runtimeIdentity, '--entrypoint', 'test', 'wpcli', '-e', '/var/www/html/wp-content/.shieldx-lockdown-disable')) {
    throw 'Default uninstall left the lockdown disable marker behind.'
}

$purgeUninstallOutput = @(Invoke-ComposeCapture run --rm '--user' $runtimeIdentity wpcli eval-file wp-content/shield-x-fixtures/uninstall-purge-smoke.php)
$purgeStoragePath = Get-WordPressStoragePath -Output $purgeUninstallOutput
if ($purgeStoragePath -ne $storagePath) {
    throw "The storage path changed between uninstall checks: $storagePath -> $purgeStoragePath"
}

$escapedPrefix = $tablePrefix.Replace('\', '\\').Replace('_', '\_').Replace('%', '\%')
$tableSql = "SHOW TABLES LIKE '$($escapedPrefix)shieldx\_%';"
$tableArgs = @('exec', '-T', 'db', 'mysql', "-u$dbUser", "-p$dbPassword", $dbName, '--batch', '--skip-column-names', '-e', $tableSql)
$result = Invoke-ComposeCapture -ComposeArgs $tableArgs
$resultText = $result -join "`n"
if ($resultText -match 'shieldx') {
    throw "Uninstall left SHIELD-X tables behind: $result"
}

$optionSql = "SELECT option_name FROM wp_options WHERE option_name LIKE 'shieldx_%' OR option_name LIKE 'shieldx%';"
$optionArgs = @('exec', '-T', 'db', 'mysql', "-u$dbUser", "-p$dbPassword", $dbName, '--batch', '--skip-column-names', '-e', $optionSql)
$optionResult = Invoke-ComposeCapture -ComposeArgs $optionArgs
$optionResultText = $optionResult -join "`n"
if ($optionResultText -match 'shieldx') {
    throw "Uninstall left SHIELD-X options behind: $optionResult"
}

if (Test-Compose -ComposeArgs @('run', '--rm', '--user', $runtimeIdentity, '--entrypoint', 'test', 'wpcli', '-e', "$purgeStoragePath/uninstall-probe.log")) {
    throw "Purge uninstall left the current storage probe behind: $purgeStoragePath/uninstall-probe.log"
}
if (Test-Compose -ComposeArgs @('run', '--rm', '--user', $runtimeIdentity, '--entrypoint', 'test', 'wpcli', '-e', "$purgeStoragePath/lockdown/disable.json")) {
    throw "Purge uninstall left a lockdown artifact behind: $purgeStoragePath/lockdown/disable.json"
}
if (Test-Compose -ComposeArgs @('run', '--rm', '--user', $runtimeIdentity, '--entrypoint', 'test', 'wpcli', '-e', '/var/www/html/wp-content/.shieldx-lockdown-disable')) {
    throw 'Purge uninstall left the lockdown disable marker behind.'
}

Write-Host 'SHIELD-X uninstall check passed.'
