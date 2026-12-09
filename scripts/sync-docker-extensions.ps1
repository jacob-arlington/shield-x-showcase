param(
    [Parameter(Mandatory = $true)][string] $ExtensionsZip,
    [Parameter(Mandatory = $true)][string] $ExpectedVersion
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$extensionsSlug = 'xerotact-shield-x-extensions'
$coreSlug = 'xerotact-shield-x-security'
$expectedFilename = $extensionsSlug + '.zip'

if (-not (Test-Path -LiteralPath $ExtensionsZip -PathType Leaf)) {
    throw "Extensions package was not found: $ExtensionsZip"
}
if ((Split-Path -Leaf $ExtensionsZip) -ne $expectedFilename) {
    throw "Docker sync requires the generated $expectedFilename package."
}
if ($ExpectedVersion -notmatch '^[0-9]+(?:\.[0-9]+){1,3}(?:[-+][A-Za-z0-9.\-]+)?$') {
    throw "Expected version is invalid: $ExpectedVersion"
}
if ($null -eq (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw 'Docker is required to synchronize the generated Extensions package with the development WordPress site.'
}

$runningWordPress = (& docker compose --project-directory $root ps --status running -q wordpress)
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace(($runningWordPress -join '').Trim())) {
    throw 'The Docker WordPress service is not running, so the generated Extensions package cannot be verified in development.'
}

$coreVersion = ((& docker compose --project-directory $root run --rm wpcli plugin get $coreSlug --field=version) -join '').Trim()
if ($LASTEXITCODE -ne 0) {
    throw 'Could not read the active SHIELD-X core version from Docker WordPress.'
}
if ($coreVersion -ne $ExpectedVersion) {
    throw "Docker SHIELD-X core is $coreVersion but the generated Extensions package requires $ExpectedVersion. Synchronize the core source before packaging Extensions."
}

$runtimeIdentity = ((& docker compose --project-directory $root run --rm --entrypoint stat wpcli -c '%u:%g' '/var/www/html/wp-content') -join "`n").Trim()
if ($LASTEXITCODE -ne 0 -or $runtimeIdentity -notmatch '^[1-9][0-9]*:[1-9][0-9]*$') {
    throw 'The WordPress content runtime identity could not be derived safely.'
}

$containerZip = "/tmp/$expectedFilename"
$zipMount = "$ExtensionsZip`:$containerZip`:ro"
& docker compose --project-directory $root run --rm --user $runtimeIdentity --volume $zipMount wpcli --skip-plugins plugin install $containerZip --force
if ($LASTEXITCODE -ne 0) {
    throw 'Could not install the generated Docker Extensions package.'
}

& docker compose --project-directory $root run --rm --user $runtimeIdentity -e 'SHIELDX_MU_HELPER_ACTIVATION_CONSENT=1' wpcli plugin activate $extensionsSlug
if ($LASTEXITCODE -ne 0) {
    throw 'Could not activate the Docker Extensions plugin after updating it.'
}

$recoveryBootstrap = "WP_PLUGIN_DIR . '/$extensionsSlug/addons/shieldx-recovery/addon.php'"
$recoveryRefreshCode = "require_once $recoveryBootstrap; echo wp_json_encode(\ShieldXRecovery\RecoveryInstaller::fromWordPress()->refreshInstalledLayers());"
$recoveryRefreshJson = ((& docker compose --project-directory $root run --rm --user $runtimeIdentity wpcli eval $recoveryRefreshCode) -join "`n").Trim()
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($recoveryRefreshJson)) {
    throw 'The Docker Recovery runtime could not be refreshed with the WordPress content runtime identity.'
}

try {
    $recoveryRefresh = $recoveryRefreshJson | ConvertFrom-Json
} catch {
    throw 'The Docker Recovery refresh returned an invalid response.'
}
if ($recoveryRefresh.PSObject.Properties.Name -notcontains 'ok' -or -not [bool] $recoveryRefresh.ok) {
    throw 'The Docker Recovery runtime could not be refreshed with the WordPress content runtime identity.'
}

$recoveryRefreshStatus = if ($recoveryRefresh.PSObject.Properties.Name -contains 'status') { [string] $recoveryRefresh.status } else { '' }
if ($recoveryRefreshStatus -eq 'refreshed') {
    $recoveryCurrentCode = "require_once $recoveryBootstrap; echo (int) \ShieldXRecovery\RecoveryInstaller::fromWordPress()->installedRuntimeCurrent();"
    $recoveryCurrent = ((& docker compose --project-directory $root run --rm --user $runtimeIdentity wpcli eval $recoveryCurrentCode) -join "`n").Trim()
    if ($LASTEXITCODE -ne 0 -or $recoveryCurrent -ne '1') {
        throw 'The Docker Recovery runtime does not match the newly installed Extensions package.'
    }
} elseif ($recoveryRefreshStatus -ne 'skipped') {
    throw "The Docker Recovery refresh returned an unexpected status: $recoveryRefreshStatus"
}

$extensionsVersion = ((& docker compose --project-directory $root run --rm wpcli plugin get $extensionsSlug --field=version) -join '').Trim()
if ($LASTEXITCODE -ne 0) {
    throw 'Could not read the updated Docker Extensions version.'
}
if ($extensionsVersion -ne $ExpectedVersion) {
    throw "Docker Extensions version $extensionsVersion does not match the generated package version $ExpectedVersion."
}

& docker compose --project-directory $root run --rm wpcli plugin is-active $extensionsSlug
if ($LASTEXITCODE -ne 0) {
    throw 'Docker Extensions is not active after synchronization.'
}

Write-Host "Docker WordPress synchronized: $extensionsSlug $extensionsVersion (core $coreVersion)."
