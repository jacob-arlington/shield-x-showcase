Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
Set-Location $root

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
        # The install command contains the administrator password.
        throw "docker compose $($ComposeArgs[0]) failed with exit code $code"
    }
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

if (Test-Path '.env') {
    Get-Content '.env' | ForEach-Object {
        if ($_ -match '^\s*#' -or $_ -notmatch '=') {
            return
        }

        $parts = $_ -split '=', 2
        [Environment]::SetEnvironmentVariable($parts[0].Trim(), $parts[1].Trim(), 'Process')
    }
}

$siteUrl = $env:WORDPRESS_SITE_URL
if (-not $siteUrl) { $siteUrl = 'https://localhost:8080' }
$title = $env:WORDPRESS_SITE_TITLE
if (-not $title) { $title = 'SHIELD-X Dev' }
$adminUser = $env:WORDPRESS_ADMIN_USER
if (-not $adminUser) { $adminUser = 'admin' }
$adminPassword = $env:WORDPRESS_ADMIN_PASSWORD
if (-not $adminPassword) { $adminPassword = 'password' }
$adminEmail = $env:WORDPRESS_ADMIN_EMAIL
if (-not $adminEmail) { $adminEmail = 'admin@example.test' }

Write-Host 'Waiting for WordPress files...'
$filesReady = $false
for ($i = 0; $i -lt 60; $i++) {
    if (Test-Compose exec -T wordpress test -f /var/www/html/wp-includes/version.php) {
        $filesReady = $true
        break
    }
    Start-Sleep -Seconds 2
}

if (-not $filesReady) {
    throw 'WordPress files were not created in the wordpress container.'
}

if (-not (Test-Compose run --rm wpcli core is-installed)) {
    Invoke-Compose run --rm wpcli core install `
        --url="$siteUrl" `
        --title="$title" `
        --admin_user="$adminUser" `
        --admin_password="$adminPassword" `
        --admin_email="$adminEmail" `
        --skip-email
}

Invoke-Compose run --rm '-e' 'SHIELDX_MU_HELPER_ACTIVATION_CONSENT=1' wpcli plugin activate xerotact-shield-x-security
Invoke-Compose run --rm wpcli "--user=$adminUser" shield-x status
