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

Invoke-Compose run --rm composer install

$phpFiles = Invoke-ComposeCapture exec -T wordpress sh -lc "find /var/www/html/wp-content/plugins/xerotact-shield-x-security /var/www/html/wp-content/mu-plugins -name '*.php' -print"
foreach ($file in $phpFiles) {
    if (-not $file) { continue }
    Invoke-Compose exec -T wordpress php -l $file
}

Invoke-Compose run --rm composer test
Invoke-Compose run --rm wpcli shield-x status

$restJson = Invoke-ComposeCapture run --rm wpcli eval-file wp-content/shield-x-fixtures/rest-status-smoke.php
$restText = $restJson -join "`n"
if ($restText -notmatch '"version":"0\.1\.0"') {
    throw "REST status smoke check failed: $restText"
}

& (Join-Path $PSScriptRoot 'package-plugin.ps1')

Write-Host 'SHIELD-X smoke checks passed.'
