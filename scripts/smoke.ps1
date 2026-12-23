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
        # Keep Compose progress and diagnostics out of file lists and REST JSON.
        $output = & docker compose @ComposeArgs
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $oldPreference
    }

    if ($code -ne 0) {
        throw "docker compose $($ComposeArgs -join ' ') failed with exit code $code"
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
# Match the administrator used by rest-status-smoke.php on the test installation.
Invoke-Compose run --rm wpcli --user=1 shield-x status

$restJson = Invoke-ComposeCapture run --rm wpcli eval-file wp-content/shield-x-fixtures/rest-status-smoke.php
$header = Get-Content -LiteralPath (Join-Path $root 'src/plugin/shield-x.php') -Raw
$expectedVersion = [regex]::Match($header, '(?m)^\s*\*\s*Version:\s*(\S+)\s*$').Groups[1].Value
if (!$expectedVersion) { throw 'Missing SHIELD-X plugin version header.' }
try {
    $status = ($restJson -join "`n") | ConvertFrom-Json -ErrorAction Stop
    $reportedVersion = $status.plugin.version
} catch {
    throw 'REST status did not return a valid plugin version.'
}
if ($reportedVersion -cne $expectedVersion) {
    throw "REST status reported version $reportedVersion, expected $expectedVersion."
}

& (Join-Path $PSScriptRoot 'package-plugin.ps1')

Write-Host 'SHIELD-X smoke checks passed.'
