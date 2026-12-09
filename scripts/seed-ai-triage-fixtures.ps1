param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$fixtureRoot = Join-Path $root 'tests\fixtures\ai-triage'
$destination = '/var/www/html/wp-content/uploads/shieldx-ai-triage-fixtures'
$fixtureNames = @('true-positive-webshell.php', 'false-positive-upload.php.txt')

if ($null -eq (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw 'Docker is required to seed the AI triage fixtures.'
}

$runningWordPress = (& docker compose --project-directory $root ps --status running -q wordpress)
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace(($runningWordPress -join '').Trim())) {
    throw 'The Docker WordPress service is not running, so AI triage fixtures cannot be seeded.'
}

foreach ($fixtureName in $fixtureNames) {
    $fixture = Join-Path $fixtureRoot $fixtureName
    if (-not (Test-Path -LiteralPath $fixture -PathType Leaf)) {
        throw "Fixture was not found: $fixture"
    }

    $stagingPath = '/tmp/shieldx-ai-fixture'
    $fixtureVolume = (Resolve-Path -LiteralPath $fixture).Path + ':' + $stagingPath + ':ro'
    & docker compose --project-directory $root --profile tools run --rm --volume $fixtureVolume --entrypoint sh wpcli -lc "mkdir -p '$destination' && cp '$stagingPath' '$destination/$fixtureName' && chmod 0644 '$destination/$fixtureName'"
    if ($LASTEXITCODE -ne 0) {
        throw "Could not install AI triage fixture in Docker: $fixtureName"
    }
}

Write-Host "AI triage fixtures are ready in $destination."
