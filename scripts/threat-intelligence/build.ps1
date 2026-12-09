param(
    [Parameter(Mandatory = $true)][string]$Candidates,
    [Parameter(Mandatory = $true)][string]$Approvals,
    [Parameter(Mandatory = $true)][string]$TestReport,
    [Parameter(Mandatory = $true)][int]$Sequence,
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$Type = 'full',
    [int]$BaseSequence = 0,
    [string]$PrivateKey = '.shieldx-secrets/threat-intelligence-private.pem',
    [string]$Output = 'scripts/threat-intelligence/published/current.json'
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$arguments = @(
    'scripts/threat-intelligence/pipeline.php',
    'build',
    "--input=$Candidates",
    "--approvals=$Approvals",
    "--test-report=$TestReport",
    "--private=$PrivateKey",
    "--output=$Output",
    "--sequence=$Sequence",
    "--version=$Version",
    "--type=$Type"
)
if ($Type -eq 'incremental') {
    $arguments += "--base-sequence=$BaseSequence"
}

docker compose -f (Join-Path $repo 'docker-compose.yml') run --rm -T -v "${repo}:/work" -w /work wordpress php @arguments
if ($LASTEXITCODE -ne 0) {
    throw 'Threat-intelligence bundle generation failed.'
}
