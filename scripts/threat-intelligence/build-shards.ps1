param(
    [Parameter(Mandatory = $true)][string]$Candidates,
    [Parameter(Mandatory = $true)][string]$Approvals,
    [Parameter(Mandatory = $true)][string]$TestReport,
    [Parameter(Mandatory = $true)][int]$Sequence,
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$PrivateKey = '.shieldx-secrets/threat-intelligence-private.pem',
    [string]$OutputRoot = 'scripts/threat-intelligence/published'
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$arguments = @(
    'scripts/threat-intelligence/pipeline.php',
    'build-shards',
    "--input=$Candidates",
    "--approvals=$Approvals",
    "--test-report=$TestReport",
    "--private=$PrivateKey",
    "--output-root=$OutputRoot",
    "--sequence=$Sequence",
    "--version=$Version"
)

docker compose -f (Join-Path $repo 'docker-compose.yml') run --rm -T -v "${repo}:/work" -w /work wordpress php @arguments
if ($LASTEXITCODE -ne 0) {
    throw 'Threat-intelligence repository generation failed.'
}
