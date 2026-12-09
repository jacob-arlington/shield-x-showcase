Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
Set-Location $root

if (-not (Test-Path '.env')) {
    Copy-Item '.env.example' '.env'
}

docker compose up -d --build db wordpress
& "$PSScriptRoot\install-wordpress.ps1"

Write-Host 'SHIELD-X dev site is available at https://localhost:8080'
