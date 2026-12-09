Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$commit = '862322ddbba563563ae63e1dcee31d477626eb8e'
$baseUrl = "https://raw.githubusercontent.com/docker-library/wordpress/$commit/latest/php8.3/apache"
$target = Join-Path $PSScriptRoot '..\docker\wordpress\php8.3-apache'

New-Item -ItemType Directory -Force -Path $target | Out-Null

@('Dockerfile', 'docker-entrypoint.sh', 'wp-config-docker.php') | ForEach-Object {
    $url = "$baseUrl/$_"
    $out = Join-Path $target $_
    Write-Host "Downloading $url"
    Invoke-WebRequest -Uri $url -OutFile $out
}

Write-Host "Upstream WordPress Docker files refreshed from $commit."
