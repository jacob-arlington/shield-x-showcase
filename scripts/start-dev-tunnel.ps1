param(
    [string]$ConfigPath = "$env:USERPROFILE\.cloudflared\shieldx-dev.yml"
)

$ErrorActionPreference = 'Stop'

$cloudflared = Get-Command cloudflared -ErrorAction SilentlyContinue
$cloudflaredPath = if ($cloudflared) { $cloudflared.Source } else { '' }
if (-not $cloudflaredPath) {
    $cloudflaredPath = 'C:\Program Files (x86)\cloudflared\cloudflared.exe'
}
if (-not (Test-Path -LiteralPath $cloudflaredPath)) {
    $cloudflaredPath = 'C:\Program Files\cloudflared\cloudflared.exe'
}
if (-not (Test-Path -LiteralPath $cloudflaredPath)) {
    Write-Error 'cloudflared is not installed. Install it first, then run this script again.'
}
if (-not (Test-Path -LiteralPath $ConfigPath)) {
    Write-Error "Tunnel config not found at $ConfigPath."
}

Write-Host '[tunnel] Starting https://localhost:8080'
& $cloudflaredPath tunnel --config $ConfigPath run
