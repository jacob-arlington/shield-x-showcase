param(
    [switch] $SkipSetup,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]] $TestArgs = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
Set-Location $root

if ([string]::IsNullOrWhiteSpace($env:PLAYWRIGHT_BASE_URL)) {
    $env:PLAYWRIGHT_BASE_URL = 'http://localhost:8080'
}

function Invoke-CommandChecked {
    param(
        [Parameter(Mandatory = $true)][string] $Executable,
        [Parameter(ValueFromRemainingArguments = $true)][string[]] $Arguments
    )

    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Executable $($Arguments -join ' ') failed with exit code $LASTEXITCODE"
    }
}

if (-not $SkipSetup) {
    & "$PSScriptRoot\dev-up.ps1"
}

if (-not (Test-Path 'node_modules')) {
    Invoke-CommandChecked npm ci
}

Invoke-CommandChecked node node_modules\playwright\cli.js install chromium
$playwrightArgs = @('test') + $TestArgs
Invoke-CommandChecked node node_modules\@playwright\test\cli.js @playwrightArgs
