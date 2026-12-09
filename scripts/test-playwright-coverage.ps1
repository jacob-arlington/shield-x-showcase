param(
    [switch] $PublicCoreOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
$manifestPath = Join-Path $root 'tests\e2e\coverage-manifest.json'
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    throw "Playwright coverage manifest is missing: $manifestPath"
}

$manifest = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json
if ($null -eq $manifest.schema -or [int] $manifest.schema -ne 1) {
    throw 'Unsupported Playwright coverage manifest schema.'
}

$allPhpFiles = @(Get-ChildItem -LiteralPath (Join-Path $root 'src\plugin') -Recurse -File -Filter '*.php')
$knownActions = New-Object System.Collections.Generic.HashSet[string] ([System.StringComparer]::Ordinal)
foreach ($file in $allPhpFiles) {
    $source = Get-Content -Raw -LiteralPath $file.FullName
    foreach ($match in [regex]::Matches($source, "admin_post_(shieldx_[a-z0-9_]+)")) {
        [void] $knownActions.Add($match.Groups[1].Value)
    }
}

$phpFiles = @($allPhpFiles)
if ($PublicCoreOnly) {
    $phpFiles = @($allPhpFiles | Where-Object { $_.FullName -notmatch '[\\/]addons[\\/]' })
}

$registeredActions = New-Object System.Collections.Generic.HashSet[string] ([System.StringComparer]::Ordinal)
foreach ($file in $phpFiles) {
    $source = Get-Content -Raw -LiteralPath $file.FullName
    foreach ($match in [regex]::Matches($source, "admin_post_(shieldx_[a-z0-9_]+)")) {
        [void] $registeredActions.Add($match.Groups[1].Value)
    }
}

$mappedActions = New-Object System.Collections.Generic.HashSet[string] ([System.StringComparer]::Ordinal)
$testFiles = New-Object System.Collections.Generic.HashSet[string] ([System.StringComparer]::Ordinal)
foreach ($entry in @($manifest.pages)) {
    [void] $testFiles.Add([string] $entry.test_file)
}
foreach ($property in @($manifest.browser_actions.psobject.Properties)) {
    [void] $testFiles.Add(([string] $property.Name -replace '#.*$', ''))
    foreach ($action in @($property.Value)) {
        [void] $mappedActions.Add([string] $action)
    }
}
foreach ($property in @($manifest.non_browser.psobject.Properties)) {
    [void] $testFiles.Add([string] $property.Name)
    foreach ($action in @($property.Value)) {
        [void] $mappedActions.Add([string] $action)
    }
}

$missingActions = @($registeredActions | Where-Object { -not $mappedActions.Contains($_) } | Sort-Object)
$unknownActions = @($mappedActions | Where-Object { -not $knownActions.Contains($_) } | Sort-Object)
$missingFiles = @($testFiles | Where-Object { -not (Test-Path -LiteralPath (Join-Path $root $_) -PathType Leaf) } | Sort-Object)
if ($missingActions.Count -gt 0 -or $unknownActions.Count -gt 0 -or $missingFiles.Count -gt 0) {
    $problems = @()
    if ($missingActions.Count -gt 0) { $problems += "Unmapped registered action(s): $($missingActions -join ', ')" }
    if ($unknownActions.Count -gt 0) { $problems += "Unknown manifest action(s): $($unknownActions -join ', ')" }
    if ($missingFiles.Count -gt 0) { $problems += "Missing coverage test file(s): $($missingFiles -join ', ')" }
    throw ($problems -join "`n")
}

$corePages = @(
    'shield-x', 'shield-x-setup', 'shield-x-waf', 'shield-x-login-security', 'shield-x-scan',
    'shield-x-backup', 'shield-x-hardening', 'shield-x-lockdown', 'shield-x-activity',
    'shield-x-log-rotation', 'shield-x-system'
)
$mappedPages = @($manifest.pages | ForEach-Object { [string] $_.slug })
$missingPages = @($corePages | Where-Object { $_ -notin $mappedPages })
if ($missingPages.Count -gt 0) {
    throw "Unmapped core admin page(s): $($missingPages -join ', ')"
}

$scope = if ($PublicCoreOnly) { 'public-core' } else { 'full-source' }
Write-Host "Playwright coverage manifest maps $($registeredActions.Count) $scope registered actions and $($mappedPages.Count) admin pages."
