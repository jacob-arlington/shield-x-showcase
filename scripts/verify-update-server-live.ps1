param(
    [string] $FeedUrl = 'https://xerotact.com/update-server/shield-x/version.php',
    [string] $ThreatFeedUrl = 'https://xerotact.com/update-server/shield-x/threat-intelligence.php',
    [string] $Instance = '',
    [string] $EnvFile = '',
    [string] $ArtifactDirectory = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if ([string]::IsNullOrWhiteSpace($EnvFile)) {
    $EnvFile = Join-Path $root '.env'
}
if ([string]::IsNullOrWhiteSpace($ArtifactDirectory)) {
    $ArtifactDirectory = Join-Path $root 'dist\upload-to-public_html\update-server\shield-x'
}

function Get-DotEnvValue {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Name
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return ''
    }
    foreach ($line in [System.IO.File]::ReadAllLines($Path)) {
        if ($line -notmatch ('^\s*' + [regex]::Escape($Name) + '\s*=\s*(.*)\s*$')) {
            continue
        }
        $value = $matches[1].Trim()
        if ($value.Length -ge 2) {
            $first = $value.Substring(0, 1)
            $last = $value.Substring($value.Length - 1, 1)
            if (($first -eq '"' -and $last -eq '"') -or ($first -eq "'" -and $last -eq "'")) {
                $value = $value.Substring(1, $value.Length - 2)
            }
        }

        return $value
    }

    return ''
}

function Get-RequiredRegexValue {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [Parameter(Mandatory = $true)][string] $Pattern,
        [Parameter(Mandatory = $true)][string] $Label
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Label source file was not found: $Path"
    }
    $match = [regex]::Match([System.IO.File]::ReadAllText($Path), $Pattern, [System.Text.RegularExpressions.RegexOptions]::Multiline)
    if (-not $match.Success -or [string]::IsNullOrWhiteSpace($match.Groups[1].Value)) {
        throw "$Label was not found in $Path"
    }

    return $match.Groups[1].Value.Trim()
}

function Get-MainPackageVersion {
    param([Parameter(Mandatory = $true)][string] $ArchivePath)

    $archive = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
    try {
        $entry = $archive.GetEntry('xerotact-shield-x-security/shield-x.php')
        if ($null -eq $entry) {
            throw "Core package entry was not found: $ArchivePath"
        }
        $reader = New-Object System.IO.StreamReader($entry.Open())
        try {
            $source = $reader.ReadToEnd()
        } finally {
            $reader.Dispose()
        }
    } finally {
        $archive.Dispose()
    }

    $match = [regex]::Match($source, '^\s*\*\s*Version:\s*([0-9]+(?:\.[0-9]+){1,3}(?:[-+][A-Za-z0-9.\-]+)?)\s*$', [System.Text.RegularExpressions.RegexOptions]::Multiline)
    if (-not $match.Success) {
        throw "Core package Version header was not found: $ArchivePath"
    }

    return $match.Groups[1].Value.Trim()
}

function Get-Sha256File {
    param([Parameter(Mandatory = $true)][string] $Path)

    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        try {
            $hash = $sha256.ComputeHash($stream)
        } finally {
            $sha256.Dispose()
        }
    } finally {
        $stream.Dispose()
    }

    return ([System.BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
}

function Assert-ObjectProperty {
    param(
        [Parameter(Mandatory = $true)][object] $Object,
        [Parameter(Mandatory = $true)][string] $Name,
        [Parameter(Mandatory = $true)][string] $Message
    )

    if (-not ($Object.PSObject.Properties.Name -contains $Name)) {
        throw $Message
    }

    return $Object.$Name
}

function Get-ThreatArtifact {
    param(
        [Parameter(Mandatory = $true)][string] $Resource,
        [string] $RepositoryId = ''
    )

    $requestBody = [ordered]@{
        'key' = $licenseKey
        'instance' = $Instance
        'resource' = $Resource
    }
    if (-not [string]::IsNullOrWhiteSpace($RepositoryId)) {
        $requestBody['repository_id'] = $RepositoryId
    }

    try {
        $artifactResponse = Invoke-WebRequest `
            -Uri $ThreatFeedUrl `
            -Method Post `
            -Body $requestBody `
            -Headers @{
                'Accept' = 'application/json'
                'User-Agent' = 'SHIELD-X-Threat-Intelligence-Live-Verification'
            } `
            -ContentType 'application/x-www-form-urlencoded' `
            -MaximumRedirection 0 `
            -TimeoutSec 30 `
            -UseBasicParsing
    } catch {
        $label = if ([string]::IsNullOrWhiteSpace($RepositoryId)) { $Resource } else { $RepositoryId }
        throw "Live threat-intelligence request failed for $label."
    }

    if ($artifactResponse.StatusCode -ne 200) {
        throw "Live threat-intelligence endpoint returned HTTP $($artifactResponse.StatusCode)."
    }
    $contentType = [string] $artifactResponse.Headers['Content-Type']
    if ($contentType -notmatch '^application/json(?:;|$)') {
        throw 'Live threat-intelligence endpoint did not return JSON.'
    }

    return [string] $artifactResponse.Content
}

$licenseKey = Get-DotEnvValue -Path $EnvFile -Name 'SHIELDX_LICENSE_KEY'
if ([string]::IsNullOrWhiteSpace($licenseKey)) {
    throw "SHIELDX_LICENSE_KEY was not found in $EnvFile."
}
if ([string]::IsNullOrWhiteSpace($Instance)) {
    foreach ($name in @('SHIELDX_UPDATE_TEST_INSTANCE', 'SHIELDX_SITE_URL', 'WP_HOME', 'WORDPRESS_URL')) {
        $Instance = Get-DotEnvValue -Path $EnvFile -Name $name
        if (-not [string]::IsNullOrWhiteSpace($Instance)) {
            break
        }
    }
}
if ([string]::IsNullOrWhiteSpace($Instance)) {
    $Instance = 'https://localhost:8080'
}

$updatesAddonFile = Join-Path $root 'src\plugin\addons\shieldx-updates\addon.php'
$mainPluginFile = Join-Path $root 'src\plugin\shield-x.php'
$serverSource = Join-Path $root 'scripts\update-server\version.php'
$expectedUpdatesVersion = Get-RequiredRegexValue -Path $updatesAddonFile -Pattern '^\s*\*\s*Version:\s*([^\r\n]+)\s*$' -Label 'Updates add-on version'
$expectedCoreVersion = Get-RequiredRegexValue -Path $mainPluginFile -Pattern '^\s*\*\s*Version:\s*([^\r\n]+)\s*$' -Label 'Core plugin version'
$expectedServerBuild = Get-RequiredRegexValue -Path $serverSource -Pattern "^\s*const\s+SHIELDX_UPDATE_SERVER_BUILD\s*=\s*'([^']+)'\s*;" -Label 'Update-server build'

if (-not (Test-Path -LiteralPath $ArtifactDirectory -PathType Container)) {
    throw "Upload-ready update-server folder was not found: $ArtifactDirectory"
}
$requiredProducts = @(
    'shield-x',
    'shieldx-ai',
    'shieldx-cloudflare',
    'shieldx-notifications',
    'shieldx-pulse',
    'shieldx-recovery',
    'shieldx-scheduler',
    'shieldx-threat-intelligence',
    'shieldx-updates'
)
$requiredIconFiles = @{
    '1x' = 'shield-x-app-icon-128.png'
    '2x' = 'shield-x-app-icon-256.png'
}
foreach ($icon in $requiredIconFiles.Values) {
    $path = Join-Path $ArtifactDirectory $icon
    if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or (Get-Item -LiteralPath $path).Length -lt 1) {
        throw "Upload-ready folder is missing update icon $icon."
    }
}
$localPackages = @{}
foreach ($zip in Get-ChildItem -LiteralPath $ArtifactDirectory -Filter '*.zip' -File) {
    $productId = ''
    $version = ''
    if ($zip.Name -eq 'xerotact-shield-x-security.zip') {
        $productId = 'shield-x'
        $version = Get-MainPackageVersion -ArchivePath $zip.FullName
    } elseif ($zip.Name -match '^(shieldx-[a-z0-9-]+)_([0-9]+(?:\.[0-9]+){1,3}(?:[-+][A-Za-z0-9.\-]+)?)\.zip$') {
        $productId = $matches[1]
        $version = $matches[2]
    } else {
        throw "Upload-ready folder contains an unsupported package name: $($zip.Name)"
    }
    if ($localPackages.ContainsKey($productId)) {
        throw "Upload-ready folder contains multiple packages for $productId."
    }
    $localPackages[$productId] = [pscustomobject]@{
        Version = $version
        Sha256 = Get-Sha256File -Path $zip.FullName
        Size = [long] $zip.Length
    }
}
if ($localPackages['shield-x'].Version -ne $expectedCoreVersion) {
    throw "Upload-ready core package version $($localPackages['shield-x'].Version) does not match source version $expectedCoreVersion."
}
foreach ($productId in $requiredProducts) {
    if (-not $localPackages.ContainsKey($productId)) {
        throw "Upload-ready folder is missing product $productId."
    }
}
if ($localPackages.Count -ne $requiredProducts.Count) {
    throw 'Upload-ready folder contains a package outside the required product set.'
}
$body = [ordered]@{
    'key' = $licenseKey
    'instance' = $Instance
}
$headers = @{
    'Accept' = 'application/json'
    'User-Agent' = "Xerotact-Update-Release-Verification/$expectedUpdatesVersion"
}

try {
    $response = Invoke-RestMethod `
        -Uri $FeedUrl `
        -Method Post `
        -Body $body `
        -Headers $headers `
        -ContentType 'application/x-www-form-urlencoded' `
        -MaximumRedirection 0 `
        -TimeoutSec 30
} catch {
    $safeMessage = 'Live update feed request failed.'
    $errorBody = if ($_.ErrorDetails) { [string] $_.ErrorDetails.Message } else { '' }
    if ([string]::IsNullOrWhiteSpace($errorBody) -and $_.Exception.Response) {
        try {
            $stream = $_.Exception.Response.GetResponseStream()
            if ($stream) {
                $reader = New-Object System.IO.StreamReader($stream)
                try {
                    $errorBody = $reader.ReadToEnd()
                } finally {
                    $reader.Dispose()
                }
            }
        } catch {
            $errorBody = ''
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($errorBody)) {
        try {
            $errorPayload = $errorBody | ConvertFrom-Json
            if ($errorPayload.PSObject.Properties.Name -contains 'message') {
                $safeMessage += ' ' + [string] $errorPayload.message
            }
            if ($errorPayload.PSObject.Properties.Name -contains 'server_build') {
                $safeMessage += ' Server build: ' + [string] $errorPayload.server_build + '.'
            }
            if ($errorPayload.PSObject.Properties.Name -contains 'validation_code') {
                $safeMessage += ' Validation: ' + [string] $errorPayload.validation_code + '.'
            }
        } catch {
            # Do not print a raw response because it may contain deployment details.
        }
    }
    throw $safeMessage
}

if (-not [bool] (Assert-ObjectProperty -Object $response -Name 'ok' -Message 'Live feed response did not contain ok.')) {
    throw 'Live feed rejected the release verification request.'
}
$serverBuild = [string] (Assert-ObjectProperty -Object $response -Name 'server_build' -Message 'Live feed did not report its server build.')
if ($serverBuild -ne $expectedServerBuild) {
    throw "Live server build $serverBuild does not match generated build $expectedServerBuild. Upload the entire generated update-server folder."
}
$validationCode = [string] (Assert-ObjectProperty -Object $response -Name 'validation_code' -Message 'Live feed did not report license validation diagnostics.')
if ($validationCode -notin @('license_api_active', 'license_api_activation_active')) {
    throw "Live feed license validation was not active: $validationCode"
}
if (-not [bool] (Assert-ObjectProperty -Object $response -Name 'protected' -Message 'Live feed did not report folder protection.')) {
    throw 'Live feed package folder protection is not active.'
}

$products = Assert-ObjectProperty -Object $response -Name 'products' -Message 'Live feed did not return a products object.'
$liveMismatches = @()
foreach ($productId in $requiredProducts) {
    if (-not ($products.PSObject.Properties.Name -contains $productId)) {
        throw "Live feed is missing product $productId."
    }
    $liveProduct = $products.$productId
    $localProduct = $localPackages[$productId]
    if ([string] $liveProduct.version -ne [string] $localProduct.Version) {
        $liveMismatches += "$productId version"
    }
    if ([string] $liveProduct.sha256 -ne [string] $localProduct.Sha256) {
        $liveMismatches += "$productId hash"
    }
    if ([long] $liveProduct.size -ne [long] $localProduct.Size) {
        $liveMismatches += "$productId size"
    }
    if ([string]::IsNullOrWhiteSpace([string] $liveProduct.download_url)) {
        $liveMismatches += "$productId download URL"
    }
}
if (@($products.PSObject.Properties.Name).Count -ne $requiredProducts.Count) {
    $liveMismatches += 'product set'
}

$mainIcons = Assert-ObjectProperty -Object $products.'shield-x' -Name 'icons' -Message 'Live feed did not return core-plugin icon URLs.'
foreach ($size in $requiredIconFiles.Keys) {
    $filename = $requiredIconFiles[$size]
    $url = [string] (Assert-ObjectProperty -Object $mainIcons -Name $size -Message "Live feed did not return the $size core-plugin icon URL.")
    $uri = $null
    if (-not [Uri]::TryCreate($url, [UriKind]::Absolute, [ref] $uri) -or $uri.Scheme -ne 'https' -or $uri.AbsolutePath -ne "/update-server/shield-x/$filename") {
        throw "Live feed returned an invalid $size core-plugin icon URL."
    }
    try {
        $iconResponse = Invoke-WebRequest -Uri $uri -Method Head -MaximumRedirection 0 -TimeoutSec 30 -UseBasicParsing
    } catch {
        throw "Live core-plugin icon is unavailable: $filename"
    }
    if ($iconResponse.StatusCode -ne 200 -or $iconResponse.Headers['Content-Type'] -notmatch '^image/png') {
        throw "Live core-plugin icon is not a PNG response: $filename"
    }
}

if ($liveMismatches.Count -gt 0) {
    throw "Live feed does not match the generated upload folder: $($liveMismatches -join ', '). Upload the entire generated update-server folder atomically."
}

$threatDirectory = Join-Path $ArtifactDirectory 'threat-intelligence'
$localCatalogPath = Join-Path $threatDirectory 'catalog\current.json'
if (-not (Test-Path -LiteralPath $localCatalogPath -PathType Leaf)) {
    throw "Upload-ready folder is missing the threat-intelligence catalog: $localCatalogPath"
}
$localCatalogJson = [System.IO.File]::ReadAllText($localCatalogPath)
$liveCatalogJson = Get-ThreatArtifact -Resource 'catalog'
if ($liveCatalogJson -ne $localCatalogJson) {
    throw 'Live threat-intelligence catalog does not match the generated upload folder.'
}
$catalog = $localCatalogJson | ConvertFrom-Json
if ([string] $catalog.schema -ne 'shieldx.virtual-patch-catalog.v1') {
    throw 'Generated threat-intelligence catalog schema is invalid.'
}
$verifiedRepositories = 0
foreach ($entry in @($catalog.repositories)) {
    $repositoryId = [string] $entry.repository_id
    $componentType = [string] $entry.component.type
    $componentSlug = [string] $entry.component.slug
    if ($repositoryId -eq 'platform' -and $componentType -eq 'platform' -and $componentSlug -eq 'platform') {
        $localRepositoryPath = Join-Path $threatDirectory 'repositories\platform\current.json'
    } elseif ($componentType -in @('plugin', 'theme') -and $repositoryId -eq "$componentType`:$componentSlug") {
        $localRepositoryPath = Join-Path $threatDirectory ("repositories\$componentType\$componentSlug\current.json")
    } else {
        throw "Generated threat-intelligence catalog contains invalid repository $repositoryId."
    }
    if (-not (Test-Path -LiteralPath $localRepositoryPath -PathType Leaf)) {
        throw "Upload-ready folder is missing threat repository $repositoryId."
    }
    $localRepositoryJson = [System.IO.File]::ReadAllText($localRepositoryPath)
    $liveRepositoryJson = Get-ThreatArtifact -Resource 'repository' -RepositoryId $repositoryId
    if ($liveRepositoryJson -ne $localRepositoryJson) {
        throw "Live threat repository $repositoryId does not match the generated upload folder."
    }
    $verifiedRepositories++
}

Write-Host "Live update server verified: build $serverBuild"
Write-Host "License validation: $validationCode"
Write-Host "Published products: $($requiredProducts -join ', ')"
Write-Host "Core: $expectedCoreVersion"
Write-Host "Updates add-on: $expectedUpdatesVersion"
Write-Host "Threat catalog: version $([string] $catalog.version), sequence $([int] $catalog.sequence)"
Write-Host "Threat repositories: $verifiedRepositories"
