[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Position = 0, ValueFromRemainingArguments = $true)]
    [string[]] $Paths = @(),
    [Parameter()]
    [string] $BaseRef = 'HEAD',
    [Parameter()]
    [switch] $Staged,
    [Parameter()]
    [switch] $NoUntracked,
    [Parameter()]
    [switch] $DryRun,
    [Parameter()]
    [switch] $Full
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Resolve-Path (Join-Path $PSScriptRoot '..')
Set-Location $root

$selectedCommands = [ordered]@{}
$noTestReasons = New-Object 'System.Collections.Generic.List[string]'

function Convert-ToRepoPath {
    param([Parameter(Mandatory = $true)][string] $Path)

    $normalized = $Path.Trim().Trim('"')
    if ([string]::IsNullOrWhiteSpace($normalized)) {
        return ''
    }

    if ([System.IO.Path]::IsPathRooted($normalized)) {
        $rootFull = [System.IO.Path]::GetFullPath($root)
        $pathFull = [System.IO.Path]::GetFullPath($normalized)
        if ($pathFull.StartsWith($rootFull, [System.StringComparison]::OrdinalIgnoreCase)) {
            $normalized = $pathFull.Substring($rootFull.Length).TrimStart('\', '/')
        }
    }

    $normalized = $normalized.Replace('\', '/')
    while ($normalized.StartsWith('./', [System.StringComparison]::Ordinal)) {
        $normalized = $normalized.Substring(2)
    }

    return $normalized.TrimStart('/', '\')
}

function Test-IgnoredPath {
    param([Parameter(Mandatory = $true)][string] $Path)

    return $Path -match '^(node_modules|vendor|dist|outputs|playwright-report|test-results|tmp|\.tmp|\.tmp-debug|screenshot)/'
}

function Invoke-GitLines {
    param([Parameter(Mandatory = $true)][string[]] $Arguments)

    $output = & git @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "git $($Arguments -join ' ') failed with exit code $LASTEXITCODE"
    }

    return @($output | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
}

function Test-GitRepository {
    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & git rev-parse --is-inside-work-tree 2>$null
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }

    return $LASTEXITCODE -eq 0 -and "$output".Trim() -eq 'true'
}

function Get-ChangedPaths {
    if ($Paths.Count -gt 0) {
        $explicitPaths = New-Object 'System.Collections.Generic.List[string]'
        foreach ($path in $Paths) {
            foreach ($part in ($path -split ',')) {
                if (-not [string]::IsNullOrWhiteSpace($part)) {
                    $explicitPaths.Add($part.Trim()) | Out-Null
                }
            }
        }

        return @($explicitPaths)
    }

    if ($Full) {
        return @('__full__')
    }

    if (-not (Test-GitRepository)) {
        Write-Host 'Cannot auto-detect changed paths because this checkout has no usable git metadata.'
        Write-Host 'Pass explicit paths, for example: .\scripts\test-impact.ps1 -DryRun src/plugin/includes/Security/LoginSecurity.php'
        exit 2
    }

    if ($Staged) {
        return @(Invoke-GitLines @('diff', '--name-only', '--diff-filter=ACMRTUXB', '--cached', '--'))
    }

    $changed = New-Object 'System.Collections.Generic.List[string]'
    foreach ($path in Invoke-GitLines @('diff', '--name-only', '--diff-filter=ACMRTUXB', $BaseRef, '--')) {
        $changed.Add($path) | Out-Null
    }

    if (-not $NoUntracked) {
        foreach ($path in Invoke-GitLines @('ls-files', '--others', '--exclude-standard')) {
            $changed.Add($path) | Out-Null
        }
    }

    return @($changed)
}

function Add-TestCommand {
    param(
        [Parameter(Mandatory = $true)][string] $Key,
        [Parameter(Mandatory = $true)][string] $Title,
        [Parameter(Mandatory = $true)][string[]] $Command,
        [Parameter(Mandatory = $true)][string] $Reason,
        [int] $Priority = 50
    )

    if (-not $selectedCommands.Contains($Key)) {
        $selectedCommands[$Key] = [pscustomobject]@{
            Key = $Key
            Title = $Title
            Command = $Command
            Reasons = New-Object 'System.Collections.Generic.List[string]'
            Priority = $Priority
        }
    }

    if (-not $selectedCommands[$Key].Reasons.Contains($Reason)) {
        $selectedCommands[$Key].Reasons.Add($Reason) | Out-Null
    }
}

function Add-NoTestReason {
    param([Parameter(Mandatory = $true)][string] $Reason)

    if (-not $noTestReasons.Contains($Reason)) {
        $noTestReasons.Add($Reason) | Out-Null
    }
}

function Add-PhpunitFilter {
    param(
        [Parameter(Mandatory = $true)][string] $Key,
        [Parameter(Mandatory = $true)][string] $Filter,
        [Parameter(Mandatory = $true)][string] $Reason
    )

    Add-TestCommand `
        -Key "phpunit:$Key" `
        -Title "PHPUnit focused: $Key" `
        -Command @('docker', 'compose', 'run', '--rm', '--entrypoint', 'php', 'composer', 'vendor/bin/phpunit', '--configuration', 'phpunit.xml.dist', '--filter', $Filter) `
        -Reason $Reason `
        -Priority 20
}

function Add-ComposerScript {
    param(
        [Parameter(Mandatory = $true)][string] $Script,
        [Parameter(Mandatory = $true)][string] $Reason
    )

    Add-TestCommand `
        -Key "composer:$Script" `
        -Title "Composer $Script" `
        -Command @('docker', 'compose', 'run', '--rm', 'composer', $Script) `
        -Reason $Reason `
        -Priority 30
}

function Add-FullPhpSuite {
    param([Parameter(Mandatory = $true)][string] $Reason)

    Add-ComposerScript -Script 'test' -Reason $Reason
    Add-ComposerScript -Script 'phpcompat' -Reason $Reason
    Add-ComposerScript -Script 'phpstan' -Reason $Reason
    Add-ComposerScript -Script 'phpcs' -Reason $Reason
}

function Add-PlaywrightOnlyChanged {
    param([Parameter(Mandatory = $true)][string] $Reason)

    Add-TestCommand `
        -Key 'playwright:only-changed' `
        -Title 'Playwright only changed specs' `
        -Command @('powershell', '-ExecutionPolicy', 'Bypass', '-File', 'scripts/test-playwright.ps1', '-SkipSetup', '--only-changed') `
        -Reason $Reason `
        -Priority 60
}

function Add-PlaywrightSpec {
    param(
        [Parameter(Mandatory = $true)][string] $Spec,
        [Parameter(Mandatory = $true)][string] $Reason,
        [int] $Priority = 70
    )

    Add-TestCommand `
        -Key "playwright:$Spec" `
        -Title "Playwright spec: $Spec" `
        -Command @('powershell', '-ExecutionPolicy', 'Bypass', '-File', 'scripts/test-playwright.ps1', '-SkipSetup', $Spec) `
        -Reason $Reason `
        -Priority $Priority
}

function Add-UninstallSmoke {
    param([Parameter(Mandatory = $true)][string] $Reason)

    Add-TestCommand `
        -Key 'smoke:uninstall' `
        -Title 'Uninstall cleanup smoke' `
        -Command @('powershell', '-ExecutionPolicy', 'Bypass', '-File', 'scripts/test-uninstall.ps1') `
        -Reason $Reason `
        -Priority 80
}

function Add-FullSubmissionCheck {
    param([Parameter(Mandatory = $true)][string] $Reason)

    Add-TestCommand `
        -Key 'submission-check' `
        -Title 'Full submission check' `
        -Command @('powershell', '-ExecutionPolicy', 'Bypass', '-File', 'scripts/submission-check.ps1') `
        -Reason $Reason `
        -Priority 95
}

function Add-AdminE2E {
    param([Parameter(Mandatory = $true)][string] $Reason)

    Add-PlaywrightSpec -Spec 'tests/e2e/shieldx-admin.spec.js' -Reason $Reason -Priority 70
}

function Add-NotificationE2E {
    param([Parameter(Mandatory = $true)][string] $Reason)

    Add-PlaywrightSpec -Spec 'tests/e2e/shieldx-notification-actions.spec.js' -Reason $Reason -Priority 110
}

function Add-SharedFallback {
    param([Parameter(Mandatory = $true)][string] $Reason)

    Add-FullPhpSuite -Reason $Reason
    Add-AdminE2E -Reason $Reason
}

function Select-TestsForPath {
    param([Parameter(Mandatory = $true)][string] $Path)

    if ($Full) {
        Add-FullSubmissionCheck -Reason "forced full run for $Path"
        return
    }

    switch -Regex ($Path) {
        '^(README\.md|readme\.txt|docs/|LICENSE|THIRD_PARTY\.md|SUBMISSION-NOTES\.md|HANDOFF\.md|SHIELD-X_Architecture.*\.md)$' {
            Add-NoTestReason "docs or notes only: $Path"
            return
        }
        '^(\.gitignore|\.distignore|\.env\.example)$' {
            Add-NoTestReason "metadata/env example only: $Path"
            return
        }
        '^(docker-compose\.yml|docker/|composer\.(json|lock)|phpunit\.xml\.dist|phpstan\.neon\.dist|phpcs\.xml\.dist)$' {
            Add-SharedFallback -Reason "shared runtime/test configuration changed: $Path"
            return
        }
        '^(scripts/(submission-check|package-plugin|sign-addon-package|verify-cap-vendor|install-wordpress|dev-up|smoke)\.(ps1|php))$' {
            Add-FullSubmissionCheck -Reason "release or environment script changed: $Path"
            return
        }
        '^scripts/test-impact\.ps1$' {
            Add-TestCommand `
                -Key 'test-impact:self-check' `
                -Title 'Test-impact runner self-check' `
                -Command @('powershell', '-ExecutionPolicy', 'Bypass', '-File', 'scripts/test-impact.ps1', '-DryRun', 'src/plugin/includes/Security/LoginSecurity.php', 'src/plugin/includes/Database/SchemaInstaller.php', 'src/plugin/assets/js/admin.js', 'src/plugin/addons/shieldx-notifications/includes/NotificationsAddon.php') `
                -Reason "test-impact runner changed: $Path" `
                -Priority 10
            return
        }
        '^scripts/test-playwright\.ps1$|^playwright\.config\.js$|^package(-lock)?\.json$' {
            Add-PlaywrightOnlyChanged -Reason "Playwright JavaScript/test runner dependency changed: $Path"
            Add-AdminE2E -Reason "Playwright shared setup changed: $Path"
            return
        }
        '^scripts/test-uninstall\.ps1$|^tests/fixtures/uninstall' {
            Add-UninstallSmoke -Reason "uninstall smoke path changed: $Path"
            return
        }
        '^tests/e2e/shieldx-notification-actions\.spec\.js$' {
            Add-NotificationE2E -Reason "notification Playwright spec changed: $Path"
            return
        }
        '^tests/e2e/shieldx-admin\.spec\.js$' {
            Add-AdminE2E -Reason "admin Playwright spec changed: $Path"
            return
        }
        '^tests/e2e/' {
            Add-PlaywrightOnlyChanged -Reason "Playwright helper or support file changed: $Path"
            return
        }
        '^tests/unit/([^/]+)\.php$' {
            $testName = [System.IO.Path]::GetFileNameWithoutExtension($Path)
            Add-PhpunitFilter -Key $testName -Filter $testName -Reason "unit test file changed: $Path"
            return
        }
        '^tests/bootstrap\.php$|^tests/unit/support/' {
            Add-FullPhpSuite -Reason "shared PHPUnit bootstrap/support changed: $Path"
            return
        }
        '^src/plugin/shield-x\.php$|^src/plugin/includes/Core/Plugin\.php$|^src/plugin/includes/Core/Container\.php$' {
            Add-SharedFallback -Reason "plugin bootstrap/shared container changed: $Path"
            return
        }
        '^src/plugin/uninstall\.php$|^src/plugin/includes/Core/Uninstaller\.php$' {
            Add-UninstallSmoke -Reason "uninstall code changed: $Path"
            Add-PhpunitFilter -Key 'core-storage' -Filter '/(FileStorageTest|SetupModeManagerTest)/' -Reason "uninstall code touches stored SHIELD-X state: $Path"
            return
        }
        '^src/plugin/includes/Database/SchemaInstaller\.php$|^src/plugin/includes/Core/Activator\.php$' {
            Add-PhpunitFilter -Key 'schema' -Filter '/(SchemaInstallerTest|ActivatorTest|SetupModeManagerTest)/' -Reason "schema/activation code changed: $Path"
            return
        }
        '^src/plugin/includes/Core/AddonRegistry\.php$|^src/plugin/addons/manifest\.php$' {
            Add-PhpunitFilter -Key 'addons' -Filter '/(AddonRegistryTest|NotificationsAddonTest|PulseAddonTest|RecoveryAddonTest|SchedulerBridgeTest|UpdatesAddonTest)/' -Reason "add-on registry or manifest changed: $Path"
            return
        }
        '^src/plugin/addons/shieldx-notifications/' {
            Add-PhpunitFilter -Key 'notifications-addon' -Filter '/(NotificationSettingsTest|NotificationsAddonTest)/' -Reason "notifications add-on changed: $Path"
            Add-NotificationE2E -Reason "notifications add-on affects notification UI/actions: $Path"
            return
        }
        '^src/plugin/addons/shieldx-pulse/' {
            Add-PhpunitFilter -Key 'pulse-addon' -Filter 'PulseAddonTest' -Reason "pulse add-on changed: $Path"
            return
        }
        '^src/plugin/addons/shieldx-recovery/' {
            Add-PhpunitFilter -Key 'recovery-addon' -Filter '/(RecoveryAddonTest|EmergencyRecoveryThrottleTest)/' -Reason "recovery add-on changed: $Path"
            return
        }
        '^src/plugin/addons/shieldx-scheduler/' {
            Add-PhpunitFilter -Key 'scheduler-addon' -Filter '/(SchedulerBridgeTest|ScheduledScanSettingsTest|ScheduledBackupSettingsTest|ScheduledRestorePointSettingsTest)/' -Reason "scheduler add-on changed: $Path"
            return
        }
        '^src/plugin/addons/shieldx-cloudflare/' {
            Add-PhpunitFilter -Key 'cloudflare-addon' -Filter '/CloudflareAddonTest/' -Reason "Cloudflare add-on changed: $Path"
            return
        }
        '^src/plugin/addons/shieldx-ai/' {
            Add-PhpunitFilter -Key 'ai-addon' -Filter '/AiAddonTest/' -Reason "AI Gateway add-on changed: $Path"
            return
        }
        '^src/plugin/addons/shieldx-threat-intelligence/' {
            Add-PhpunitFilter -Key 'threat-intelligence-addon' -Filter '/(ThreatIntelligenceAddonTest|VirtualPatchTest)/' -Reason "Threat Intelligence add-on changed: $Path"
            return
        }
        '^src/plugin/addons/shieldx-updates/' {
            Add-PhpunitFilter -Key 'updates-addon' -Filter '/(UpdatesAddonTest|UpdatesFeedServerTest|UpdateCoordinatorTest)/' -Reason "updates add-on changed: $Path"
            return
        }
        '^src/plugin/assets/js/(admin|dashboard-widget-loader)\.js$|^src/plugin/assets/css/|^src/plugin/templates/admin/' {
            Add-PlaywrightOnlyChanged -Reason "admin JavaScript/CSS/template changed: $Path"
            Add-AdminE2E -Reason "admin UI asset/template changed: $Path"
            return
        }
        '^src/plugin/assets/' {
            Add-PlaywrightOnlyChanged -Reason "front-end asset changed: $Path"
            return
        }
        '^src/plugin/includes/Admin/' {
            Add-PhpunitFilter -Key 'admin' -Filter '/(AdminPageSecurityTest|AdminPagePerformanceTest|StatusControllerSecurityTest|SetupModeManagerTest)/' -Reason "admin PHP changed: $Path"
            Add-AdminE2E -Reason "admin PHP can affect browser-visible admin pages: $Path"
            return
        }
        '^src/plugin/includes/Security/LoginSecurity' {
            Add-PhpunitFilter -Key 'login-security' -Filter '/(LoginSecuritySettingsTest|LoginSecurityResetTest|TwoFactorTest|QrCodeTest|RateLimitSettingsTest|RateLimiterTest)/' -Reason "login security code changed: $Path"
            Add-AdminE2E -Reason "login security code affects admin Login Security page: $Path"
            return
        }
        '^src/plugin/includes/Security/TwoFactor|^src/plugin/includes/Security/QrCode' {
            Add-PhpunitFilter -Key 'two-factor' -Filter '/(TwoFactorTest|QrCodeTest|LoginSecuritySettingsTest)/' -Reason "2FA code changed: $Path"
            Add-AdminE2E -Reason "2FA code affects admin Login Security page: $Path"
            return
        }
        '^src/plugin/includes/Security/Hardening' {
            Add-PhpunitFilter -Key 'hardening' -Filter '/(HardeningTest|HardeningCookieTest|RequestPathTest)/' -Reason "hardening code changed: $Path"
            Add-AdminE2E -Reason "hardening code affects admin Hardening page: $Path"
            return
        }
        '^src/plugin/includes/Security/Lockdown' {
            Add-PhpunitFilter -Key 'lockdown' -Filter '/(LockdownTest|LockdownSettingsTest|RequestPathTest)/' -Reason "lockdown code changed: $Path"
            Add-AdminE2E -Reason "lockdown code affects admin Lockdown page: $Path"
            return
        }
        '^src/plugin/includes/Security/(Waf|MinimalWaf|RateLimit|RequestCache|ClientIp|Ip)' {
            Add-PhpunitFilter -Key 'waf-rate-limit' -Filter '/(WafSettingsTest|WafStatsTest|MinimalWafTest|RateLimitSettingsTest|RateLimiterTest|RequestCacheTest)/' -Reason "WAF/rate-limit code changed: $Path"
            Add-AdminE2E -Reason "WAF/rate-limit code affects admin Firewall page: $Path"
            return
        }
        '^src/plugin/includes/Security/(Recovery|EmergencyRecovery)' {
            Add-PhpunitFilter -Key 'recovery' -Filter '/(RecoveryAddonTest|EmergencyRecoveryThrottleTest|HardeningTest|LockdownTest)/' -Reason "recovery path code changed: $Path"
            return
        }
        '^src/plugin/includes/Security/(HumanChallenge|FileType)' {
            Add-PhpunitFilter -Key 'request-hardening' -Filter '/(HumanChallengeSettingsTest|FileTypeSettingsTest)/' -Reason "request hardening setting changed: $Path"
            Add-AdminE2E -Reason "request hardening setting affects admin pages: $Path"
            return
        }
        '^src/plugin/includes/Scanner/|^src/plugin/includes/Malware/|^src/plugin/includes/Vulnerability/' {
            Add-PhpunitFilter -Key 'scanners' -Filter '/(LocalScannerTest|DatabaseScannerTest|DatabaseRemediationTest|CoreFileVerifierTest|PluginFileVerifierTest|PluginAutoscanTest|ScannerRemediationTest|VulnerabilityScannerTest|ScanRuleEngineTest|FileTypeSettingsTest|AdminChangeShadowScannerTest)/' -Reason "scanner/remediation code changed: $Path"
            Add-AdminE2E -Reason "scanner changes can affect admin Malware/Virus page: $Path"
            return
        }
        '^src/plugin/includes/Maintenance/|^src/plugin/includes/Backup/' {
            Add-PhpunitFilter -Key 'maintenance-backup' -Filter '/(MaintenanceTest|BackupStorageSettingsTest|BackupStorageManagerTest|GoogleDriveSettingsTest|GoogleDriveClientTest|ScheduledBackupSettingsTest|ScheduledRestorePointSettingsTest|ScheduledScanSettingsTest)/' -Reason "maintenance/backup code changed: $Path"
            Add-AdminE2E -Reason "maintenance/backup code affects admin Backup/System pages: $Path"
            return
        }
        '^src/plugin/includes/Core/(FileStorage|FileShadowCopy|Storage)' {
            Add-PhpunitFilter -Key 'storage' -Filter '/(FileStorageTest|FileShadowCopyManagerTest|RequestCacheTest)/' -Reason "storage code changed: $Path"
            return
        }
        '^src/plugin/includes/Core/(SettingsPortability|StatusController)' {
            Add-PhpunitFilter -Key 'settings-status' -Filter '/(SettingsPortabilitySecurityTest|StatusControllerSecurityTest|AdminPageSecurityTest)/' -Reason "settings/status security code changed: $Path"
            Add-AdminE2E -Reason "settings/status code can affect admin AJAX pages: $Path"
            return
        }
        '^src/plugin/includes/Core/(AuditLogger|IncidentTimeline)' {
            Add-PhpunitFilter -Key 'audit-incidents' -Filter '/(AuditLoggerTest|IncidentTimelineTest)/' -Reason "audit/incident code changed: $Path"
            Add-AdminE2E -Reason "audit/incident code affects admin Activity page: $Path"
            return
        }
        '^src/plugin/includes/Core/(LicenseManager|UpdateCoordinator)' {
            Add-PhpunitFilter -Key 'license-updates' -Filter '/(LicenseManagerTest|UpdateCoordinatorTest|UpdatesFeedServerTest|UpdatesAddonTest)/' -Reason "license/update code changed: $Path"
            return
        }
        '^src/plugin/includes/.*\.php$' {
            Add-FullPhpSuite -Reason "unknown PHP include changed; falling back to full PHP suite: $Path"
            return
        }
        '^src/plugin/.*\.php$' {
            Add-SharedFallback -Reason "unknown plugin PHP changed; falling back to full relevant suite: $Path"
            return
        }
        default {
            Add-SharedFallback -Reason "unknown path changed; falling back to full relevant suite: $Path"
        }
    }
}

function Format-CommandLine {
    param([Parameter(Mandatory = $true)][string[]] $Command)

    $parts = $Command | ForEach-Object {
        if ($_ -match '\s') {
            '"' + ($_.Replace('"', '\"')) + '"'
        } else {
            $_
        }
    }

    return ($parts -join ' ')
}

function Invoke-TestCommand {
    param([Parameter(Mandatory = $true)] $Selection)

    $command = [string[]] $Selection.Command
    $executable = $command[0]
    $arguments = @()
    if ($command.Count -gt 1) {
        $arguments = $command[1..($command.Count - 1)]
    }

    Write-Host ''
    Write-Host "== $($Selection.Title) =="
    Write-Host (Format-CommandLine -Command $command)
    & $executable @arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$($Selection.Title) failed with exit code $LASTEXITCODE"
    }
}

$rawPaths = @(Get-ChangedPaths)
$changedPaths = @(
    $rawPaths |
        ForEach-Object { Convert-ToRepoPath -Path $_ } |
        Where-Object { $_ -ne '' -and -not (Test-IgnoredPath -Path $_) } |
        Sort-Object -Unique
)

if ($changedPaths.Count -eq 0) {
    Write-Host 'No changed source paths found, so no tests were selected.'
    exit 0
}

foreach ($path in $changedPaths) {
    Select-TestsForPath -Path $path
}

Write-Host 'Changed paths considered:'
foreach ($path in $changedPaths) {
    Write-Host " - $path"
}

if ($noTestReasons.Count -gt 0) {
    Write-Host ''
    Write-Host 'Paths that do not require tests:'
    foreach ($reason in $noTestReasons) {
        Write-Host " - $reason"
    }
}

$orderedCommands = @($selectedCommands.Values | Sort-Object Priority, Key)
if ($orderedCommands.Count -eq 0) {
    Write-Host ''
    Write-Host 'No tests selected.'
    exit 0
}

Write-Host ''
Write-Host 'Selected test commands:'
foreach ($selection in $orderedCommands) {
    Write-Host " - $($selection.Title)"
    foreach ($reason in $selection.Reasons) {
        Write-Host "   reason: $reason"
    }
    Write-Host "   command: $(Format-CommandLine -Command $selection.Command)"
}

if ($DryRun) {
    Write-Host ''
    Write-Host 'Dry run only; no commands executed.'
    exit 0
}

foreach ($selection in $orderedCommands) {
    Invoke-TestCommand -Selection $selection
}
