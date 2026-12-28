<?php

declare(strict_types=1);

namespace ShieldX\Core;

defined('ABSPATH') || exit;

use ShieldX\Maintenance\LogRotationSettings;
use ShieldX\Maintenance\LogRotator;
use ShieldX\Maintenance\HardeningOptionChange;
use ShieldX\Maintenance\LockdownChangeBackup;
use ShieldX\Maintenance\RestorePointSettings;
use ShieldX\Maintenance\ScopedOptionChange;
use ShieldX\Maintenance\SetupDatabaseSnapshot;
use ShieldX\Maintenance\SetupProfileBackup;
use ShieldX\Maintenance\SetupOptionBackupFailure;
use ShieldX\Scanner\ScheduledScanRunner;
use ShieldX\Scanner\ScheduledScanSettings;
use ShieldX\Security\Hardening;
use ShieldX\Security\HardeningSettings;
use ShieldX\Security\HumanChallengeSettings;
use ShieldX\Security\LockdownSettings;
use ShieldX\Security\LoginSecuritySettings;
use ShieldX\Security\MinimalWaf;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Security\TwoFactor;
use ShieldX\Security\UserProfiler;
use ShieldX\Security\WafSettings;

final class SetupModeManager
{
    public const OPTION_NAME = 'shieldx_setup_mode_state';
    public const MODE_NORMAL = 'normal';
    public const MODE_EXTREME = 'extreme';
    public const MODE_PANIC = 'panic';

    private const PROFILE_VERSION = 2;

    /** @var array<int,string> */
    private const DEFAULT_FILE_SCOPES = [
        'root',
        'core-admin',
        'core-includes',
        'plugins',
        'themes',
        'uploads',
        'mu-plugins',
        'content-other',
    ];

    /** @var Plugin|null */
    private $plugin;

    /** @var callable|null */
    private $challengeProvisioner;

    /** @var callable|null */
    private $restorePointCreator;

    public function __construct(?Plugin $plugin = null, ?callable $challengeProvisioner = null, ?callable $restorePointCreator = null)
    {
        $this->plugin = $plugin;
        $this->challengeProvisioner = $challengeProvisioner;
        $this->restorePointCreator = $restorePointCreator;
    }

    /**
     * @return array<string,array<string,mixed>>
     */
    public static function profiles(): array
    {
        return [
            self::MODE_NORMAL => self::definition(
                __('Normal Security', 'xerotact-shield-x-security'),
                'good',
                __('Balanced protection', 'xerotact-shield-x-security'),
                __('Enforced firewall, safe hardening, daily scans, and 90-day log rotation.', 'xerotact-shield-x-security'),
                __('Review Normal Security', 'xerotact-shield-x-security'),
                [
                    'waf_mode' => 'enforce',
                    'anomaly_threshold_enabled' => false,
                    'waf_rule_action_policy' => 'defaults',
                    'request_limit' => 120,
                    'burst_limit' => 40,
                    'login_failure_limit' => 5,
                    'login_lockout_seconds' => 900,
                    'scan_recurrence' => 'daily',
                    'log_retention_days' => 90,
                    'challenge_login' => false,
                    'challenge_fullscreen' => false,
                    'challenge_waf' => false,
                    'xmlrpc_policy' => 'preserve',
                    'disable_admin_scripts_concatenation' => false,
                    'visitor_profiler' => false,
                    'lockdown_available' => false,
                ]
            ),
            self::MODE_EXTREME => self::definition(
                __('Extreme Security', 'xerotact-shield-x-security'),
                'warn',
                __('Strict daily operation', 'xerotact-shield-x-security'),
                __('Enforced firewall, stronger lockouts, twice-daily scans, and 14-day logs.', 'xerotact-shield-x-security'),
                __('Review Extreme Security', 'xerotact-shield-x-security'),
                [
                    'waf_mode' => 'enforce',
                    'waf_rule_action_policy' => 'block_high_critical',
                    'request_rate_mode' => 'enforce',
                    'request_limit' => 90,
                    'burst_limit' => 25,
                    'login_failure_limit' => 3,
                    'login_lockout_seconds' => 1800,
                    'scan_recurrence' => 'twicedaily',
                    'log_retention_days' => 14,
                    'challenge_login' => true,
                    'challenge_fullscreen' => false,
                    'challenge_waf' => false,
                    'xmlrpc_policy' => 'block',
                    'disable_admin_scripts_concatenation' => true,
                    'visitor_profiler' => false,
                    'lockdown_available' => false,
                ]
            ),
            self::MODE_PANIC => self::definition(
                __('Panic Mode', 'xerotact-shield-x-security'),
                'danger',
                __('Incident response posture', 'xerotact-shield-x-security'),
                __('Aggressive enforcement, hourly scans, full-screen challenge, visitor profiling, and 7-day logs.', 'xerotact-shield-x-security'),
                __('Review Panic Mode', 'xerotact-shield-x-security'),
                [
                    'waf_mode' => 'enforce',
                    'waf_rule_action_policy' => 'challenge_medium',
                    'request_rate_mode' => 'enforce',
                    'request_limit' => 60,
                    'burst_limit' => 20,
                    'login_failure_limit' => 2,
                    'login_lockout_seconds' => 3600,
                    'scan_recurrence' => 'hourly',
                    'log_retention_days' => 7,
                    'challenge_login' => true,
                    'challenge_fullscreen' => true,
                    'challenge_waf' => true,
                    'xmlrpc_policy' => 'block',
                    'disable_admin_scripts_concatenation' => true,
                    'visitor_profiler' => true,
                    'lockdown_available' => true,
                ]
            ),
        ];
    }

    /**
     * @return array<string,mixed>
     */
    public static function profile(string $mode): array
    {
        $profiles = self::profiles();
        $mode = self::sanitizeMode($mode);

        return $profiles[$mode];
    }

    public static function sanitizeMode(string $mode): string
    {
        $normalized = strtolower(trim($mode));
        $mode = sanitize_key($normalized);
        if ($mode !== $normalized) {
            return self::MODE_NORMAL;
        }

        return in_array($mode, [self::MODE_NORMAL, self::MODE_EXTREME, self::MODE_PANIC], true) ? $mode : self::MODE_NORMAL;
    }

    /**
     * @return array<string,mixed>
     */
    public static function lastApplied(): array
    {
        $state = function_exists('get_option') ? get_option(self::OPTION_NAME, []) : [];

        return is_array($state) ? $state : [];
    }

    /**
     * This is intentionally read-only. Apply() reuses the same profile contract
     * so the review dialog cannot promise settings that are not applied.
     *
     * @param array<string,mixed> $options
     * @return array<string,mixed>
     */
    public function preview(string $mode, array $options = []): array
    {
        $mode = self::sanitizeMode($mode);
        $profile = self::profile($mode);
        $settings = isset($profile['settings']) && is_array($profile['settings']) ? $profile['settings'] : [];
        $challenge = HumanChallengeSettings::fromWordPress();
        $challengeConfigured = $challenge->isConfigured();
        $applyLockdown = !empty($settings['lockdown_available']) && filter_var($options['apply_lockdown'] ?? false, FILTER_VALIDATE_BOOLEAN);
        $changes = [];
        $warnings = [];

        $waf = WafSettings::fromWordPress()->all();
        $wafMode = (string) ($settings['waf_mode'] ?? 'log_only');
        $changes[__('Firewall', 'xerotact-shield-x-security')] = [
            $this->changeLine(
                __('Firewall mode', 'xerotact-shield-x-security'),
                (string) ($waf['mode'] ?? 'log_only'),
                $wafMode
            ),
            $this->wafActionSummary((string) ($settings['waf_rule_action_policy'] ?? 'defaults')),
        ];

        $rate = RateLimitSettings::fromWordPress()->all();
        if (array_key_exists('anomaly_threshold_enabled', $settings)) {
            $changes[__('Firewall', 'xerotact-shield-x-security')][] = $this->changeLine(
                __('Anomaly-threshold blocking', 'xerotact-shield-x-security'),
                !empty($waf['anomaly_threshold_enabled']) ? __('On', 'xerotact-shield-x-security') : __('Off', 'xerotact-shield-x-security'),
                !empty($settings['anomaly_threshold_enabled']) ? __('On', 'xerotact-shield-x-security') : __('Off', 'xerotact-shield-x-security')
            );
        }
        $plannedRate = self::rateUpdates($settings);
        $changes[__('Rate Limiting', 'xerotact-shield-x-security')] = [
            $this->changeLine(
                __('Request rate limiting', 'xerotact-shield-x-security'),
                $rate['request_rate_enabled'] ? __('On', 'xerotact-shield-x-security') : __('Off', 'xerotact-shield-x-security'),
                $plannedRate['request_rate_enabled'] ? __('On', 'xerotact-shield-x-security') : __('Off', 'xerotact-shield-x-security')
            ),
            $this->changeLine(
                __('Global request rate', 'xerotact-shield-x-security'),
                sprintf('%d / %ds (%s)', (int) ($rate['request_limit'] ?? 120), (int) ($rate['request_window_seconds'] ?? 60), (string) ($rate['request_rate_mode'] ?? 'log_only')),
                sprintf('%d / 60s (%s)', (int) ($settings['request_limit'] ?? 120), (string) ($settings['request_rate_mode'] ?? $rate['request_rate_mode']))
            ),
            $this->changeLine(
                __('Burst limit', 'xerotact-shield-x-security'),
                sprintf('%d / %ds', $rate['burst_limit'], $rate['burst_window_seconds']),
                sprintf('%d / %ds', $plannedRate['burst_limit'], $plannedRate['burst_window_seconds'])
            ),
            $this->changeLine(
                __('Login throttling', 'xerotact-shield-x-security'),
                $rate['login_protection_enabled'] ? __('On', 'xerotact-shield-x-security') : __('Off', 'xerotact-shield-x-security'),
                $plannedRate['login_protection_enabled'] ? __('On', 'xerotact-shield-x-security') : __('Off', 'xerotact-shield-x-security')
            ),
            $this->changeLine(
                __('Login failure window', 'xerotact-shield-x-security'),
                sprintf('%d failures / %s', $rate['login_failure_limit'], self::durationLabel($rate['login_window_seconds'])),
                sprintf('%d failures / %s', $plannedRate['login_failure_limit'], self::durationLabel($plannedRate['login_window_seconds']))
            ),
            $this->changeLine(
                __('Login lockout', 'xerotact-shield-x-security'),
                self::durationLabel($rate['login_lockout_seconds']),
                self::durationLabel($plannedRate['login_lockout_seconds'])
            ),
        ];

        $login = LoginSecuritySettings::fromWordPress()->all();
        $changes[__('Login Security', 'xerotact-shield-x-security')] = [
            $this->changeLine(
                __('Login protection', 'xerotact-shield-x-security'),
                !empty($login['enabled']) ? __('enabled', 'xerotact-shield-x-security') : __('disabled', 'xerotact-shield-x-security'),
                __('enabled', 'xerotact-shield-x-security')
            ),
        ];

        $challengeEnabled = !empty($settings['challenge_login']);
        $challengeLabel = __('Human Challenge', 'xerotact-shield-x-security');
        $changes[$challengeLabel] = [];
        if ($challengeEnabled && !$challengeConfigured && HumanChallengeSettings::secretStorageReady()) {
            $changes[$challengeLabel][] = __('Local Challenge credentials will be created only because none are configured.', 'xerotact-shield-x-security');
        }
        $placements = self::challengeUpdates($settings, $challengeConfigured || ($challengeEnabled && HumanChallengeSettings::secretStorageReady()));
        $currentChallenge = $challenge->all();
        foreach ([
            'login_enabled' => __('Login', 'xerotact-shield-x-security'),
            'login_fullscreen_enabled' => __('Full-screen login', 'xerotact-shield-x-security'),
            'password_reset_enabled' => __('Password reset', 'xerotact-shield-x-security'),
            'waf_enabled' => __('Firewall challenge', 'xerotact-shield-x-security'),
        ] as $field => $label) {
            $changes[$challengeLabel][] = $this->changeLine(
                $label,
                !empty($currentChallenge[$field]) ? __('On', 'xerotact-shield-x-security') : __('Off', 'xerotact-shield-x-security'),
                $placements[$field] ? __('On', 'xerotact-shield-x-security') : __('Off', 'xerotact-shield-x-security')
            );
        }
        if ($challengeEnabled && !$challengeConfigured && !HumanChallengeSettings::secretStorageReady()) {
            $warnings[] = __('Challenge credentials cannot be created until WordPress salts and OpenSSL are available. WAF rules will block instead of challenging.', 'xerotact-shield-x-security');
        }

        $currentHardening = HardeningSettings::fromWordPress();
        $plannedHardening = new HardeningSettings($this->hardeningUpdates($currentHardening, $settings));
        $enableSsl = !$currentHardening->forceSslEnabled() && $plannedHardening->forceSslEnabled();
        $changes[__('Hardening', 'xerotact-shield-x-security')] = [
            sprintf(
                /* translators: 1: enabled header count, 2: total header count. */
                __('Security headers remain unchanged (%1$d of %2$d enabled).', 'xerotact-shield-x-security'),
                count(array_filter($plannedHardening->responseHeaders())),
                count($plannedHardening->responseHeaders())
            ),
            __('File-editor protection, generic login errors, pingback protection, author-scan blocking, bot protection, direct-core protection, sensitive-file protection, directory-browsing protection, and data PHP execution protection are enabled.', 'xerotact-shield-x-security'),
            (string) ($settings['xmlrpc_policy'] ?? 'preserve') === 'block'
                ? ($plannedHardening->xmlRpcMode() === 'trusted'
                    ? __('XML-RPC is blocked except for verified Jetpack requests.', 'xerotact-shield-x-security')
                    : __('XML-RPC is blocked.', 'xerotact-shield-x-security'))
                : __('XML-RPC remains unchanged.', 'xerotact-shield-x-security'),
            $this->changeLine(
                __('Admin script concatenation', 'xerotact-shield-x-security'),
                $currentHardening->disableAdminScriptsConcatenation() ? __('Off', 'xerotact-shield-x-security') : __('On', 'xerotact-shield-x-security'),
                $plannedHardening->disableAdminScriptsConcatenation() ? __('Off', 'xerotact-shield-x-security') : __('On', 'xerotact-shield-x-security')
            ),
            __('Admin gate is unchanged.', 'xerotact-shield-x-security'),
        ];

        if ($currentHardening->hideWordPressSignature() !== $plannedHardening->hideWordPressSignature()) {
            $changes[__('Hardening', 'xerotact-shield-x-security')][] = $this->changeLine(
                __('WordPress signature', 'xerotact-shield-x-security'),
                __('Visible', 'xerotact-shield-x-security'),
                __('Hidden', 'xerotact-shield-x-security')
            );
        }

        if ($enableSsl) {
            $changes[__('Hardening', 'xerotact-shield-x-security')][] = __('Force SSL is enabled.', 'xerotact-shield-x-security');
        }

        $scans = ScheduledScanSettings::fromWordPress(false)->sections();
        $plannedScans = $this->scanScheduleSections($scans, $settings, $warnings);
        $scanChanges = [];
        $labels = [
            'file' => __('Scheduled file scans', 'xerotact-shield-x-security'),
            'database' => __('Scheduled database scans', 'xerotact-shield-x-security'),
            'vulnerability' => __('Scheduled vulnerability scans', 'xerotact-shield-x-security'),
        ];
        foreach ($labels as $type => $label) {
            $scanChanges[] = $this->changeLine($label, $this->scanDescription($scans[$type], $type), $this->scanDescription($plannedScans[$type], $type));
        }
        $rotation = LogRotationSettings::fromWordPress()->all();
        $plannedRotation = $rotation;
        if (!empty($rotation['invalid_targets'])) {
            $warnings[] = __('Correct the log rotation settings before applying rotation changes.', 'xerotact-shield-x-security');
        } else {
            $plannedRotation = self::logRotationUpdates($rotation, $settings);
        }
        if (empty($rotation['enabled']) && $plannedRotation['enabled']) {
            $catalog = LogRotator::targetCatalog();
            $targets = [];
            foreach ($plannedRotation['targets'] as $target) {
                $targets[] = $catalog[$target]['label'];
            }
            $scanChanges[] = $targets
                ? sprintf(
                    /* translators: %s: selected log categories. */
                    __('Log rotation will be enabled for %s.', 'xerotact-shield-x-security'),
                    implode(', ', $targets)
                )
                : __('Log rotation will be enabled with no targets selected.', 'xerotact-shield-x-security');
        }
        $scanChanges[] = $this->changeLine(
            __('Log retention', 'xerotact-shield-x-security'),
            sprintf('%d %s', (int) ($rotation['retention_days'] ?? 90), __('days', 'xerotact-shield-x-security')),
            sprintf('%d %s', (int) ($plannedRotation['retention_days'] ?? 90), __('days', 'xerotact-shield-x-security'))
        );
        $changes[__('Scans and Logs', 'xerotact-shield-x-security')] = $scanChanges;

        $changes[__('Privacy and Lockdown', 'xerotact-shield-x-security')] = [
            !empty($settings['visitor_profiler'])
                ? __('Visitor profiling is enabled for incident response.', 'xerotact-shield-x-security')
                : __('Visitor profiling is disabled. Existing visitor history is retained and remains subject to normal retention and manual deletion.', 'xerotact-shield-x-security'),
            empty($settings['lockdown_available'])
                ? __('Filesystem Lockdown is not applied.', 'xerotact-shield-x-security')
                : ($applyLockdown
                    ? __('Filesystem Lockdown will be applied using the existing policy.', 'xerotact-shield-x-security')
                    : __('Filesystem Lockdown remains unchanged until explicitly selected.', 'xerotact-shield-x-security')),
        ];

        return [
            'mode' => $mode,
            'label' => (string) ($profile['label'] ?? $mode),
            'profile_version' => self::PROFILE_VERSION,
            'will_change' => $changes,
            'will_preserve' => self::preservedAreas($enableSsl),
            'warnings' => $warnings,
            'lockdown_requested' => $applyLockdown,
        ];
    }

    /**
     * @param array<string,mixed> $options
     * @return array<string,mixed>
     */
    public function apply(string $mode, array $options = []): array
    {
        if (defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') && SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS === true) {
            throw new \RuntimeException('The setup profile includes changes that are not yet supported by targeted recovery. No setup changes were applied.');
        }
        $mode = self::sanitizeMode($mode);
        $profile = self::profile($mode);
        $settings = isset($profile['settings']) && is_array($profile['settings']) ? $profile['settings'] : [];
        $warnings = [];
        $appliedAreas = [];
        $createRestorePoint = !array_key_exists('create_restore_point', $options) || !empty($options['create_restore_point']);
        $applyLockdown = !empty($settings['lockdown_available']) && filter_var($options['apply_lockdown'] ?? false, FILTER_VALIDATE_BOOLEAN);
        $setupNonce = isset($options['setup_nonce']) && is_string($options['setup_nonce']) ? $options['setup_nonce'] : '';
        $fileReceipt = isset($options['setup_file_receipt']) && is_callable($options['setup_file_receipt']) ? $options['setup_file_receipt'] : null;
        $visitorCutover = isset($options['setup_visitor_cutover']) && is_callable($options['setup_visitor_cutover']) ? $options['setup_visitor_cutover'] : null;
        $retainVisitorHistory = array_key_exists('preserve_visitor_events', $options)
            ? !empty($options['preserve_visitor_events'])
            : $visitorCutover === null;
        if ($visitorCutover !== null && $retainVisitorHistory) {
            throw new \InvalidArgumentException('Visitor history cannot be both retained and purged.');
        }
        $autoloadReceipt = isset($options['setup_autoload_receipt']) && is_callable($options['setup_autoload_receipt']) ? $options['setup_autoload_receipt'] : null;
        $lockdownReceipt = isset($options['setup_lockdown_receipt']) && is_callable($options['setup_lockdown_receipt']) ? $options['setup_lockdown_receipt'] : null;
        if ($createRestorePoint) {
            $backup = function_exists('get_option') ? get_option(RestorePointSettings::OPTION_NAME, []) : [];
            if ((new RestorePointSettings(is_array($backup) ? $backup : []))->enabled()) {
                if (!is_callable($this->restorePointCreator)) {
                    return SetupModeJob::fromWordPress()->start($mode, $applyLockdown, function_exists('get_current_user_id') ? (int) get_current_user_id() : 0);
                }
                call_user_func($this->restorePointCreator, $mode);
            } else {
                $warnings[] = __('Automatic restore points are disabled. Setup will proceed without a pre-change backup.', 'xerotact-shield-x-security');
            }
        }
        // Capture and purge visitor events before any profile settings change.
        // The scoped callback commits the event preimage and purge atomically.
        if ($visitorCutover !== null) {
            $this->applySafely(__('Visitor Profiler', 'xerotact-shield-x-security'), function () use ($settings, $visitorCutover, $autoloadReceipt): void {
                UserProfiler::saveSettings(!empty($settings['visitor_profiler']), $visitorCutover, $autoloadReceipt);
            }, $warnings, $appliedAreas, null, false, true);
        }
        $preview = $this->preview($mode, ['apply_lockdown' => $applyLockdown]);

        $this->applySafely(__('Login Security', 'xerotact-shield-x-security'), function () use (&$warnings): void {
            $this->applyLoginSecurity($warnings);
        }, $warnings, $appliedAreas);

        $challengeReady = (bool) $this->applySafely(__('Human Challenge', 'xerotact-shield-x-security'), function () use ($settings, &$warnings): bool {
            return $this->applyHumanChallenge($settings, $warnings);
        }, $warnings, $appliedAreas, false, true);

        $this->applySafely(__('Firewall', 'xerotact-shield-x-security'), function () use ($settings, $challengeReady): void {
            $this->applyWaf($settings, $challengeReady);
        }, $warnings, $appliedAreas);

        $this->applySafely(__('Rate Limiting', 'xerotact-shield-x-security'), function () use ($settings): void {
            $this->applyRateLimiting($settings);
        }, $warnings, $appliedAreas);

        $this->applySafely(__('Hardening', 'xerotact-shield-x-security'), function () use ($settings, &$warnings, $setupNonce, $fileReceipt): void {
            $this->applyHardening($settings, $warnings, $setupNonce, $fileReceipt);
        }, $warnings, $appliedAreas, null, false, $fileReceipt !== null);

        $this->applySafely(__('Scheduled Scans', 'xerotact-shield-x-security'), function () use ($settings, &$warnings): bool {
            return $this->applySchedules($settings, $warnings);
        }, $warnings, $appliedAreas, false, true);

        $this->applySafely(__('Log Rotation', 'xerotact-shield-x-security'), function () use ($settings): void {
            $this->applyLogRotation($settings);
        }, $warnings, $appliedAreas);

        if ($visitorCutover === null) {
            $this->applySafely(__('Visitor Profiler', 'xerotact-shield-x-security'), function () use ($settings, $autoloadReceipt, $retainVisitorHistory): void {
                UserProfiler::saveSettings(!empty($settings['visitor_profiler']), null, $autoloadReceipt, $retainVisitorHistory);
            }, $warnings, $appliedAreas, null, false, $autoloadReceipt !== null);
        }

        $lockdownApplied = false;
        if ($applyLockdown) {
            $lockdownApplied = (bool) $this->applySafely(__('Filesystem Lockdown', 'xerotact-shield-x-security'), function () use ($applyLockdown, &$warnings, $setupNonce, $lockdownReceipt): bool {
                return $this->applyLockdownPolicy($applyLockdown, $warnings, $setupNonce, $lockdownReceipt);
            }, $warnings, $appliedAreas, false, true, $lockdownReceipt !== null);
        }

        $userId = function_exists('get_current_user_id') ? (int) get_current_user_id() : 0;
        $state = self::profileResult($mode, $profile, $userId, $warnings, $appliedAreas, array_keys((array) ($preview['will_preserve'] ?? [])), $lockdownApplied);

        if (function_exists('update_option')) {
            try {
                $updated = update_option(self::OPTION_NAME, $state, false);
                if (!RequestCache::confirmOptionWrite(self::OPTION_NAME, $state, $updated)) {
                    throw new \RuntimeException(esc_html__('The saved profile could not be verified.', 'xerotact-shield-x-security'));
                }
            } catch (SetupOptionBackupFailure $error) {
                throw $error;
            } catch (\Throwable $error) {
                $warnings[] = sprintf(
                    /* translators: %s is an option-storage error message. */
                    __('Setup mode state could not be saved: %s', 'xerotact-shield-x-security'),
                    $error->getMessage()
                );
                $state['warnings'] = $warnings;
                \ShieldX\Support\ErrorLog::write('SHIELD-X setup mode state save failed: ' . $error->getMessage());
            }
        }

        if (function_exists('do_action')) {
            try {
                do_action('shieldx_settings_updated');
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('SHIELD-X setup mode settings-updated hook failed: ' . $error->getMessage());
            }
        }

        return $state;
    }

    /** Plan the profile's settings and Hardening files without changing WordPress. */
    public function planProfile(string $mode, int $userId, bool $applyLockdown = false): array
    {
        $mode = self::sanitizeMode($mode);
        $profile = self::profile($mode);
        $updates = (array) ($profile['settings'] ?? []);
        $scopes = [];
        $warnings = [];
        $add = static function (?array $plan) use (&$scopes): void {
            if ($plan !== null) {
                $scopes[$plan['name']] = $plan['scope'];
            }
        };
        $identity = static function (array $raw): array { return $raw; };

        $login = LoginSecuritySettings::fromWordPress();
        $loginUpdates = ['enabled' => true];
        if ($login->emergencyRecoveryTokenHash() === '' && $login->emergencyRecoveryToken() === '') {
            $loginUpdates += LoginSecuritySettings::emergencyRecoveryFields(TwoFactor::randomToken(32));
        }
        $loginNormalize = static function (array $raw): array { return (new LoginSecuritySettings($raw))->all(); };
        $add(ScopedOptionChange::plan(LoginSecuritySettings::OPTION_NAME, $login->all(),
            $loginNormalize(array_replace($login->all(), $loginUpdates)), $loginNormalize));

        $challengeRaw = ScopedOptionChange::currentValues(HumanChallengeSettings::OPTION_NAME);
        $challenge = new HumanChallengeSettings($challengeRaw);
        $challengeBefore = HumanChallengeSettings::normalize($challengeRaw);
        $needsChallenge = !empty($updates['challenge_login']);
        $challengeAfter = $challengeBefore;
        if ($needsChallenge && !$challenge->isConfigured()) {
            try {
                $challengeAfter = HumanChallengeSettings::normalize(array_replace($challengeBefore, $challenge->generatedStandaloneDefaults()));
                $challenge = new HumanChallengeSettings($challengeAfter);
            } catch (\RuntimeException $error) {
                $warnings[] = __('Human Challenge credentials could not be prepared.', 'xerotact-shield-x-security');
            }
        }
        $configured = $challenge->isConfigured();
        $add(ScopedOptionChange::plan(HumanChallengeSettings::OPTION_NAME, $challengeBefore,
            array_replace($challengeAfter, self::challengeUpdates($updates, $configured)), [HumanChallengeSettings::class, 'normalize']));

        $waf = WafSettings::fromWordPress()->all();
        $wafNormalize = static function (array $raw): array { return (new WafSettings($raw))->all(); };
        $add(ScopedOptionChange::plan(WafSettings::OPTION_NAME, $waf,
            $wafNormalize(array_replace($waf, $this->wafUpdates($updates, !$needsChallenge || $configured))), $wafNormalize));
        $rate = RateLimitSettings::fromWordPress()->all();
        $add(ScopedOptionChange::planRate($rate, array_replace($rate, self::rateUpdates($updates))));

        $currentHardening = HardeningSettings::fromWordPress();
        $hardening = new HardeningSettings($this->hardeningUpdates($currentHardening, $updates));
        if ($currentHardening->all() !== $hardening->all()) {
            $add(HardeningOptionChange::plan($currentHardening, $hardening));
        }
        $files = Hardening::planFileWrites($hardening, true, true, '', '', '', true, $applyLockdown);
        $lockdown = $applyLockdown ? SetupProfileBackup::planLockdown($files['projections'] ?? []) : null;
        if ($applyLockdown) {
            if ($lockdown === null) {
                $warnings[] = __('The existing Filesystem Lockdown was preserved.', 'xerotact-shield-x-security');
            } else {
                $option = LockdownChangeBackup::setupActivationOptionScope($lockdown['after']['manifest']);
                if ($option !== null) {
                    $scopes[LockdownSettings::OPTION_NAME] = $option;
                }
            }
        }

        $blockedScans = [];
        $add($this->planScans($updates, $warnings, $blockedScans));
        $rotation = LogRotationSettings::fromWordPress()->all();
        if (!empty($rotation['invalid_targets'])) {
            $warnings[] = __('Correct the log rotation settings before applying rotation changes.', 'xerotact-shield-x-security');
        } else {
            $add(ScopedOptionChange::plan(LogRotationSettings::OPTION_NAME, $rotation,
                self::logRotationUpdates($rotation, $updates), [LogRotationSettings::class, 'normalize']));
        }

        $profilerName = UserProfiler::OPTION_NAME;
        $profiler = ScopedOptionChange::currentValues($profilerName);
        $trackVisitors = !empty($updates['visitor_profiler']);
        $profilerNext = array_replace($profiler, UserProfiler::profileSettings($trackVisitors, true));
        if ($trackVisitors) {
            unset($profilerNext['retain_history']);
        }
        $autoload = SetupDatabaseSnapshot::fromWordPress()->captureOptions([$profilerName])[$profilerName]['autoload'] ?? '';
        $autoloadable = function_exists('wp_autoload_values_to_autoload') ? wp_autoload_values_to_autoload() : ['yes'];
        $add(ScopedOptionChange::plan($profilerName, $profiler, $profilerNext, $identity, [],
            in_array($autoload, $autoloadable, true) ? null : 'yes'));

        $previous = ScopedOptionChange::currentValues(self::OPTION_NAME);
        if ($scopes === [] && $files['files'] === [] && $lockdown === null && ($previous['mode'] ?? '') === $mode) {
            return ['scopes' => [], 'files' => $files, 'lockdown' => null, 'result' => self::lastApplied()];
        }
        $managed = [
            __('Login Security', 'xerotact-shield-x-security'), __('Human Challenge', 'xerotact-shield-x-security'),
            __('Firewall', 'xerotact-shield-x-security'), __('Rate Limiting', 'xerotact-shield-x-security'),
            __('Hardening', 'xerotact-shield-x-security'), __('Scheduled Scans', 'xerotact-shield-x-security'),
            __('Log Rotation', 'xerotact-shield-x-security'), __('Visitor Profiler', 'xerotact-shield-x-security'),
        ];
        if (!empty($rotation['invalid_targets'])) {
            $managed = array_values(array_diff($managed, [__('Log Rotation', 'xerotact-shield-x-security')]));
        }
        if (count($blockedScans) === count(ScheduledScanSettings::types())) {
            $managed = array_values(array_diff($managed, [__('Scheduled Scans', 'xerotact-shield-x-security')]));
        }
        if ($lockdown !== null) {
            $managed[] = __('Filesystem Lockdown', 'xerotact-shield-x-security');
        }
        $result = self::profileResult($mode, $profile, $userId, $warnings, $managed, array_keys(self::preservedAreas()), $lockdown !== null);
        $add(ScopedOptionChange::plan(self::OPTION_NAME, $previous, array_replace($previous, $result), $identity));
        return ['scopes' => $scopes, 'files' => $files, 'lockdown' => $lockdown, 'result' => $result];
    }

    /**
     * Every scan writes its result to an option of its own, so this compares and saves only the settings, never that history.
     *
     * @param array<string,mixed> $profile
     * @param array<int,string> $warnings
     * @param array<string,bool> $blocked
     */
    private function planScans(array $profile, array &$warnings, array &$blocked): ?array
    {
        $normalize = static function (array $raw): array {
            // Setup does not change the runner tokens. A missing token gets a new random value on every read.
            return ['sections' => array_map(static function (array $section): array {
                return array_diff_key($section, ['external_token' => 1, 'external_token_hash' => 1]);
            }, (new ScheduledScanSettings($raw))->sections())];
        };
        $raw = get_option(ScheduledScanSettings::OPTION_NAME, []);
        $current = $normalize(is_array($raw) ? $raw : ['sections' => null]);
        $history = ScheduledScanSettings::fromWordPress(false)->sections();
        $desired = $normalize(['sections' => $this->scanScheduleSections($current['sections'], $profile, $warnings, $blocked, $history)]);
        // A section that Setup leaves alone stays as it is stored, also when it cannot be read.
        $desired['sections'] = array_replace($desired['sections'], array_intersect_key($current['sections'], $blocked));

        return ScopedOptionChange::plan(ScheduledScanSettings::OPTION_NAME, $current, $desired, $normalize);
    }

    private static function profileResult(string $mode, array $profile, int $userId, array $warnings, array $managed, array $preserved, bool $lockdownApplied): array
    {
        return [
            'mode' => $mode, 'label' => (string) ($profile['label'] ?? $mode), 'profile_version' => self::PROFILE_VERSION,
            'applied_at' => self::now(), 'user_id' => $userId, 'warnings' => $warnings, 'managed_areas' => $managed,
            'preserved_areas' => $preserved, 'lockdown_applied' => $lockdownApplied,
        ];
    }

    /**
     * @return array<string,mixed>
     */
    private static function definition(
        string $label,
        string $tone,
        string $headline,
        string $summary,
        string $button,
        array $settings
    ): array {
        return [
            'label' => $label,
            'tone' => $tone,
            'headline' => $headline,
            'summary' => $summary,
            'button' => $button,
            'settings' => $settings,
        ];
    }

    /**
     * @return array<string,array<int,string>>
     */
    private static function preservedAreas(bool $enableSsl = false): array
    {
        return [
            __('Firewall and Rate Limiting', 'xerotact-shield-x-security') => [
                __('Disabled rules, allowlists, plugin exceptions, trusted-proxy settings, advanced inspection thresholds, and endpoint-specific rate limits.', 'xerotact-shield-x-security'),
            ],
            __('Login and Recovery', 'xerotact-shield-x-security') => [
                __('2FA role requirements, session policies, magic login, configured recovery details, and existing recovery tokens.', 'xerotact-shield-x-security'),
            ],
            __('Hardening', 'xerotact-shield-x-security') => [
                $enableSsl
                    ? __('Admin-gate state and key, HSTS, strict cookies, and deployment-specific web-server configuration.', 'xerotact-shield-x-security')
                    : __('Admin-gate state and key, Force SSL, HSTS, strict cookies, and deployment-specific web-server configuration.', 'xerotact-shield-x-security'),
            ],
            __('Scans, Backups, and Storage', 'xerotact-shield-x-security') => [
                __('Selected scan scopes and limits, database scan depth, recipients, runner tokens, Backup file types, backup storage, restore-point retention, and backup schedules.', 'xerotact-shield-x-security'),
            ],
            __('Notifications, Updates, and Extensions', 'xerotact-shield-x-security') => [
                __('Notification routing, license state, private update settings, and all add-on settings.', 'xerotact-shield-x-security'),
            ],
        ];
    }

    private function wafActionSummary(string $policy): string
    {
        if ($policy === 'challenge_medium') {
            return __('High and critical rules block. Medium rules challenge when available, otherwise block.', 'xerotact-shield-x-security');
        }

        if ($policy === 'block_high_critical') {
            return __('High and critical rules block.', 'xerotact-shield-x-security');
        }

        return __('Bundled rule actions return to their defaults.', 'xerotact-shield-x-security');
    }

    /**
     * @param array<int,string> $warnings
     */
    private function applyLoginSecurity(array &$warnings): void
    {
        $settings = LoginSecuritySettings::fromWordPress();
        if (!$settings->save(['enabled' => true])) {
            throw new \RuntimeException(esc_html__('Login security settings could not be saved.', 'xerotact-shield-x-security'));
        }

        try {
            $settings->ensureEmergencyRecoveryToken();
        } catch (SetupOptionBackupFailure $error) {
            throw $error;
        } catch (\Throwable $throwable) {
            $warnings[] = sprintf(
                /* translators: %s is an error message from recovery token setup. */
                __('Recovery URL could not be ensured: %s', 'xerotact-shield-x-security'),
                $throwable->getMessage()
            );
        }
    }

    /**
     * @param array<string,mixed> $profile
     * @param array<int,string> $warnings
     */
    private function applyHumanChallenge(array $profile, array &$warnings): bool
    {
        $settings = HumanChallengeSettings::fromWordPress();
        $enable = !empty($profile['challenge_login']);
        $configured = $settings->isConfigured();

        if ($enable && !$configured) {
            try {
                if (is_callable($this->challengeProvisioner)) {
                    call_user_func($this->challengeProvisioner, $settings);
                } else {
                    $settings->saveGeneratedStandaloneDefaults();
                }
                $settings = HumanChallengeSettings::fromWordPress();
                $configured = $settings->isConfigured();
                if (!$configured) {
                    $warnings[] = __('Human Challenge is still unconfigured. Login challenges were not enabled.', 'xerotact-shield-x-security');
                }
            } catch (SetupOptionBackupFailure $error) {
                throw $error;
            } catch (\Throwable $throwable) {
                $warnings[] = sprintf(
                    /* translators: %s is an error message from human challenge setup. */
                    __('Human Challenge credentials could not be created: %s', 'xerotact-shield-x-security'),
                    $throwable->getMessage()
                );
            }
        }

        if (!$settings->save(self::challengeUpdates($profile, $configured))) {
            throw new \RuntimeException(esc_html__('Human Challenge settings could not be saved.', 'xerotact-shield-x-security'));
        }

        return !$enable || $configured;
    }

    private static function challengeUpdates(array $profile, bool $configured): array
    {
        $enable = !empty($profile['challenge_login']) && $configured;
        return [
            'login_enabled' => $enable,
            'login_fullscreen_enabled' => $enable && !empty($profile['challenge_fullscreen']),
            'password_reset_enabled' => $enable,
            'waf_enabled' => !empty($profile['challenge_waf']) && $configured,
        ];
    }

    /**
     * @param array<string,mixed> $profile
     */
    private function applyWaf(array $profile, bool $challengeReady): void
    {
        $settings = WafSettings::fromWordPress();
        $current = $settings->all();

        $disabledRules = isset($current['disabled_rules']) && is_array($current['disabled_rules']) ? $current['disabled_rules'] : [];
        $pluginWhitelist = isset($current['plugin_whitelist']) && is_array($current['plugin_whitelist']) ? $current['plugin_whitelist'] : [];
        $settings->save($disabledRules, $pluginWhitelist, array_replace($current, $this->wafUpdates($profile, $challengeReady)));
    }

    private function wafUpdates(array $profile, bool $challengeReady): array
    {
        $updates = [
            'mode' => (string) ($profile['waf_mode'] ?? 'log_only'),
            'rule_actions' => $this->ruleActionsForProfile($profile, $challengeReady),
        ];
        if (array_key_exists('anomaly_threshold_enabled', $profile)) {
            $updates['anomaly_threshold_enabled'] = (bool) $profile['anomaly_threshold_enabled'];
        }
        return $updates;
    }

    /**
     * @return array<string,string>
     */
    private function ruleActionsForProfile(array $profile, bool $challengeReady): array
    {
        $policy = (string) ($profile['waf_rule_action_policy'] ?? 'defaults');
        if ($policy === 'defaults') {
            return [];
        }

        $actions = [];
        foreach (MinimalWaf::defaultRules() as $rule) {
            $id = isset($rule['id']) ? (string) $rule['id'] : '';
            $severity = strtolower((string) ($rule['severity'] ?? ''));
            if ($id === '') {
                continue;
            }

            if (in_array($severity, ['critical', 'high'], true)) {
                $actions[$id] = 'block';
            } elseif ($policy === 'challenge_medium' && $severity === 'medium') {
                $actions[$id] = $challengeReady ? 'challenge' : 'block';
            }
        }

        return $actions;
    }

    /**
     * @param array<string,mixed> $profile
     */
    private function applyRateLimiting(array $profile): void
    {
        $current = RateLimitSettings::fromWordPress()->all();
        $updates = self::rateUpdates($profile);
        $updates['endpoint_profiles'] = (array) ($current['endpoint_profiles'] ?? []);
        // No mode sets this switch, so it stays as the administrator left it.
        $updates['limit_cart_refreshes_early'] = $current['limit_cart_refreshes_early'];
        $settings = RateLimitSettings::fromWordPress();
        $settings->save($updates);
        RequestCache::forgetOption(RateLimitSettings::OPTION_NAME);
        if (RateLimitSettings::fromWordPress()->all() !== $settings->all()) {
            throw new \RuntimeException(esc_html__('Rate limiting settings could not be saved.', 'xerotact-shield-x-security'));
        }
    }

    private static function durationLabel(int $seconds): string
    {
        if ($seconds % 60 !== 0) {
            /* translators: %d is a duration in seconds. */
            return sprintf(__('%d seconds', 'xerotact-shield-x-security'), $seconds);
        }
        if ($seconds === 60) {
            return __('1 minute', 'xerotact-shield-x-security');
        }
        /* translators: %d is a duration in minutes. */
        return sprintf(__('%d minutes', 'xerotact-shield-x-security'), intdiv($seconds, 60));
    }

    /** @return array<string,bool|int|string> */
    public static function targetedRateUpdates(string $mode): array
    {
        $profile = self::profile($mode);
        return self::rateUpdates((array) ($profile['settings'] ?? []));
    }

    /** @param array<string,mixed> $profile @return array<string,bool|int|string> */
    private static function rateUpdates(array $profile): array
    {
        return [
            'request_rate_enabled' => true,
            'request_rate_mode' => (string) ($profile['request_rate_mode'] ?? RateLimitSettings::fromWordPress()->requestRateMode()),
            'request_limit' => (int) ($profile['request_limit'] ?? 120),
            'request_window_seconds' => 60,
            'burst_limit' => (int) ($profile['burst_limit'] ?? 40),
            'burst_window_seconds' => 10,
            'login_protection_enabled' => true,
            'login_failure_limit' => (int) ($profile['login_failure_limit'] ?? 5),
            'login_window_seconds' => 900,
            'login_lockout_seconds' => (int) ($profile['login_lockout_seconds'] ?? 900),
        ];
    }

    /**
     * @param array<string,mixed> $profile
     * @param array<int,string> $warnings
     */
    private function applyHardening(array $profile, array &$warnings, string $setupNonce = '', ?callable $fileReceipt = null): void
    {
        $settings = HardeningSettings::fromWordPress();
        $desired = $this->hardeningUpdates($settings, $profile);
        $saved = $settings->save(
            $desired['hide_wordpress_signature'],
            $desired['admin_gate_enabled'],
            $desired['admin_gate_key'],
            $desired['force_ssl_enabled'],
            $desired['disable_file_edit'],
            $desired['response_headers'],
            $desired
        );
        RequestCache::forgetOption(HardeningSettings::OPTION_NAME);
        if (!$saved || HardeningSettings::fromWordPress()->all() !== $settings->all()) {
            throw new \RuntimeException(esc_html__('Hardening settings could not be saved.', 'xerotact-shield-x-security'));
        }

        try {
            $fileEdit = Hardening::syncFileEditConfig(true, '', 'shieldx_apply_setup_mode', $setupNonce, $fileReceipt);
            if (empty($fileEdit['ok']) && !empty($fileEdit['message'])) {
                $warnings[] = (string) $fileEdit['message'];
            }
        } catch (\Throwable $throwable) {
            if ($fileReceipt !== null) {
                throw $throwable;
            }
            $warnings[] = sprintf(
                /* translators: %s is an error message from wp-config.php synchronization. */
                __('File editor hardening could not be written: %s', 'xerotact-shield-x-security'),
                $throwable->getMessage()
            );
        }

        try {
            $webRules = Hardening::syncWebServerRules($settings, '', '', null, 'shieldx_apply_setup_mode', $setupNonce, $fileReceipt);
            if (empty($webRules['ok']) && !empty($webRules['messages']) && is_array($webRules['messages'])) {
                $warnings[] = implode(' ', array_map('strval', $webRules['messages']));
            }
        } catch (\Throwable $throwable) {
            if ($fileReceipt !== null) {
                throw $throwable;
            }
            $warnings[] = sprintf(
                /* translators: %s is an error message from web-server rule synchronization. */
                __('Web-server hardening could not be written: %s', 'xerotact-shield-x-security'),
                $throwable->getMessage()
            );
        }

        try {
            if ($desired['admin_gate_enabled']) {
                Hardening::setAccessCookie($settings);
            } else {
                Hardening::clearAccessCookie();
            }
        } catch (\Throwable $throwable) {
            $warnings[] = sprintf(
                /* translators: %s is an error message from admin gate cookie setup. */
                __('Admin gate cookie could not be updated: %s', 'xerotact-shield-x-security'),
                $throwable->getMessage()
            );
        }
    }

    private function hardeningUpdates(HardeningSettings $settings, array $profile): array
    {
        $current = $settings->all();
        $key = (string) ($current['admin_gate_key'] ?? '');
        return [
            'hide_wordpress_signature' => true,
            'admin_gate_enabled' => !empty($current['admin_gate_enabled']),
            'admin_gate_key' => $key === '' || $key === HardeningSettings::RESERVED_ADMIN_GATE_KEY ? $settings->adminGateKey() : $key,
            'force_ssl_enabled' => !empty($current['force_ssl_enabled']) || $this->safeHttpsAvailable(),
            'disable_file_edit' => true,
            'response_headers' => $current['response_headers'] ?? HardeningSettings::defaultResponseHeaders(),
            'generic_login_errors' => true,
            'block_xmlrpc' => (string) ($profile['xmlrpc_policy'] ?? 'preserve') === 'block' || !empty($current['block_xmlrpc']),
            'allow_jetpack_xmlrpc' => $settings->xmlRpcMode() === 'trusted',
            'disable_pingbacks' => true,
            'disable_admin_scripts_concatenation' => !empty($profile['disable_admin_scripts_concatenation']) || !empty($current['disable_admin_scripts_concatenation']),
            'block_author_scans' => true,
            'block_user_enumeration' => $settings->blockUserEnumeration(),
            'bot_protection_enabled' => true,
            'direct_core_access_protection' => true,
            'sensitive_file_protection' => true,
            'directory_browsing_protection' => true,
            'data_php_execution_protection' => true,
            'web_root_protection' => $settings->webRootProtection(),
            'well_known_paths' => $settings->wellKnownPaths(),
            'blocked_backup_folders' => implode(',', $settings->blockedBackupFolders()),
            'admin_gate_strict_cookie' => !empty($current['admin_gate_strict_cookie']),
        ];
    }

    private function safeHttpsAvailable(): bool
    {
        if (!function_exists('is_ssl') || !is_ssl()) {
            return false;
        }

        $home = function_exists('home_url') ? (string) home_url('/') : '';
        $admin = function_exists('admin_url') ? (string) admin_url('/') : '';

        return stripos($home, 'https://') === 0 && stripos($admin, 'https://') === 0;
    }

    /**
     * @param array<string,mixed> $profile
     * @param array<int,string> $warnings
     */
    private function applySchedules(array $profile, array &$warnings): bool
    {
        $settings = ScheduledScanSettings::fromWordPress();
        $blocked = [];
        $sections = $this->scanScheduleSections($settings->sections(), $profile, $warnings, $blocked);
        $sections = array_diff_key($sections, $blocked);
        if (!$sections) {
            return false;
        }
        if (!$settings->save(['sections' => $sections])) {
            throw new \RuntimeException(esc_html__('The scan schedule could not be saved.', 'xerotact-shield-x-security'));
        }

        try {
            SchedulerBridge::refresh();
            if (SchedulerBridge::active() && function_exists('wp_get_scheduled_event')) {
                $intervals = ['hourly' => 3600, 'twicedaily' => 43200, 'daily' => 86400, 'weekly' => 604800];
                foreach (ScheduledScanSettings::types() as $type) {
                    if (!isset($sections[$type])) {
                        continue;
                    }
                    $expected = $settings->recurrence($type);
                    $seconds = $intervals[$expected] ?? 0;
                    $events = ScheduledScanRunner::recurringEvents($type);
                    $event = reset($events);
                    if (count($events) > 1) {
                        $warnings[] = sprintf(
                            /* translators: %s is a scan type. */
                            __('Multiple recurring %s scans were found. Check Scheduler.', 'xerotact-shield-x-security'),
                            $type
                        );
                    } elseif (!$event || empty($event->schedule)) {
                        $warnings[] = sprintf(
                            /* translators: %s is a scan type. */
                            __('No recurring %s scan was found. Check Scheduler.', 'xerotact-shield-x-security'),
                            $type
                        );
                    } elseif ($event->schedule !== $expected || ($event->interval ?? null) !== $seconds) {
                        $warnings[] = sprintf(
                            /* translators: 1: scan type, 2: effective interval in minutes. */
                            __('Scheduler runs the %1$s scan every %2$d minutes. This differs from the selected profile.', 'xerotact-shield-x-security'),
                            $type,
                            is_numeric($event->interval ?? null) ? (int) ($event->interval / 60) : 0
                        );
                    } elseif (!is_numeric($event->timestamp ?? null) || $event->timestamp > time() + $seconds + 60
                        || $event->timestamp < time() - 60) {
                        $warnings[] = sprintf(
                            /* translators: %s is a scan type. */
                            __('The next %s scan is outside the selected profile schedule. Check Scheduler.', 'xerotact-shield-x-security'),
                            $type
                        );
                    }
                }
            }
        } catch (\Throwable $throwable) {
            $warnings[] = sprintf(
                /* translators: %s is an error message from scheduled scan setup. */
                __('Scheduled scans could not be registered: %s', 'xerotact-shield-x-security'),
                $throwable->getMessage()
            );
        }
        return true;
    }

    private static function invalidFileScopeWarning(): string
    {
        return __('Scheduled file scans remain paused. Correct the saved file scopes before enabling scans.', 'xerotact-shield-x-security');
    }

    /** @param array<string,mixed>|null $history The sections with the results of their last scans, when $sections has only settings. */
    private function scanScheduleSections(array $sections, array $profile, array &$warnings = [], array &$blocked = [], ?array $history = null): array
    {
        $recurrence = (string) ($profile['scan_recurrence'] ?? 'daily');

        foreach (['file', 'database', 'vulnerability'] as $type) {
            $section = isset($sections[$type]) && is_array($sections[$type]) ? $sections[$type] : [];
            if (!empty($section['unreadable_section'])) {
                /* translators: %s is the scan type. */
                $warnings[] = sprintf(__('The saved %s scan schedule is unreadable. Repair it before applying this schedule.', 'xerotact-shield-x-security'), $type);
                $blocked[$type] = true;
                continue;
            }
            if ($type === 'file' && !is_array($section['scopes'] ?? null)) {
                $warnings[] = self::invalidFileScopeWarning();
                $blocked[$type] = true;
                continue;
            }
            if (!NotificationSettings::validRecipientList($section['recipients'] ?? null, true)) {
                $warnings[] = sprintf(
                    /* translators: %s: scan type. */
                    __('The %s scan schedule will remain unchanged. Correct its report recipients before applying this schedule.', 'xerotact-shield-x-security'),
                    $type
                );
                $blocked[$type] = true;
                continue;
            }
            $changes = [
                'enabled' => true,
                'recurrence' => $recurrence,
            ];
            if ($this->isPristineScheduleSection($type, $history[$type] ?? $section)) {
                $changes['scopes'] = $type === 'file' ? self::DEFAULT_FILE_SCOPES : ($type === 'database' ? ['database'] : []);
            }
            $sections[$type] = array_merge($section, $changes);
        }
        return $sections;
    }

    /**
     * @param array<string,mixed> $profile
     */
    private function applyLogRotation(array $profile): void
    {
        $settings = LogRotationSettings::fromWordPress();
        if (!$settings->save(self::logRotationUpdates($settings->all(), $profile))) {
            throw new \RuntimeException(esc_html__('The log rotation settings could not be saved.', 'xerotact-shield-x-security'));
        }
    }

    private static function logRotationUpdates(array $current, array $profile): array
    {
        if (!empty($current['invalid_targets'])) {
            throw new \RuntimeException(esc_html__('Correct the invalid log rotation settings before enabling cleanup.', 'xerotact-shield-x-security'));
        }
        return [
            'enabled' => true,
            'retention_days' => (int) ($profile['log_retention_days'] ?? 90),
            'max_files' => (int) ($current['max_files'] ?? 90),
            'targets' => isset($current['targets']) && is_array($current['targets']) ? $current['targets'] : [],
            'excluded_file_logs' => isset($current['excluded_file_logs']) && is_array($current['excluded_file_logs']) ? $current['excluded_file_logs'] : [],
        ];
    }

    /**
     * @param array<int,string> $warnings
     */
    private function applyLockdownPolicy(bool $applyLockdown, array &$warnings, string $setupNonce = '', ?callable $lockdownReceipt = null): bool
    {
        if (!$applyLockdown) {
            return false;
        }

        if (!$this->plugin) {
            $warnings[] = __('Lockdown was requested, but the runtime coordinator is not available.', 'xerotact-shield-x-security');

            return false;
        }

        try {
            $policy = LockdownSettings::fromWordPress()->policy();
            $setupBudget = 0;
            if ($lockdownReceipt !== null) {
                $setupBudget = (int) $lockdownReceipt('begin');
            }
            $result = $this->plugin->applyLockdown($policy, true, false, 'shieldx_apply_setup_mode', $setupNonce, $lockdownReceipt !== null, $setupBudget);
            if (empty($result['ok'])) {
                if ($lockdownReceipt !== null && ($result['status'] ?? '') === 'already_applied') {
                    $lockdownReceipt('complete');
                    $warnings[] = (string) ($result['message'] ?? __('The existing lockdown was preserved.', 'xerotact-shield-x-security'));
                    return false;
                }
                if ($lockdownReceipt !== null) {
                    throw new \RuntimeException('Filesystem lockdown could not be safely recorded.');
                }
                $warnings[] = (string) ($result['message'] ?? __('Lockdown could not be applied.', 'xerotact-shield-x-security'));

                return false;
            }

            if ($lockdownReceipt !== null) {
                $lockdownReceipt('complete');
            }

            return true;
        } catch (\Throwable $throwable) {
            if ($lockdownReceipt !== null) {
                throw $throwable;
            }
            $warnings[] = sprintf(
                /* translators: %s is an error message from lockdown application. */
                __('Lockdown could not be applied: %s', 'xerotact-shield-x-security'),
                $throwable->getMessage()
            );

            return false;
        }
    }

    /**
     * @param array<string,mixed> $section
     */
    private function isPristineScheduleSection(string $type, array $section): bool
    {
        if (!empty($section['enabled']) || !empty($section['last_run_at']) || !empty($section['last_scan_id']) || !empty($section['last_status'])) {
            return false;
        }
        if (!empty($section['email_reports_enabled']) || !empty($section['external_runner_enabled']) || !empty($section['recipients'])) {
            return false;
        }

        $scopes = isset($section['scopes']) && is_array($section['scopes']) ? array_values($section['scopes']) : [];
        if ($type === 'file') {
            return $scopes === [];
        }

        return $scopes === ($type === 'database' ? ['database'] : []);
    }

    /**
     * @param array<int,string> $warnings
     * @param array<int,string> $appliedAreas
     * @param mixed $fallback
     * @return mixed
     */
    private function applySafely(string $area, callable $operation, array &$warnings, array &$appliedAreas, $fallback = null, bool $requireSuccess = false, bool $rethrow = false)
    {
        try {
            $result = $operation();
            if (!$requireSuccess || $result === true) {
                $appliedAreas[] = $area;
            }

            return $result;
        } catch (\Throwable $throwable) {
            if ($rethrow || $throwable instanceof SetupOptionBackupFailure) {
                throw $throwable;
            }
            $warnings[] = sprintf(
                /* translators: 1: setup area label, 2: error message. */
                __('%1$s could not be applied: %2$s', 'xerotact-shield-x-security'),
                $area,
                $throwable->getMessage()
            );

            return $fallback;
        }
    }

    private function scanDescription(array $section, string $type): string
    {
        $frequencies = [
            'hourly' => __('hourly', 'xerotact-shield-x-security'),
            'twicedaily' => __('twice daily', 'xerotact-shield-x-security'),
            'daily' => __('daily', 'xerotact-shield-x-security'),
            'weekly' => __('weekly', 'xerotact-shield-x-security'),
        ];
        $status = !empty($section['enabled']) ? __('enabled', 'xerotact-shield-x-security') : __('disabled', 'xerotact-shield-x-security');
        $description = $status . ' (' . $frequencies[$section['recurrence']] . ')';
        if ($type === 'file' && !empty($section['enabled']) && is_array($section['scopes'])) {
            $description .= ' - ' . ($section['scopes'] ? implode(', ', $section['scopes']) : __('all file locations', 'xerotact-shield-x-security'));
        }
        return $description;
    }

    private function changeLine(string $label, string $from, string $to): string
    {
        if ($from === $to) {
            return sprintf(
                /* translators: 1: setting label, 2: setting value. */
                __('%1$s stays %2$s.', 'xerotact-shield-x-security'),
                $label,
                $to
            );
        }

        return sprintf(
            /* translators: 1: setting label, 2: current value, 3: new value. */
            __('%1$s: %2$s to %3$s.', 'xerotact-shield-x-security'),
            $label,
            $from,
            $to
        );
    }

    private static function now(): string
    {
        if (function_exists('current_time')) {
            return (string) current_time('mysql');
        }

        return gmdate('Y-m-d H:i:s');
    }
}
