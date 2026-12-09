<?php

declare(strict_types=1);

namespace ShieldXCloudflare;

defined('ABSPATH') || exit;

final class CloudflarePolicy
{
    public const CUSTOM_PHASE = 'http_request_firewall_custom';
    public const RATE_LIMIT_PHASE = 'http_ratelimit';
    public const MANAGED_PHASE = 'http_request_firewall_managed';
    public const CACHE_PHASE = 'http_request_cache_settings';
    public const MANAGED_RULESET_ID = 'efb7b8c949ac4650a09736fc376e9aee';
    private const OWNER_PREFIX = 'SHIELD-X Cloudflare | ';

    /**
     * @param array<string,mixed> $audit
     * @return array<string,mixed>
     */
    public static function preview(array $audit, CloudflareSettings $settings): array
    {
        $changes = [];
        $recommendations = [];
        $controls = $settings->controls();

        if (!$settings->hasSelectedZone() || (string) ($audit['zone_id'] ?? '') !== $settings->zoneId()) {
            return self::emptyPreview($audit, ['Select a zone and run a fresh Cloudflare audit before creating a preview.']);
        }

        self::addSettingChange($changes, $recommendations, $audit, 'browser_check', 'on', !empty($controls['browser_check']), 'Enable Browser Integrity Check');
        if (self::siteUsesHttps()) {
            self::addSettingChange($changes, $recommendations, $audit, 'always_use_https', 'on', !empty($controls['always_https']), 'Redirect HTTP visitors to HTTPS');
        } elseif (!empty($controls['always_https'])) {
            $recommendations[] = 'Always Use HTTPS was not proposed because WordPress itself is not configured with an HTTPS site URL.';
        }

        $custom = self::phase($audit, 'custom');
        if (!empty($controls['sensitive_files'])) {
            self::addRuleChange($changes, $custom, self::CUSTOM_PHASE, 'sensitive-files', self::sensitiveFilesRule(), 'Block common exposed secrets and backup files');
        }
        if (!empty($controls['uploads_executables'])) {
            self::addRuleChange($changes, $custom, self::CUSTOM_PHASE, 'uploads-executables', self::uploadsExecutablesRule(), 'Block executable files served from wp-content/uploads');
        }
        if (!empty($controls['cache_deception_armor'])) {
            self::addRuleChange($changes, self::phase($audit, 'cache'), self::CACHE_PHASE, 'cache-deception-armor', self::cacheDeceptionArmorRule(), 'Enable Cache Deception Armor for static-like public assets', false);
            $recommendations[] = 'Cache Deception Armor is scoped to static-looking public assets and is appended after existing Cache Rules. SHIELD-X will never reorder, replace, or override your existing Cache Rules.';
        } else {
            $recommendations[] = 'Cache Deception Armor is available as an optional cache-security control. It remains off until you review the existing Cache Rules and explicitly select it.';
        }
        if (!empty($controls['xmlrpc_rate_limit'])) {
            self::addRuleChange($changes, self::phase($audit, 'rate_limit'), self::RATE_LIMIT_PHASE, 'xmlrpc-rate-limit', self::xmlrpcRateLimitRule(), 'Rate-limit XML-RPC abuse');
        }
        if (!empty($controls['managed_rules'])) {
            $managed = self::phase($audit, 'managed');
            if (self::ownedRule($managed, 'cloudflare-managed-ruleset') === null && self::hasManagedRulesetDeployment($managed)) {
                $recommendations[] = 'Cloudflare Managed Ruleset is already deployed. SHIELD-X will leave that existing deployment unchanged.';
            } elseif (!self::managedRulesetAvailable($audit)) {
                $recommendations[] = 'Cloudflare Managed Ruleset is unavailable for this Cloudflare zone or plan, so SHIELD-X will not propose it.';
            } else {
                // Managed rulesets can materially change traffic handling, so
                // leave even an eligible deployment for explicit operator
                // selection in the reviewed preview.
                self::addRuleChange($changes, $managed, self::MANAGED_PHASE, 'cloudflare-managed-ruleset', self::managedRulesetRule(), 'Deploy Cloudflare Managed Ruleset', false);
            }
        } else {
            $recommendations[] = 'Cloudflare Managed Ruleset is recommended for WordPress. Enable it only after reviewing the preview and any existing deployment.';
        }

        $bot = isset($audit['bot']) && is_array($audit['bot']) ? $audit['bot'] : [];
        if (empty($bot['ok'])) {
            $recommendations[] = 'Bot protection was audited only because this zone or token does not expose Bot Management controls.';
        } else {
            $recommendations[] = 'Bot Fight Mode remains manual in v1 because it cannot safely exempt WordPress administration and recovery paths.';
        }
        $ssl = self::settingResult($audit, 'ssl');
        if (!empty($ssl['ok'])) {
            $sslResult = isset($ssl['result']) && is_array($ssl['result']) ? $ssl['result'] : [];
            $sslMode = (string) ($sslResult['value'] ?? 'unknown');
            if ($sslMode === 'strict') {
                $recommendations[] = 'Cloudflare SSL mode is Full (strict). SHIELD-X will continue to leave SSL mode and HSTS unchanged.';
            } else {
                $recommendations[] = 'Cloudflare SSL mode is ' . $sslMode . '. Full (strict) is recommended after the origin certificate is confirmed valid; SHIELD-X will not change SSL mode or HSTS automatically.';
            }
        }

        return [
            'id' => 'cf-preview-' . bin2hex(random_bytes(12)),
            'generated_at' => gmdate('c'),
            'zone_id' => $settings->zoneId(),
            'zone_name' => $settings->zoneName(),
            'fingerprint' => self::fingerprint($audit),
            'changes' => $changes,
            'recommendations' => array_values(array_unique($recommendations)),
        ];
    }

    /**
     * @param array<string,mixed> $audit
     */
    public static function fingerprint(array $audit): string
    {
        $source = [
            'zone_id' => (string) ($audit['zone_id'] ?? ''),
            'settings' => [],
            'phases' => [],
        ];
        foreach (['browser_check', 'always_use_https', 'security_level', 'ssl', 'security_header', 'automatic_platform_optimization'] as $setting) {
            $response = self::settingResult($audit, $setting);
            $result = isset($response['result']) && is_array($response['result']) ? $response['result'] : [];
            $source['settings'][$setting] = [
                'ok' => !empty($response['ok']),
                'status' => (int) ($response['status'] ?? 0),
                'id' => (string) ($result['id'] ?? $setting),
                'value' => $result['value'] ?? null,
                'editable' => !empty($result['editable']),
            ];
        }
        foreach (['custom', 'rate_limit', 'managed', 'cache'] as $phase) {
            $result = self::phase($audit, $phase);
            $source['phases'][$phase] = [
                'status' => (int) ($result['status'] ?? 0),
                'id' => (string) ($result['id'] ?? ''),
                'rules' => self::stableRules(isset($result['rules']) && is_array($result['rules']) ? $result['rules'] : []),
            ];
        }
        $source['managed_ruleset_available'] = self::managedRulesetAvailable($audit);

        self::sortRecursive($source);
        $json = wp_json_encode($source);

        return hash('sha256', is_string($json) ? $json : '');
    }

    public static function isOwnedRule(array $rule): bool
    {
        return strpos((string) ($rule['description'] ?? ''), self::OWNER_PREFIX) === 0;
    }

    public static function sanitizePhase(string $phase): string
    {
        return in_array($phase, [self::CUSTOM_PHASE, self::RATE_LIMIT_PHASE, self::MANAGED_PHASE, self::CACHE_PHASE], true) ? $phase : '';
    }

    public static function protectedPathExpression(): string
    {
        return 'not (starts_with(http.request.uri.path, "/wp-admin") or http.request.uri.path eq "/wp-login.php" or http.request.uri.path eq "/admin-ajax.php" or http.request.uri.path eq "/wp-cron.php" or starts_with(http.request.uri.path, "/wp-json") or starts_with(http.request.uri.path, "/shieldx-recovery") or starts_with(http.request.uri.path, "/shield-x-recovery"))';
    }

    /**
     * @return array<string,mixed>
     */
    private static function sensitiveFilesRule(): array
    {
        $sensitivePaths = [
            'http.request.uri.path wildcard "/.env*"',
            'http.request.uri.path wildcard "*/.env*"',
            self::endsWithAnyPath(['/wp-config.php', '.sql', '.bak', '.backup', '.old', '.log']),
        ];

        return [
            'description' => self::OWNER_PREFIX . 'sensitive-files | v1',
            'expression' => self::protectedPathExpression() . ' and (' . implode(' or ', $sensitivePaths) . ')',
            'action' => 'block',
            'enabled' => true,
        ];
    }

    /**
     * @return array<string,mixed>
     */
    private static function uploadsExecutablesRule(): array
    {
        return [
            'description' => self::OWNER_PREFIX . 'uploads-executables | v1',
            'expression' => self::protectedPathExpression() . ' and starts_with(http.request.uri.path, "/wp-content/uploads/") and ' . self::endsWithAnyPath(['.php', '.phar', '.phtml', '.php0', '.php1', '.php2', '.php3', '.php4', '.php5', '.php6', '.php7', '.php8', '.php9', '.pht', '.phps', '.cgi', '.pl', '.py', '.asp', '.aspx', '.sh', '.exe']),
            'action' => 'block',
            'enabled' => true,
        ];
    }

    /**
     * @param array<int,string> $suffixes
     */
    private static function endsWithAnyPath(array $suffixes): string
    {
        $expressions = [];
        foreach ($suffixes as $suffix) {
            $expressions[] = 'ends_with(lower(http.request.uri.path), "' . strtolower($suffix) . '")';
        }

        return '(' . implode(' or ', $expressions) . ')';
    }

    /**
     * @return array<string,mixed>
     */
    private static function xmlrpcRateLimitRule(): array
    {
        return [
            'description' => self::OWNER_PREFIX . 'xmlrpc-rate-limit | v1',
            'expression' => self::protectedPathExpression() . ' and http.request.uri.path eq "/xmlrpc.php"',
            'action' => 'block',
            'enabled' => true,
            'ratelimit' => [
                // Cloudflare requires its data-center characteristic for every
                // API-created rate-limit rule. The dashboard adds this
                // implicitly, but the Rulesets API rejects a rule without it.
                'characteristics' => ['cf.colo.id', 'ip.src'],
                // The rate-limit period accepted by the entry-level Cloudflare
                // plans is 10 seconds. Keep the same 30 requests/minute
                // baseline by allowing five requests per supported period.
                // This remains valid on plans that offer longer periods too.
                'period' => 10,
                'requests_per_period' => 5,
                // The same plan capability limits the mitigation window. A
                // longer timeout is rejected before the rule can be created.
                'mitigation_timeout' => 10,
            ],
        ];
    }

    /**
     * @return array<string,mixed>
     */
    private static function cacheDeceptionArmorRule(): array
    {
        return [
            'description' => self::OWNER_PREFIX . 'cache-deception-armor | v1',
            'expression' => self::staticAssetExpression(),
            'action' => 'set_cache_settings',
            'enabled' => true,
            'action_parameters' => [
                'cache' => true,
                'cache_key' => ['cache_deception_armor' => true],
            ],
        ];
    }

    private static function staticAssetExpression(): string
    {
        return self::protectedPathExpression() . ' and http.request.uri.query eq "" and ' . self::endsWithAnyPath([
            '.avif', '.css', '.gif', '.ico', '.jpeg', '.jpg', '.js', '.mjs', '.png', '.svg', '.webp', '.woff', '.woff2',
        ]);
    }

    /**
     * @return array<string,mixed>
     */
    private static function managedRulesetRule(): array
    {
        return [
            'description' => self::OWNER_PREFIX . 'cloudflare-managed-ruleset | v1',
            'expression' => 'true',
            'action' => 'execute',
            'enabled' => true,
            'action_parameters' => ['id' => self::MANAGED_RULESET_ID],
        ];
    }

    /**
     * @param array<int,array<string,mixed>> $changes
     * @param array<int,string> $recommendations
     * @param array<string,mixed> $audit
     * @param mixed $target
     */
    private static function addSettingChange(array &$changes, array &$recommendations, array $audit, string $id, $target, bool $enabled, string $label): void
    {
        if (!$enabled) {
            return;
        }
        $response = self::settingResult($audit, $id);
        if (empty($response['ok'])) {
            $recommendations[] = $label . ' is unavailable because Cloudflare did not allow SHIELD-X to read this setting.';

            return;
        }
        $result = isset($response['result']) && is_array($response['result']) ? $response['result'] : [];
        if (empty($result['editable'])) {
            $recommendations[] = $label . ' is unavailable for this Cloudflare plan or API token.';

            return;
        }
        if (($result['value'] ?? null) === $target) {
            return;
        }
        $changes[] = [
            'id' => 'setting.' . $id,
            'type' => 'setting',
            'setting_id' => $id,
            'label' => $label,
            'before' => $result['value'] ?? null,
            'after' => $target,
            'selected_by_default' => true,
        ];
    }

    /**
     * @param array<int,array<string,mixed>> $changes
     * @param array<string,mixed> $phase
     * @param array<string,mixed> $rule
     */
    private static function addRuleChange(array &$changes, array $phase, string $phaseName, string $key, array $rule, string $label, bool $selectedByDefault = true): void
    {
        $existing = self::ownedRule($phase, $key);
        $rulesetId = (string) ($phase['id'] ?? '');
        if ($existing === null) {
            $changes[] = [
                'id' => 'rule.' . $key,
                'type' => 'create_rule',
                'phase' => $phaseName,
                'rule_key' => $key,
                'label' => $label,
                'before' => null,
                'rule' => $rule,
                'selected_by_default' => $selectedByDefault && $key !== 'xmlrpc-rate-limit',
            ];

            return;
        }
        if (self::sameRule($existing, $rule)) {
            return;
        }
        if ($rulesetId === '' || (string) ($existing['id'] ?? '') === '') {
            return;
        }
        $changes[] = [
            'id' => 'rule.' . $key,
            'type' => 'update_rule',
            'phase' => $phaseName,
            'rule_key' => $key,
            'label' => $label,
            'ruleset_id' => $rulesetId,
            'rule_id' => (string) $existing['id'],
            'before' => $existing,
            'rule' => $rule,
            'selected_by_default' => $selectedByDefault,
        ];
    }

    /**
     * @param array<string,mixed> $phase
     * @return array<string,mixed>|null
     */
    private static function ownedRule(array $phase, string $key): ?array
    {
        $needle = self::OWNER_PREFIX . $key . ' |';
        foreach ((array) ($phase['rules'] ?? []) as $rule) {
            if (is_array($rule) && strpos((string) ($rule['description'] ?? ''), $needle) === 0) {
                return $rule;
            }
        }

        return null;
    }

    /**
     * @param array<string,mixed> $phase
     */
    private static function hasManagedRulesetDeployment(array $phase): bool
    {
        foreach ((array) ($phase['rules'] ?? []) as $rule) {
            if (!is_array($rule) || (string) ($rule['action'] ?? '') !== 'execute') {
                continue;
            }
            $parameters = isset($rule['action_parameters']) && is_array($rule['action_parameters']) ? $rule['action_parameters'] : [];
            if ((string) ($parameters['id'] ?? '') === self::MANAGED_RULESET_ID) {
                return true;
            }
        }

        return false;
    }

    /**
     * The zone ruleset listing includes only managed rulesets the current zone
     * can execute. Do not infer availability from the managed phase entry point:
     * that entry point may exist even when the plan cannot execute this ruleset.
     *
     * @param array<string,mixed> $audit
     */
    private static function managedRulesetAvailable(array $audit): bool
    {
        $response = isset($audit['available_rulesets']) && is_array($audit['available_rulesets']) ? $audit['available_rulesets'] : [];
        if (empty($response['ok']) || !isset($response['result']) || !is_array($response['result'])) {
            return false;
        }
        foreach ($response['result'] as $ruleset) {
            if (!is_array($ruleset)) {
                continue;
            }
            if (
                (string) ($ruleset['id'] ?? '') === self::MANAGED_RULESET_ID
                && (string) ($ruleset['kind'] ?? '') === 'managed'
            ) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string,mixed> $current
     * @param array<string,mixed> $desired
     */
    private static function sameRule(array $current, array $desired): bool
    {
        foreach (['description', 'expression', 'action', 'enabled', 'action_parameters', 'ratelimit'] as $key) {
            if (!self::sameRuleValue($current[$key] ?? null, $desired[$key] ?? null)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Cloudflare may serialize object fields in a different key order than the
     * submitted rule. Preserve list order, but compare object fields by value
     * so an already-correct SHIELD-X rule is not needlessly reapplied.
     *
     * @param mixed $current
     * @param mixed $desired
     */
    private static function sameRuleValue($current, $desired): bool
    {
        self::sortRecursive($current);
        self::sortRecursive($desired);

        return $current === $desired;
    }

    /**
     * @param array<string,mixed> $audit
     * @return array<string,mixed>
     */
    private static function phase(array $audit, string $name): array
    {
        $phase = isset($audit['phases'][$name]) && is_array($audit['phases'][$name]) ? $audit['phases'][$name] : [];
        $result = isset($phase['result']) && is_array($phase['result']) ? $phase['result'] : [];
        if (!empty($phase['ok'])) {
            $result['status'] = (int) ($phase['status'] ?? 200);

            return $result;
        }

        return ['status' => (int) ($phase['status'] ?? 0), 'rules' => []];
    }

    /**
     * @param array<string,mixed> $audit
     * @return array<string,mixed>
     */
    private static function settingResult(array $audit, string $setting): array
    {
        return isset($audit['settings'][$setting]) && is_array($audit['settings'][$setting]) ? $audit['settings'][$setting] : [];
    }

    private static function siteUsesHttps(): bool
    {
        $url = function_exists('home_url') ? (string) home_url('/') : '';

        return strpos(strtolower($url), 'https://') === 0;
    }

    /**
     * @param array<string,mixed> $audit
     * @param array<int,string> $recommendations
     * @return array<string,mixed>
     */
    private static function emptyPreview(array $audit, array $recommendations): array
    {
        return [
            'id' => 'cf-preview-' . bin2hex(random_bytes(12)),
            'generated_at' => gmdate('c'),
            'zone_id' => (string) ($audit['zone_id'] ?? ''),
            'zone_name' => '',
            'fingerprint' => self::fingerprint($audit),
            'changes' => [],
            'recommendations' => $recommendations,
        ];
    }

    /**
     * @param array<int,array<string,mixed>> $rules
     * @return array<int,array<string,mixed>>
     */
    private static function stableRules(array $rules): array
    {
        $stable = [];
        foreach ($rules as $rule) {
            if (!is_array($rule)) {
                continue;
            }
            $stable[] = [
                'id' => (string) ($rule['id'] ?? ''),
                'description' => (string) ($rule['description'] ?? ''),
                'expression' => (string) ($rule['expression'] ?? ''),
                'action' => (string) ($rule['action'] ?? ''),
                'enabled' => !empty($rule['enabled']),
                'action_parameters' => isset($rule['action_parameters']) && is_array($rule['action_parameters']) ? $rule['action_parameters'] : [],
                'ratelimit' => isset($rule['ratelimit']) && is_array($rule['ratelimit']) ? $rule['ratelimit'] : [],
            ];
        }
        usort($stable, static function (array $left, array $right): int {
            return strcmp((string) ($left['id'] ?? ''), (string) ($right['id'] ?? ''));
        });

        return $stable;
    }

    /**
     * @param mixed $value
     */
    private static function sortRecursive(&$value): void
    {
        if (!is_array($value)) {
            return;
        }
        foreach ($value as &$item) {
            self::sortRecursive($item);
        }
        unset($item);
        if (self::isList($value)) {
            return;
        }
        ksort($value);
    }

    /**
     * @param array<mixed> $value
     */
    private static function isList(array $value): bool
    {
        $index = 0;
        foreach (array_keys($value) as $key) {
            if ($key !== $index) {
                return false;
            }
            $index++;
        }

        return true;
    }
}
