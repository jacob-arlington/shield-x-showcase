<?php

declare(strict_types=1);

namespace ShieldX\Security;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The WAF intentionally inspects raw request/server surfaces before WordPress normalizes them.

use ShieldX\Support\Json;
use ShieldX\Support\RequestPath;

final class MinimalWaf
{
    public const ENGINE_VERSION = 'shieldx-regex-waf-v6';
    public const TRUNCATED_BODY_RULE = 'SHIELDX-WAF-BODY-TRUNCATED';
    public const MAX_BODY_BYTES = WafSettings::DEFAULT_MAX_BODY_INSPECTION_BYTES;
    private const MAX_HEADER_VALUE_BYTES = 2048;
    private const MAX_PATTERN_EVALUATIONS = 512;
    private const MAX_EVALUATION_TIME_MS = 35;
    private const MAX_EVALUATION_WALL_MS = 125;
    private const PCRE_LIMIT_MATCH = 50000;
    private const PCRE_LIMIT_RECURSION = 10000;
    // Spaces, plus signs, and comments that can separate SQL words. JSON may write a slash as "\/".
    private const SQL_COMMENT = '\\\\?/\*[^*]*+(?:\*(?!\\\\?/)[^*]*+)*+\*\\\\?/';
    private const SQL_GAP = '(?:[\s\xA0\xC2+]++|' . self::SQL_COMMENT . '|(?:\#|--(?=[\s\xA0\xC2+]))[^\r\n\\\\]{0,200}+(?:[\r\n]|\\\\[rn]))*+';
    private const SQL_COLUMN = '[\w$.@\x60"\[\]\\\\\x80-\xff]{1,128}';
    // A table name, but not a word that shows the text is an ordinary sentence.
    private const SQL_TABLE = '(?!(?:is|was|are|were|has|had|have|been|be|and|or|it|its|them|all|my|the|your|our|this|that|now|then|to|not)\b)[\w$.@\x60"\[\]()\\\\\x80-\xff]{1,128}';
    private const SQL_DELETE = 'delete\b' . self::SQL_GAP . '(?:(?:low_priority|quick|ignore|top' . self::SQL_GAP . '\([^()]{1,40}\))' . self::SQL_GAP . ')*+';
    // Event attributes of HTML, SVG, and older browsers. A field with one of these names is still inspected.
    private const EVENT_NAMES = '(?:(?:after|animation|before|cell|content|context|data|device|drag|error|focus|fullscreen|gamepad|gesture|key|layout|load|media|message|mouse|move|moz|ms|page(?:hide|reveal|show|swap)|play|pointer|property|row|scroll|seek|select|touch|transition|webkit)[a-z]*'
        . '|abort|activate|appinstalled|auxclick|begin|blur|bounce|cancel|canplay(?:through)?|change|click|close|command|connect|controlselect|copy|cuechange|cut|dblclick|deactivate|disconnect|drop|durationchange|emptied|encrypted|end|ended|enter[a-z]*|fetch|filterchange|finish'
        . '|formdata|freeze|gotpointercapture|hashchange|help|input|install|interest|invalid|languagechange|leave[a-z]*|lose(?:capture|interest)|lostpointercapture|offline|online|open|orientationchange|outofsync|paste|pause|popstate|progress|push|ratechange|readystatechange|redo|rejectionhandled'
        . '|repeat|reset|resize|resume|reverse|search|securitypolicyviolation|show|slotchange|stalled|start|stop|storage|submit|suspend|syncrestored|time(?:error|update)|toggle|trackchange|undo|unhandledrejection|unload|urlflip|visibilitychange|volumechange|waiting(?:forkey)?|wheel|zoom)';
    // "?onsale=1" and "&onsale=1" are field names. Text there cannot start an attribute, except when a page prints the
    // name itself, so known event names, values with a script call and very long values still count.
    private const EVENT_ATTRIBUTE = '~[?&][\w.-]*(?<!\w)on(?!' . self::EVENT_NAMES . '\s*=)[a-z]{3,40}\s*=(?=[^&\s]{0,256}+(?:[&\s]|\z))(?![^&\s]{0,256}(?:[\w$\]]\(|\x60))(*SKIP)(*FAIL)'
        . '|\bon(?!line\s*=\s*(?:true|false|0|1)\b)[a-z]{3,40}\s*=~i';
    private const SQL_TABLE_REFERENCE = self::SQL_TABLE . '(?:(?=[\s\xA0\xC2+/\\\\\#-])' . self::SQL_GAP . '(?:as\b' . self::SQL_GAP . ')?' . self::SQL_TABLE . ')?';

    /**
     * @var array<int,array<string,mixed>>
     */
    private $rules;

    /**
     * @var array<string,string>
     */
    private static $clientIpCache = [];

    /** @var array<int,string>|null */
    private static $serverHostnameIps = null;

    /** @var string */
    private $mode;

    /** @var int */
    private $maxBodyBytes;

    /** @var bool */
    private $anomalyThresholdEnabled;

    /** @var int */
    private $anomalyChallengeThreshold;

    /** @var int */
    private $anomalyBlockThreshold;

    /** @var callable|null */
    private $backupAuthentication;

    public function __construct(?array $rules = null, ?WafSettings $settings = null, ?callable $backupAuthentication = null)
    {
        $settings = $settings ?: new WafSettings();
        $this->backupAuthentication = $backupAuthentication;
        $this->mode = $settings->mode();
        $this->maxBodyBytes = $settings->maxBodyInspectionBytes();
        $this->anomalyThresholdEnabled = $settings->anomalyThresholdEnabled();
        $this->anomalyChallengeThreshold = $settings->anomalyChallengeThreshold();
        $this->anomalyBlockThreshold = $settings->anomalyBlockThreshold();
        $rules = $settings->applyToRules($rules ?: self::defaultRules());
        $this->rules = self::prepareRules($rules);
    }

    public function mode(): string
    {
        return $this->mode;
    }

    public function engineVersion(): string
    {
        return self::ENGINE_VERSION;
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public function rules(): array
    {
        return $this->rules;
    }

    /**
     * @param array<string,mixed>|null $server
     */
    public function needsRequestBody(string $method = '', ?array $server = null): bool
    {
        $usesBody = self::ruleSetUsesSurface($this->rules, 'body')
            || self::ruleSetUsesSurface($this->rules, 'all');
        if (!$usesBody) {
            return false;
        }

        $method = strtoupper(trim($method));
        if (in_array($method, ['GET', 'HEAD', 'OPTIONS'], true)) {
            return $server !== null && self::requestHasEntityBody($server);
        }

        return true;
    }

    /**
     * @return array<string,mixed>
     */
    public function ruleSummary(): array
    {
        return self::summarizeRules($this->rules);
    }

    /**
     * @param array<string,mixed> $request
     * @return array<string,mixed>
     */
    public function evaluate(array $request): array
    {
        $startedAt = self::elapsedClock();
        $cpuStartedAt = self::processCpuSeconds();
        $matched = [];
        $details = [];
        $score = 0;
        $shouldBlock = false;
        $shouldChallenge = false;
        $wouldBlock = false;
        $blockingRules = [];
        $challengeRules = [];
        $patternEvaluations = 0;
        $budgetExhausted = false;
        $budgetExhaustedReason = '';
        $pcreErrors = [];
        $pcreErrorEncountered = false;
        $scoreThresholdAction = 'none';
        $jetpackBackupRequest = $this->isSignedJetpackBackupRequest($request);
        $deadline = $startedAt + (self::MAX_EVALUATION_TIME_MS / 1000);
        [$surfaces, $bodyRepresentations] = self::buildInspectionSurfaces($request, $this->maxBodyBytes, self::requiredInspectionSurfaces($this->rules));
        $editorTrusted = !empty($request['body']) && self::trustedEditorBody($request);
        $aggregateWithoutBody = null;
        $signedInEditor = ($request['signed_in_editor'] ?? false) === true;

        foreach ($this->rules as $rule) {
            $budgetExhaustedReason = self::evaluationBudgetReason($deadline, $patternEvaluations, self::elapsedClock(), $cpuStartedAt);
            if ($budgetExhaustedReason !== '') {
                $budgetExhausted = true;
                break;
            }

            if (isset($rule['enabled']) && $rule['enabled'] === false) {
                continue;
            }

            if (!self::ruleMatchesRequestEnvelope($rule, $request)) {
                continue;
            }

            $ruleId = (string) ($rule['id'] ?? '');
            $matchedField = '';

            foreach (self::ruleFieldsForRequest($rule, $jetpackBackupRequest) as $field) {
                // The endpoint name alone is not enumeration on a verified Jetpack callback.
                // Keep this rule's query_string inspection and every other rule intact.
                if ($ruleId === 'SX-WAF-WP-003' && $field === 'uri'
                    && ($request['verified_jetpack_xmlrpc'] ?? false) === true
                    && basename((string) ($request['path'] ?? '')) === 'xmlrpc.php'
                ) {
                    continue;
                }

                $omitBody = $editorTrusted && in_array($rule['category'] ?? '', ['SQLi', 'XSS'], true);
                if ($field === 'body') {
                    $values = $omitBody ? [] : $bodyRepresentations;
                } elseif ($field === 'all' && $omitBody) {
                    if ($aggregateWithoutBody === null) {
                        $withoutBody = $request;
                        $withoutBody['body'] = '';
                        $aggregateWithoutBody = self::inspectionSurfaces($withoutBody, $this->maxBodyBytes, ['all']);
                    }
                    $values = [$aggregateWithoutBody['all'] ?? ''];
                } else {
                    $values = isset($surfaces[$field]) && $surfaces[$field] !== '' ? [$surfaces[$field]] : [];
                    if ($field === 'all') {
                        $values = array_merge($values, $bodyRepresentations);
                    }
                }

                foreach ($values as $value) {
                    if ($signedInEditor && $ruleId === 'SX-WAF-WP-003') {
                        // Authors and users are ordinary editor requests. Install and XML-RPC probes still count.
                        $value = (string) preg_replace('~/wp-json/wp/v2/users|[?&]author=\d+~i', '', $value);
                    }
                    foreach ((array) ($rule['field_patterns'][$field] ?? $rule['patterns'] ?? []) as $pattern) {
                        $budgetExhaustedReason = self::evaluationBudgetReason($deadline, $patternEvaluations, self::elapsedClock(), $cpuStartedAt);
                        if ($budgetExhaustedReason !== '') {
                            $budgetExhausted = true;
                            break 4;
                        }

                        $pattern = (string) $pattern;
                        if ($pattern === '') {
                            continue;
                        }

                        $patternEvaluations++;
                        $result = self::safePregMatch($pattern, $value);
                        if ($result['error'] !== '') {
                            $pcreErrorEncountered = true;
                            if (count($pcreErrors) < 5) {
                                $pcreErrors[] = [
                                    'rule' => $ruleId,
                                    'field' => $field,
                                    'message' => $result['error'],
                                ];
                            }
                        }

                        if ($result['matched'] && $ruleId === 'SX-WAF-CRS-003A' && self::onlyPlainFieldNames($request, $field, $this->maxBodyBytes, $deadline, $cpuStartedAt)) {
                            continue 3;
                        }

                        if ($result['matched']) {
                            $matchedField = $field;
                            break 3;
                        }
                    }
                }
            }

            if ($matchedField === '') {
                continue;
            }

            $matched[] = $ruleId;
            $score += (int) ($rule['score'] ?? 0);
            $ruleAction = self::effectiveRuleAction((string) ($rule['action'] ?? 'default'));
            $blocksInEnforce = $ruleAction !== 'log';
            $challengesInEnforce = $ruleAction === 'challenge';

            if ($blocksInEnforce) {
                $wouldBlock = true;
                $blockingRules[] = $ruleId;

                if ($this->mode === 'enforce' || $this->mode === 'temporary') {
                    if ($challengesInEnforce) {
                        $shouldChallenge = true;
                        $challengeRules[] = $ruleId;
                    } else {
                        $shouldBlock = true;
                    }
                }
            }

            $details[] = [
                'id' => $ruleId,
                'name' => (string) ($rule['name'] ?? $ruleId),
                'category' => (string) ($rule['category'] ?? 'generic'),
                'severity' => (string) ($rule['severity'] ?? 'medium'),
                'field' => $matchedField,
                'action' => $ruleAction,
                'would_block' => $blocksInEnforce,
                'cwe' => (string) ($rule['cwe'] ?? ''),
                'owasp' => (string) ($rule['owasp'] ?? ''),
            ];
        }

        if (!$jetpackBackupRequest && self::hasTruncatedBody($request, $surfaces, $this->maxBodyBytes)) {
            $truncatedBodyRuleId = self::TRUNCATED_BODY_RULE;
            $matched[] = $truncatedBodyRuleId;
            if (!$editorTrusted) {
                $score += 25;
                $wouldBlock = true;
                $blockingRules[] = $truncatedBodyRuleId;
                if (in_array($this->mode, ['enforce', 'temporary'], true)) {
                    $shouldBlock = true;
                }
            }
            $details[] = [
                'id' => $truncatedBodyRuleId,
                'name' => 'Request body inspection limit reached',
                'category' => 'engine',
                'severity' => 'high',
                'field' => 'body',
                'action' => $editorTrusted ? 'log' : 'block',
                'would_block' => !$editorTrusted,
                'cwe' => '',
                'owasp' => 'A05:2021 Security Misconfiguration',
            ];
        }

        if ($pcreErrorEncountered) {
            $pcreRuleId = 'SHIELDX-WAF-PCRE-ERROR';
            $enforcingPcre = in_array($this->mode, ['enforce', 'temporary'], true);
            $matched[] = $pcreRuleId;
            $wouldBlock = true;
            if ($enforcingPcre) {
                $shouldChallenge = true;
                $challengeRules[] = $pcreRuleId;
            }
            $details[] = [
                'id' => $pcreRuleId,
                'name' => 'WAF pattern evaluation failed',
                'category' => 'engine',
                'severity' => 'high',
                'field' => 'evaluation',
                'action' => $enforcingPcre ? 'challenge' : 'log',
                'would_block' => true,
                'cwe' => '',
                'owasp' => 'A05:2021 Security Misconfiguration',
            ];
        }

        if (!$shouldBlock && !$shouldChallenge && count($matched) > 0 && $this->anomalyThresholdEnabled && in_array($this->mode, ['enforce', 'temporary'], true)) {
            if ($score >= $this->anomalyBlockThreshold) {
                $shouldBlock = true;
                $wouldBlock = true;
                $scoreThresholdAction = 'block';
                $blockingRules[] = 'SHIELDX-WAF-SCORE-THRESHOLD';
            } elseif ($score >= $this->anomalyChallengeThreshold) {
                $shouldChallenge = true;
                $wouldBlock = true;
                $scoreThresholdAction = 'challenge';
                $challengeRules[] = 'SHIELDX-WAF-SCORE-THRESHOLD';
            }
        }

        if ($budgetExhausted) {
            $budgetRuleId = 'SHIELDX-WAF-EVALUATION-BUDGET';
            $matched[] = $budgetRuleId;
            $wouldBlock = true;
            $enforcingBudget = in_array($this->mode, ['enforce', 'temporary'], true);
            if ($enforcingBudget) {
                $shouldBlock = true;
                $blockingRules[] = $budgetRuleId;
            }
            $details[] = [
                'id' => $budgetRuleId,
                'name' => 'WAF evaluation budget exhausted',
                'category' => 'engine',
                'severity' => 'medium',
                'field' => 'evaluation',
                'action' => $enforcingBudget ? 'block' : 'log',
                'would_block' => true,
                'reason' => $budgetExhaustedReason,
                'cwe' => '',
                'owasp' => 'A05:2021 Security Misconfiguration',
            ];
        }

        $action = $shouldBlock ? 'block' : ($shouldChallenge ? 'challenge' : 'log');

        return [
            'matched' => count($matched) > 0,
            'mode' => $this->mode(),
            'action' => $action,
            'would_block' => $wouldBlock,
            'blocking_rules' => array_values(array_unique($blockingRules)),
            'challenge_rules' => array_values(array_unique($challengeRules)),
            'engine_version' => self::ENGINE_VERSION,
            'rules' => array_values(array_unique($matched)),
            'rule_details' => $details,
            'score' => $score,
            'score_threshold_action' => $scoreThresholdAction,
            'pattern_evaluations' => $patternEvaluations,
            'budget_exhausted' => $budgetExhausted,
            'budget_exhausted_reason' => $budgetExhaustedReason,
            'reason' => '',
            'pcre_errors' => $pcreErrors,
            'body_truncated' => isset($surfaces['body']) && self::requestBodyTruncated($request, $this->maxBodyBytes),
            'inspected_surfaces' => array_keys(array_filter($surfaces, static function (string $value): bool {
                return $value !== '';
            })),
            'analysis_time_ms' => round((self::elapsedClock() - $startedAt) * 1000, 3),
        ];
    }

    private static function elapsedClock(): float
    {
        return function_exists('hrtime') ? hrtime(true) / 1e9 : microtime(true);
    }

    private static function processCpuSeconds(): ?float
    {
        $usage = function_exists('getrusage') ? getrusage() : false;
        if (!isset($usage['ru_utime.tv_sec'], $usage['ru_utime.tv_usec'], $usage['ru_stime.tv_sec'], $usage['ru_stime.tv_usec'])) {
            return null;
        }

        return $usage['ru_utime.tv_sec'] + $usage['ru_stime.tv_sec']
            + ($usage['ru_utime.tv_usec'] + $usage['ru_stime.tv_usec']) / 1e6;
    }

    private static function evaluationBudgetReason(float $deadline, int $patternEvaluations, float $currentTime, ?float $cpuStartedAt = null): string
    {
        if ($patternEvaluations >= self::MAX_PATTERN_EVALUATIONS) {
            return 'pattern_limit';
        }
        if ($currentTime < $deadline) {
            return '';
        }

        // A worker can be descheduled during inspection. Only credit that time when
        // CPU accounting is available, and bound the total wait independently.
        $grace = (self::MAX_EVALUATION_WALL_MS - self::MAX_EVALUATION_TIME_MS) / 1000;
        if ($cpuStartedAt === null || $currentTime >= $deadline + $grace) {
            return 'time_limit';
        }
        $cpuNow = self::processCpuSeconds();
        if ($cpuNow === null || $cpuNow < $cpuStartedAt || $cpuNow - $cpuStartedAt >= self::MAX_EVALUATION_TIME_MS / 1000) {
            return 'time_limit';
        }

        return '';
    }

    /**
     * Virtual patches are deliberately constrained before their patterns are
     * evaluated. Static rules omit these keys and retain their current behavior.
     *
     * @param array<string,mixed> $rule
     * @param array<string,mixed> $request
     */
    private static function ruleMatchesRequestEnvelope(array $rule, array $request): bool
    {
        if (in_array(($rule['id'] ?? ''), ['SX-WAF-WP-007', 'SX-WAF-WP-008'], true)) {
            $path = $request['path'] ?? explode('?', (string) ($request['uri'] ?? ''), 2)[0];
            return strtoupper((string) ($request['method'] ?? '')) === 'POST'
                && $path === RequestPath::adminEndpointPath('admin-ajax.php');
        }

        $methods = isset($rule['methods']) && is_array($rule['methods']) ? array_map('strtoupper', array_map('strval', $rule['methods'])) : [];
        if ($methods !== [] && !in_array(strtoupper((string) ($request['method'] ?? '')), $methods, true)) {
            return false;
        }

        $prefixes = isset($rule['path_prefixes']) && is_array($rule['path_prefixes']) ? $rule['path_prefixes'] : [];
        if ($prefixes === []) {
            return true;
        }

        $path = (string) ($request['path'] ?? '');
        foreach ($prefixes as $prefix) {
            $prefix = (string) $prefix;
            if ($prefix !== '' && strncmp($path, $prefix, strlen($prefix)) === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * Shop filters and forms use field names such as "onsale". Look again with every field name marked by "&".
     * The mark takes space, so allow twice the length and never cut text that the first look could see.
     * When the time for this request is used up, the first result stands.
     *
     * @param array<string,mixed> $request
     */
    private static function onlyPlainFieldNames(array $request, string $field, int $limit, float $deadline, ?float $cpuStartedAt): bool
    {
        if ($field === 'query_string') {
            $request['query_string'] = '&' . (string) ($request['query_string'] ?? '');
        } elseif ($field === 'body') {
            if (isset($request['body_marked_fields'])) {
                $request['body'] = $request['body_marked_fields'];
            } elseif (empty(array_intersect(['parsed_form', 'upload_metadata'], (array) ($request['body_sources'] ?? [])))
                && stripos((string) ($request['content_type'] ?? ''), 'application/x-www-form-urlencoded') !== false) {
                $request['body'] = '&' . (string) ($request['body'] ?? '');
            }
        } elseif ($field === 'headers' && is_array($request['headers'] ?? null)) {
            $lines = [];
            foreach ($request['headers'] as $name => $value) {
                if (is_scalar($value)) {
                    $value = self::truncate((string) $value, self::MAX_HEADER_VALUE_BYTES);
                    $name = strtolower((string) $name);
                    $lines[] = $name . ': ' . ($name === 'cookie' ? '&' . str_replace('; ', ';&', $value) : $value);
                }
            }
            $request['headers'] = implode(' ', $lines);
        }

        [$surfaces, $bodies] = self::buildInspectionSurfaces($request, 2 * $limit + 2, [$field]);
        foreach ($field === 'body' ? $bodies : [$surfaces[$field] ?? ''] as $value) {
            if (self::evaluationBudgetReason($deadline, 0, self::elapsedClock(), $cpuStartedAt) !== '') {
                return false;
            }
            $result = self::safePregMatch(self::patternWithPcreLimits(self::EVENT_ATTRIBUTE), $value);
            if ($result['matched'] || $result['error'] !== '') {
                return false;
            }
        }

        return true;
    }

    /**
     * @return array{matched:bool,error:string}
     */
    private static function safePregMatch(string $pattern, string $value): array
    {
        $result = @preg_match($pattern, $value);
        if ($result === false) {
            $message = 'unknown PCRE error';
            if (function_exists('preg_last_error_msg')) {
                $message = preg_last_error_msg();
            } else {
                $message = 'PCRE error code ' . (string) preg_last_error();
            }

            if (function_exists('error_log')) {
                // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Intentional security telemetry for WAF PCRE failures; request content is not logged.
                \ShieldX\Support\ErrorLog::write('[SHIELD-X WAF] preg_match failed: ' . $message);
            }

            return [
                'matched' => false,
                'error' => $message,
            ];
        }

        return [
            'matched' => $result === 1,
            'error' => '',
        ];
    }

    /**
     * @param array<string,mixed> $request
     * @param array<string,string> $surfaces
     */
    private static function hasTruncatedBody(array $request, array $surfaces, int $limit): bool
    {
        if (!isset($surfaces['body']) || !self::requestBodyTruncated($request, $limit)) {
            return false;
        }

        if ($surfaces['body'] !== '') {
            return true;
        }

        $sources = array_map('strval', (array) ($request['body_sources'] ?? []));
        foreach (['parsed_form', 'multipart_raw_body'] as $source) {
            if (in_array($source, $sources, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<int,array<string,mixed>> $rules
     * @return array<int,array<string,mixed>>
     */
    private static function prepareRules(array $rules): array
    {
        foreach ($rules as &$rule) {
            if (!isset($rule['patterns']) || !is_array($rule['patterns'])) {
                continue;
            }

            $rule['patterns'] = self::preparePatterns($rule['patterns']);
            foreach (isset($rule['field_patterns']) && is_array($rule['field_patterns']) ? $rule['field_patterns'] : [] as $field => $patterns) {
                $rule['field_patterns'][$field] = self::preparePatterns((array) $patterns);
            }
        }
        unset($rule);

        return $rules;
    }

    /**
     * @param array<int,mixed> $patterns
     * @return array<int,string>
     */
    private static function preparePatterns(array $patterns): array
    {
        $prepared = [];
        foreach ($patterns as $pattern) {
            $pattern = (string) $pattern;
            if ($pattern !== '') {
                $prepared[] = self::patternWithPcreLimits($pattern);
            }
        }

        return $prepared;
    }

    private static function patternWithPcreLimits(string $pattern): string
    {
        if ($pattern === '' || strpos($pattern, '(*LIMIT_MATCH=') !== false) {
            return $pattern;
        }

        $delimiter = $pattern[0];
        if (ctype_alnum($delimiter) || $delimiter === '\\') {
            return $pattern;
        }

        return $delimiter
            . '(*LIMIT_MATCH=' . self::PCRE_LIMIT_MATCH . ')(*LIMIT_RECURSION=' . self::PCRE_LIMIT_RECURSION . ')'
            . substr($pattern, 1);
    }

    private static function effectiveRuleAction(string $action): string
    {
        return in_array($action, ['log', 'block', 'challenge'], true) ? $action : 'block';
    }

    /**
     * @param array<int,array<string,mixed>> $rules
     * @return array<int,string>
     */
    private static function requiredInspectionSurfaces(array $rules): array
    {
        $surfaces = [];

        foreach ($rules as $rule) {
            if (isset($rule['enabled']) && $rule['enabled'] === false) {
                continue;
            }

            foreach (self::ruleFields($rule) as $field) {
                $surfaces[$field] = true;
            }
        }

        return array_keys($surfaces);
    }

    /**
     * @param array<int,array<string,mixed>> $rules
     */
    private static function ruleSetUsesSurface(array $rules, string $surface): bool
    {
        foreach ($rules as $rule) {
            if (isset($rule['enabled']) && $rule['enabled'] === false) {
                continue;
            }

            if (in_array($surface, self::ruleFields($rule), true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string,mixed> $server
     */
    private static function requestHasEntityBody(array $server): bool
    {
        foreach (['CONTENT_LENGTH', 'HTTP_CONTENT_LENGTH'] as $key) {
            $value = isset($server[$key]) && is_scalar($server[$key]) ? trim((string) $server[$key]) : '';
            if ($value !== '' && ctype_digit($value) && (int) $value > 0) {
                return true;
            }
        }

        foreach (['HTTP_TRANSFER_ENCODING', 'TRANSFER_ENCODING'] as $key) {
            $value = isset($server[$key]) && is_scalar($server[$key]) ? strtolower(trim((string) $server[$key])) : '';
            if ($value !== '') {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<string,mixed>
     */
    public static function requestFromGlobals(?WafSettings $settings = null, bool $includeBody = true): array
    {
        $uri = self::serverText($_SERVER, 'REQUEST_URI');
        $pathValue = function_exists('wp_parse_url') ? wp_parse_url($uri, PHP_URL_PATH) : '';
        $path = is_string($pathValue) && $pathValue !== '' ? $pathValue : '/';
        $userAgent = self::serverText($_SERVER, 'HTTP_USER_AGENT');
        $contentType = self::serverText($_SERVER, 'CONTENT_TYPE', self::serverText($_SERVER, 'HTTP_CONTENT_TYPE'));
        $settings = $settings ?: new WafSettings();
        $headers = self::headersFromServer($_SERVER);
        $body = $includeBody ? self::bodyFromInput($_SERVER, $settings) : self::bodyInfo('', false, []);

        $request = [
            'uri' => $uri,
            // Keep the raw parsed path on the shared request envelope. Callers
            // apply their own decoding policy, so WAF inspection stays faithful
            // to the original request while helpers avoid reparsing the URI.
            'path' => $path,
            'verified_jetpack_xmlrpc' => defined('XMLRPC_REQUEST') && XMLRPC_REQUEST && Hardening::isVerifiedJetpackXmlRpc(),
            'signed_in_editor' => function_exists('is_user_logged_in') && is_user_logged_in()
                && function_exists('current_user_can') && current_user_can('edit_posts'),
            'query_string' => self::serverText($_SERVER, 'QUERY_STRING'),
            'user_agent' => $userAgent,
            'browser' => self::browserFromUserAgent($userAgent),
            'ip' => self::clientIpFromServer($_SERVER, $settings),
            'server_ips' => self::serverIpsFromServer($_SERVER, false),
            'trusted_proxy' => ClientIpResolver::isTrustedProxy($_SERVER, $settings),
            'remote_host' => self::serverText($_SERVER, 'REMOTE_HOST'),
            'method' => self::serverText($_SERVER, 'REQUEST_METHOD'),
            'headers' => $headers,
            'body' => (string) ($body['body'] ?? ''),
            'body_truncated' => !empty($body['truncated']),
            'body_sources' => isset($body['sources']) && is_array($body['sources']) ? $body['sources'] : [],
            'body_is_inspection_text' => !empty($body['sources']),
            'content_type' => $contentType,
        ];

        $posted = in_array('parsed_form', $request['body_sources'], true) && preg_match('~\bon[a-z]{3,24}\s*=~i', $request['body']) === 1
            ? self::postedFieldsFromGlobals()
            : [];
        if ($posted !== []) {
            // Only the parsed form shows which lines start with a field name. A value can contain line breaks too.
            $limit = $settings->maxBodyInspectionBytes();
            $marked = '';
            self::appendParsedFields($marked, $posted, 2 * $limit + 2, '', '&');
            if (in_array('upload_metadata', $request['body_sources'], true)) {
                // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Upload names become bounded inspection text only.
                $marked .= "\n" . self::filesMetadataToString($_FILES, $limit);
            }
            $request['body_marked_fields'] = $marked;
        }

        return $request;
    }

    /** @param array<string,mixed> $request */
    private static function trustedEditorBody(array $request): bool
    {
        $headers = (array) ($request['headers'] ?? []);
        $origin = $headers['origin'] ?? ($headers['referer'] ?? '');
        if ($origin === '' || !function_exists('wp_validate_auth_cookie') || !current_user_can('unfiltered_html')) {
            return false;
        }
        $source = wp_parse_url($origin);
        $site = wp_parse_url(home_url('/'));
        if (!is_array($source) || !is_array($site) || isset($source['user']) || isset($source['pass'])) {
            return false;
        }
        $scheme = strtolower((string) ($site['scheme'] ?? ''));
        $defaultPort = $scheme === 'https' ? 443 : 80;
        if (!in_array($scheme, ['https', 'http'], true) || strtolower((string) ($source['scheme'] ?? '')) !== $scheme
            || empty($source['host']) || strcasecmp($source['host'], (string) ($site['host'] ?? '')) !== 0
            || ($source['port'] ?? $defaultPort) !== ($site['port'] ?? $defaultPort)) {
            return false;
        }
        $user = get_current_user_id();
        if (!$user || (int) wp_validate_auth_cookie('', 'logged_in') !== $user) {
            return false;
        }
        $nonce = $headers['x-wp-nonce'] ?? ($_POST['_wpnonce'] ?? ($_GET['_wpnonce'] ?? ''));
        if (is_string($nonce) && $nonce !== '' && wp_verify_nonce(wp_unslash($nonce), 'wp_rest')) {
            return true;
        }
        return ($request['method'] ?? '') === 'POST' && ($request['path'] ?? '') === RequestPath::adminEndpointPath('admin-ajax.php')
            && ($_POST['action'] ?? '') === 'elementor_ajax' && is_string($_POST['_nonce'] ?? null)
            && wp_verify_nonce(wp_unslash($_POST['_nonce']), 'elementor_ajax') !== false;
    }

    /**
     * @param array<string,mixed> $server
     */
    private static function serverText(array $server, string $key, string $default = ''): string
    {
        $value = isset($server[$key]) && is_scalar($server[$key]) ? (string) $server[$key] : $default;

        return self::inspectionText($value);
    }

    /**
     * @param array<string,mixed> $request
     * @param array<int,string>|null $requiredSurfaces
     * @return array<string,string>
     */
    public static function inspectionSurfaces(array $request, int $maxBodyBytes = self::MAX_BODY_BYTES, ?array $requiredSurfaces = null): array
    {
        return self::buildInspectionSurfaces($request, $maxBodyBytes, $requiredSurfaces)[0];
    }

    /**
     * @param array<string,mixed> $request
     * @param array<int,string>|null $requiredSurfaces
     * @return array{0:array<string,string>,1:array<int,string>}
     */
    private static function buildInspectionSurfaces(array $request, int $maxBodyBytes, ?array $requiredSurfaces): array
    {
        $uri = (string) ($request['uri'] ?? '');
        $query = (string) ($request['query_string'] ?? '');
        $userAgent = (string) ($request['user_agent'] ?? '');
        $method = strtoupper((string) ($request['method'] ?? ''));
        $needsAll = $requiredSurfaces === null || in_array('all', $requiredSurfaces, true);
        $needs = static function (string $surface) use ($requiredSurfaces, $needsAll): bool {
            return $needsAll || $requiredSurfaces === null || in_array($surface, $requiredSurfaces, true);
        };
        $surfaces = [];
        $bodyRepresentations = [];
        $allParts = [];
        $headerStrings = [
            'headers' => '',
            'header_values' => '',
            'cookie' => '',
        ];

        if ($needs('uri')) {
            $surfaces['uri'] = self::expandedContent($uri, $maxBodyBytes);
            $allParts[] = $surfaces['uri'];
        }

        if ($needs('path')) {
            $path = (string) ($request['path'] ?? explode('?', $uri, 2)[0]);
            $surfaces['path'] = self::expandedContent($path, $maxBodyBytes);
        }

        if ($needs('query_string')) {
            $surfaces['query_string'] = self::expandedContent($query, $maxBodyBytes);
            $allParts[] = $surfaces['query_string'];
        }

        if ($needs('user_agent')) {
            $surfaces['user_agent'] = self::expandedContent($userAgent, $maxBodyBytes);
            $allParts[] = $surfaces['user_agent'];
        }

        if ($needs('user_agent_state')) {
            $surfaces['user_agent_state'] = $userAgent === '' ? 'missing-user-agent' : 'present-user-agent';
        }

        if ($needs('method')) {
            $surfaces['method'] = $method;
            $allParts[] = $method;
        }

        $needsHeaders = $needs('headers');
        $needsHeaderValues = $needs('header_values');
        $needsCookie = $needs('cookie');
        if ($needsHeaders || $needsHeaderValues || $needsCookie) {
            $headerStrings = self::headerInspectionStrings($request['headers'] ?? [], $maxBodyBytes);
        }

        if ($needsHeaders) {
            $headers = $headerStrings['headers'];
            $surfaces['headers'] = self::expandedContent($headers, $maxBodyBytes);
            $allParts[] = $surfaces['headers'];
        }

        if ($needsHeaderValues) {
            $headerValues = $headerStrings['header_values'];
            $surfaces['header_values'] = self::expandedContent($headerValues, $maxBodyBytes);
        }

        if ($needsCookie) {
            $surfaces['cookie'] = self::expandedContent($headerStrings['cookie'], $maxBodyBytes);
        }

        if ($needs('body')) {
            $body = self::bodyFromRequest($request, $maxBodyBytes);
            // Match each bounded representation so an earlier copy cannot consume its space.
            $bodyRepresentations = self::contentRepresentations($body, $maxBodyBytes);
            $surfaces['body'] = self::truncate(implode(' ', $bodyRepresentations), $maxBodyBytes);
            $allParts[] = $surfaces['body'];
        }

        if ($needsAll) {
            $surfaces['all'] = self::truncate(trim(implode("\n", array_filter($allParts, static function (string $value): bool {
                return $value !== '';
            }))), $maxBodyBytes);
        }

        return [$surfaces, $bodyRepresentations];
    }

    /**
     * @param array<string,mixed> $server
     */
    public static function clientIpFromServer(array $server, ?WafSettings $settings = null): string
    {
        $settingsKey = $settings
            ? $settings->trustedProxyHeader() . '|' . implode(',', $settings->trustedProxyCidrs())
            : 'default';
        $serverKey = [
            (string) ($server['REMOTE_ADDR'] ?? ''),
            (string) ($server['HTTP_CF_CONNECTING_IP'] ?? ''),
            (string) ($server['HTTP_X_FORWARDED_FOR'] ?? ''),
            (string) ($server['HTTP_X_REAL_IP'] ?? ''),
            (string) ($server['HTTP_FORWARDED'] ?? ''),
        ];
        $cacheKey = hash('sha256', $settingsKey . '|' . implode('|', $serverKey));

        if (isset(self::$clientIpCache[$cacheKey])) {
            return self::$clientIpCache[$cacheKey];
        }

        $ip = ClientIpResolver::fromServer($server, $settings);
        if (count(self::$clientIpCache) >= 16) {
            self::$clientIpCache = [];
        }
        self::$clientIpCache[$cacheKey] = $ip;

        return $ip;
    }

    /**
     * @param array<string,mixed> $server
     * @return array<int,string>
     */
    public static function serverIpsFromServer(array $server, bool $includeHostname = true): array
    {
        $ips = [];
        foreach (['SERVER_ADDR', 'LOCAL_ADDR'] as $key) {
            $value = isset($server[$key]) && is_scalar($server[$key]) ? trim((string) $server[$key]) : '';
            if ($value !== '' && filter_var($value, FILTER_VALIDATE_IP) && !in_array($value, $ips, true)) {
                $ips[] = $value;
            }
        }

        if (!$includeHostname) {
            return $ips;
        }

        foreach (self::serverHostnameIps() as $candidate) {
            if (!in_array($candidate, $ips, true)) {
                $ips[] = $candidate;
            }
        }

        return $ips;
    }

    /**
     * @return array<int,string>
     */
    private static function serverHostnameIps(): array
    {
        if (self::$serverHostnameIps !== null) {
            return self::$serverHostnameIps;
        }

        $ips = [];
        $hostname = function_exists('gethostname') ? (string) gethostname() : '';
        if ($hostname === '') {
            self::$serverHostnameIps = [];

            return self::$serverHostnameIps;
        }

        $resolved = function_exists('gethostbynamel') ? gethostbynamel($hostname) : false;
        if (is_array($resolved)) {
            foreach ($resolved as $candidate) {
                $candidate = trim((string) $candidate);
                if ($candidate !== '' && filter_var($candidate, FILTER_VALIDATE_IP) && !in_array($candidate, $ips, true)) {
                    $ips[] = $candidate;
                }
            }
        }

        $single = function_exists('gethostbyname') ? gethostbyname($hostname) : '';
        if (is_string($single) && $single !== $hostname && filter_var($single, FILTER_VALIDATE_IP) && !in_array($single, $ips, true)) {
            $ips[] = $single;
        }

        self::$serverHostnameIps = $ips;

        return self::$serverHostnameIps;
    }

    public static function browserFromUserAgent(string $userAgent): string
    {
        $ua = strtolower(self::sanitizeRequestText($userAgent));

        if ($ua === '') {
            return 'Unknown';
        }

        if (strpos($ua, 'edg/') !== false || strpos($ua, 'edge/') !== false) {
            return 'Microsoft Edge';
        }

        if (strpos($ua, 'opr/') !== false || strpos($ua, 'opera') !== false) {
            return 'Opera';
        }

        if (strpos($ua, 'chrome/') !== false || strpos($ua, 'chromium/') !== false) {
            return 'Chrome';
        }

        if (strpos($ua, 'firefox/') !== false) {
            return 'Firefox';
        }

        if (strpos($ua, 'safari/') !== false) {
            return 'Safari';
        }

        if (strpos($ua, 'curl/') !== false) {
            return 'curl';
        }

        if (preg_match('~(?:^|[^a-z0-9_-])wpscan(?:$|[^a-z0-9_-])~i', $ua) === 1) {
            return 'WPScan';
        }

        if (preg_match('~(?:^|[^a-z0-9_-])sqlmap(?:$|[^a-z0-9_-])~i', $ua) === 1) {
            return 'sqlmap';
        }

        return 'Other';
    }

    private static function sanitizeRequestText(string $value): string
    {
        if (function_exists('sanitize_text_field')) {
            $value = sanitize_text_field($value);
        } else {
            $value = preg_replace('/<[^>]*>/', '', $value) ?: '';
        }

        $value = preg_replace('/[\x00-\x1F\x7F\x{2028}\x{2029}]+/u', ' ', $value) ?: '';

        return trim($value);
    }

    /**
     * @param array<int,array<string,mixed>> $rules
     * @return array<string,mixed>
     */
    public static function summarizeRules(array $rules): array
    {
        $summary = [
            'total' => count($rules),
            'enabled' => 0,
            'categories' => [],
            'severities' => [],
        ];

        foreach ($rules as $rule) {
            if (($rule['enabled'] ?? true) !== false) {
                $summary['enabled']++;
            }

            $category = (string) ($rule['category'] ?? 'generic');
            $severity = (string) ($rule['severity'] ?? 'medium');
            $summary['categories'][$category] = isset($summary['categories'][$category]) ? $summary['categories'][$category] + 1 : 1;
            $summary['severities'][$severity] = isset($summary['severities'][$severity]) ? $summary['severities'][$severity] + 1 : 1;
        }

        ksort($summary['categories']);
        ksort($summary['severities']);

        return $summary;
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public static function defaultRules(): array
    {
        return [
            self::rule(
                'SX-WAF-CRS-001',
                'SQL Injection Probe',
                'Detects boolean, UNION, stacked, metadata, and time-based SQL injection payloads.',
                'SQLi',
                'critical',
                ['query_string', 'body', 'headers', 'path'],
                [
                    '~\bunion(?:[\s(/]+all)?[\s(/]+select\b~i',
                    '~(?:^|[=(\'";])\s*select\s+(?:distinct\s+)?(?:\*|[\w.$\x60"\[\]]+)(?:\s*,\s*[\w.$\x60"\[\]]+)*\s+from\b~i',
                    // Require statement shape. Sentences such as "delete a photo from my album" are ordinary text.
                    '~\binsert\b' . self::SQL_GAP . '(?:(?:low_priority|delayed|high_priority|ignore|overwrite|or' . self::SQL_GAP . '\w+)\b' . self::SQL_GAP . '){0,8}+into\b' . self::SQL_GAP . self::SQL_TABLE . self::SQL_GAP . '(?:\((?:[^()]++|\([^()]*+\))*+\)' . self::SQL_GAP . ')?\(*(?:values?\b|partition\s*\(|with\s+\w+\s+as\s*\(|exec(?:ute)?\b|output\s+(?:inserted|deleted)\.|select\b|table\b|default\b|set\b' . self::SQL_GAP . self::SQL_COLUMN . self::SQL_GAP . '=)~i',
                    '~\bupdate\b' . self::SQL_GAP . '(?:(?:low_priority|ignore|only|or' . self::SQL_GAP . '\w+)\b' . self::SQL_GAP . '){0,8}+' . self::SQL_TABLE_REFERENCE . '(?:' . self::SQL_GAP . ',' . self::SQL_GAP . self::SQL_TABLE_REFERENCE . '){0,4}' . self::SQL_GAP . '\bset\b' . self::SQL_GAP . '\(?' . self::SQL_COLUMN . self::SQL_GAP . '\)?\s*:?=~i',
                    '~\bupdate\b.{1,160}\bjoin\b.{1,160}\bset\b' . self::SQL_GAP . '\(?' . self::SQL_COLUMN . self::SQL_GAP . '\)?\s*:?=~is',
                    '~\bdelete\b(?:' . self::SQL_COMMENT . '|(?!\bfrom\b)[^;]){0,160}+\bfrom\b' . self::SQL_GAP . self::SQL_TABLE_REFERENCE . self::SQL_GAP . '(?:\b(?:where\b[^;&]{0,160}?(?:[=<>]|\b(?:like|regexp|rlike|between)\b' . self::SQL_GAP . '(?:binary\b' . self::SQL_GAP . ')?(?:[\'"(\d@]|\w+\(|\w*_\w)|\bexists' . self::SQL_GAP . '\(|\bin' . self::SQL_GAP . '\(|\bis\s+(?:not\s+)?null\b)|where\b[\s(\'"]*\d|limit\s+\d|order\s+by\b|using\s+[\w\x60"]+\s+(?:where|join|inner|left)\b|(?:inner|left|right|cross)\s+join\b))~i',
                    '~\bdelete\b' . self::SQL_GAP . '(?:(?:low_priority|quick|ignore)\b' . self::SQL_GAP . ')*from\b' . self::SQL_GAP . '(?:' . self::SQL_TABLE . self::SQL_GAP . '(?:;|--|\#|/\*)|[\w$]*[_\x60"\[.][\w$.\x60"\[\]]*(?:$|[\s;&)\'"]))~i',
                    '~\bdrop\b' . self::SQL_GAP . '(?:temporary\b' . self::SQL_GAP . ')?table\b' . self::SQL_GAP . '(?:if\s+exists\b' . self::SQL_GAP . ')?[\'\#]?' . self::SQL_TABLE . '~i',
                    '~(?:[\'"\x60)\d]|=[^&\s;]{0,100})\s*;\s*(?:insert\b.{0,160}\binto|update\b.{0,160}\bset|drop\b.{0,160}\btable)\b~is',
                    // A complete DELETE directly after a semicolon. It may name an alias from its own table list.
                    '~;' . self::SQL_GAP . self::SQL_DELETE . '(?:from\b' . self::SQL_GAP . self::SQL_TABLE . '(?:[^\S\r\n]*+(?:$|[\r\n&"\'}\]);])|' . self::SQL_GAP . '(?:where|returning|limit|using|order\s+by)\b)'
                        . '|([\w$]++)(?:\.\*)?' . self::SQL_GAP . 'from\b' . self::SQL_GAP . '(?:' . self::SQL_TABLE . self::SQL_GAP . '(?:as\b' . self::SQL_GAP . ')?)?\1\b)~i',
                    // After a value the table may be followed by anything.
                    '~(?:[\'"\x60)\d]|=[^&\s;]{0,100})\s*;' . self::SQL_GAP . self::SQL_DELETE . '(?:[\w$]++(?:\.\*)?' . self::SQL_GAP . 'from\b' . self::SQL_GAP . '(?:\\\\?[\x60"\[]|[\w$]*_)|from\b)~i',
                    '~(?:[\'"\x60)]|(?:^|[?&,\s])(?:[a-z_][\w.\[\]-]*=)?\d+)\s+(?:or|and)\s+[0-9a-z_\'"]+\s*=\s*[0-9a-z_\'"]+~i',
                    '~\b(?:or|and)\s+[\'"][^\'"\r\n]+[\'"]\s*=\s*[\'"]~i',
                    '~\border\s+by\s*\(?\s*case\s+when\b~i',
                    '~(?:^|[?&\s,{"\'])order_?by\s*["\']?\s*[=:]\s*["\']?\s*\(*\s*case\s+when\b~i',
                    '~/\*!\d{0,6}\s*(?:union|select|insert|update|delete|drop)\b~i',
                    // Require SQL context for trailing comments. Markdown headings and rules are ordinary text.
                    '~\b(?:union|select|insert|update|delete|drop|or|and)\b\s*(?:/\*|--(?!-)|\#)~i',
                    '~(?:[\'"\x60)]|\b\d+)\s+(?:or|and|union|select)\b[^\r\n]{0,240}(?:--|/\*|\*/|\#)~i',
                    '~\b(?:sleep|benchmark)\s*\(|\bwaitfor\s+delay\b~i',
                    '~\b(?:information_schema|sysobjects|systables)\b~i',
                ],
                60,
                'CWE-89',
                'A03:2021 Injection'
            ),
            self::rule(
                'SX-WAF-CRS-002',
                'Path Traversal / LFI Probe',
                'Detects traversal markers, null-byte probes, and sensitive local file access.',
                'LFI',
                'high',
                ['uri', 'query_string', 'body', 'headers'],
                [
                    '~\.\.[/\\\\]~i',
                    '~%2e%2e(?:%2f|/|\\\\)~i',
                    '~/(?:etc/passwd|etc/shadow|proc/self/environ)\b~i',
                    '~(?:c:\\\\windows|boot\.ini|win\.ini)~i',
                    '~(?:%00|\\\\x00)~i',
                ],
                45,
                'CWE-22',
                'A01:2021 Broken Access Control'
            ),
            self::rule(
                'SX-WAF-CRS-003',
                'Cross-Site Scripting Probe',
                'Detects script tags, dangerous protocols, event handlers, and browser execution payloads.',
                'XSS',
                'high',
                ['query_string', 'body', 'headers', 'path'],
                [
                    '~<\s*script(?:\s+[^>\s][^>]*+>|/[^>]*+>|\s*>[^<]*+(?:<(?!\s*/\s*script\b)[^<]*+)*+<\s*/\s*script\b)~i',
                    '~\bjavascript\s*:~i',
                    '~<\s*(?:iframe|object|embed|svg|img)\b[^>]*(?:onload|onerror|srcdoc|javascript:)~is',
                    '~(?:<[^>]+|\b(?:href|src|data|style)\s*=|["\'`;])\s*(?:alert|confirm|prompt|eval|settimeout|setinterval)\s*\(~i',
                    '~data\s*:\s*text/html~i',
                ],
                45,
                'CWE-79',
                'A03:2021 Injection'
            ),
            self::rule(
                'SX-WAF-CRS-003A',
                'HTML Event Handler Probe',
                'Detects inline HTML event-handler attributes while using a challenge action to reduce false positives.',
                'XSS',
                'medium',
                ['query_string', 'body', 'headers', 'path'],
                [
                    // Keep coverage for new browser events while allowing ordinary online status flags.
                    '~\bon(?!line\s*=\s*(?:true|false|0|1)\b)[a-z]{3,24}\s*=~i',
                ],
                25,
                'CWE-79',
                'A03:2021 Injection',
                'SHIELD-X managed, OWASP CRS inspired',
                'challenge'
            ),
            self::rule(
                'SX-WAF-CRS-004',
                'Command Injection Probe',
                'Detects shell chaining, command execution syntax, and execution-parameter probes.',
                'RCE',
                'critical',
                ['query_string', 'body'],
                [
                    '~(?:;|\||&&|\|\|)\s*(?:cat|wget|curl|bash|sh|zsh|php|python[23]?|perl|ruby|nc|netcat|nmap|chmod|chown|whoami|uname|id)\b~i',
                    '~`[^`]+`~',
                    '~\$\([^)]+\)~',
                    '~\b(?:cmd|exec|system|passthru|shell_exec)\s*=~i',
                    '~(?:^|[?&\s,{"\'])(?:fn|func(?:tion)?|callback|callable)\s*["\']?\s*[=:]\s*["\']?(?:system|exec|passthru|shell_exec|popen|proc_open)(?=$|[&\s,"\'}\]])~i',
                ],
                55,
                'CWE-77',
                'A03:2021 Injection'
            ),
            self::rule(
                'SX-WAF-CRS-005',
                'SSRF Metadata Probe',
                'Detects cloud metadata endpoints, loopback URLs, and private network URL probes.',
                'SSRF',
                'high',
                ['query_string', 'body'],
                [
                    '~(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|metadata\.azure\.com)~i',
                    '~(?:^|[?&\s,{\["\'])(?:url|uri|target(?:[-_]?url)?|dest(?:ination)?|redirect|next|callback(?:[-_]?url)?|webhook(?:[-_]?url)?|feed|proxy|endpoint|src|source|file|path)\s*["\']?\s*[=:]\s*["\']?gopher://~i',
                    '~(?:^|[?&\s,{\[\"\'])(?:url|uri|target(?:[-_]?url)?|dest(?:ination)?|redirect|next|callback(?:[-_]?url)?|webhook(?:[-_]?url)?|feed|proxy|endpoint|src|source|file|path)\s*[\"\']?\s*(?:=|:)\s*[\"\']?https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})~i',
                ],
                45,
                'CWE-918',
                'A10:2021 Server-Side Request Forgery'
            ),
            self::rule(
                'SX-WAF-CRS-006',
                'Header Injection Probe',
                'Detects CRLF header injection and response-splitting markers.',
                'Header',
                'medium',
                ['header_values', 'query_string', 'body'],
                [
                    // Messages contain lines such as "Phone: 123", so require a header name. Words that are also
                    // ordinary labels need a header value.
                    '~(?:\r|\n|%0d|%0a)\s*(?:'
                        . 'x-(?!rays?\s*:)[a-z0-9-]+|set-cookie2?|cookie|content-[a-z-]+|access-control-[a-z-]+|sec-[a-z-]+|proxy-[a-z-]+|if-[a-z-]+|accept(?:-[a-z]+)?'
                        . '|transfer-encoding|mime-version|reply-to|return-path|cache-control|pragma|etag|last-modified|authorization|www-authenticate|user-agent|referer|forwarded'
                        . '|strict-transport-security|referrer-policy|permissions-policy|clear-site-data|retry-after|keep-alive|upgrade-insecure-requests|true-client-ip|cf-connecting-ip'
                        . '|location(?=\s*:\s*(?:[a-z][a-z0-9+.-]*:|/))|b?cc(?=\s*:[^\r\n]{0,200}@)|host(?=\s*:\s*[\w-]+[.:][\w.:-]+)|refresh(?=\s*:\s*\d)|status(?=\s*:\s*[1-5]\d\d\b)'
                        . '|connection(?=\s*:\s*(?:close|keep-alive|upgrade)\b)|upgrade(?=\s*:\s*(?:websocket|h2c)\b)|link(?=\s*:\s*<)|expires(?=\s*:\s*(?:-?\d|[a-z]{3},))|server(?=\s*:\s*[\w-]+/\d)'
                        . ')\s*:~i',
                ],
                30,
                'CWE-113',
                'A03:2021 Injection'
            ) + [
                // A line break inside a header value or an address is not an ordinary message.
                'field_patterns' => array_fill_keys(['header_values', 'query_string'], ['~(?:\r|\n|%0d|%0a)\s*[a-z0-9-]+\s*:~i']),
            ],
            self::rule(
                'SX-WAF-CRS-007',
                'Dangerous HTTP Method',
                'Detects legacy debug and trace methods that should not reach WordPress.',
                'Method',
                'medium',
                ['method'],
                [
                    '~^(?:TRACE|TRACK|DEBUG)$~i',
                ],
                25,
                'CWE-749',
                'A05:2021 Security Misconfiguration'
            ),
            self::rule(
                'SX-WAF-CRS-008',
                'Template Injection Probe',
                'Detects common server-side template delimiters seen in SSTI probing.',
                'SSTI',
                'medium',
                ['query_string', 'body'],
                [
                    '~(?:\{\{.*?\}\}|\{%.*?%\})~s',
                    // Plain dotted placeholders are common in editor copy. Still check executable expressions.
                    '~\$\{(?![a-z_]\w{0,63}(?:\.[a-z_]\w{0,63}){1,8}\})[^}]++\}~i',
                ],
                30,
                'CWE-94',
                'A03:2021 Injection'
            ),
            self::rule(
                'SX-WAF-CRS-009',
                'Prototype Pollution Probe',
                'Detects prototype pollution keys commonly sent to JSON endpoints.',
                'Prototype Pollution',
                'medium',
                ['query_string', 'body'],
                [
                    '~(?:__proto__|constructor\.prototype|object\.prototype)~i',
                ],
                30,
                'CWE-1321',
                'A08:2021 Software and Data Integrity Failures'
            ),
            self::rule(
                'SX-WAF-WP-001',
                'WordPress Scanner User Agent',
                'Detects common automated WordPress scanner user agents.',
                'Scanner',
                'medium',
                ['user_agent', 'headers'],
                [
                    '~(?:^|[^a-z0-9_-])(?:wpscan|sqlmap|nikto|acunetix|nessus|masscan|zgrab|dirbuster|gobuster|nuclei)(?:$|[^a-z0-9_-])~i',
                ],
                30,
                'CWE-200',
                'A05:2021 Security Misconfiguration',
                'SHIELD-X managed'
            ),
            self::rule(
                'SX-WAF-WP-002',
                'Sensitive WordPress File Probe',
                'Detects probes for site configuration, version-control metadata, backups, and database exports.',
                'WordPress',
                'high',
                ['uri', 'query_string'],
                [
                    // Names inside a web address, such as market.envato.com, are not files.
                    '~wp-config\.php|(?<![a-z0-9])\.env|\.envs?(?![a-z])|debug\.logs?(?![a-z])|backup\.(?:zipx?|sql|tar(?:ball)?|gz(?:ip)?)(?![a-z])~i',
                    // A WordPress search may name a file, but not a path. The host of a web address is not a file either:
                    // https://foo.sql.com/x, //foo.sql.com/x (also with encoded slashes) and www.sqlservercentral.com.
                    '~(?:^|[?&\s])s=(?:(?!\ss=)[^&\#/\\\\=])*+(*SKIP)(*FAIL)'
                        . '|\bhttps?(?::|%(?:25)*3a)(?:/|%(?:25)*2f){2}(?:(?!%)[^/\\\\?&\#\s])*+(?<!\.sql)(*SKIP)(*FAIL)'
                        . '|=(?:/|%(?:25)*2f){2}(?:(?!%)[^/\\\\?&\#\s])*+(?<!\.sql)(?=/|%(?:25)*2f)(*SKIP)(*FAIL)'
                        . '|=(?:(?!\.sql)[\w.-])*+\.sql(?!ite)[a-z]{5}[a-z0-9-]*+\.[a-z]{2,}(?=[/&\#\s]|$)(*SKIP)(*FAIL)'
                        . '|\.sql~i',
                    '~/\.git(?:[/?#\s]|$)~i',
                ],
                45,
                'CWE-538',
                'A05:2021 Security Misconfiguration',
                'SHIELD-X managed'
            ),
            self::rule(
                'SX-WAF-WP-003',
                'WordPress Enumeration Probe',
                'Detects common user enumeration and WordPress install/XML-RPC probes.',
                'WordPress',
                'low',
                ['uri', 'query_string'],
                [
                    '~(?:/wp-json/wp/v2/users|[?&]author=\d+|/wp-admin/install\.php|/xmlrpc\.php)~i',
                ],
                20,
                'CWE-203',
                'A01:2021 Broken Access Control',
                'SHIELD-X managed'
            ),
            self::rule(
                'SX-WAF-CRS-010',
                'Remote File Inclusion Probe',
                'Detects PHP stream wrappers and remote include parameters that attempt to load server-side code.',
                'RFI',
                'high',
                ['query_string', 'body', 'uri'],
                [
                    '~\b(?:php|data|expect|zip|phar|glob|file)://~i',
                    '~(?:^|[?&\s])(?:url|uri|path|file|template|page|include|inc|load|src|document)=https?://[^&\s]+\.(?:php[0-9]?|phtml|phar|inc|txt)(?:[?&\s]|$)~i',
                    '~(?:^|[?&\s,{["\'])(?:file|path|include|require|template|load)\s*["\']?\s*[=:]\s*["\']?(?:https?|ftp)://~i',
                ],
                45,
                'CWE-98',
                'A03:2021 Injection'
            ),
            self::rule(
                'SX-WAF-CRS-011',
                'Upload Extension Evasion Probe',
                'Detects risky upload filenames, double extensions, and encoded executable-extension probes.',
                'Upload',
                'high',
                ['uri', 'query_string', 'body', 'headers'],
                [
                    '~(?:filename|name)\s*=\s*"?[^"\r\n]*(?:\.php[0-9]?|\.phtml|\.phar|\.shtml|\.cgi)\b~i',
                    '~\.(?:php[0-9]?|phtml|phar)\.(?:jpe?g|png|gif|webp|txt|pdf|zip)\b~i',
                    '~(?:%2ephp[0-9]?|%2ephtml|%2ephar)(?:%2e|\.)(?:jpg|jpeg|png|gif|webp|txt|pdf)~i',
                    '~\b(?:filename|name)\s*=\s*"?[^"\r\n]*\.htaccess(?:[";&\s]|$)~i',
                ],
                45,
                'CWE-434',
                'A05:2021 Security Misconfiguration'
            ),
            self::rule(
                'SX-WAF-CRS-012',
                'Webshell Control Probe',
                'Detects common webshell names and request parameters used to control command shells.',
                'Webshell',
                'critical',
                ['uri', 'query_string', 'body'],
                [
                    '~(?:^|[?&\s])(?:cmd|command|exec|shell|0|pass|password|pwd)\s*=\s*(?:id|whoami|uname|cat|wget|curl|bash|sh|powershell|dir|ls|pwd|system|passthru|shell_exec)\b~i',
                    '~\b(?:wso|r57|b374k|indoxploit|filesman|alfacgiapi|minishell)\b~i',
                    '~\bc99\.(?:php[0-9]?|phtml|phar)\b~i',
                    '~(?:^|[?&\s])(?:a|act|action)\s*=\s*(?:shell|cmd|upload|filemanager|terminal)\b~i',
                ],
                60,
                'CWE-77',
                'A03:2021 Injection'
            ),
            self::rule(
                'SX-WAF-WP-004',
                'XML-RPC Amplification Probe',
                'Detects XML-RPC multicall and pingback methods commonly used for amplification and credential attacks.',
                'WordPress',
                'high',
                ['uri', 'body'],
                [
                    '~\bsystem\.multicall\b~i',
                    '~\bpingback\.ping\b~i',
                    '~<methodName>\s*(?:system\.multicall|pingback\.ping)\s*</methodName>~i',
                ],
                45,
                'CWE-307',
                'A07:2021 Identification and Authentication Failures',
                'SHIELD-X managed'
            ),
            self::rule(
                'SX-WAF-WP-005',
                'WordPress Auth Abuse Signal',
                'Detects brute-force tooling and obvious default-credential probes against WordPress login surfaces.',
                'WordPress',
                'medium',
                ['uri', 'query_string', 'body', 'user_agent'],
                [
                    '~(?:^|[^a-z0-9_-])(?:hydra|medusa|patator|brutus|wpscan|wp-brute|xmlrpc-brute)(?:$|[^a-z0-9_-])~i',
                    '~(?:^|[&\s])log=(?:admin|administrator|test|root)&pwd=(?:admin|password|123456|123456789|qwerty)\b~i',
                    '~/wp-login\.php\?[^ \r\n]*(?:reauth=1&){2,}~i',
                ],
                25,
                'CWE-307',
                'A07:2021 Identification and Authentication Failures',
                'SHIELD-X managed',
                'log'
            ),
            self::rule(
                'SX-WAF-WP-006',
                'Plugin And Theme Endpoint Probe',
                'Detects direct probes for exposed plugin/theme files and risky unauthenticated AJAX-style actions.',
                'WordPress',
                'high',
                ['uri', 'query_string'],
                [
                    '~/wp-content/(?:plugins|themes)/[^/?]+/(?:readme\.txt|changelog\.txt|debug\.log|(?:backup|dump|export)\.(?:zip|sql|tar|gz))~i',
                    '~(?:^|[?&])action=(?:revslider_show_image|revslider_ajax_action|duplicator_download|download_backup|wp_file_manager|wp_ajax_nopriv_[^&]*(?:upload|import|export|download))\b~i',
                    '~/wp-admin/admin-ajax\.php\?[^ \r\n]*(?:action=[^&]*(?:backup|download|export|import|upload))~i',
                ],
                40,
                'CWE-862',
                'A01:2021 Broken Access Control',
                'SHIELD-X managed',
                'log'
            ),
            self::appSecRule(
                'SX-WAF-WP-CS-001',
                'Uploads PHP Execution Probe',
                'Detects direct requests for PHP-like executable files inside wp-content/uploads.',
                'WordPress',
                'critical',
                ['uri'],
                [
                    '~/wp-content/uploads/(?:[^/?#\s]+/)*[^/?#\s]+\.(?:php[0-9]?|phtml|phar|shtml)(?:[/?#\s]|$)~i',
                ],
                55,
                'CWE-434',
                'A05:2021 Security Misconfiguration'
            ),
            self::appSecRule(
                'SX-WAF-WP-CS-002',
                'Uploads Directory Listing Probe',
                'Detects Apache-style autoindex sorting probes against wp-content/uploads directories.',
                'WordPress',
                'medium',
                ['uri', 'query_string'],
                [
                    '~/wp-content/uploads/(?:[^/?#\s]+/)*\?(?:C=[NDMS];O=[AD]|O=[AD];C=[NDMS])(?:[&#\s]|$)~i',
                    '~/wp-content/uploads/(?:[^/?#\s]+/)*[?&](?:C=[NDMS]&O=[AD]|O=[AD]&C=[NDMS])(?:[&#\s]|$)~i',
                ],
                25,
                'CWE-548',
                'A05:2021 Security Misconfiguration',
                'log'
            ),
            self::appSecRule(
                'SX-WAF-WP-CS-003',
                'WordPress Virtual Patch Action Probe',
                'Detects high-signal exploit action names seen in historical WordPress plugin attack traffic.',
                'WordPress',
                'high',
                ['uri', 'query_string', 'body'],
                [
                    '~(?:^|[?&\s])action=(?:revslider_ajax_action|revslider_show_image|duplicator_download|wp_file_manager|wfu_ajax_action|wpgdprc_process_action|elementor_upload_and_install_pro|wp_ajax_nopriv_(?:revslider|duplicator|wp_file_manager)[^&\s]*)\b~i',
                    '~/wp-admin/admin-ajax\.php\?[^ \r\n]*(?:action=(?:revslider_ajax_action|revslider_show_image|duplicator_download|wp_file_manager|wfu_ajax_action))\b~i',
                ],
                40,
                'CWE-862',
                'A01:2021 Broken Access Control',
                'log'
            ),
            self::appSecRule(
                'SX-WAF-WP-CS-004',
                'Missing User Agent Bot Probe',
                'Detects requests with no user-agent header, a weak signal often used by scripted probes.',
                'Bot',
                'low',
                ['user_agent_state'],
                [
                    '~^missing-user-agent$~',
                ],
                10,
                'CWE-200',
                'A05:2021 Security Misconfiguration',
                'log'
            ),
            self::rule(
                'SX-WAF-CRS-013',
                'Open Redirect And Host Header Probe',
                'Detects suspicious redirect targets and proxy host headers used for poisoning tests.',
                'Redirect',
                'medium',
                ['query_string', 'headers'],
                [
                    '~(?:^|[?&])(?:redirect_to|redirect|return|return_to|next|url|target|continue)=https?://(?:[^/&?]+\.)?(?:evil|attacker|interactsh|burpcollaborator)\b~i',
                    '~(?:^|[?&])(?:redirect_to|redirect|return|return_to|next|url|target|continue)=https?%3a%2f%2f(?:[^&%]+\.)?(?:evil|attacker|interactsh|burpcollaborator)\b~i',
                    '~(?:^|[?&])(?:redirect_to|redirect|return|return_to|next|target|continue)=//(?:[^/&?]+\.)?(?:evil|attacker|interactsh|burpcollaborator)\b~i',
                    '~(?:^|\s)(?:host|x-forwarded-host|x-original-host|x-rewrite-url)\s*:\s*[^ \r\n]*(?:evil|attacker|interactsh|burpcollaborator)\b~i',
                ],
                30,
                'CWE-601',
                'A01:2021 Broken Access Control',
                'SHIELD-X managed, OWASP CRS inspired',
                'log'
            ),
            self::rule(
                'SX-WAF-CRS-014',
                'PHP Object Injection Probe',
                'Detects serialized PHP object payloads and magic-method probes used in deserialization attacks.',
                'Deserialization',
                'high',
                ['query_string', 'body'],
                [
                    '~(?:^|[?&=\s])(?:O|C):\d+:"[A-Za-z0-9_\\\\]+":\d+:\{~',
                    '~(?:^|[?&=\s])a:\d+:\{[^ \r\n]{0,160}(?:O|C):\d+:"~s',
                    '~\b(?:__wakeup|__destruct|unserialize)\b~i',
                ],
                45,
                'CWE-502',
                'A08:2021 Software and Data Integrity Failures'
            ),
            self::rule(
                'SX-WAF-CRS-015',
                'NoSQL LDAP XPath Injection Probe',
                'Detects non-SQL injection operators and filter syntax frequently used against generic endpoints.',
                'Injection',
                'medium',
                ['query_string', 'body'],
                [
                    '~(?:\$ne|\$gt|\$where|\$regex|\$nin)\b~i',
                    '~(?:^|[?&\s])(?:username|user|login|filter)=(?:\*\)\(|\(\|\(|\)\(|%2a%29%28)~i',
                    '~\b(?:or|and)\s+\d+=\d+\s*(?:\]|\))~i',
                    '~\b(?:extractvalue|updatexml)\s*\(~i',
                ],
                30,
                'CWE-943',
                'A03:2021 Injection'
            ),
            self::rule(
                'SX-WAF-CRS-016',
                'HTTP Request Smuggling Header Probe',
                'Detects conflicting framing headers and method-override probes for blocked methods.',
                'Header',
                'medium',
                ['headers'],
                [
                    '~transfer-encoding\s*:\s*chunked.{0,160}content-length\s*:~is',
                    '~content-length\s*:.*transfer-encoding\s*:\s*chunked~is',
                    '~(?:x-http-method-override|x-method-override)\s*:\s*(?:TRACE|TRACK|DEBUG|CONNECT)\b~i',
                ],
                30,
                'CWE-444',
                'A05:2021 Security Misconfiguration'
            ),
            self::rule(
                'SX-WAF-CRS-017',
                'PHP Code Submission Probe',
                'Detects PHP source tags and encoded PHP evaluation syntax in submitted form data.',
                'RCE',
                'critical',
                ['query_string', 'body'],
                [
                    '~<\?(?:php\b|=)~i',
                    '~\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(~i',
                ],
                55,
                'CWE-94',
                'A03:2021 Injection'
            ),
            self::rule(
                'SX-WAF-CRS-018',
                'Serialized PHP Object In Cookie',
                'Detects serialized PHP objects in HTTP cookies.',
                'Deserialization',
                'high',
                ['cookie'],
                [
                    '~(?:^|[=\s;])(?:O|C):\d+:"[A-Za-z0-9_\\\\]+":\d+:\{~',
                    '~(?:^|[=\s;])a:\d+:\{[^\r\n]{0,160}(?:O|C):\d+:"[A-Za-z0-9_\\\\]+":\d+:\{~',
                ],
                45,
                'CWE-502',
                'A08:2021 Software and Data Integrity Failures'
            ),
            self::rule(
                'SX-WAF-CRS-019',
                'Header-Based Code Execution Probe',
                'Detects lookup expressions and shell function declarations in HTTP header values.',
                'RCE',
                'critical',
                ['header_values'],
                [
                    '~\$\{\s*jndi\s*:~i',
                    '~(?:^|\s)\(\s*\)\s*\{\s*[^}]{0,160}\}\s*;~',
                ],
                55,
                'CWE-94',
                'A03:2021 Injection'
            ),
            self::rule(
                'SX-WAF-CRS-020',
                'Suspicious Protocol-Relative Redirect',
                'Blocks protocol-relative WordPress redirect targets that match the managed redirect probe indicators.',
                'Redirect',
                'medium',
                ['query_string'],
                [
                    '~(?:^|[?&])redirect_to=(?:/|%2f){2}(?:[a-z0-9-]+\.)*(?:evil|attacker|interactsh|burpcollaborator)(?:\.[a-z0-9-]+)*(?=$|[/?:#&\s]|%2f)~i',
                ],
                30,
                'CWE-601',
                'A01:2021 Broken Access Control'
            ),
            self::rule(
                'SX-WAF-WP-007',
                'WordPress AJAX Administrator Assignment Probe',
                'Detects administrator role and capability assignment in AJAX write requests.',
                'WordPress',
                'critical',
                ['query_string', 'body'],
                [
                    '~(?:^|[?&\s,{["\'])(?:default_role|role)\s*["\']?\s*[=:]\s*["\']?administrator(?=$|[&\s,"\'}\]])~i',
                    '~(?:^|[?&\s,{["\'])(?:wp_capabilities\[administrator\]\s*["\']?\s*[=:]|wp_capabilities\s*"\s*:\s*\{\s*"administrator"\s*:)\s*["\']?(?:1|true)(?=$|[&\s,"\'}\]])~i',
                ],
                60,
                'CWE-269',
                'A01:2021 Broken Access Control'
            ),
            self::rule(
                'SX-WAF-WP-008',
                'WordPress AJAX Security Option Probe',
                'Detects AJAX writes naming core registration, site, or plugin activation options.',
                'WordPress',
                'high',
                ['query_string', 'body'],
                [
                    '~(?:^|[?&\s,{"\'])option_(?:name|key)\s*["\']?\s*[=:]\s*["\']?(?:users_can_register|default_role|admin_email|siteurl|active_plugins)(?=$|[&\s,"\'}\]])~i',
                ],
                45,
                'CWE-862',
                'A01:2021 Broken Access Control'
            ),
        ];
    }

    /**
     * @param array<string,mixed> $server
     * @return array<string,string>
     */
    private static function headersFromServer(array $server): array
    {
        $headers = [];

        foreach ($server as $key => $value) {
            if (!is_scalar($value)) {
                continue;
            }

            $name = '';

            if (strpos((string) $key, 'HTTP_') === 0) {
                $name = substr((string) $key, 5);
            } elseif (in_array($key, ['CONTENT_TYPE', 'CONTENT_LENGTH'], true)) {
                $name = (string) $key;
            }

            if ($name === '') {
                continue;
            }

            $name = strtolower((string) preg_replace('/[^A-Z0-9_]+/', '', $name));
            $name = str_replace('_', '-', $name);
            if ($name === '') {
                continue;
            }

            $headers[$name] = self::truncate(self::inspectionText((string) $value), self::MAX_HEADER_VALUE_BYTES);
        }

        return $headers;
    }

    /**
     * @param array<string,mixed> $server
     * @return array{body:string,truncated:bool,sources:array<int,string>}
     */
    private static function bodyFromInput(array $server, ?WafSettings $settings = null): array
    {
        $method = strtoupper((string) ($server['REQUEST_METHOD'] ?? ''));

        if (in_array($method, ['GET', 'HEAD', 'OPTIONS'], true) && !self::requestHasEntityBody($server)) {
            return self::bodyInfo('', false, []);
        }

        $settings = $settings ?: new WafSettings();
        $limit = $settings->maxBodyInspectionBytes();
        $contentType = (string) ($server['CONTENT_TYPE'] ?? ($server['HTTP_CONTENT_TYPE'] ?? ''));
        $knownFormEndpoint = self::isKnownFormEndpoint($server, $contentType);

        if (stripos($contentType, 'multipart/form-data') !== false) {
            return self::multipartBodyFromGlobals($limit);
        }

        if ($knownFormEndpoint) {
            $parsed = self::postedFieldsFromGlobals();
            if (!empty($parsed)) {
                return self::bodyInfoFromParsedFields($parsed, $limit, ['parsed_form']);
            }
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- The WAF intentionally inspects the raw request body; the read is php://input only, bounded to $limit + 1 bytes, and the content is pattern-inspected, never executed or echoed.
        $body = file_get_contents('php://input', false, null, 0, $limit + 1);

        if (!is_string($body)) {
            return self::bodyInfo('', false, []);
        }

        if ($knownFormEndpoint) {
            $parsed = self::parseUrlEncodedBody($body);
            if (!empty($parsed)) {
                if (strlen($body) <= $limit) {
                    self::rehydratePostedFields($parsed, $method);
                }

                $info = self::bodyInfoFromParsedFields($parsed, $limit, ['parsed_form']);
                $info['truncated'] = $info['truncated'] || strlen($body) > $limit;
                return $info;
            }
        } elseif (stripos($contentType, 'application/x-www-form-urlencoded') !== false && strlen($body) <= $limit) {
            // Some non-core form handlers read $_POST after init. Preserve their
            // parsed fields when a runtime exposed the raw stream before PHP did.
            self::rehydratePostedFields(self::parseUrlEncodedBody($body), $method);
        }

        return self::bodyInfo(self::truncate($body, $limit), strlen($body) > $limit, ['raw_body']);
    }

    /**
     * @param array<string,mixed> $server
     */
    private static function isKnownFormEndpoint(array $server, string $contentType): bool
    {
        if (stripos($contentType, 'application/x-www-form-urlencoded') === false) {
            return false;
        }

        $uri = (string) ($server['REQUEST_URI'] ?? '');
        $pathValue = function_exists('wp_parse_url') ? wp_parse_url($uri, PHP_URL_PATH) : '';
        $path = strtolower(is_string($pathValue) && $pathValue !== '' ? $pathValue : explode('?', $uri, 2)[0]);
        $queryValue = function_exists('wp_parse_url') ? wp_parse_url($uri, PHP_URL_QUERY) : '';
        $query = strtolower(is_string($queryValue) ? $queryValue : (string) ($server['QUERY_STRING'] ?? ''));

        $knownPaths = [
            '/wp-login.php',
            '/wp-comments-post.php',
            rtrim(RequestPath::adminEndpointPath('admin-post.php'), '/'),
            rtrim(RequestPath::adminEndpointPath('admin-ajax.php'), '/'),
        ];

        if (in_array(rtrim($path, '/'), $knownPaths, true)) {
            return true;
        }

        if (strpos($query, 'wc-ajax=') !== false) {
            return true;
        }

        foreach (['/checkout', '/cart', '/my-account', '/contact'] as $segment) {
            if ($path === $segment || strpos($path, $segment . '/') === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param mixed $headers
     * @return array{headers:string,header_values:string,cookie:string}
     */
    private static function headerInspectionStrings($headers, int $limit = self::MAX_BODY_BYTES): array
    {
        if (is_string($headers)) {
            $value = self::truncate($headers, $limit);
            preg_match('~(?:^|\r?\n)cookie:\s*([^\r\n]*)~i', $value, $cookie);

            return [
                'headers' => $value,
                'header_values' => $value,
                'cookie' => $cookie[1] ?? '',
            ];
        }

        if (!is_array($headers)) {
            return [
                'headers' => '',
                'header_values' => '',
                'cookie' => '',
            ];
        }

        $lines = [];
        $values = [];
        $cookies = [];

        foreach ($headers as $name => $value) {
            if (!is_scalar($value)) {
                continue;
            }

            $headerValue = self::truncate((string) $value, self::MAX_HEADER_VALUE_BYTES);
            $name = strtolower((string) $name);
            $lines[] = $name . ': ' . $headerValue;
            $values[] = $headerValue;
            if ($name === 'cookie') {
                $cookies[] = $headerValue;
            }
        }

        return [
            'headers' => self::truncate(implode(' ', $lines), $limit),
            'header_values' => self::truncate(implode(' ', $values), $limit),
            'cookie' => self::truncate(implode('; ', $cookies), $limit),
        ];
    }

    /**
     * @param array<string,mixed> $request
     */
    private static function bodyFromRequest(array $request, int $limit = self::MAX_BODY_BYTES): string
    {
        $contentType = (string) ($request['content_type'] ?? '');
        $body = (string) ($request['body'] ?? '');

        if (stripos($contentType, 'multipart/form-data') !== false) {
            if (!empty($request['body_is_inspection_text'])) {
                return self::truncate($body, $limit);
            }

            $parts = [];
            if (isset($request['files']) && is_array($request['files'])) {
                $parts[] = self::filesMetadataToString($request['files'], $limit);
            }
            $parts[] = self::multipartHeadersFromBody($body, $limit);

            return self::truncate(trim(implode("\n", array_filter($parts, static function (string $value): bool {
                return $value !== '';
            }))), $limit);
        }

        return self::truncate($body, $limit);
    }

    private static function expandedContent(string $content, int $limit = self::MAX_BODY_BYTES): string
    {
        return self::truncate(implode(' ', self::contentRepresentations($content, $limit)), $limit);
    }

    /** @return array<int,string> */
    private static function contentRepresentations(string $content, int $limit): array
    {
        $values = [];
        $seen = [];
        $current = self::truncate($content, $limit);
        self::appendUnique($values, $seen, $current);

        // Decode only when a relevant marker is present. A plus sign is
        // intentionally included because urldecode() treats it as whitespace,
        // which is material to SQL-injection detection.
        if (strpos($current, '%') !== false || strpos($current, '+') !== false) {
            // Evaluate each URL-decoded representation up to a fixed depth so
            // common double/triple-encoded probes are matched without unbounded
            // recursive decoding on attacker-controlled input.
            for ($i = 0; $i < 3; $i++) {
                $decoded = urldecode($current);

                if ($decoded === $current) {
                    break;
                }

                $current = self::truncate($decoded, $limit);
                self::appendUnique($values, $seen, $current);
            }
        }

        if (strpos($current, '&') !== false) {
            $htmlDecoded = html_entity_decode($current, ENT_QUOTES | ENT_HTML5, 'UTF-8');
            self::appendUnique($values, $seen, self::truncate($htmlDecoded, $limit));
        }

        if (strpos($current, '\\') !== false) {
            $unicodeDecoded = self::decodeJsonUnicodeEscapes($current);
            self::appendUnique($values, $seen, self::truncate($unicodeDecoded, $limit));
        }

        // Keep Base64 expansion token-scoped: encoded payloads need not contain
        // a URL, HTML-entity, or escape-sequence marker, but the helper only
        // decodes bounded base64-like tokens.
        self::appendBase64Expansions($values, $seen, $current, $limit);

        foreach ($values as $value) {
            $normalizedSql = self::sqlCommentNormalizedContent($value);
            if ($normalizedSql !== $value) {
                self::appendUnique($values, $seen, self::truncate($normalizedSql, $limit));
            }
        }

        return $values;
    }

    private static function sqlCommentNormalizedContent(string $content): string
    {
        // MySQL executes versioned comments as SQL. Preserve their contents
        // before applying regular comment removal.
        if (strpos($content, '/*!') !== false) {
            $content = preg_replace('~/\*!(?:\d{5,6})?\s*(.*?)\*/~s', ' $1 ', $content) ?? $content;
        }
        $normalized = preg_replace('~/\*.*?\*/|--[^\r\n]*~s', ' ', $content);
        if (!is_string($normalized)) {
            return $content;
        }

        $normalized = preg_replace('/\s+/', ' ', $normalized);

        return is_string($normalized) ? trim($normalized) : $content;
    }

    /**
     * @return array{body:string,truncated:bool,sources:array<int,string>}
     */
    private static function bodyInfo(string $body, bool $truncated, array $sources, int $limit = self::MAX_BODY_BYTES): array
    {
        $sources = array_values(array_unique(array_filter(array_map('strval', $sources))));

        return [
            'body' => self::truncate($body, $limit),
            'truncated' => $truncated || strlen($body) > $limit,
            'sources' => $sources,
        ];
    }

    /**
     * @param array<string,mixed> $fields
     * @param array<int,string> $sources
     * @return array{body:string,truncated:bool,sources:array<int,string>}
     */
    private static function bodyInfoFromParsedFields(array $fields, int $limit, array $sources): array
    {
        $body = '';
        self::appendParsedFields($body, $fields, $limit + 1);

        return self::bodyInfo($body, strlen($body) > $limit, $sources, $limit);
    }

    /**
     * @return array<string,mixed>
     */
    private static function postedFieldsFromGlobals(): array
    {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The WAF intentionally inspects parsed form fields before application nonce checks; values are converted to bounded inspection text before rule matching.
        return is_array($_POST) ? $_POST : [];
    }

    /**
     * @return array<string,mixed>
     */
    private static function parseUrlEncodedBody(string $body): array
    {
        $parsed = [];
        parse_str($body, $parsed);

        return is_array($parsed) ? $parsed : [];
    }

    /**
     * @param array<string,mixed> $parsed
     */
    private static function rehydratePostedFields(array $parsed, string $method = 'POST'): void
    {
        if (strtoupper($method) !== 'POST') {
            return;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Restores only an empty parsed-form surface; the downstream endpoint remains responsible for nonce verification.
        if ($parsed === [] || ($GLOBALS['_POST'] ?? null) !== []) {
            return;
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Writes only the PHP-parsed form surface after a compatible raw-body read.
        $_POST = function_exists('wp_slash') ? wp_slash($parsed) : $parsed;
    }

    /**
     * @param array<string|int,mixed> $fields
     */
    private static function appendParsedFields(string &$body, array $fields, int $limit, string $prefix = '', string $mark = ''): void
    {
        foreach ($fields as $key => $value) {
            if (strlen($body) >= $limit) {
                return;
            }

            $name = self::inspectionText((string) $key);
            if ($name === '') {
                continue;
            }

            $fieldName = $prefix !== '' ? $prefix . '[' . $name . ']' : $name;
            if (is_array($value)) {
                self::appendParsedFields($body, $value, $limit, $fieldName, $mark);
            } elseif (is_scalar($value)) {
                // Form values are used only for inspection. Match results contain rule metadata.
                $remaining = $limit - strlen($body);
                $line = ($body === '' ? '' : "\n") . $mark . $fieldName . '=';
                $valueBytes = $remaining - strlen($line);
                if ($valueBytes > 0) {
                    // WordPress slashing can double the size of the inspected prefix.
                    $line .= self::inspectionText(self::truncate((string) $value, 2 * $valueBytes));
                }
                $body .= self::truncate($line, $remaining);
            }
        }
    }

    /**
     * @return array{body:string,truncated:bool,sources:array<int,string>}
     */
    private static function multipartBodyFromGlobals(int $limit): array
    {
        $parts = [];
        $sources = [];

        $posted = self::postedFieldsFromGlobals();
        if (!empty($posted)) {
            $formBody = '';
            self::appendParsedFields($formBody, $posted, $limit + 1);
            $parts[] = $formBody;
            $sources[] = 'parsed_form';
        }

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- The WAF inspects upload metadata before application nonce checks and never reads binary file contents here.
        if (!empty($_FILES) && is_array($_FILES)) {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Upload metadata is converted to bounded inspection text only and binary file contents are never read here.
            $parts[] = self::filesMetadataToString($_FILES, $limit);
            $sources[] = 'upload_metadata';
        }

        if (!empty($parts)) {
            $body = implode("\n", array_filter($parts, static function (string $value): bool {
                return $value !== '';
            }));

            return self::bodyInfo($body, false, $sources, $limit);
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- The WAF intentionally inspects the raw request body only to extract multipart headers; the read is php://input only, bounded to $limit + 1 bytes, and the content is never executed or echoed.
        $body = file_get_contents('php://input', false, null, 0, $limit + 1);
        if (!is_string($body)) {
            return self::bodyInfo('', false, []);
        }

        return self::bodyInfo(self::truncate($body, $limit), strlen($body) > $limit, ['multipart_raw_body'], $limit);
    }

    /**
     * @param array<string,mixed> $files
     */
    private static function filesMetadataToString(array $files, int $limit): string
    {
        $lines = [];
        self::appendFileMetadataLines($lines, $files);

        return self::truncate(implode("\n", $lines), $limit);
    }

    /**
     * @param array<int,string> $lines
     * @param array<string|int,mixed> $files
     */
    private static function appendFileMetadataLines(array &$lines, array $files, string $prefix = ''): void
    {
        foreach ($files as $key => $value) {
            $name = self::inspectionText((string) $key);
            $fieldName = $prefix !== '' ? $prefix . '[' . $name . ']' : $name;

            if (is_array($value) && array_key_exists('name', $value)) {
                $filename = $value['name'];
                if (is_array($filename)) {
                    self::appendFileMetadataLines($lines, $filename, $fieldName . '[name]');
                    continue;
                }

                $type = isset($value['type']) && is_scalar($value['type']) ? (string) $value['type'] : '';
                $size = isset($value['size']) && is_scalar($value['size']) ? (string) $value['size'] : '';
                $lines[] = trim('field=' . $fieldName . ' filename="' . self::inspectionText(is_scalar($filename) ? (string) $filename : '') . '" type="' . self::inspectionText($type) . '" size=' . self::inspectionText($size));
                continue;
            }

            if (is_array($value)) {
                self::appendFileMetadataLines($lines, $value, $fieldName);
            }
        }
    }

    private static function multipartHeadersFromBody(string $body, int $limit): string
    {
        $headers = [];
        foreach (preg_split('/\r\n|\n|\r/', $body) ?: [] as $line) {
            $line = self::inspectionText((string) $line);
            if (preg_match('/^(?:content-disposition|content-type)\s*:/i', $line) === 1) {
                $headers[] = $line;
            }
        }

        return self::truncate(implode("\n", $headers), $limit);
    }

    private static function inspectionText(string $value): string
    {
        return function_exists('wp_unslash') ? (string) wp_unslash($value) : $value;
    }

    private static function decodeJsonUnicodeEscapes(string $content): string
    {
        $decoded = preg_replace_callback('/\\\\u([0-9a-fA-F]{4})/', static function (array $matches): string {
            $codepoint = hexdec((string) $matches[1]);
            if ($codepoint < 32 && !in_array($codepoint, [9, 10, 13], true)) {
                return '';
            }

            return html_entity_decode('&#x' . (string) $matches[1] . ';', ENT_NOQUOTES, 'UTF-8');
        }, $content);

        return is_string($decoded) ? $decoded : $content;
    }

    /**
     * @param array<int,string> $values
     * @param array<string,bool> $seen
     */
    private static function appendBase64Expansions(array &$values, array &$seen, string $content, int $limit): void
    {
        // The candidate expression below requires at least 16 Base64 characters,
        // so shorter surfaces cannot contain an encoded payload.
        if (strlen($content) < 16) {
            return;
        }

        if (preg_match_all('/(?:^|[^A-Za-z0-9+\/_-])([A-Za-z0-9+\/_-]{16,512}={0,2})(?=$|[^A-Za-z0-9+\/_-])/', $content, $matches) < 1) {
            return;
        }

        $checked = 0;
        foreach ((array) ($matches[1] ?? []) as $token) {
            if ($checked >= 5) {
                break;
            }
            $checked++;

            $candidate = strtr((string) $token, '-_', '+/');
            $remainder = strlen($candidate) % 4;
            if ($remainder === 1) {
                continue;
            }
            if ($remainder > 0) {
                $candidate .= str_repeat('=', 4 - $remainder);
            }

            $decoded = base64_decode($candidate, true);
            if (!is_string($decoded) || !self::isMostlyText($decoded)) {
                continue;
            }

            self::appendUnique($values, $seen, self::truncate($decoded, $limit));
        }
    }

    private static function isMostlyText(string $value): bool
    {
        if ($value === '') {
            return false;
        }

        $printable = preg_replace('/[^\P{C}\t\r\n]/u', '', $value);
        if (!is_string($printable)) {
            return false;
        }

        return strlen($printable) >= (int) floor(strlen($value) * 0.85);
    }

    /**
     * @param array<string,mixed> $request
     */
    private static function requestBodyTruncated(array $request, int $limit): bool
    {
        return !empty($request['body_truncated'])
            || (isset($request['body']) && is_scalar($request['body']) && strlen((string) $request['body']) > $limit);
    }

    /**
     * Jetpack VaultPress Backup sends its helper calls through the WordPress
     * front controller as signed query-string REST requests. Backup payloads
     * commonly contain SQL dump text and exceed the bounded WAF inspection
     * window, which would otherwise create a false-positive SQLi match and a
     * truncation challenge in enforce mode. Jetpack validates the HMAC before
     * executing the helper; this guard only narrows the WAF body exception to
     * the exact signed request envelope and leaves all other rules active.
     *
     * @param array<string,mixed> $request
     */
    private function isSignedJetpackBackupRequest(array $request): bool
    {
        if (strtoupper((string) ($request['method'] ?? '')) !== 'POST') {
            return false;
        }

        $path = strtolower(trim((string) ($request['path'] ?? '')));
        $path = rtrim($path, '/');
        if ($path === '') {
            $path = '/';
        }
        if ($path !== '/' && substr($path, -strlen('/index.php')) !== '/index.php') {
            return false;
        }

        $query = (string) ($request['query_string'] ?? '');
        // Some front-controller/FastCGI configurations expose the query only
        // in REQUEST_URI. Preserve the same signed-envelope checks when the
        // normalized query field was not populated by the server.
        if ($query === '') {
            $uri = (string) ($request['uri'] ?? '');
            $separator = strpos($uri, '?');
            if ($separator !== false) {
                $query = substr($uri, $separator + 1);
            }
        }
        $restRoute = self::queryParameterValue($query, 'rest_route');
        $for = self::queryParameterValue($query, '_for');
        if ($restRoute === null || $for === null) {
            return false;
        }

        $restRoute = strtolower(str_replace('\\', '/', trim($restRoute)));
        $restRoute = '/' . ltrim($restRoute, '/');
        // Jetpack may advance the REST namespace version without changing the
        // signed backup-helper contract. Keep the namespace constrained to the
        // Jetpack owner and a numeric version instead of pinning the current
        // version in the WAF.
        if (preg_match('#^/jetpack/v[0-9]+(?:\\.[0-9]+)?/backup-helper-script$#', $restRoute) !== 1
            || strtolower(trim($for)) !== 'jetpack') {
            return false;
        }

        foreach (['token', 'timestamp', 'nonce', 'body-hash', 'signature'] as $parameter) {
            $value = self::queryParameterValue($query, $parameter);
            if ($value === null || trim($value) === '') {
                return false;
            }
        }

        $timestamp = (string) self::queryParameterValue($query, 'timestamp');

        if (preg_match('/^[0-9]{1,20}$/', $timestamp) !== 1) {
            return false;
        }
        try {
            if ($this->backupAuthentication !== null) {
                return ($this->backupAuthentication)() === true;
            }
            // WordPress determines the user before inspectRequest runs at init:0.
            // Reuse Jetpack's completed authentication so the endpoint retains its nonce.
            if (!class_exists(\Automattic\Jetpack\Connection\REST_Authentication::class)
                || !class_exists(\Automattic\Jetpack\Connection\Manager::class)) {
                return false;
            }
            return \Automattic\Jetpack\Connection\REST_Authentication::is_signed_with_blog_token()
                && (new \Automattic\Jetpack\Connection\Manager())->is_connected();
        } catch (\Throwable $error) {
            return false;
        }
    }

    /**
     * @return string|null Null means the parameter is missing or duplicated.
     */
    private static function queryParameterValue(string $query, string $expectedName): ?string
    {
        $found = null;

        foreach (explode('&', $query) as $part) {
            $pieces = explode('=', $part, 2);
            $name = rawurldecode(str_replace('+', ' ', (string) ($pieces[0] ?? '')));
            if (strcasecmp($name, $expectedName) !== 0) {
                continue;
            }

            if ($found !== null) {
                return null;
            }

            $found = rawurldecode(str_replace('+', ' ', (string) ($pieces[1] ?? '')));
        }

        return $found;
    }

    /**
     * @param array<string,mixed> $rule
     * @return array<int,string>
     */
    private static function ruleFieldsForRequest(array $rule, bool $jetpackBackupRequest): array
    {
        $fields = self::ruleFields($rule);
        if (!$jetpackBackupRequest || (string) ($rule['id'] ?? '') !== 'SX-WAF-CRS-001') {
            return $fields;
        }

        return array_values(array_filter($fields, static function (string $field): bool {
            return $field !== 'body' && $field !== 'all';
        }));
    }

    /**
     * @param array<int,string> $values
     * @param array<string,bool> $seen
     */
    private static function appendUnique(array &$values, array &$seen, string $value): void
    {
        if ($value === '') {
            return;
        }

        $key = hash('sha256', $value);
        if (isset($seen[$key])) {
            return;
        }

        $seen[$key] = true;
        $values[] = $value;
    }

    /**
     * @param array<string,mixed> $rule
     * @return array<int,string>
     */
    private static function ruleFields(array $rule): array
    {
        if (isset($rule['fields']) && is_array($rule['fields'])) {
            $fields = array_values(array_filter(array_map('strval', $rule['fields'])));
        } elseif (isset($rule['field']) && (string) $rule['field'] !== '') {
            $fields = [(string) $rule['field']];
        } else {
            return ['all'];
        }

        // Signed definitions and already compiled virtual patches use the feed's field name.
        return array_map(static function (string $field): string {
            return $field === 'query' ? 'query_string' : $field;
        }, $fields);
    }

    private static function truncate(string $value, int $limit): string
    {
        return strlen($value) > $limit ? substr($value, 0, $limit) : $value;
    }

    /**
     * @param array<int,string> $fields
     * @param array<int,string> $patterns
     * @return array<string,mixed>
     */
    private static function rule(
        string $id,
        string $name,
        string $description,
        string $category,
        string $severity,
        array $fields,
        array $patterns,
        int $score,
        string $cwe,
        string $owasp,
        string $source = 'SHIELD-X managed',
        string $action = 'default'
    ): array {
        return [
            'id' => $id,
            'name' => $name,
            'description' => $description,
            'category' => $category,
            'severity' => $severity,
            'source' => $source,
            'rule_family' => 'WordPress request hardening and application security pattern families',
            'license' => 'SHIELD-X bundled rule catalog',
            'cwe' => $cwe,
            'owasp' => $owasp,
            'enabled' => true,
            'field' => implode(', ', $fields),
            'fields' => $fields,
            'patterns' => $patterns,
            'pattern_count' => count($patterns),
            'score' => $score,
            'action' => $action,
        ];
    }

    /**
     * @param array<int,string> $fields
     * @param array<int,string> $patterns
     * @return array<string,mixed>
     */
    private static function appSecRule(
        string $id,
        string $name,
        string $description,
        string $category,
        string $severity,
        array $fields,
        array $patterns,
        int $score,
        string $cwe,
        string $owasp,
        string $action = 'default'
    ): array {
        $rule = self::rule(
            $id,
            $name,
            $description,
            $category,
            $severity,
            $fields,
            $patterns,
            $score,
            $cwe,
            $owasp,
            'SHIELD-X managed, AppSec ruleset',
            $action
        );

        $rule['rule_family'] = 'SHIELD-X managed, AppSec ruleset';
        $rule['license'] = 'SHIELD-X bundled rule catalog';

        return $rule;
    }
}
