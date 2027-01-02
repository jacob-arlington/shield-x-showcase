<?php

declare(strict_types=1);

namespace ShieldX\Scanner;

defined('ABSPATH') || exit;

use ShieldX\Support\WordPressPaths;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fread,WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Bounded content scanning requires native read streams instead of whole-file buffering.

final class ScanRuleEngine
{
    private const DECODER = '(?:base64_decode|gzinflate|str_rot13|gzuncompress|gzdecode|hex2bin|strrev|convert_uudecode|rawurldecode)';
    private const DANGEROUS_CALLABLE = '(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|include|require|create_function|preg_replace)';
    public const ENGINE_VERSION = 'shieldx-scanner-0.7.0';
    private const FILE_EVALUATION_BUDGET_SECONDS = 0.1;
    /** Error suppression, brackets and short quoted text that may precede an evaluated expression. */
    private const EVAL_PREFIX = '\s*+(?:(?:[@(]|\'[^\'\r\n]{0,32}\'\s*\.|"[^"\r\n]{0,32}"\s*\.)\s*+){0,8}+';
    private const REMOTE_FETCH = '(?:file_get_contents|wp_remote_get|wp_remote_post|wp_remote_retrieve_body|curl_exec|fopen|readfile|stream_get_contents)';
    private const MAX_EVALUATED_ASSIGNMENTS = 5000;
    /** More command-named calls than any ordinary file has. They are reported without a closer look. */
    private const MAX_COMMAND_CALLS = 500;
    private const EVALUATION = '~\b(?:eval|assert|create_function)\s*\(~i';
    private const PERSISTENCE = '~\b(?:eval|assert|base64_decode|gzinflate|str_rot13|shell_exec|system|passthru|curl_exec|file_get_contents)\s*\(~i';
    /** Data of the visitor beside the usual form and address fields. */
    private const OTHER_REQUEST = '(?:\$_SERVER\s*\[\s*[\'"](?:HTTP_|(?:REDIRECT_)?(?:QUERY_STRING|REQUEST_URI|URL)|PATH_INFO|PHP_SELF|PHP_AUTH_)|\b(?:getallheaders|apache_request_headers|filter_input(?:_array)?)\s*\(|\bgetenv\s*\(\s*[\'"]HTTP_|php://input|\$GLOBALS\s*\[\s*[\'"]_(?:GET|POST|REQUEST|COOKIE|FILES)\b)';
    /** The start of a call that gets such data directly or decoded. Used when a file cannot be followed. */
    private const DIRECT_CALL = '\s*\((?:[\s@(.]|[\'"](?=php://input)|"[^"$;]{0,120}"|\'[^\';]{0,120}\'|\b(?:file_get_contents|urldecode|' . self::DECODER . ')\b)*+' . self::OTHER_REQUEST;
    /** Free memory that stays unused when PHP reads a file as tokens. */
    private const SPARE_MEMORY = 4194304;
    private const MAX_ANALYSIS_MEMORY = 134217728;
    private const MAY_EVALUATE = 'Data from a visitor may be run as PHP code. This can also be ordinary code. Check this file.';
    private const MAY_COMMAND = 'Data from a visitor may reach a system command. This can also be ordinary code. Check this file.';
    private const MAY_WRITE = 'A visitor may be able to store a file of their choice. Many good plugins have such an upload with checks. Check this file.';
    private const CRAWLER = 'googlebot|bingbot|slurp|baiduspider|yandexbot|duckduckbot|crawler|spider';
    private const DATABASE_NAME = 'pdo|sql|db|database|conn|redis|curl';

    /** @var array{0:string,1:bool,2:int,3:int} The text that isReadable() checked last, its answer, the number of tokens and at most how many errors. */
    private $lastRead = ['', true, 0, 0];

    /** @var array{0:string,1:PhpCodeFlow|null} The text that ask() read last, and what it found. */
    private $lastFlow = ['', null];

    /** @var bool */
    private $outOfTime = false;
    /** @var float Time used to tell commands from database calls. It must not shorten the time for other rules. */
    private $extraTime = 0.0;
    /** @var bool|null */
    private $systemCommand = null;

    /** True when the last file was not checked with every rule, so missing findings prove nothing. */
    public function ranOutOfTime(): bool
    {
        return $this->outOfTime;
    }

    /**
     * @param array<string,mixed> $file
     * @return array<int,array<string,mixed>>
     */
    public function evaluateFile(array $file): array
    {
        $path = self::normalizePath((string) ($file['path'] ?? ''));
        $contents = (string) ($file['contents'] ?? '');
        $issues = [];
        $deadline = microtime(true) + self::FILE_EVALUATION_BUDGET_SECONDS;
        $this->outOfTime = false;
        $this->extraTime = 0.0;
        $this->systemCommand = null;

        if (!empty($file['official_core_verified']) || !empty($file['official_plugin_verified']) || !empty($file['official_theme_verified'])) {
            return [];
        }

        if ($this->isSensitivePublicFile($path)) {
            $issues[] = $this->issue(
                'SX-SCAN-CONFIG-001',
                'sensitive_file',
                $this->sensitiveFileSeverity($path),
                'Sensitive configuration or backup file is present in a web-accessible tree.',
                $path,
                basename($path)
            );
        }

        if ($this->isDisclosureFile($path)) {
            $issues[] = $this->issue(
                'SX-SCAN-DISCLOSURE-001',
                'information_disclosure',
                'low',
                'Public metadata file can expose platform details to scanners.',
                $path,
                basename($path)
            );
        }

        $embeddedImage = !empty($file['embedded_php']) && strpos('/' . $path, '/uploads/') !== false
            && preg_match('~\.(?:jpe?g|png|gif|webp|bmp|ico|avif)$~iD', $path);
        if (($embeddedImage || $this->isExecutableUpload($path)) && !$this->isInertUploadIndex($path, $contents)) {
            $issues[] = $this->issue(
                'SX-SCAN-UPLOAD-001',
                'executable_upload',
                'high',
                $embeddedImage ? 'An image in uploads contains a PHP opening tag.' : 'Executable PHP-like file was found inside uploads.',
                $path,
                pathinfo($path, PATHINFO_EXTENSION)
            );
        }

        if ($this->isUploadExtensionEvasion($path)) {
            $issues[] = $this->issue(
                'SX-SCAN-UPLOAD-002',
                'executable_upload',
                'high',
                'Upload filename uses double extensions or executable suffix evasion.',
                $path,
                basename($path)
            );
        }

        if ($contents === '') {
            return $issues;
        }

        $phpLike = $this->isPhpLikePath($path) || !empty($file['embedded_php']);
        $trustedCompatibilityFile = $this->isTrustedWordPressCompatibilityFile($path);

        if ($phpLike && $this->loadsWrittenCode($contents)) {
            $issues[] = $this->issue('SX-SCAN-MALWARE-021', 'decoded_include_loader', 'critical',
                'Decoded or downloaded data is written to a file and loaded as PHP.', $path, 'Write followed by include or require');
        }
        if ($phpLike && !$trustedCompatibilityFile && empty($file['stream_window'])) {
            $issues = array_merge($issues, $this->indicatorFindings($path, $this->scanIndicators($contents, [])));
        }

        if ($this->isSuspiciousHtaccess($path, $contents, $file) && !$this->reviewedHeuristic($file, $path, 'SX-SCAN-CONFIG-002')) {
            $issues[] = $this->issue(
                'SX-SCAN-CONFIG-002',
                'suspicious_htaccess',
                'high',
                'A .htaccess file contains executable PHP handler, auto-prepend, or external rewrite directives.',
                $path,
                '.htaccess directive'
            );
        }

        if ($this->hasUnexpectedIniPrepend($path, $contents, $file) && !$this->reviewedHeuristic($file, $path, 'SX-SCAN-CONFIG-002')) {
            $issues[] = $this->issue(
                'SX-SCAN-CONFIG-002',
                'suspicious_php_ini',
                'high',
                'A PHP configuration file loads an unexpected file before or after every PHP request.',
                $path,
                basename($path) . ' auto-prepend directive'
            );
        }

        if ($this->fileBudgetExceeded($deadline)) {
            return $issues;
        }

        if ($this->hasWpConfigCodeExecution($path, $contents)) {
            $issues[] = $this->issue(
                'SX-SCAN-CONFIG-003',
                'suspicious_config',
                'critical',
                'wp-config.php contains dynamic execution or obfuscation indicators.',
                $path,
                'wp-config code execution marker'
            );
        }

        if ($this->fileBudgetExceeded($deadline)) {
            return $issues;
        }

        if ($phpLike && $this->isUnexpectedAdminAssetPhp($path)) {
            $issues[] = $this->issue(
                'SX-SCAN-CORE-002',
                'unexpected_core_file',
                'high',
                'PHP-like file found inside a WordPress admin asset directory.',
                $path,
                'unexpected admin asset PHP'
            );
        }

        if ($this->fileBudgetExceeded($deadline)) {
            return $issues;
        }

        $evaluated = $phpLike && !$trustedCompatibilityFile ? $this->evaluatedVariables($contents) : [];
        if ($phpLike && !$trustedCompatibilityFile && (!empty($evaluated['encoded'])
            || preg_match('~\b(?:eval|assert)\s*\(' . self::EVAL_PREFIX . self::DECODER . '\s*\(~i', $contents))) {
            $issues[] = $this->issue(
                'SX-SCAN-MALWARE-001',
                'suspicious_php',
                'critical',
                'Encoded payload is passed into a dynamic code execution function.',
                $path,
                'encoded dynamic execution'
            );
        }

        if ($this->fileBudgetExceeded($deadline)) {
            return $issues;
        }

        $completeFile = empty($file['stream_window']) || !empty($file['complete_window']);
        if ($phpLike && !$trustedCompatibilityFile && ($command = $this->commandSeverity($contents, $completeFile)) !== ''
            && !$this->reviewedHeuristic($file, $path, 'SX-SCAN-MALWARE-002')) {
            $issues[] = $this->issue(
                'SX-SCAN-MALWARE-002',
                'suspicious_php',
                $command,
                $command === 'high' ? 'Request data appears to reach an operating-system command execution function.' : self::MAY_COMMAND,
                $path,
                'request-controlled command sink'
            );
        }

        if ($this->fileBudgetExceeded($deadline)) {
            return $issues;
        }

        if ($phpLike && !$trustedCompatibilityFile && $this->hasObfuscationPattern($contents, $completeFile)) {
            $issues[] = $this->issue(
                'SX-SCAN-MALWARE-003',
                'suspicious_php',
                'medium',
                'Obfuscation pattern commonly used by webshells or malware was detected. Ordinary PDF, font or image code can contain similar text. Compare the file with the original plugin or check it before you quarantine it.',
                $path,
                'obfuscation heuristic'
            );
        }

        if ($this->fileBudgetExceeded($deadline)) {
            return $issues;
        }

        if ($phpLike && !$trustedCompatibilityFile && $this->hasWebshellIndicator($contents, $completeFile)) {
            $issues[] = $this->issue(
                'SX-SCAN-MALWARE-004',
                'webshell_indicator',
                'critical',
                'Common webshell name, control parameter, or shell-management marker was detected.',
                $path,
                'webshell heuristic'
            );
        }

        if ($this->fileBudgetExceeded($deadline)) {
            return $issues;
        }

        if ($phpLike && !$trustedCompatibilityFile && ($administrator = $this->hasHiddenAdminCreation($contents) ? 'critical' : $this->administratorSeverity($contents, $completeFile)) !== '') {
            $issues[] = $this->issue(
                'SX-SCAN-MALWARE-005',
                'hidden_admin_creator',
                $administrator,
                $administrator === 'critical' ? 'PHP code appears to create or promote administrator accounts outside a normal onboarding flow.'
                    : 'PHP code may let a visitor create an administrator account. This can also be an ordinary form with a permission check. Check this file.',
                $path,
                'administrator account creation marker'
            );
        }

        if ($phpLike && !$trustedCompatibilityFile && preg_match('~\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b~', $contents)
            && preg_match('~\b(?:wp_insert_user|wp_update_user)\s*\([^;]{0,500}[\'"]role[\'"]\s*=>\s*\$|\b(?:add_role|set_role)\s*\(\s*\$~i', $contents)) {
            $separate = $completeFile && !preg_match('~\b(?:wp_insert_user|wp_update_user)\s*\([^;]{0,500}[\'"]role[\'"]\s*=>\s*\$~i', $contents)
                && $this->ask($contents, static function (PhpCodeFlow $flow): bool { return $flow->separateRoleInputs(); });
            $issues[] = $this->issue('SX-SCAN-MALWARE-005', 'dynamic_role_assignment', $separate ? 'medium' : 'high',
                'Review the source and authorization of the role assigned to this account.', $path, 'variable role and request input');
        }

        if ($this->fileBudgetExceeded($deadline)) {
            return $issues;
        }

        $severity = $phpLike && !$trustedCompatibilityFile ? $this->seoSpamSeverity($contents, $completeFile) : '';
        if ($severity !== '') {
            $issues[] = $this->issue(
                'SX-SCAN-MALWARE-006',
                'seo_spam_injector',
                $severity,
                $severity === 'high' ? 'PHP code appears to inject hidden SEO spam links or keyword content.'
                    : 'PHP code uses a word that is also used in SEO spam. Ordinary booking or course code can look like this. Compare the file with the original plugin or check it before you quarantine it.',
                $path,
                'SEO spam injection marker'
            );
        }

        if ($this->fileBudgetExceeded($deadline)) {
            return $issues;
        }

        $severity = $phpLike && !$trustedCompatibilityFile ? $this->seoCloakingSeverity($contents, $completeFile) : '';
        if ($severity !== '') {
            $issues[] = $this->issue(
                'SX-SCAN-MALWARE-007',
                'seo_cloaking',
                $severity,
                $severity === 'high' ? 'PHP code appears to serve different content or redirects to search crawlers.'
                    : 'PHP code treats search crawlers differently from people. Ordinary statistics code can look like this. Compare the file with the original plugin or check it before you quarantine it.',
                $path,
                'crawler cloaking marker'
            );
        }

        if ($this->fileBudgetExceeded($deadline)) {
            return $issues;
        }

        if ($phpLike && !$trustedCompatibilityFile && $this->hasFakePluginHeader($path, $contents)) {
            $issues[] = $this->issue(
                'SX-SCAN-MALWARE-008',
                'fake_plugin_header',
                'medium',
                'A WordPress plugin header appears outside a normal plugin directory.',
                $path,
                'unexpected plugin header'
            );
        }

        if ($this->fileBudgetExceeded($deadline)) {
            return $issues;
        }

        if ($phpLike && !$trustedCompatibilityFile && $this->hasMaliciousCronRegistration($contents)) {
            $issues[] = $this->issue(
                'SX-SCAN-MALWARE-009',
                'malicious_cron',
                'high',
                'PHP code appears to register cron persistence with suspicious payload behavior.',
                $path,
                'suspicious cron persistence'
            );
        }

        if ($this->fileBudgetExceeded($deadline)) {
            return $issues;
        }

        if ($phpLike && !$trustedCompatibilityFile && (!empty($evaluated['remote']) || $this->hasRemoteLoader($contents))) {
            $issues[] = $this->issue(
                'SX-SCAN-MALWARE-010',
                'remote_loader',
                'critical',
                'PHP code appears to fetch remote code or payloads and execute or include them.',
                $path,
                'remote payload loader'
            );
        }

        if ($this->fileBudgetExceeded($deadline)) {
            return $issues;
        }

        if ($phpLike && !$trustedCompatibilityFile && $this->hasVariableFunctionExecution($contents)) {
            $issues[] = $this->issue(
                'SX-SCAN-MALWARE-011',
                'variable_function_execution',
                'high',
                'Request-controlled data appears to select a PHP function for dynamic execution.',
                $path,
                'request-controlled function dispatch'
            );
        }

        if ($this->fileBudgetExceeded($deadline)) {
            return $issues;
        }

        if ($phpLike && !$trustedCompatibilityFile && $this->isPersistencePath($path) && ($persistence = $this->persistenceSeverity($contents, $completeFile)) !== ''
            && !$this->reviewedHeuristic($file, $path, 'SX-SCAN-PERSISTENCE-001')) {
            $issues[] = $this->issue(
                'SX-SCAN-PERSISTENCE-001',
                'persistence_indicator',
                $persistence,
                $persistence === 'high' ? 'Must-use plugin or drop-in contains obfuscated, remote-load, or command-execution behavior.'
                    : 'Must-use plugin or drop-in has code or text that looks like a file read, a decoder or a command. This can be ordinary code. Check this file.',
                $path,
                'persistent execution path'
            );
        }

        return $issues;
    }

    /** Site code may attest one reviewed signal on a small, complete file.
     * Never accept a caller-supplied digest or match a partial stream.
     */
    private function reviewedHeuristic(array $file, string $path, string $rule): bool
    {
        if (!defined('SHIELDX_REVIEWED_HEURISTICS') || !is_array(SHIELDX_REVIEWED_HEURISTICS)
            || (!empty($file['stream_window']) && empty($file['complete_window']))) {
            return false;
        }
        $expected = SHIELDX_REVIEWED_HEURISTICS[$path][$rule] ?? null;
        $contents = (string) ($file['contents'] ?? '');
        return is_string($expected) && strlen($contents) <= 262144
            && hash_equals($expected, hash('sha256', $contents));
    }

    /**
     * Evaluate a text file incrementally so a single large file cannot make
     * scanner memory grow with its total size. Chunks overlap at a small
     * boundary to preserve signatures split across reads, and duplicate
     * path-level findings are collapsed before they are returned.
     *
     * @param array<string,mixed> $file
     * @return array<int,array<string,mixed>>
     */
    public function evaluateFileStream(array $file, ?float $deadline = null): array
    {
        $progress = $this->evaluateFileStreamProgress($file, $deadline, 0);

        return isset($progress['issues']) && is_array($progress['issues']) ? $progress['issues'] : [];
    }

    /**
     * Evaluate a stream from a durable byte cursor. The cursor is inclusive
     * of all bytes already inspected; a bounded overlap is reread on resume
     * so signatures split across invocation boundaries are still detected.
     *
     * @param array<string,mixed> $file
     * @return array{issues:array<int,array<string,mixed>>,next_offset:int,complete:bool}
     */
    public function evaluateFileStreamProgress(array $file, ?float $deadline = null, int $startOffset = 0): array
    {
        $path = (string) ($file['content_stream_path'] ?? '');
        if ($path === '') {
            $issues = $this->evaluateFile($file);

            return [
                'issues' => $issues,
                'next_offset' => 0,
                'complete' => !$this->outOfTime,
            ];
        }
        $this->outOfTime = false;
        $outOfTime = false;
        $failure = ['issues' => [], 'next_offset' => $startOffset, 'complete' => false, 'read_failed' => true];
        if (!is_file($path) || !is_readable($path)) {
            return $failure;
        }

        // This is a transport chunk size, not a total scan limit.
        $chunkBytes = 262144;
        $overlapBytes = 8192;
        $fileSize = @filesize($path);
        if (!is_int($fileSize) || $fileSize < 0 || (isset($file['content_stream_size']) && (int) $file['content_stream_size'] !== $fileSize)) {
            return $failure;
        }
        $startOffset = max(0, min($fileSize, $startOffset));
        $readOffset = max(0, $startOffset - $overlapBytes);
        $handle = fopen($path, 'rb');
        if (!is_resource($handle)) {
            return $failure;
        }

        $issues = [];
        $seen = [];
        $overlap = '';
        $flags = (array) ($file['scan_indicators'] ?? []);
        $relative = self::normalizePath((string) ($file['path'] ?? ''));
        $inspect = ($this->isPhpLikePath($relative) || !empty($file['embedded_php'])) && !$this->isTrustedWordPressCompatibilityFile($relative)
            && empty($file['official_core_verified']) && empty($file['official_plugin_verified']) && empty($file['official_theme_verified']);
        $chunks = 0;
        $nextOffset = $startOffset;
        $complete = $startOffset >= $fileSize;
        try {
            if (fseek($handle, $readOffset) !== 0) {
                return $failure;
            }

            while (!feof($handle)) {
                // Hashing can exhaust the batch budget before this stream opens.
                // Inspect one bounded chunk so the same byte cursor cannot starve.
                if ($chunks > 0 && $deadline !== null && microtime(true) >= $deadline) {
                    break;
                }
                $chunkOffset = ftell($handle);
                if (!is_int($chunkOffset)) {
                    $chunkOffset = $readOffset;
                }
                $chunk = fread($handle, $chunkBytes);
                if (!is_string($chunk) || $chunk === '') {
                    if (!is_string($chunk) || $nextOffset < $fileSize) {
                        return $failure;
                    }
                    $complete = true;
                    break;
                }

                $window = $overlap . $chunk;
                $completeWindow = $chunkOffset === 0 && strlen($window) === $fileSize;
                if ($inspect) {
                    $flags = $this->scanIndicators($window, $flags, strlen($overlap) + max(0, $startOffset - $chunkOffset), $completeWindow);
                }
                $windowFile = $file;
                $windowFile['stream_window'] = true;
                $windowFile['complete_window'] = $completeWindow;
                $windowFile['contents'] = $window;
                $windowFile['content_stream'] = false;
                foreach ($this->evaluateFile($windowFile) as $issue) {
                    if (($issue['rule_id'] ?? '') === 'SX-SCAN-MALWARE-002') {
                        $flags['followed command'] = 'reported';
                    }
                    $fingerprint = wp_json_encode([
                        (string) ($issue['rule_id'] ?? ''),
                        (string) ($issue['affected_path'] ?? $issue['path'] ?? ''),
                        (string) ($issue['evidence'] ?? ''),
                    ], JSON_UNESCAPED_SLASHES);
                    $fingerprint = is_string($fingerprint) ? $fingerprint : serialize($issue);
                    if (!isset($seen[$fingerprint])) {
                        $seen[$fingerprint] = true;
                        $issues[] = $issue;
                    }
                }
                $outOfTime = $outOfTime || $this->outOfTime;
                $overlap = strlen($window) > $overlapBytes ? substr($window, -$overlapBytes) : $window;
                $chunks++;
                $nextOffset = max($nextOffset, min($fileSize, $chunkOffset + strlen($chunk)));
                if ($nextOffset >= $fileSize) {
                    $complete = true;
                    break;
                }
            }
        } finally {
            fclose($handle);
            $this->lastFlow = ['', null];
        }
        $this->outOfTime = $outOfTime;

        if ($chunks === 0) {
            return [
                'issues' => [],
                'next_offset' => $nextOffset,
                'complete' => $complete,
            ];
        }

        return [
            'issues' => $complete && $inspect ? array_merge($issues, $this->indicatorFindings($relative, $flags)) : $issues,
            'scan_indicators' => $flags,
            'next_offset' => $nextOffset,
            // Without every rule the result cannot show that an earlier finding is gone.
            'complete' => $complete && !$outOfTime,
        ];
    }

    /** Store bounded indicator names across scan windows. Never persist source text. */
    private function scanIndicators(string $contents, array $previous, int $overlap = 0, bool $completeFile = true): array
    {
        $patterns = [
            'request data' => '~\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER|SESSION|ENV)\b|php://input~i',
            'request' => '~\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|php://input|\bgetallheaders\s*\(~i',
            'dynamic PHP evaluation' => self::EVALUATION,
            'dynamic include' => '~\b(?:include|require)(?:_once)?\s*\(?\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)|[\'"](?:php://|data:))~i',
            'shell interpolation' => '~\x60[^\x60\r\n]{0,240}\$[^\x60\r\n]{0,240}\x60~',
            'dangerous callback' => '~\b(?:array_map|array_filter|array_walk(?:_recursive)?|array_reduce|u[ak]?sort|register_shutdown_function|register_tick_function|ob_start|preg_replace_callback|header_register_callback|forward_static_call(?:_array)?)\s*\([^;]{0,160}[\'"](?:system|exec|assert|shell_exec|passthru)[\'"]~i',
            'request-driven write' => '~\b(?:move_uploaded_file|file_put_contents)\s*\([^;]{0,320}\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b~i',
            'conditional authentication' => '~\bif\s*\([^;{}]{0,180}\$_(?:GET|POST|REQUEST|COOKIE)[^;]{0,240}\b(?:wp_set_auth_cookie|wp_set_current_user|wp_signon)\s*\(~is',
            'encoded callable' => '~(\$[a-z_]\w*)\s*=\s*(?:[\'"][a-z]{2,7}[\'"]\s*\.\s*[\'"][a-z]{2,7}[\'"]|"(?:\\\\x[0-9a-f]{2}){3}"|"(?:[^"\\\\]{0,32}\\\\(?:x[0-9a-f]{2}|[0-7]{1,3})){4,}[^"]{0,32}")\s*;[^{}]{0,512}?(?:\1\s*\(|(?:call_user_func(?:_array)?|array_map)\s*\(\s*\1\b)~is',
            'decoder chain' => '~\b' . self::DECODER . '\s*\(\s*' . self::DECODER . '\s*\(~i',
        ];
        $flags = array_intersect_key($previous, $patterns + ['followed evaluation' => '', 'followed command' => '']);
        foreach ($patterns as $key => $pattern) {
            if (!empty($flags[$key]) || !preg_match($pattern, $contents, $match)) {
                continue;
            }
            // Backticks in documentation and quoted SQL are not PHP operators.
            // Retain the conservative match when lexical context is incomplete.
            if ($key === 'shell interpolation' && $completeFile
                && preg_match('~\A<\?php\s~i', $contents) && $this->isReadable($contents)
                && !in_array(chr(96), token_get_all($contents), true)) {
                continue;
            }
            $flags[$key] = true;
        }
        $flags = $this->followedIndicators($contents, $flags, $completeFile);
        $flags = $this->escapedCallableIndicators($contents, $previous, $flags, $overlap);
        return $this->inlineScriptIndicators($contents, $previous, $flags, $overlap);
    }

    /**
     * The only place where the analysis changes these indicators. It lowers one, when only comments, page text or methods are left of it, and
     * adds its own findings under other names, so that they never raise or lower what the patterns found.
     */
    private function followedIndicators(string $contents, array $flags, bool $completeFile): array
    {
        $level = '';
        if ($completeFile && !empty($flags['request']) && !empty($flags['dynamic PHP evaluation'])
            && ($level = $this->ask($contents, static function (PhpCodeFlow $flow): string { return $flow->level(self::EVALUATION); }) ?? 'high') !== 'high') {
            unset($flags['dynamic PHP evaluation']);
        }
        $flow = $completeFile ? $this->requestFlow($contents) : null;
        if ($completeFile && !empty($flags['decoder chain']) && !empty($flags['request'])
            && !preg_match('~\b(?:eval|assert|create_function|include|require|include_once|require_once|file_put_contents|fwrite|fputs|exec|system|shell_exec|passthru|popen|proc_open|call_user_func\w*|array_map)\b|\$\w+\s*\(~i', $contents)
            && preg_match('~\b' . self::DECODER . '\s*\(\s*' . self::DECODER . '\s*\(\s*(?:"[a-z0-9+/=]+"|\x27[a-z0-9+/=]+\x27)\s*\)\s*\)~i', $contents)
            && preg_match_all('~\b' . self::DECODER . '\s*\(~i', $contents) === 2
            && $this->ask($contents, static function (PhpCodeFlow $analysis): bool { return $analysis->isComplete(); })) {
            unset($flags['decoder chain']);
        }
        $evaluation = $flow['evaluation'] ?? '';
        $followed = array_filter(['followed evaluation' => $evaluation === '' ? $level : $evaluation, 'followed write' => $flow['write'] ?? '']);
        if (empty($flow['complete']) && preg_match('~(?<![>:$\w])(?:eval|assert|create_function)' . self::DIRECT_CALL . '~i', $contents) === 1) {
            $followed += ['followed evaluation' => 'medium'];
        }
        if (!$completeFile && empty($flags['followed command']) && $this->hasDirectCommand($contents)) {
            $followed['followed command'] = 'medium';
        }

        return $followed + $flags;
    }

    /** A command that gets data of the visitor directly, for a file that cannot be followed. A comment can look the same. */
    private function hasDirectCommand(string $contents): bool
    {
        return preg_match('~(?<![>:$\w])(?:shell_exec|system|passthru|proc_open|popen|(?:pcntl_)?exec)' . self::DIRECT_CALL . '~i', $contents) === 1;
    }

    /**
     * Where data of the visitor goes. Null also when the file has no words that could give a new finding. Most files are like that.
     *
     * @return array{evaluation:string,command:string,write:string,complete:bool}|null
     */
    private function requestFlow(string $contents): ?array
    {
        $names = '~\b(?:eval|assert|create_function|shell_exec|system|passthru|proc_open|popen|(?:pcntl_)?exec)';
        $called = '\b(?=\s*(?:[(\'"#]|/[*/]|\\\\[\'"]))';
        $other = preg_match('~\$_SERVER\b|\$GLOBALS\b|php://input|\b(?:getenv|getallheaders|apache_request_headers|filter_input(?:_array)?)\s*\(~i', $contents) === 1;
        // With the usual request data, the patterns miss only a comment between the name and the bracket.
        $command = !$other ? $names . '\s*(?:#|/[*/])~i' : $names . $called . '|^(?!\s*(?:\*|//))[^\r\n\x60]*+(?:\x60[^\x60\r\n$]*+\x60[^\r\n\x60]*+)*+\x60[^\x60]{0,240}\$|\$\w+\s*\(\s*(?:\$_SERVER|\$GLOBALS)~im';
        $write = $other || preg_match('~\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b~i', $contents) === 1 ? '~\b(?:move_uploaded_file|copy|file_put_contents|fwrite|fputs)' . $called . '~i' : '';

        $indirect = preg_match('~\$\{|\b(?:extract|parse_str)\s*\(|\$\w+\s*\(~', $contents)
            && preg_match('~\$\{|\$_(?:GET|POST|COOKIE|REQUEST|FILES)\b~', $contents);
        if (!$indirect && preg_match($command, $contents) !== 1 && ($write === '' || preg_match($write, $contents) !== 1)) {
            return null;
        }

        return $this->ask($contents, static function (PhpCodeFlow $flow): array {
            return ['evaluation' => $flow->severity('evaluation'), 'command' => $flow->severity('command'), 'write' => $flow->severity('write'), 'complete' => $flow->isComplete()];
        });
    }

    /**
     * The answer to a question about the code, or null when PHP cannot read the text quickly, or when it has no PHP code.
     *
     * @return mixed
     */
    private function ask(string $contents, callable $question)
    {
        $started = microtime(true);
        $extra = $this->extraTime;
        try {
            if ($contents !== $this->lastFlow[0]) {
                $this->lastFlow = [$contents, null];
                if (strpos($contents, '<?') !== false && $this->isReadable($contents) && $this->hasMemoryToFollow($contents)) {
                    $this->lastFlow[1] = new PhpCodeFlow($contents, memory_get_usage() + min($this->freeMemory(), self::MAX_ANALYSIS_MEMORY));
                }
            }

            return $this->lastFlow[1] === null ? null : $question($this->lastFlow[1]);
        } catch (\Throwable $error) {
            // One unusual file must not stop the scan. The patterns check it.
            $this->lastFlow[1] = null;

            return null;
        } finally {
            $this->extraTime = $extra + microtime(true) - $started;
        }
    }

    /** PHP cannot continue after it runs out of memory. A file with very many small parts then gets the wider patterns. */
    private function hasMemoryToFollow(string $contents): bool
    {
        return $this->fitsInMemory($this->lastRead[2], strlen($contents), PHP_VERSION_ID < 80200 ? 800 : 450, $this->lastRead[3]);
    }

    private function fitsInMemory(int $tokens, int $length, int $each, int $errors): bool
    {
        return $tokens * $each + $errors * $this->errorMemory() + 2 * $length < $this->freeMemory();
    }

    /** For each error in the code PHP keeps a list of all functions that are running. Measured, with a few more for the callers. */
    private function errorMemory(): int
    {
        $running = count((new \Exception())->getTrace()) + 6;

        return PHP_VERSION_ID < 80200 ? 2500 + 900 * $running : 1500 + 700 * $running;
    }

    /** At most this many places can be such an error. */
    private function possibleErrors(string $part): int
    {
        // Brackets without a partner are errors since PHP 8.0.
        return (int) preg_match_all('~' . (PHP_VERSION_ID < 80000 ? '' : '[)\]}]|') . '<<<|\\\\u\{|(?<![\w.])0[0-9_]*[89]~', $part);
    }

    /** The same, counted more exactly in the parts that PHP found. @param array<int,mixed> $tokens */
    private function readErrors(array $tokens): int
    {
        $errors = 0;
        $open = [];
        foreach ($tokens as $token) {
            $text = is_array($token) ? $token[1] : $token;
            if ($text === '(' || $text === '[' || $text === '{' || $text === '${' || $text === '#[') {
                $open[] = $text[-1];
            } elseif ($text === ')' || $text === ']' || $text === '}') {
                $errors += (int) (array_pop($open) !== [')' => '(', ']' => '[', '}' => '{'][$text]);
            } elseif (is_array($token)) {
                $errors += (int) ($token[0] === T_START_HEREDOC || preg_match('~^0[0-9_]*[89][0-9_]*$~D', $text) === 1)
                    + (strpos($text, '\\u{') === false ? 0 : (int) preg_match_all('~\\\\u\{(?!0*(?:[0-9a-f]{1,5}|10[0-9a-f]{4})\})~i', $text));
            }
        }

        return $errors;
    }

    private function freeMemory(): int
    {
        if (preg_match('~^\s*(\d+)\s*([kmg]?)~i', (string) ini_get('memory_limit'), $limit) !== 1 || (int) $limit[1] === 0) {
            return PHP_INT_MAX;
        }

        return (int) min(PHP_INT_MAX, $limit[1] * ['' => 1, 'k' => 1024, 'm' => 1048576, 'g' => 1073741824][strtolower($limit[2])]) - memory_get_usage() - self::SPARE_MEMORY;
    }

    /** Track callable assignments in file order. Store bounded variable fingerprints across scan windows. */
    private function escapedCallableIndicators(string $contents, array $previous, array $flags, int $overlap): array
    {
        $variables = (array) ($previous['encoded variables'] ?? []);
        $level = (int) ($previous['escaped callable level'] ?? 0);
        if ($level < 2 && ($variables || preg_match('~\\\\(?:x[0-9a-f]{2}|[0-7]{3})|\bchr\s*\(|[\'"]' . self::DANGEROUS_CALLABLE . '[\'"]~i', $contents))) {
            $variable = '\$[a-z_][a-z0-9_]*';
            $char = 'chr\s*\(\s*(?:0x[0-9a-f]{1,2}|\d{1,3})\s*\)';
            $plain = '(?<quote>[\'"])(?<plain>' . self::DANGEROUS_CALLABLE . ')\k<quote>\s*;';
            $assignment = '(?<assigned>' . $variable . ')\s*=(?!=|>)\s*(?:' . $plain . '|"(?<literal>(?:\\\\.|[^"\\\\])++)"|(?<chain>' . $char . '(?:\s*\.\s*' . $char . '){3,32}))?';
            $first = '(?:call_user_func(?:_array)?|array_map|register_shutdown_function)\s*\(\s*';
            $second = '(?:array_filter|usort)\s*\(\s*(?:[^,;()]|\([^()]{0,96}\)){1,32},\s*';
            $pattern = '~' . $assignment . '|\b(?:' . $first . '|' . $second . '|new\s+)(?<callback>' . $variable . ')\b|(?<direct>' . $variable . ')\s*\(~i';
            $offset = 0;
            while (preg_match($pattern, $contents, $match, PREG_OFFSET_CAPTURE, $offset)) {
                $offset = $match[0][1] + strlen($match[0][0]);
                if ($offset <= $overlap) {
                    continue;
                }
                if (!empty($match['assigned'][0])) {
                    $key = md5($match['assigned'][0]);
                    unset($variables[$key]);
                    $decoded = $match['plain'][0] ?? '';
                    if (!empty($match['chain'][0])) {
                        preg_match_all('~\(\s*(0x[0-9a-f]{1,2}|\d{1,3})~i', $match['chain'][0], $bytes);
                        foreach ($bytes[1] as $byte) {
                            $decoded .= chr(stripos($byte, '0x') === 0 ? (int) hexdec($byte) : (int) $byte);
                        }
                    } elseif (!empty($match['literal'][0])) {
                        $literal = $match['literal'][0];
                        if (preg_match_all('~\\\\(?:x[0-9a-f]{2}|[0-7]{3})~i', $literal) >= 4) {
                            $decoded = stripcslashes($literal);
                        }
                    }
                    if ($decoded !== '') {
                        if (count($variables) >= 128) {
                            array_shift($variables);
                        }
                        $variables[$key] = preg_match('~^' . self::DANGEROUS_CALLABLE . '$~iD', $decoded) ? 2 : 1;
                    }
                } else {
                    $name = !empty($match['callback'][0]) ? $match['callback'][0] : $match['direct'][0];
                    $level = max($level, (int) ($variables[md5($name)] ?? 0));
                    if ($level === 2) {
                        break;
                    }
                }
            }
        }
        if ($variables && $level < 2) {
            $flags['encoded variables'] = $variables;
        }
        if ($level) {
            $flags['escaped callable level'] = $level;
        }
        return $flags;
    }

    /** Carry only booleans between windows; capture and sink must belong to one inline element. */
    private function inlineScriptIndicators(string $contents, array $previous, array $flags, int $overlap): array
    {
        if (!empty($previous['inline capture and sink'])) {
            $flags['inline capture and sink'] = true;
            return $flags;
        }
        $inside = !empty($previous['inside inline script']);
        $capture = !empty($previous['script capture']);
        $sink = !empty($previous['script sink']);
        $start = 0;
        $tags = [];
        preg_match_all('~</?script\b[^>]{0,2048}>~i', $contents, $tags, PREG_OFFSET_CAPTURE);
        $boundaries = $tags[0] ?? [];
        $boundaries[] = ['', strlen($contents)];
        foreach ($boundaries as [$tag, $offset]) {
            if ($inside && $offset > $overlap) {
                $script = substr($contents, $start, $offset - $start);
                $capture = $capture || (bool) preg_match('~\bdocument\.forms\b|\baddEventListener\s*\(\s*[\'"]submit[\'"]|\bonsubmit\b|\bquerySelector\s*\(\s*[\'"][^\'"]{0,160}(?:input|form|\#card|cvv|password)|\bFormData\s*\(|\.value\b(?!\s*=(?!=))~i', $script);
                $sink = $sink || $this->hasScriptSink($script);
                if ($capture && $sink) {
                    $flags['inline capture and sink'] = true;
                    return $flags;
                }
            }
            $start = $offset + strlen($tag);
            if ($tag !== '' && $start > $overlap) {
                $inside = $tag[1] !== '/' && !preg_match('~\s+src\s*=~i', $tag);
                $capture = false;
                $sink = false;
            }
        }
        if ($inside) {
            $flags['inside inline script'] = true;
            $flags['script capture'] = $capture;
            $flags['script sink'] = $sink;
        }
        return $flags;
    }

    private function hasScriptSink(string $script): bool
    {
        $destinations = [];
        $network = '~(?:\b(?:fetch|WebSocket|navigator\.sendBeacon)\s*\(|\bnew\s+Image\s*\([^)]*\)\s*\.src\s*=|(?:\bnew\s+(?:Image|XMLHttpRequest)\s*\(|\bcreateElement\s*\(\s*[\'"](?:script|img)[\'"])[\s\S]{0,256}?(?:\.src\s*=|\.open\s*\(\s*[^,]+,))\s*(?:([\'"])([^\'"]*)\1(\s*\+)?|([a-z_$][\w$]*))~i';
        if (preg_match_all($network, $script, $destinations, PREG_SET_ORDER)) {
            $home = wp_parse_url(home_url('/'), PHP_URL_HOST);
            foreach ($destinations as $match) {
                if (!empty($match[4])) {
                    return true;
                }
                $host = wp_parse_url($match[2], PHP_URL_HOST);
                if (is_string($home) && is_string($host) && strcasecmp($home, $host) !== 0) {
                    return true;
                }
                if (!empty($match[3]) && !is_string($host) && in_array(strtolower($match[2]), ['', 'http:', 'https:', 'https://', 'http://', '//'], true)) {
                    return true;
                }
            }
            return false;
        }
        return (bool) preg_match('~\b(?:btoa|atob|eval|String\.fromCharCode)\s*\(~i', $script);
    }

    private function indicatorFindings(string $path, array $flags): array
    {
        $families = [
            'dynamic PHP evaluation' => ['012', 'CWE-95'],
            'dynamic include' => ['013', 'CWE-98'],
            'shell interpolation' => ['014', 'CWE-78'],
            'dangerous callback' => ['015', 'CWE-94'],
            'request-driven write' => ['016', 'CWE-73'],
            'conditional authentication' => ['017', 'CWE-287'],
            'encoded callable' => ['018', 'CWE-94'],
            'decoder chain' => ['019', 'CWE-506'],
        ];
        $issues = [];
        if (empty($flags['request'])) {
            $families = [];
        }
        if (!empty($flags['inline capture and sink']) && preg_match('~(?:^|/)wp-content/(?:themes|mu-plugins)/.+\.php$~i', $path)) {
            $families['inline capture and sink'] = ['020', 'CWE-359'];
        }
        if (!empty($flags['escaped callable level']) && !empty($flags['request data'])) {
            unset($families['encoded callable']);
            $families['escaped callable level'] = ['018', 'CWE-94'];
        }
        foreach ($families as $signal => [$id, $cwe]) {
            if (!empty($flags[$signal])) {
                $issue = $this->issue('SX-SCAN-MALWARE-' . $id, 'correlated_malware_indicators',
                    $signal === 'escaped callable level' && $flags[$signal] === 2 ? 'critical' : 'high',
                    'Review correlated code indicators in this file.', $path,
                    $id === '018' ? 'request input and indirect callable' : ($id === '020' ? $signal : 'request input and ' . $signal));
                $issue['cwe'] = $cwe;
                $issue['owasp'] = $id === '017' ? 'A07:2021' : ($id === '020' ? 'A04:2021' : 'A03:2021');
                $issues[] = $issue;
            }
        }
        // Findings of the analysis, only for a rule that found nothing itself.
        $found = array_column($issues, 'rule_id');
        foreach (['followed evaluation' => ['012', 'CWE-95', self::MAY_EVALUATE], 'followed command' => ['002', 'CWE-78', self::MAY_COMMAND], 'followed write' => ['016', 'CWE-73', self::MAY_WRITE]] as $signal => [$id, $cwe, $text]) {
            $severity = $flags[$signal] ?? '';
            if (in_array($severity, ['high', 'medium'], true) && !in_array('SX-SCAN-MALWARE-' . $id, $found, true)) {
                $issue = $this->issue('SX-SCAN-MALWARE-' . $id, 'correlated_malware_indicators', $severity, $severity === 'high' ? 'Review correlated code indicators in this file.' : $text, $path, $signal);
                $issues[] = $issue + ['cwe' => $cwe, 'owasp' => 'A03:2021'];
            }
        }
        return $issues;
    }

    private function fileBudgetExceeded(float $deadline): bool
    {
        $this->outOfTime = microtime(true) >= $deadline + $this->extraTime;

        return $this->outOfTime;
    }

    /**
     * @param array<int,array<string,mixed>> $files
     * @return array<string,mixed>
     */
    public function scanFiles(array $files): array
    {
        $issues = [];
        $scanned = 0;

        foreach ($files as $file) {
            if (!is_array($file)) {
                continue;
            }

            $scanned++;
            foreach ($this->evaluateFile($file) as $issue) {
                $issues[] = $issue;
            }
        }

        return [
            'engine_version' => self::ENGINE_VERSION,
            'files_total' => count($files),
            'files_scanned' => $scanned,
            'issues' => $issues,
        ];
    }

    public static function normalizePath(string $path): string
    {
        $path = str_replace('\\', '/', $path);
        $path = preg_replace('~/+~', '/', $path) ?: $path;

        return ltrim($path, '/');
    }

    /**
     * @return array<int,string>
     */
    public function retiredFalsePositivePaths(): array
    {
        return [
            'wp-includes/js/plupload/wp-plupload.js',
            'wp-includes/class-snoopy.php',
        ];
    }

    private function isSensitivePublicFile(string $path): bool
    {
        $basename = strtolower(basename($path));

        if (strpos($path, '/.git/') !== false || strpos($path, '.git/') === 0) {
            return true;
        }

        if (preg_match('~^\.env(?:\..{1,80})?$~i', $basename)) {
            return true;
        }

        return (bool) preg_match(
            '~^(?:wp-config\.php\.(?:bak|old|orig|save|swp|txt|zip|tar|gz)|(?:config|database|db)\.(?:bak|old|sql|zip|tar|gz)|debug\.log)$~i',
            $basename
        );
    }

    private function sensitiveFileSeverity(string $path): string
    {
        $basename = strtolower(basename($path));

        if ($basename === '.env' || strpos($basename, 'wp-config.php.') === 0 || strpos($path, '/.git/') !== false) {
            return 'critical';
        }

        return 'high';
    }

    private function isDisclosureFile(string $path): bool
    {
        $basename = strtolower(basename($path));

        if (in_array($basename, ['phpinfo.php', 'info.php'], true)) {
            return true;
        }

        return strpos(WordPressPaths::corePath($path) ?: $path, '/') === false && in_array($basename, ['readme.html', 'license.txt'], true);
    }

    private function isInertUploadIndex(string $path, string $contents): bool
    {
        return basename($path) === 'index.php' && strlen($contents) <= 128
            && preg_match('~\A<\?php(?:\s+// Silence is golden\.)?\s*\z~D', $contents) === 1;
    }

    private function isExecutableUpload(string $path): bool
    {
        if (strpos('/' . $path, '/uploads/') === false) {
            return false;
        }

        return (bool) preg_match('~\.(?:php[0-9]?|phtml|pht|phps|phar|inc|shtml|cgi)$~i', $path);
    }

    private function isUploadExtensionEvasion(string $path): bool
    {
        if (strpos('/' . $path, '/uploads/') === false) {
            return false;
        }

        return (bool) preg_match('~\.(?:php[0-9]?|phtml|pht|phps|phar|shtml|cgi)\.(?:jpe?g|png|gif|webp|txt|pdf|zip)$~i', $path)
            || (bool) preg_match('~\.(?:jpe?g|png|gif|webp|txt|pdf)\.(?:php[0-9]?|phtml|pht|phps|phar|shtml|cgi)$~i', $path);
    }

    /** @param array<string,mixed> $file */
    private function isSuspiciousHtaccess(string $path, string $contents, array $file): bool
    {
        if (strtolower(basename($path)) !== '.htaccess') {
            return false;
        }

        // Apache joins a line that ends in a backslash with the next one, even inside a word.
        $joined = preg_replace('~\\\\\r?\n~', '', $contents);
        $contents = $this->withoutKnownGoodHtaccessAutoPrepend(is_string($joined) ? $joined : $contents, $file);
        // Comment lines have no effect, so they must not decide what a real line means.
        $active = preg_replace('~^[ \t\r\f\v]*+\#[^\n]*+~m', '', $contents);
        $active = is_string($active) ? $active : $contents;

        return $this->mapsUnexpectedPhpHandler($active)
            // Uploads must not run PHP, so there even an ordinary PHP mapping is unexpected.
            || (strpos('/' . $path, '/uploads/') !== false && preg_match('~\b(?:AddType|AddHandler|SetHandler)\s+["\']?application/x-httpd-php~i', $active))
            || (bool) preg_match('~\b(?:auto_prepend_file|auto_append_file)\b~i', $contents)
            || $this->hasExternalRewrite($active)
            || (bool) preg_match('~\bbase64_decode\s*\(|FilesMatch\s+["]?\.\*\.(?:php|phtml|pht|phps|phar)~i', $contents);
    }

    /** Hosting panels map only PHP extensions to the PHP handler. Any other extension, or no limit at all, is unexpected. */
    private function mapsUnexpectedPhpHandler(string $contents): bool
    {
        if (!preg_match_all('~(AddType|AddHandler|SetHandler)\s+["\']?application/x-httpd-php[^\s"\']*["\']?([^\n]*)~i', $contents, $handlers, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            return false;
        }
        foreach ($handlers as $handler) {
            if (strcasecmp($handler[1][0], 'SetHandler') === 0) {
                // Only a tag at the start of a line opens a block. The same text can also stand inside a value.
                $before = substr($contents, 0, $handler[0][1]);
                $open = $this->lastDirective($before, '<Files');
                $block = $open === null ? '' : substr($before, $open);
                if (stripos($block, '</Files') !== false
                    || !preg_match('~^<FilesMatch\s+["\']?(?:\.\+|\^\.\*|\^\.\+)?\\\\\.\(?(?:\?:)?(?:php[0-9]*|phtml)(?:\[[0-9-]+\])?\??(?:\|(?:php[0-9]*|phtml)(?:\[[0-9-]+\])?\??)*\)?\$["\']?\s*>~i', $block)) {
                    return true;
                }
                continue;
            }
            $extensions = preg_split('~\s+~', trim($handler[2][0]), -1, PREG_SPLIT_NO_EMPTY);
            if (!$extensions) {
                return true;
            }
            foreach ($extensions as $extension) {
                if (!preg_match('~^["\']?\.?(?:php[0-9]*|phtml)["\']?$~iD', $extension)) {
                    return true;
                }
            }
        }

        return false;
    }

    /** A redirect to this site, including the host the visitor asked for, is ordinary HTTPS or www handling. */
    private function hasExternalRewrite(string $contents): bool
    {
        if (!preg_match_all('~RewriteRule\s+\S{1,512}\s+["\']?https?://([^/\s?\#"\']*)~i', $contents, $rules, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            return false;
        }
        $own = [];
        foreach (['home_url', 'site_url'] as $function) {
            $host = function_exists($function) ? wp_parse_url($function('/'), PHP_URL_HOST) : null;
            if (is_string($host) && $host !== '') {
                $own[] = preg_replace('~^www\.~i', '', strtolower($host));
            }
        }
        foreach ($rules as $rule) {
            // REQUEST_URI always starts with a slash, so it cannot extend the host.
            $host = preg_replace('~%\{request_uri\}.*$~D', '', strtolower($rule[1][0]));
            $host = preg_replace('~:[0-9]{1,5}$~D', '', (string) $host);
            $host = preg_replace('~^www\.~', '', (string) $host);
            if (in_array($host, ['%{http_host}', '%{server_name}'], true) || in_array($host, $own, true)) {
                continue;
            }
            // "%1" is the visitor's host only when the nearest condition captured it.
            $before = substr($contents, 0, $rule[0][1]);
            $condition = $this->lastDirective($before, 'RewriteCond');
            if ($host === '%1' && $condition !== null && stripos(substr($before, $condition), 'RewriteRule') === false
                // With [OR], the text can come from the condition before it instead.
                && !preg_match('~\([^\n]*\[[^\]\n]*\b(?:OR|ornext)\b[^\]\n]*\]\s*$~iD', substr($before, 0, $condition))
                && preg_match('~^RewriteCond\s+%\{HTTP_HOST\}\s+\^(?:\(\?:)?www\\\\?\.\)?\??\(~i', substr($before, $condition))) {
                continue;
            }
            return true;
        }

        return false;
    }

    /** Offset of the last line that starts with this directive. */
    private function lastDirective(string $before, string $directive): ?int
    {
        $before = strtolower($before);
        $directive = strtolower($directive);
        $length = strlen($before);
        $last = $length - 1;
        while ($last >= 0 && ($found = strrpos($before, $directive, $last - $length)) !== false) {
            $line = $found === 0 ? false : strrpos($before, "\n", $found - 1 - $length);
            $line = $line === false ? 0 : $line + 1;
            if (trim(substr($before, $line, $found - $line)) === '') {
                return $found;
            }
            $last = $line - 1;
        }

        return null;
    }

    /** @param array<string,mixed> $file */
    private function withoutKnownGoodHtaccessAutoPrepend(string $contents, array $file): string
    {
        $filtered = preg_replace_callback(
            '~^\s*(?:php_value|php_admin_value)\s+auto_prepend_file\s+(["\']?)([^"\'\r\n]*)\1[ \t]*(?:\R|$)~im',
            function (array $match) use ($file): string {
                $value = trim($match[2]);
                // Callers that supply only text have no installation root to compare with.
                $known = empty($file['absolute_path'])
                    ? preg_match('~wordfence-waf\.php$~iD', $value) === 1
                    : $this->isKnownPrependFile($value, $file);

                return $known || $this->isRecoveryPrependFile($value) ? "\n" : $match[0];
            },
            $contents
        );
        if (!is_string($filtered) || $filtered === $contents) {
            return $contents;
        }

        // The Recovery add-on names the directive in the comments around its own block.
        $clean = preg_replace('~^\# (?:BEGIN|END) SHIELD-X Recovery auto_prepend_file[ \t]*\r?$~m', '', $filtered);

        return is_string($clean) ? $clean : $filtered;
    }

    /** @param array<string,mixed> $file */
    private function hasUnexpectedIniPrepend(string $path, string $contents, array $file): bool
    {
        if (!self::isPhpIniFile($path)
            || !preg_match_all('~^(?:\xEF\xBB\xBF)?[ \t]*(?:\[[^\n]*\][ \t]*)?auto_(?:prepend|append)_file[ \t]*=[ \t]*([^\n]*)~im', str_replace("\r", "\n", $contents), $values)) {
            return false;
        }
        foreach ($values[1] as $value) {
            // PHP joins text that follows a quoted part, so only one complete value can be known.
            if (!preg_match('~^(?:"([^"]*)"|\'([^\']*)\'|([^"\';]*))\s*(?:;.*)?$~D', $value, $parts)) {
                return true;
            }
            $bare = trim($parts[3] ?? '');
            $value = trim(($parts[1] ?? '') . ($parts[2] ?? '') . $bare);
            // PHP reads these bare words as an empty value. In quotes, each of them names a file.
            if ($value === '' || in_array(strtolower($bare), ['none', 'off', 'no', 'false', 'null'], true)) {
                continue;
            }
            if (!$this->isKnownPrependFile($value, $file) && !$this->isRecoveryPrependFile($value)) {
                return true;
            }
        }

        return false;
    }

    public static function isPhpIniFile(string $path): bool
    {
        $custom = function_exists('ini_get') ? strtolower(basename(trim((string) ini_get('user_ini.filename')))) : '';

        return in_array(strtolower(basename($path)), array_filter(['.user.ini', 'php.ini', $custom]), true);
    }

    /** Wordfence writes its loader only in the WordPress root. @param array<string,mixed> $file */
    private function isKnownPrependFile(string $value, array $file): bool
    {
        $value = self::comparisonPath($value);
        $roots = [WordPressPaths::root(), defined('ABSPATH') ? (string) ABSPATH : ''];
        $absolute = str_replace('\\', '/', (string) ($file['absolute_path'] ?? ''));
        $relative = self::normalizePath((string) ($file['path'] ?? ''));
        if ($relative !== '' && substr($absolute, -strlen('/' . $relative)) === '/' . $relative) {
            $roots[] = substr($absolute, 0, -strlen('/' . $relative));
        }
        foreach ($roots as $root) {
            foreach ([$root, WordPressPaths::canonicalPath((string) $root)] as $candidate) {
                if ($candidate !== '' && $value === self::comparisonPath(rtrim($candidate, '/\\') . '/wordfence-waf.php')) {
                    return true;
                }
            }
        }

        return false;
    }

    /** The Recovery add-on's early firewall is expected only at its configured private location. */
    private function isRecoveryPrependFile(string $value): bool
    {
        if (!defined('ABSPATH') || !class_exists('ShieldXRecovery\\RecoveryInstaller')) {
            return false;
        }
        $root = rtrim(str_replace('\\', '/', (string) ABSPATH), '/');
        try {
            $vault = (string) \ShieldXRecovery\RecoveryInstaller::defaultVaultDir($root);
        } catch (\Throwable $error) {
            $vault = '';
        }
        // Command-line runs cannot confirm the document root, so use the default location beside it.
        if ($vault === '' && PHP_SAPI === 'cli' && !defined('SHIELDX_RECOVERY_PRIVATE_VAULT')) {
            $vault = dirname($root) . '/shieldx-recovery';
            $settings = function_exists('get_option') ? get_option('shieldx_recovery_settings', []) : [];
            $registered = is_array($settings) && is_string($settings['vault_dir'] ?? null) ? $settings['vault_dir'] : '';
            if (preg_replace('~-[a-f0-9]{16}$~D', '', $registered) === $vault) {
                $vault = $registered;
            }
        }
        if ($vault === '') {
            return false;
        }
        // A site that moved out of a shared folder can still load the early firewall there.
        foreach ([$vault, (string) preg_replace('~(/shieldx-recovery)-[a-f0-9]{16}$~D', '$1', $vault)] as $folder) {
            if (self::comparisonPath($value) === self::comparisonPath($folder . '/early-waf.php')) {
                return true;
            }
        }

        return false;
    }

    private static function comparisonPath(string $path): string
    {
        $path = preg_replace('~/+~', '/', str_replace('\\', '/', trim($path)));
        $path = is_string($path) ? $path : '';

        return DIRECTORY_SEPARATOR === '\\' ? strtolower($path) : $path;
    }

    private function hasWpConfigCodeExecution(string $path, string $contents): bool
    {
        if (strtolower(WordPressPaths::corePath($path) ?: $path) !== 'wp-config.php') {
            return false;
        }

        return (bool) preg_match('~\b(?:eval|assert|base64_decode|gzinflate|str_rot13|shell_exec|system|passthru|proc_open|popen|exec)\s*\(~i', $contents);
    }

    private function isUnexpectedAdminAssetPhp(string $path): bool
    {
        return (bool) preg_match('~^wp-admin/(?:css|images|js|maint)/[^?]{1,240}\.(?:php[0-9]?|phtml|pht|phps|phar|inc)$~i', WordPressPaths::corePath($path));
    }

    /** 'high', 'medium' or an empty text. */
    private function commandSeverity(string $contents, bool $completeFile): string
    {
        if (preg_match('~\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b~', $contents) && $this->callsSystemCommand($contents, $completeFile)) {
            return 'high';
        }
        if (!$completeFile) {
            // A direct call in a part of a file is an indicator for the end of the file.
            return '';
        }
        $flow = $this->requestFlow($contents);
        $severity = $flow['command'] ?? '';

        return $severity === '' && empty($flow['complete']) && $this->hasDirectCommand($contents) ? 'medium' : $severity;
    }

    private function callsSystemCommand(string $contents, bool $completeFile): bool
    {
        if ($this->systemCommand === null) {
            $started = microtime(true);
            $this->systemCommand = $this->findSystemCommand($contents, $completeFile);
            $this->extraTime += microtime(true) - $started;
        }

        return $this->systemCommand;
    }

    /**
     * Find command functions. A method or JavaScript call with the same name, such as $pdo->exec or /a/.exec, is
     * left out only when it is recognisably ordinary. Everything else counts as a command.
     */
    private function findSystemCommand(string $contents, bool $completeFile): bool
    {
        $methods = [];
        $scriptCalls = [];
        $named = false;
        $from = 0;
        for ($count = 0; preg_match('~\b(?:shell_exec|system|passthru|proc_open|popen|exec)\s*\(\s*(\$_(?:GET|POST|REQUEST|COOKIE)\b)?~i', $contents, $call, PREG_OFFSET_CAPTURE, $from); ++$count) {
            $offset = $call[0][1];
            $from = $offset + strlen($call[0][0]);
            // A line break stops the match: "->" could then be the end of a comment.
            $before = rtrim(substr($contents, max(0, $offset - 64), min(64, $offset)), " \t");
            // "$i-->system" is a comparison, not a method.
            if (empty($call[1][0]) && preg_match('~(?:(?<!-)->|::|\bfunction[ \t]*&?)$~iD', $before, $kind)) {
                $named = true;
                if (stripos($kind[0], 'function') !== 0) {
                    $methods[] = $offset;
                }
            } elseif (substr($before, -1) !== '.' || !empty($call[1][0]) || stripos($call[0][0], 'exec') !== 0) {
                // JavaScript has a method named exec, but no $_GET and none of the other names.
                return true;
            } elseif (!preg_match('~[^*\s]/\.$~D', $before)) {
                $scriptCalls[$offset] = true;
            }
            if ($count >= self::MAX_COMMAND_CALLS) {
                return true;
            }
        }
        if ($named && $this->hasProgramLauncher($contents)) {
            return true;
        }
        if ($methods !== [] && $this->methodsMayRunCommand($contents, $methods)) {
            return true;
        }

        return $scriptCalls !== [] && (!$completeFile || !$this->areScriptCalls($contents, $scriptCalls));
    }

    /** Objects whose methods start programs themselves, also when quoted parts such as 'C'.'OM' hide the name. */
    private function hasProgramLauncher(string $contents): bool
    {
        $joined = (string) preg_replace('~[\'"]\s*\.\s*[\'"]~', '', $contents);
        if (preg_match('~\b(?:new|extends|use)\s+\\\\?(?:COM|DOTNET)\b(?!\\\\)|\bFFI\b|WScript\.Shell|Shell\.Application|\b(?:new|use)\s+[\\\\\w]*SSH2\b|SSH2[\'\"]|\bnew\s+\$_(?:GET|POST|REQUEST|COOKIE)\b~i', $joined)) {
            return true;
        }
        // Databases can start programs and write PHP files too. SQL functions made from a plain closure or an ordinary PHP function are fine.
        $plainFunction = '\s*[\'"]\w+[\'"]\s*,\s*(?:(?:static\s+)?function\s*\([^()]{0,200}\)[^{}]{0,60}\{(?:(?!\$\w+\s*\(|\bcall_user_func|\barray_|[\])]\s*\()[^{}])*+\}'
            . '|[\'"](?!\w*(?:exec|system|passthru|popen|proc_|eval|assert|include|require|create_function|call_|preg_replace|array_|sort|file|iterator_|mail|serialize))\w+[\'"]\s*[,)])';
        if (preg_match('~\b(?:sqlite)?Create(?:Function|Aggregate|Collation)\s*\((?!' . $plainFunction . ')|\bloadExtension\s*\(|\bSELECT\W{1,20}load_extension\b|\bgeneral_log_file\b|\bSONAME\b|\bVACUUM\s+INTO\b[^;]{0,300}\.ph(?:p\d?|tml|ar)\b|\bxp_cmdshell\b|\bsp_OACreate\b|\bsys_(?:exec|eval)\b|\bINTO\W{1,40}(?:OUT|DUMP)FILE\b'
            . '|\bCOPY\b[^;]{0,300}\b(?:FROM|TO)\W{1,40}PROGRAM\s*\\\\?[\'\"]|\bCOPY\b[^;]{0,300}\bTO\s*\\\\?[\'\"][^;\'\"]{0,300}\.ph(?:p\d?|tml|ar)\b|\bATTACH\s+(?:DATABASE\s*)?\\\\?[\'\"][^;]{0,300}\.ph(?:p\d?|tml|ar)\b~i', $joined)) {
            return true;
        }
        // A class name held in a variable, as plain text or decoded.
        if (preg_match('~\bnew\s*[$(]|\bclass_alias\s*\(|\bReflectionClass\b~i', $joined)) {
            preg_match_all('~\bnew\s+\$(\w+)~i', $joined, $classes);
            preg_match_all('~\$(\w+)\s*=[^;=]{0,160}\b(?i:' . self::DECODER . '|chr|pack|implode)\s*\(~', $joined, $decoded);
            if (array_intersect_key(array_flip($classes[1]), array_flip($decoded[1])) !== []
                || preg_match('~[\'"]\\\\{0,2}(?:COM|(?i:DOTNET))[\'"]~', $joined)) {
                return true;
            }
        }

        // A method that calls whatever name it gets, such as __call($name, $args) { $name(...$args); }.
        preg_match_all('~\bfunction\s++&?\s*+(?:exec|__call|__callStatic)\s*\(~i', $contents, $methods, PREG_OFFSET_CAPTURE);
        if (count($methods[0]) > self::MAX_COMMAND_CALLS) {
            return true;
        }
        foreach ($methods[0] as [$start, $offset]) {
            $body = preg_split('~\bfunction\s++&?\s*+\w~i', substr($contents, $offset + strlen($start), 4000), 2)[0] ?? '';
            if (preg_match('~(?<!->)(?<!::)(?<![$\w])(?<!new )\$\w+\s*\(|[\])\'"]\s*\(\s*(?:\.\.\.|\$)'
                . '|\b(?:call_user_func(?:_array)?|array_map|ReflectionFunction|fromCallable)\s*\(\s*(?!\[|array\s*\(|\$this\b|[\'"][\w:\\\\]+[\'"]\s*,)[^)]{0,80}\$'
                . '|\barray_(?:walk|filter)\s*\([^()]{0,80},\s*\$~i', $body)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Names of variables that hold an unchanged request value, such as $c = trim($_POST['c']).
     *
     * @return array<string,int>
     */
    private function requestVariables(string $contents): array
    {
        preg_match_all('~\$([\w\x80-\xFF]+(?:->\w+)?)\s*=(?!=)\s*+&?\s*+(?:[^;?]{0,200}+\?\??(?:[^;?]{0,80}:)?\s*)?(?:@|\(\s*string\s*\)|(?:[lr]?trim|stripslashes|wp_unslash|strval|(?:raw)?urldecode|' . self::DECODER . ')\s*\(|[(\s])*+'
            . '\$_(?:GET|POST|REQUEST|COOKIE)\b(?:\s*\[[^\]\r\n]{0,120}\])*+(?![^;{}]{0,200}?(?<!\?)\?[^?:>-])~i', $contents, $names);

        return array_flip($names[1]);
    }

    /**
     * Database classes have a method named exec that runs SQL. A call counts as such only when its argument is fixed
     * text, or when the object or the text is recognisably a database and the file's own exec only passes it on.
     *
     * @param array<int,int> $offsets
     */
    private function methodsMayRunCommand(string $contents, array $offsets): bool
    {
        // A call without an argument, or with fixed text, still runs whatever the file's own method does.
        $names = ['exec', '__call', '__callstatic'];
        foreach ($offsets as $offset) {
            $names[] = strtolower(substr($contents, $offset, strcspn($contents, " \t\r\n(", $offset)));
        }
        if (!$this->ownMethodsPassOn($contents, array_values(array_unique($names)))) {
            return true;
        }
        $requestVariables = $this->requestVariables($contents);
        $variable = [];
        foreach ($offsets as $offset) {
            $exec = preg_match('~\Gexec\s*\(~i', $contents, $match, 0, $offset) === 1;
            // Without an argument, or with fixed text, there is no command from a visitor.
            if (preg_match('~\G\w+\s*\(\s*+(?:\'[^\'$]*\'|"[^"$]*"|\d+)?\s*+\)~', $contents, $match, 0, $offset)
                || preg_match('~\Gexec\s*\(\s*+(?:array\s*\(|\[)?(?:[^$()\'"\x60]|\'[^\'$]*\'|"[^"$]*")*+\)~i', $contents, $match, 0, $offset)) {
                continue;
            }
            if (!$exec || (preg_match('~\Gexec\s*\((?:[@(\[.\s"{\\\\]|\w+\s*:(?!:)|string\s*\)|trim\s*\()*+\$([\w\x80-\xFF]+(?:->\w+)?)~i', $contents, $match, 0, $offset)
                && isset($requestVariables[$match[1]]))) {
                return true;
            }
            $variable[] = $offset;
        }
        if ($variable === []) {
            return false;
        }

        preg_match_all('~\b(\w+)\s*=\s*+&?\s*+\(?\s*+new\s++([\\\\\w]+|\S)~i', $contents, $created, PREG_SET_ORDER);
        preg_match_all('~\bclass\s+(\w+)~i', $contents, $declared);
        $declared = array_flip(array_map('strtolower', $declared[1]));
        $objects = [];
        foreach ($created as [, $name, $class]) {
            $class = strtolower($class);
            if (strpos('$(', $class[0]) !== false) {
                $objects[$name] = 'dynamic';
            } elseif (!isset($objects[$name]) && !isset($declared[$class]) && !preg_match('~' . self::DATABASE_NAME . '~', $class)) {
                $objects[$name] = 'other';
            }
        }
        $ownExec = preg_match('~\bfunction\s++&?\s*+exec\s*\(|\bextends\s+[\\\\\w]*(?:' . self::DATABASE_NAME . ')~i', $contents) === 1;
        foreach ($variable as $offset) {
            $before = substr($contents, max(0, $offset - 300), min(300, $offset));
            $name = preg_match('~(\w+)\s*(?:\((?:[^()]|\([^()]*\))*+\)|\[[^\[\]]*\])?\s*(?:->|\?->|::)[ \t]*$~D', $before, $match) ? $match[1] : '';
            $database = in_array(strtolower($name), ['this', 'self', 'static', 'parent'], true)
                ? $ownExec : preg_match('~' . self::DATABASE_NAME . '|^(?:mh|ch|con|cnx|link|multi|pipe|pipeline)$~i', $name) === 1;
            $sql = preg_match('~\Gexec\s*\((?:[\s("\']|sprintf\b|trim\b|<<<)*+(?:(?:SQL["\']?\s+)?(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|CREATE|DROP|ALTER|TRUNCATE|SET(?!\s+[-+])|PRAGMA|BEGIN|COMMIT|ROLLBACK|SAVEPOINT|LOCK|UNLOCK|VACUUM|ATTACH|DETACH|REINDEX|USE|SHOW|GRANT|OPTIMIZE|ANALYZE|WITH)\s'
                . '|\$(?:\w+(?:->|::\$?))?\w*(?:sql|query|qry|stmt|statement|ddl))~i', $contents, $match, 0, $offset) === 1;
            $object = $objects[$name] ?? '';
            if (!$sql && preg_match('~\Gexec\s*\(\s*[\'"]\s*(?!(?:CALL|EXPLAIN|KILL|LOAD|MERGE|RENAME|REVOKE|DO|REFRESH|EXEC|RELEASE|START|DESCRIBE|COPY|COMMENT|NOTIFY|LISTEN)\b)[a-z]~i', $contents, $match, 0, $offset)) {
                return true;
            }
            if (!($database && ($sql || $object === '')) && !($sql && $object !== 'dynamic')) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check that exec, __call and similar methods written in this file only pass the call on to another object.
     *
     * @param array<int,string> $names
     */
    private function ownMethodsPassOn(string $contents, array $names): bool
    {
        // A trait can give any method the name exec.
        if (preg_match('~\bas\s++(?:(?:public|protected|private)\s++)?(?:exec|__call|__callStatic)\s*;~i', $contents)) {
            return false;
        }
        $comments = '(?:(?:/\*[^*]*+(?:\*(?!/)[^*]*+)*+\*/|(?://|\#)[^\r\n]*+)\s*+)*+';
        $stores = false;
        $bodies = 0;
        for ($next = 0; isset($names[$next]); ++$next) {
            if ($next >= 200) {
                return false;
            }
            preg_match_all('~\bfunction\s*+' . $comments . '&?\s*+' . $comments . $names[$next] . '\b~i', $contents, $found, PREG_OFFSET_CAPTURE);
            foreach ($found[0] as [, $offset]) {
                $calls = ++$bodies > 20 ? null : $this->ordinaryCalls(substr($contents, $offset, 4000), $stores);
                if ($calls === null) {
                    return false;
                }
                foreach ($calls as $call) {
                    if (strpos($call, 'new ') === 0) {
                        $class = substr($call, 4);
                        if ($class !== 'self' && $class !== 'static' && !preg_match('~\bclass\s+' . $class . '\b~i', $contents)) {
                            continue;
                        }
                        $call = '__construct';
                    }
                    if (!in_array($call, $names, true)) {
                        $names[] = $call;
                    }
                }
            }
        }

        // A stored command could be started by any other method.
        return !$stores || !preg_match('~(?<!->)(?<!::)(?<![$\w])(?<!new )\$\w+\s*\(|[\])}]\s*\(\s*(?:\.\.\.|\$)|\b(?:call_user_func(?:_array)?|array_map|fromCallable)\s*\(\s*\$~i', $contents);
    }

    /**
     * Names and "new" classes used by one method, or null when it does more than ordinary database wrappers do.
     *
     * @return array<int,string>|null
     */
    private function ordinaryCalls(string $code, bool &$stores): ?array
    {
        if (!$this->isReadable('<?php ' . $code)) {
            return null;
        }
        $texts = [];
        $types = [];
        // The text can be cut inside a comment, and PHP 7.4 warns about that.
        foreach (@token_get_all('<?php ' . $code) as $token) {
            $type = is_array($token) ? $token[0] : 0;
            if (in_array($type, [T_OPEN_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                continue;
            }
            $types[] = $type;
            // Quoted text must not look like an operator.
            $texts[] = in_array($type, [T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE], true) ? '"' : strtolower(is_array($token) ? $token[1] : $token);
        }
        $start = 0;
        while (isset($texts[$start]) && $texts[$start] !== '{' && $texts[$start] !== ';') {
            ++$start;
        }
        if (!isset($texts[$start])) {
            return null;
        }
        if ($texts[$start] === ';') {
            return [];
        }
        $calls = [];
        $open = [];
        $openedBy = [];
        for ($i = $start, $total = count($texts); $i < $total; ++$i) {
            $text = $texts[$i];
            $previous = $texts[$i - 1];
            if ($text === '{' || $types[$i] === T_CURLY_OPEN || $types[$i] === T_DOLLAR_OPEN_CURLY_BRACES) {
                $open[] = $i;
            } elseif ($text === '}') {
                $openedBy[$i] = array_pop($open);
                if ($open === []) {
                    return $calls;
                }
            } elseif (in_array($types[$i], [T_EVAL, T_INCLUDE, T_INCLUDE_ONCE, T_REQUIRE, T_REQUIRE_ONCE, T_CLOSE_TAG], true)
                || $text === '`' || $text === '$' || preg_match('~^\$(?:globals|_[a-z]+)$~D', $text) || ($text === 'class' && $previous !== '::')) {
                return null;
            } elseif ($text === 'new' && $previous !== '->' && $previous !== '::') {
                for ($class = '', $next = $i + 1; isset($texts[$next]) && preg_match('~^[\\\\\w]+$~D', $texts[$next]); ++$next) {
                    $class = $texts[$next];
                }
                if (!preg_match('~(?:^|\\\\)(?:\w*exception|pdo|mysqli|sqlite3|self|static)$~D', $class)) {
                    return null;
                }
                $calls[] = 'new ' . substr((string) strrchr('\\' . $class, '\\'), 1);
            } elseif ($text !== '' && substr($text, -1) === '=' && !in_array($text, ['==', '===', '!=', '!==', '<=', '>='], true)) {
                $stores = $stores || $previous === ']' || in_array($texts[$i - 2], ['->', '::'], true);
            } elseif ($text === '(') {
                if ($previous === '}') {
                    // $object->{$name}() passes on, but $this->{$name}() can be anything.
                    $brace = $openedBy[$i - 1];
                    if (!in_array($texts[$brace - 1], ['->', '?->'], true) || $texts[$brace - 2] === '$this') {
                        return null;
                    }
                } elseif ($types[$i - 1] === T_VARIABLE) {
                    if (!in_array($texts[$i - 2], ['->', '?->'], true) || $texts[$i - 3] === '$this') {
                        return null;
                    }
                } elseif (in_array($previous, [')', ']', '"'], true)) {
                    return null;
                } elseif (preg_match('~^[\\\\\w]+$~D', $previous)) {
                    for ($name = $i - 1; $texts[$name - 1] === '\\' || ($texts[$name] === '\\' && $types[$name - 1] === T_STRING); --$name) {
                    }
                    $called = substr((string) strrchr('\\' . $previous, '\\'), 1);
                    $operator = $texts[$name - 1];
                    $object = $texts[$name - 2] ?? '';
                    if ($operator === 'new') {
                        continue;
                    }
                    if ($operator === '->' || $operator === '?->' || $operator === '::') {
                        $own = in_array($object, ['$this', 'self', 'static', 'parent'], true);
                        if (!$own && (($operator === '::' && !preg_match('~' . self::DATABASE_NAME . '~', $object))
                            || !preg_match('~^(?:exec|\w*query\w*|(?:prepare|execute|fetch|bind|close|begin|last|affected|row|num|error|quote|get|set|is|connect|log|add|start|stop|free|insert|update|delete|select|result|check|has|real_)\w*|commit|rollback|\w*escape\w*|intransaction|debug|info|notice|warning|changes|reset|ping|count)$~D', $called))) {
                            return null;
                        }
                    } elseif ($called === 'call_user_func' || $called === 'call_user_func_array') {
                        // Only [$object, $name] with another object passes on.
                        $first = ($texts[$i + 1] ?? '') === '[' ? $i + 2 : (($texts[$i + 1] ?? '') === 'array' ? $i + 3 : 0);
                        if ($first === 0 || !isset($texts[$first + 1]) || $types[$first] !== T_VARIABLE || ($texts[$first] === '$this' && $texts[$first + 1] === ',')) {
                            return null;
                        }
                    } elseif ($operator === 'function' || (!in_array($types[$i - 1], [T_IF, T_ELSEIF, T_WHILE, T_FOR, T_FOREACH, T_SWITCH, T_CATCH, T_ISSET, T_UNSET, T_EMPTY, T_ARRAY, T_LIST, T_RETURN, T_ECHO, T_FUNCTION, T_USE, T_EXIT, T_LOGICAL_AND, T_LOGICAL_OR, T_INSTANCEOF, T_STATIC, T_THROW], true)
                        && !preg_match('~^(?:fn|match|[lr]?trim|strlen|strto(?:lower|upper)|str(?:r|i)?pos|substr|str_replace|preg_(?:match|replace|quote)|v?sprintf|implode|explode|count|func_(?:get_args|num_args)|array_(?:merge|shift|unshift|slice|values|keys|pop|push)|in_array|is_[a-z]+|method_exists|property_exists|microtime|hrtime|time|date|intval|floatval|strval|max|min|round|addslashes|error_log|trigger_error|esc_sql|(?:mysqli|pg|sqlite)_\w+|curl_(?:exec|error|errno|close|reset|init|getinfo|setopt|setopt_array)|defined|json_(?:en|de)code|http_build_query|curl_multi_\w+|is_wp_error|wp_remote_\w+|php_uname|serialize|var_export|__|esc_html(?:__)?)$~D', $called))) {
                        return null;
                    }
                    $calls[] = $called;
                }
            }
        }

        return null;
    }

    /**
     * Check with the PHP tokenizer that every given .exec call is page script, also when PHP prints it from quoted text.
     *
     * @param array<int,bool> $offsets
     */
    private function areScriptCalls(string $contents, array $offsets): bool
    {
        if (strlen($contents) > 262144 || preg_match('~\b(?:eval|assert|create_function|__halt_compiler)\s*\(~i', $contents) || !$this->isReadable($contents)) {
            return false;
        }
        $offsets = array_keys($offsets);
        $next = 0;
        $quotedCall = false;
        $quotedPhp = false;
        $position = 0;
        foreach (@token_get_all($contents) as $token) {
            $text = is_array($token) ? $token[1] : $token;
            $end = $position + strlen($text);
            $quoted = is_array($token) && in_array($token[0], [T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE], true);
            // Quoted PHP code is a file that this code writes, such as a dropped shell.
            $quotedPhp = $quotedPhp || ($quoted && preg_match('~<\?(?!xml\b)|\?php\b|\$_(?:GET|POST|REQUEST|COOKIE)\b|\bdefine\s*\(\s*\\\\?[\'"]\w+\\\\?[\'"]\s*,\s*(?![\[f])~i', $text));
            for (; isset($offsets[$next]) && $offsets[$next] < $end; ++$next) {
                $inside = $offsets[$next] - $position;
                // "<?" inside page text can be PHP code when short tags are on for visitors.
                if (!$quoted && (!is_array($token) || $token[0] !== T_INLINE_HTML || strpos($text, '<?') !== false)) {
                    return false;
                }
                // 'a'.exec is PHP: text in JavaScript has no exec method.
                if ($quoted && (preg_match('~.[\'"]\s*\.\s*$~sD', substr($text, max(0, $inside - 64), min(64, $inside)))
                    || !$this->hasScriptArgument($text, $inside))) {
                    return false;
                }
                $quotedCall = $quotedCall || $quoted;
            }
            $position = $end;
        }

        return $next === count($offsets) && !($quotedCall && $quotedPhp);
    }

    /** Quoted .exec is page script when it reads a script value, such as location.href or $(this).val(). */
    private function hasScriptArgument(string $text, int $offset): bool
    {
        $value = '(?:(?:\$|jQuery)\s*\(\s*(?:this|[a-z]\w*|\\\\?[\'"][^\'"$\\\\]*\\\\?[\'"])\s*\)|[a-z_]\w*)'
            . '(?:\s*\.\s*(?:(?:toString|val|attr|text|html|data|prop|getAttribute|toLowerCase|toUpperCase|replace|slice|charAt|item)\s*\([^()$]*\)|[a-z_][\w$]*(?!\s*\())|\[[\w.+\s-]*\])*+';
        if (preg_match('~\Gexec\s*\(\s*(?:' . $value . '\s*(?:[),+]|\|\|)|(?:String|(?:de|en)codeURI(?:Component)?|unescape)\s*\()~i', $text, $match, 0, $offset)) {
            return true;
        }

        // The page script gets its value from PHP: only clear page script around it counts.
        return preg_match('~\Gexec\s*\(\s*\\\\?[\'"]?\s*[\'"]?$~iD', $text, $match, 0, $offset) === 1
            && preg_match('~<script\b|\b(?:var|let|const)\s+\w+\s*=|\bfunction\s*\w*\s*\(|\bnew\s+RegExp\b~i', $text) === 1
            && !preg_match('~\b(?:echo|print)\b~i', $text);
    }

    private function loadsWrittenCode(string $contents): bool
    {
        if (!preg_match('~\b(?:include|require)(?:_once)?\s*\(?\s*\$~i', $contents)
            || !preg_match('~\b(?:file_put_contents|fwrite|fputs)\s*\(~i', $contents)
            || !preg_match('~\b(?:pack|' . self::DECODER . '|' . self::REMOTE_FETCH . ')\s*\(~i', $contents)) {
            return false;
        }
        if ($this->isReadable($contents)) {
            $contents = $this->withoutComments($contents);
        }
        $source = $handles = $written = [];
        $pattern = '~(\$\w{1,64})\s*=(?!=|>)\s*|(\bfile_put_contents|\bfwrite|\bfputs)\s*\(\s*(\$\w{1,64})\s*,\s*|\b(?:include|require)(?:_once)?\s*\(?\s*(\$\w{1,64})(?=\s*(?:\)\s*)?;)|[{}]~i';
        $offset = 0;
        for ($n = 0; $n < self::MAX_EVALUATED_ASSIGNMENTS && preg_match($pattern, $contents, $m, 0, $offset); ++$n) {
            $offset = (int) strpos($contents, $m[0], $offset) + strlen($m[0]);
            if (isset($m[4])) {
                if (isset($written[$m[4]]) && $offset - $written[$m[4]] <= 4000) {
                    return true;
                }
            } elseif (isset($m[1])) {
                $value = substr($contents, $offset, 512);
                $value = explode(';', $value, 2)[0];
                $kind = $this->assignedSourceKind($value, $source);
                if (preg_match('~^pack\s*\(\s*["\x27]h\*["\x27]~i', $value)) {
                    $kind = 'encoded';
                }
                if (isset($m[3])) {
                    $path = strtolower($m[2]) === 'file_put_contents' ? $m[3] : ($handles[$m[3]] ?? '');
                    if ($path !== '' && (in_array($kind, ['encoded', 'remote'], true)
                        || (preg_match('~^(\$\w+)\s*\)~', $value, $var) && in_array($source[$var[1]]['kind'] ?? '', ['encoded', 'remote'], true)))) {
                        $written[$path] = $offset;
                    }
                } else {
                    unset($handles[$m[1]], $written[$m[1]]);
                    $source[$m[1]] = ['kind' => $kind, 'end' => $offset];
                    if (preg_match('~^fopen\s*\(\s*(\$\w+)\s*,~i', $value, $handle)) {
                        $handles[$m[1]] = $handle[1];
                    }
                }
            } else {
                $source = $handles = $written = [];
            }
        }
        return false;
    }

    private function hasObfuscationPattern(string $contents, bool $completeFile): bool
    {
        if (preg_match('~preg_replace\s*\([^;]{0,180}/[a-df-z]*+e[a-z]*+[\'"]~is', $contents)) {
            return true;
        }

        if (preg_match('~' . self::DECODER . '\s*\(\s*' . self::DECODER . '\s*\(~i', $contents)) {
            return true;
        }

        if (substr_count(strtolower($contents), 'goto') >= 20 && $this->isReadable($contents)) {
            $code = $this->withoutComments($contents);
            if (preg_match_all('~\bgoto\s+\w+\s*;~i', $code) >= 20
                && (preg_match_all('~\\\\(?:x[\da-f]{2}|[0-7]{3})~i', $code) >= 20 || preg_match('~\$\w+\s*\(~', $code))) {
                return true;
            }
        }
        if (preg_match_all('~\bchr\s*\(\s*\d+\s*\)~i', $contents) < 8) {
            return false;
        }
        if (!$completeFile || !$this->isReadable($contents)) {
            return true;
        }
        $started = microtime(true);
        $found = $this->canUseHiddenText($contents);
        $this->extraTime += microtime(true) - $started;

        return $found;
    }

    /**
     * PDF and image code writes bytes as chr(10). That is ordinary only when no byte is a letter or a sign of a tag or
     * address, and when the file calls nothing outside a short list of harmless functions.
     */
    private function canUseHiddenText(string $contents): bool
    {
        // A printed script can decode text in the browser.
        if (preg_match('~<\s*(?:script|iframe)\b|[\s"\'/]on[a-z]+\s*=|\b(?:eval|atob|unescape|fromCharCode)\b~i', $contents) !== 0) {
            return true;
        }
        $code = $this->withoutComments($contents, true);
        $calls = preg_replace('~(?<![\w\x80-\xff$\\\\])\\\\?(?:chr|ord|strlen|substr|str_pad|str_repeat|str_replace|implode|count|min|max|round|floor|ceil|abs|in_array|defined'
            . '|if|elseif|while|for|foreach|switch|array|isset|empty|unset|exit|die|echo|print|return|and|or|function\s+&?\s*\w+)\s*\(~i', ';(', $code);

        return $calls === null
            || preg_match('~[\w\x80-\xff)\]}"\'`]\s*\(~', $calls) !== 0
            || preg_match('~\bchr\s*\((?!\s*(?:[12]?\d|3\d|12[89]|1[3-9]\d|2[0-4]\d|25[0-5])\s*\))|(?:->|::)\s*\w+\s*\(|[`\~^]|(?<!\|)\|(?!\|)|(?:[)\]}"\'\x80-\xff]|\b(?!(?:as|array|callable|function|fn)\b)\w+)\s*&(?!&)|\$\s*[${]|\$(?:GLOBALS|_|wp_|shortcode_tags)|<\?(?!php|=)'
                . '|\b(?:eval|include|include_once|require|require_once|new|use|extends|implements|global|goto)\b~i', $code) !== 0;
    }

    private function hasWebshellIndicator(string $contents, bool $completeFile): bool
    {
        if ($this->hasWebshellName($contents)) {
            return true;
        }

        if (preg_match('~\$_(?:GET|POST|REQUEST|COOKIE)\s*\[\s*["](?:cmd|command|exec|shell|pass|pwd|0)["]\s*\]~i', $contents)
            && $this->callsSystemCommand($contents, $completeFile)
        ) {
            return true;
        }

        return (bool) preg_match('~\b(?:mass\h+deface|safe_mode\h+bypass|php\h+shell|command\h+shell)\b~i', $contents);
    }

    /**
     * Shell names count as evidence when they form a word of a class or function
     * name. Letters that only meet inside other words, such as "NewsOptions",
     * need shell behavior in the same code before they count.
     */
    private function hasWebshellName(string $contents): bool
    {
        if (!preg_match_all('~\b(?:class|function)\s+(?!(?:FilesManager|getFilesManagerService)\b)(\w*(?:wso|c99|r57|b374k|indoxploit|filesman|filemanager|alfacgiapi|minishell)\w*)\s*[(\s{]~i', $contents, $names)) {
            return false;
        }
        $behavior = null;
        foreach (array_unique($names[1]) as $name) {
            // Generated names carry long hexadecimal hashes that can contain "c99".
            $name = (string) preg_replace('~[0-9a-f]{24,}~i', '_', $name);
            if (!preg_match_all('~wso|c99|r57|b374k|indoxploit|filesman|filemanager|alfacgiapi|minishell~i', $name, $tokens, PREG_OFFSET_CAPTURE)) {
                continue;
            }
            foreach ($tokens[0] as [$token, $offset]) {
                $lower = strtolower($token);
                $rest = substr($name, $offset + strlen($token));
                $manager = $lower === 'filemanager' || ($lower === 'filesman' && stripos($rest, 'ager') === 0);
                if (!$manager && $this->isWholeNamePart($name, $token, $offset)) {
                    return true;
                }
                if ($behavior === null) {
                    $behavior = $this->shellBehavior($contents);
                }
                if ($behavior === 2 || ($behavior === 1 && !$manager)) {
                    return true;
                }
            }
        }

        return false;
    }

    private function isWholeNamePart(string $name, string $token, int $offset): bool
    {
        if (!in_array(strtolower($token), ['wso', 'c99', 'r57'], true)) {
            return true;
        }
        $previous = $offset > 0 ? $name[$offset - 1] : '';
        $next = (string) substr($name, $offset + strlen($token), 1);
        $lower = $token === strtolower($token);
        if (!$lower && $token !== strtoupper($token) && $token !== ucfirst(strtolower($token))) {
            return false;
        }
        if ($previous === '' || $previous === '_') {
            return true;
        }
        if (ctype_digit($token[1])) {
            return !ctype_xdigit($previous);
        }
        if (ctype_digit($previous)) {
            return true;
        }

        // A capital starts a new word after a small letter, and that word must end with the marker.
        return !$lower && ctype_lower($previous) && ($next === '' || !ctype_lower($next));
    }

    /** 2: request-driven commands, evaluation or unguarded file changes. 1: command or evaluation calls. 0: neither. */
    private function shellBehavior(string $contents): int
    {
        $command = (bool) preg_match('~(?<![>:\w])(?:eval|assert|shell_exec|system|passthru|proc_open|popen|(?:pcntl_)?exec|create_function)\s*\(~i', $contents);
        $request = '\b_(?:GET|POST|REQUEST|COOKIE|FILES)\b|\bINPUT_(?:GET|POST|COOKIE)\b|php://input|\bgetallheaders\s*\(|\$_SERVER\s*\[\s*[\'"]HTTP_';
        if (preg_match('~' . $request . '~', $contents)
            && ($command || (preg_match('~\b(?:move_uploaded_file|file_put_contents|fwrite|fputs|unlink|rename|chmod|copy|readfile|rmdir|mkdir|touch|symlink|opendir|scandir|glob|(?:Filesystem|Glob|(?:Recursive)?Directory)Iterator|highlight_file|show_source|extractTo)\s*\('
                . '|\b(?:include|require)(?:_once)?\s*\(?\s*@?\s*\$|\b(?:fopen|file|file_get_contents)\s*\([^;)]{0,200}?(?:' . $request . ')|\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,96}\]\s*\(~i', $contents)
                && !preg_match('~\b(?:ABSPATH|WPINC|current_user_can|wp_verify_nonce|check_admin_referer|check_ajax_referer)\b~', $contents)))) {
            return 2;
        }

        return $command ? 1 : 0;
    }

    private function isPersistencePath(string $path): bool
    {
        $basename = strtolower(basename($path));

        return strpos(WordPressPaths::corePath($path), 'wp-content/mu-plugins/') === 0
            || in_array($basename, ['advanced-cache.php', 'db.php', 'object-cache.php', 'sunrise.php'], true);
    }

    private function administratorSeverity(string $contents, bool $completeFile): string
    {
        if (!$completeFile || preg_match('~\b(?:wp_create_user|wp_insert_user)\b~i', $contents) !== 1) {
            return '';
        }

        return (string) $this->ask($contents, static function (PhpCodeFlow $flow): string {
            return $flow->administratorSeverity();
        });
    }

    /** 'high', 'medium' when no code matches or the file only reads local files, or an empty text when nothing matches. */
    private function persistenceSeverity(string $contents, bool $completeFile): string
    {
        if (preg_match(self::PERSISTENCE, $contents) !== 1) {
            return '';
        }
        $severity = $completeFile ? $this->ask($contents, static function (PhpCodeFlow $flow): string {
            return $flow->level(self::PERSISTENCE, true);
        }) : null;

        return $severity ?? 'high';
    }

    private function hasHiddenAdminCreation(string $contents): bool
    {
        if (!preg_match('~\b(?:wp_create_user|wp_insert_user|wp_update_user|update_user_meta|add_user_to_blog|add_role|set_role)\s*\(~i', $contents)) {
            return false;
        }

        // Decode only the role expression. Unrelated concatenations are common in core.
        if (preg_match_all('~(?:[\'"]role[\'"]\s*=>|\b(?:set_role|add_role)\s*\()\s*((?:(?:[\'"][a-z]+[\'"]|chr\s*\(\s*\d{1,3}\s*\))\s*\.\s*)+(?:[\'"][a-z]+[\'"]|chr\s*\(\s*\d{1,3}\s*\)))~i', $contents, $roles)) {
            foreach ($roles[1] as $role) {
                $decoded = preg_replace_callback('~chr\s*\(\s*(\d{1,3})\s*\)~i', static function (array $match): string {
                    return chr((int) $match[1] % 256);
                }, $role);
                if (preg_replace('~[\s.\'"]~', '', (string) $decoded) === 'administrator') {
                    return true;
                }
            }
        }
        $promotion = '~(?:\bset_role\s*\(\s*[\'"]administrator[\'"]|\badd_user_to_blog\s*\([^;]{0,180},\s*[\'"]administrator[\'"]|[\'"]role[\'"]\s*=>\s*[\'"]administrator[\'"]|\bupdate_user_meta\s*\([^;]{0,160}[\'"][\w]*capabilities[\'"][^;]{0,160}[\'"](?:administrator|manage_options)[\'"]\s*=>)~i';
        return (bool) preg_match($promotion, $contents)
            && (bool) preg_match('~(?:\bwp_create_user\s*\(\s*(?:[\'"][\w.-]+[\'"]|\$_(?:GET|POST|REQUEST))|[\'"](?:user_login|user_pass)[\'"]\s*=>\s*(?:[\'"][^\'"]+[\'"]|\$_(?:GET|POST|REQUEST)))~i', $contents);
    }

    private function hasSeoSpamInjection(string $contents): bool
    {
        if (!preg_match('~\b(?:casino|viagra|cialis|levitra|payday\s+loan|payday|betting|poker|slots|pharma|porn|replica|essay|cheap\s+jerseys|seo\s+spam)\b~i', $contents)) {
            return false;
        }

        return (bool) preg_match('~\b(?:add_action|add_filter)\s*\(\s*["\'](?:wp_head|wp_footer|the_content|the_title|template_redirect)["\']~i', $contents)
            || (bool) preg_match('~\b(?:echo|print)\b[^;]{0,240}(?:<a\s+href=|display\s*:\s*none|visibility\s*:\s*hidden|left\s*:\s*-9999|font-size\s*:\s*0)~is', $contents)
            || (bool) preg_match('~(?:<a\s+href=|display\s*:\s*none|visibility\s*:\s*hidden|left\s*:\s*-9999|font-size\s*:\s*0)[^;]{0,240}\b(?:casino|viagra|cialis|payday|betting|poker|slots|pharma|porn|replica|essay)\b~is', $contents);
    }

    /** High, medium when an ordinary booking or course plugin can look the same, or an empty text when there is no finding. */
    private function seoSpamSeverity(string $contents, bool $completeFile): string
    {
        if (!$this->hasSeoSpamInjection($contents)) {
            return '';
        }
        if (!$completeFile || !$this->isReadable($contents) || preg_match('~\b(?:casino|viagra|cialis|levitra|payday|betting|poker|pharma|porn|cheap\s+jerseys|seo\s+spam)\b~i', $contents) !== 0) {
            return 'high';
        }
        $started = microtime(true);
        $severity = '';
        if (preg_match('~\b(?:slots|replica|essay)\b~i', $this->withoutComments($contents)) !== 0) {
            $severity = $this->hasSuspiciousOutput($contents) ? 'high' : 'medium';
        }
        $this->extraTime += microtime(true) - $started;

        return $severity;
    }

    /**
     * PHP can need minutes to read a file that was made for this, for example one with many errors. The reason does not
     * matter here: read longer and longer parts, and stop when that costs far more time than for any ordinary file.
     */
    private function isReadable(string $contents): bool
    {
        if (!function_exists('token_get_all')) {
            return false;
        }
        // Measured: a token needs up to 500 bytes before PHP 8.2 and 300 bytes since then.
        $each = PHP_VERSION_ID < 80200 ? 520 : 310;
        if ($contents === $this->lastRead[0]) {
            return $this->lastRead[1] && $this->fitsInMemory($this->lastRead[2], strlen($contents), $each, $this->lastRead[3]);
        }
        // Processor time does not grow when the server is busy with other work.
        $clock = static function (): float {
            $usage = function_exists('getrusage') ? getrusage() : false;

            return is_array($usage) ? $usage['ru_utime.tv_sec'] + $usage['ru_utime.tv_usec'] / 1000000 : microtime(true);
        };
        $started = microtime(true);
        $begin = $clock();
        $readable = true;
        $tokens = 0;
        $errors = 0;
        $error = $this->errorMemory();
        // The last part is the whole text, because the callers read it again.
        for ($length = 0; $readable && $length < strlen($contents);) {
            $step = min(strlen($contents) - $length, max(2048, min($length, 32768)));
            // In the worst case each new character is a token. Read less at once when that, or the errors, would not fit in the memory.
            $free = $this->freeMemory() - 2 * strlen($contents) - $tokens * $each - $errors * $error;
            $least = min(1024, strlen($contents) - $length);
            $step = min($step, intdiv($free, $each));
            $new = $step < $least ? 0 : $this->possibleErrors(substr($contents, $length, $step));
            // More errors at once can take seconds.
            while ($step >= $least && ($step * $each + $new * $error > $free || ($step > 8192 && $new > 2048))) {
                $step = intdiv($step, 2);
                $new = $this->possibleErrors(substr($contents, $length, $step));
            }
            if ($step < $least) {
                $readable = false;
                break;
            }
            $length += $step;
            $errors += $new;
            $before = $clock();
            $parts = @token_get_all(substr($contents, 0, $length));
            $now = $clock();
            $tokens = count($parts);
            if ($errors * $error > intdiv($free, 4)) {
                $errors = min($errors, $this->readErrors($parts));
            }
            unset($parts);
            $readable = $now - $before < 0.1 && $now - $begin < 1.0;
        }
        $this->lastRead = [$contents, $readable, $tokens, $errors];
        $this->extraTime += microtime(true) - $started;

        return $readable;
    }

    /** With $short, texts keep only a single word, or CRAWLER for a text with a crawler name. */
    private function withoutComments(string $contents, bool $short = false): string
    {
        $code = '';
        foreach (@token_get_all($contents) as $token) {
            [$type, $text] = is_array($token) ? $token : [0, $token];
            if (in_array($type, [T_COMMENT, T_DOC_COMMENT, T_WHITESPACE], true)) {
                $text = ' ';
            } elseif ($short && in_array($type, [T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE, T_INLINE_HTML], true)) {
                $word = preg_match('~\b(?:' . self::CRAWLER . ')\b~i', $text) === 1 ? 'CRAWLER' : (preg_match('~^["\']?(\w+)["\']?$~D', $text, $match) === 1 ? $match[1] : '');
                // An expression that can match everything except a name is marked as turned. The name can be in another text.
                // So is one that also names browsers: it separates visitors, not only crawlers.
                $word .= preg_match('~\(\?(?![:i])|\(\*|\[\^~', $text) === 1
                    || ($word === 'CRAWLER' && preg_match('~\b(?:chrome|firefox|safari|mozilla|windows|macintosh)\b~i', $text) === 1) ? '!' : '';
                // Page text with a short tag can hold PHP that this server does not run but another one does.
                $text = $type === T_CONSTANT_ENCAPSED_STRING ? '"' . $word . '"' : ($type === T_INLINE_HTML && strpos($text, '<?') !== false ? '<? ' : '') . $word;
            }
            $code .= $text;
        }

        return $code;
    }

    /**
     * An outside or unknown address, own styling, printed scripts, other files, code that hides what it does, and any
     * output that is not fixed or escaped text.
     */
    private function hasSuspiciousOutput(string $contents): bool
    {
        // Join split texts. Names of markup standards are no links, and these links stay on this site.
        $code = preg_replace([
            '~(["\'])\s*\.\s*\1~',
            '~\bhttps?://(?:www\.)?(?:w3|schema)\.org(?![\w.@:-])~i',
            '~\bhref\s*=\s*(?:(["\'])\#[\w-]*\1|\\\\?["\']?\s*(?:["\']\s*\.|<\?(?:php\s+echo|=))\s*(?:esc_url\s*\(\s*)?(?:admin_url|home_url|get_permalink|get_the_permalink|get_edit_post_link)\s*\()~i',
            // Loading a code file of the same plugin by a fixed name is ordinary.
            '~\b(?:include|require)_once\s*\(?\s*(?:(?:__DIR__|(?:dirname|plugin_dir_path)\s*\(\s*__FILE__\s*\)|[A-Z][A-Z_]{3,})\s*\.\s*)?(["\'])/?(?:[\w-]+/)*[\w.-]+\.php\1~',
        ], ['', '', 'local-link', ''], $this->withoutComments($contents));
        // The parts of a list, or of echo with commas, can also form one text.
        $code = $code === null ? null : $code . "\n" . preg_replace('~(["\'])\s*,\s*\1~', '', $code);
        $patterns = [
            '\bhttps?\b(?!/\d)|\b(?:php:|www\.)|["\'=(]:?\\\\?/\\\\?/|\bhref\b|<\s*a(?![\w-])(?![^<>]{0,300}local-link)|["\']a["\']|redirect\s*\(',
            '\\\\x[0-9a-f]{2}|\\\\u\{|%(?:\d+\$)?[-+\d]*c|\\\\[0-7]{2,3}|&\#x?0*[0-9a-f]{2,3};|\bchr\s*\(',
            '\bstyle\b|_inline_style|display\s*:\s*none|visibility\s*:\s*hidden|<\w[^<>]*\shidden(?=[\s>=/])',
            '\b(?:' . self::DECODER . '|' . self::REMOTE_FETCH . '|\w*(?:decode|decrypt|unserialize)|atob|unescape|decodeURI(?:Component)?|(?:String\.)?fromCharCode|file|(?>\w*?gz)\w++|highlight_file|show_source|virtual|simplexml_load_\w+|SplFileObject|wp_(?:safe_)?remote_\w+|curl_\w+|\w*sockopen|strtr|pack|mb_chr|mb_convert_encoding|iconv|sodium_\w+|str_i?replace|preg_replace\w*)\s*\(',
            '\b(?:eval|assert|create_function|call_user_func\w*)\s*\(|\barray_(?:map|walk\w*)\s*\(\s*["\']|\bDOMDocument\b',
            '\b(?:include|require)(?:_once)?\b|template(?!_redirect)|<\s*(?:script|iframe|meta)\b|<\s*(?:s|scr?|scri|scrip|i|ifr?|ifra|ifram)?["\']|[\s"\'/]on[a-z]+\s*=|\bwp_(?!(?:enqueue|register|localize)_script\s*\()\w*script|\bdefine\s*\((?:[^;dg$]++|(?!\bdefine\s*\()d|g(?!et_))*+(?:get_|\$)|\bdocument\.write'
                // A script of this plugin or one that WordPress knows by name is ordinary.
                . '|\bwp_(?:enqueue|register)_script\s*\((?!\s*["\'][\w-]+["\']\s*(?:\)|,\s*(?:(?:plugins_url|plugin_dir_url)\s*\(|[A-Z][A-Z_]{3,}\s*\.)))',
            '\b(?:file_put_contents|fwrite|fputs|copy|rename)\s*\(|\bheader\s*\((?!\s*["\'](?:X-|Content-|Cache-))',
        ];
        $short = $this->withoutComments($contents, true);
        $safe = '(?:esc_(?:html|attr)(?:__|_[ex])?|esc_textarea|esc_url|absint|intval|count|number_format(?:_i18n)?)';
        $arguments = '\([^()]*+(?:\([^()]*+\)[^()]*+)*+\)';
        // Fixed, escaped and numeric values.
        $output = preg_replace([
            '~(?<![\w\x80-\xff$>:\\\\])(?<![>:]\s)(?:__|_[ex])\s*\((?:[\s,]|"\w*")*+\)~',
            '~(?<![\w\x80-\xff$>:\\\\])(?<![>:]\s)' . $safe . '\s*' . $arguments . '~i',
            '~\(\s*(?:int|float|bool)\s*\)\s*\$?\w+(?:->\w+)*+\s*(?:' . $arguments . ')?~i',
            '~"\w+"~',
        ], '""', $short);
        $print = 'echo|print(?:f|_r)?|vprintf|exit|die|wp_die|var_dump|var_export|_ex?';
        $prints = static function (string $words) use ($output): bool {
            return preg_match('~(?:\b(?:' . $words . ')\b|<\?=)(?:[^;?<$a-z_\x80-\xff]|\?(?!>)|<(?!\?=))*+(?!(?:true|false|null|new)\b)[$a-z_\x80-\xff]~i', (string) $output) !== 0;
        };

        return $code === null || $output === null
            || preg_match('~' . implode('|', $patterns) . '~i', $code) !== 0
            // $name(), $list[0](), (...)(), "name"(), PHP after a short tag, and own functions with the name of a safe one.
            || preg_match('~(?:\$\w+|["\]}]|(?<!int|bool|float|array|string)\))\s*\(|<\?(?!php|=)|\b(?:function|as)\s+&?\s*' . $safe . '\b~i', $short) !== 0
            || $prints($print)
            || (preg_match('~(?<![a-z])(?!get_(?:the_)?(?:permalink|id|instance|current_user_id|edit_post_link)\b)(?:get|fetch)(?:\w|\s*\()|alloptions|last_result|\$_(?!SERVER)|GLOBALS|\bglobal\s(?!\s*\$(?:post|wpdb)\b)~i', $output) !== 0 && $prints($print . '|return'));
    }

    private function hasSeoCloaking(string $contents): bool
    {
        if (!preg_match('~\$_SERVER\s*\[\s*["\'](?:HTTP_USER_AGENT|HTTP_REFERER|REMOTE_ADDR)["\']\s*\]~i', $contents)) {
            return false;
        }

        return (bool) preg_match('~\b(?:' . self::CRAWLER . ')\b~i', $contents)
            && (bool) preg_match('~\b(?:wp_redirect|header|include|include_once|require|require_once|readfile|file_get_contents|echo|print)\s*\(~i', $contents);
    }

    /** High, medium when an ordinary visitor counter can look the same, or an empty text when there is no finding. */
    private function seoCloakingSeverity(string $contents, bool $completeFile): string
    {
        if (!$this->hasSeoCloaking($contents)) {
            return '';
        }
        if (!$completeFile || !$this->isReadable($contents)) {
            return 'high';
        }
        $started = microtime(true);
        $weak = $this->onlySkipsCrawlers($this->withoutComments($contents, true)) && !$this->hasSuspiciousOutput($contents)
            && preg_match('~\bwp_\w*script~i', $contents) === 0;
        $this->extraTime += microtime(true) - $started;

        return $weak ? 'medium' : 'high';
    }

    /**
     * True when crawler names occur only in a check that is directly followed by a bare return, exit or continue, or in a
     * function that only answers true for crawlers. Any other form, also a turned check, counts as different content.
     */
    private function onlySkipsCrawlers(string $code): bool
    {
        // The searches below look for the end of each block, which takes long when blocks never end.
        foreach (['(' => ')', '{' => '}'] as $first => $last) {
            $open = 0;
            preg_match_all('~[' . $first . $last . ']~', $code, $brackets);
            foreach ($brackets[0] as $bracket) {
                $open += $bracket === $first ? 1 : -1;
                if ($open < 0) {
                    return false;
                }
            }
            if ($open !== 0) {
                return false;
            }
        }
        $names = 'CRAWLER|' . self::CRAWLER;
        $isName = static function (string $text) use (&$names): bool {
            return preg_match('~\b(?:' . $names . ')\b~i', $text) === 1;
        };
        // Reading the browser name and comparing with false do not turn a check.
        $reader = '~\b(?:strtolower|sanitize_text_field|wp_unslash)\s*\(([^()]*)\)~i';
        $code = (string) preg_replace(
            ['~\$_SERVER\s*\[\s*"\w+"\s*\]~', '~\?\?\s*""~', '~!==?\s*false\b|\bfalse\s*!==?|===?\s*true\b|(?<=\$ua)\s*===?\s*""~i', $reader, $reader, $reader],
            ['$ua', '', '', '$1', '$1', '$1'],
            $code
        );
        $isPlain = static function (string $check) use (&$names, $isName): bool {
            $check = (string) preg_replace_callback('~!\s*(?:empty|isset|is_\w+)\s*\([^()]*\)~i', static function (array $part) use ($isName): string {
                return $isName($part[0]) ? $part[0] : '';
            }, str_replace('->', ' ', $check));

            return $isName($check) && preg_match('~[!?=<>^+*%\~\[-]|\bxor\b|\b(?:empty|isset|is_\w+)\s*\([^()]*\b(?:' . $names . ')\b'
                // A call inside another call, and calls that are not known.
                . '|\b(?!(?:and|or|return)\b)\w+\s*\([^()]*\(|\b(?!(?:and|or|return|isset|empty|preg_match|in_array|strr?i?pos|str_contains|is_\w+|wp_doing_\w+|current_user_can|' . $names . ')\s*\()\w+\s*\(~i', $check) === 0;
        };
        $if = '~\bif\s*(\((?:[^()]++|(?1))*+\))\s*\{?\s*';
        $checks = 0;
        // Each step removes harmless code. What it defines counts as a crawler name in the next step.
        $steps = [
            // Lists of crawler names, and loops over them.
            '~(?:\$|\bconst\s+)(\w+)\s*=\s*(?:(?:\[|array\s*\()(?:"\w*"|[\s,])*[\])]|"CRAWLER")\s*;~i' => null,
            '~\bforeach\s*\([^()]*\bas\s*(?:\$\w+\s*=>\s*)?\$(\w+)\s*\)~i' => null,
            '~\bfunction\s+(\w+)\s*\([^{};&]*(\{(?:[^{}]++|(?2))*+\})~i' => static function (array $match) use ($if, $isName, $isPlain): bool {
                $found = false;
                $body = (string) preg_replace_callback($if . 'return\s+(true|false)\s*;~i', static function (array $part) use ($isName, $isPlain, &$found): string {
                    if ($isName($part[1]) && (strtolower($part[2]) !== 'true' || !$isPlain($part[1]))) {
                        return $part[0];
                    }
                    $found = $found || $isName($part[1]);

                    return '';
                }, $match[2]);

                return preg_match('~^((?:[\s{}]++|\$\w+\s*=[^;]*;)*+)return\b([^;]*);[\s}]*$~Di', $body, $end) === 1 && !$isName($end[1])
                    && (($found && strtolower(trim($end[2])) === 'false') || $isPlain($end[2]));
            },
            $if . '(?:return|exit|die|continue)\s*(?:\(\s*\))?\s*;~i' => static function (array $match) use ($isPlain): bool {
                return $isPlain($match[1]);
            },
        ];
        foreach ($steps as $pattern => $harmless) {
            $code = (string) preg_replace_callback($pattern, static function (array $match) use (&$names, &$checks, $isName, $harmless): string {
                // An ordinary file has a few such names. Each one makes the search slower.
                if (substr_count($names, '|') > 40 || !$isName($match[0]) || ($harmless !== null && !$harmless($match))) {
                    return $match[0];
                }
                $checks += (int) ($harmless !== null);
                $named = preg_match('~^\w+$~D', $match[1]) === 1;
                $names .= $named ? '|' . $match[1] : '';

                return $named ? '' : ' SKIPPED; ';
            }, $code);
        }

        // A function that leaves for crawlers and otherwise returns a value can pass the answer on.
        preg_match_all('~\bfunction\b[^{};]*(\{(?:[^{}]++|(?1))*+\})~i', $code, $functions);
        foreach ($functions[1] as $body) {
            if (strpos($body, 'SKIPPED') !== false && preg_match('~\breturn\b\s*+[^;]~i', $body) !== 0) {
                return false;
            }
        }

        return $checks > 0 && $code !== '' && !$isName($code);
    }

    private function hasFakePluginHeader(string $path, string $contents): bool
    {
        return !$this->isPluginFolder($path) && (bool) preg_match('~(?:^|/\*)\s*Plugin\s+Name\s*:~im', $contents);
    }

    /** Plugin and must-use plugin folders of this site, or of another WordPress installed in a subfolder. */
    private function isPluginFolder(string $path): bool
    {
        if (preg_match('~^(.*?)wp-content/(?:mu-)?plugins/~', $path, $match)
            && preg_match('~(?:^|/)(?:wp-(?:content|admin|includes)|uploads)/~i', $match[1]) !== 1
            && ($match[1] === '' || substr($match[1], -1) === '/')) {
            return true;
        }
        $root = self::normalizePath(WordPressPaths::root());
        foreach ([WordPressPaths::pluginParentDir(), defined('WPMU_PLUGIN_DIR') ? (string) WPMU_PLUGIN_DIR : ''] as $folder) {
            $folder = rtrim(self::normalizePath(WordPressPaths::belowRoot($folder)), '/');
            if ($root !== '' && strpos($folder, $root . '/') === 0) {
                $folder = substr($folder, strlen($root) + 1);
            }
            if ($folder !== '' && $folder !== $root && strpos($path, $folder . '/') === 0) {
                return true;
            }
        }

        return false;
    }

    private function hasMaliciousCronRegistration(string $contents): bool
    {
        if (!preg_match('~\b(?:wp_schedule_event|wp_schedule_single_event|wp_schedule_recurring_event|add_action)\s*\(~i', $contents)) {
            return false;
        }

        if (preg_match('~\b(?:eval|assert|include(?:_once)?|require(?:_once)?|call_user_func(?:_array)?)\s*\(?\s*(?:base64_decode|gzinflate|str_rot13)\s*\(~i', $contents)
            || preg_match('~\b(?:eval|assert|shell_exec|system|passthru)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b~i', $contents)) {
            return true;
        }

        if (preg_match('~\b(?:wp_schedule_event|wp_schedule_single_event|wp_schedule_recurring_event|add_action)\s*\([^;]{0,160}\b(?:backdoor|webshell|payload|malware|inject)\b~isD', $contents)) {
            return true;
        }

        return $this->hasRemoteCodeExecutionFlow($contents);
    }

    private function hasRemoteLoader(string $contents): bool
    {
        if (!preg_match('~\b(?:file_get_contents|wp_remote_get|wp_remote_post|curl_exec|curl_setopt|fopen|readfile)\s*\(~i', $contents)) {
            return false;
        }

        if (!preg_match('~https?://~i', $contents)) {
            return false;
        }

        if (preg_match('~\b(?:eval|assert|include|include_once|require|require_once|create_function|call_user_func)\s*\(\s*(?:file_get_contents|wp_remote_get|wp_remote_post|curl_exec|fopen|readfile)\s*\(~is', $contents)) {
            return true;
        }

        // A template may be evaluated after a closing tag, so the fetched address itself must be remote here.
        if (preg_match('~\b(?:eval|assert|include|include_once|require|require_once|create_function|call_user_func)\s*\(' . self::EVAL_PREFIX . '(?:(?:wp_remote_get|wp_remote_post|wp_remote_retrieve_body|curl_exec)\s*\(|(?:file_get_contents|fopen|readfile|stream_get_contents)\s*\([^;]{0,512}?https?://)~i', $contents)) {
            return true;
        }

        if (preg_match('~\b(?:include|include_once|require|require_once)\s*\(\s*["\']https?://[^"\']{1,512}\.(?:php|txt|dat|inc|phtml)(?:\?[^"\']{0,256})?["\']~i', $contents)) {
            return true;
        }

        return $this->hasRemoteCodeExecutionFlow($contents);
    }

    /**
     * Follow decoded or downloaded data through nearby variables into eval or assert.
     *
     * @return array{encoded?:bool,remote?:bool}
     */
    private function evaluatedVariables(string $contents): array
    {
        // An assertion that compares the variable is an ordinary check. Only text that assert would run counts.
        if (!preg_match_all('~\b(?:eval|(?:assert)(?=\s*\(' . self::EVAL_PREFIX . '\$\w{1,64}\s*[),.]))\s*\(' . self::EVAL_PREFIX . '(\$\w{1,64})~i', $contents, $sinks, PREG_OFFSET_CAPTURE)
            || !preg_match('~\b(?:' . self::DECODER . '|' . self::REMOTE_FETCH . ')\s*\(~i', $contents)) {
            return [];
        }
        $events = [];
        foreach ($sinks[1] as $index => [$variable, $unused]) {
            $events[$sinks[0][$index][1]] = $variable;
        }
        $found = [];
        $sources = [];
        $offset = 0;
        $count = 0;
        $next = -1;
        $assignment = '~(\$\w{1,64})\s*\.?=(?![=>])\s*+~';
        $positions = array_keys($events);
        $cursor = 0;
        $total = count($positions);
        while ($cursor < $total) {
            $matched = $count < self::MAX_EVALUATED_ASSIGNMENTS && preg_match($assignment, $contents, $match, PREG_OFFSET_CAPTURE, $offset);
            $start = $matched ? $match[0][1] : strlen($contents);
            for (; $cursor < $total && $positions[$cursor] <= $start; ++$cursor) {
                $position = $positions[$cursor];
                $variable = $events[$position];
                $source = $sources[$variable] ?? null;
                // Keep the link local so equal names in unrelated functions do not meet.
                if ($source !== null && $source['kind'] !== 'address' && $position - $source['end'] <= 4000) {
                    $found[$source['kind']] = true;
                }
            }
            if (!$matched) {
                break;
            }
            ++$count;
            $offset = $start + strlen($match[0][0]);
            if ($next < $offset) {
                $end = strpos($contents, ';', $offset);
                $next = $end === false ? strlen($contents) : $end;
            }
            $value = substr($contents, $offset, min(512, $next - $offset));
            $kind = $this->assignedSourceKind($value, $sources);
            if ($kind !== '') {
                $sources[$match[1][0]] = ['kind' => $kind, 'end' => $next];
            } elseif (substr(rtrim($match[0][0]), -2) !== '.=') {
                unset($sources[$match[1][0]]);
            }
        }

        return $found;
    }

    /** @param array<string,array{kind:string,end:int}> $sources */
    private function assignedSourceKind(string $value, array $sources): string
    {
        if (preg_match('~^' . self::EVAL_PREFIX . '\s*' . self::DECODER . '\s*\(~i', $value)) {
            return 'encoded';
        }
        $variables = [];
        if (preg_match_all('~\$\w{1,64}~', $value, $names)) {
            foreach ($names[0] as $name) {
                if (isset($sources[$name])) {
                    $variables[$sources[$name]['kind']] = true;
                }
            }
        }
        if (preg_match('~^' . self::EVAL_PREFIX . '\s*(' . self::REMOTE_FETCH . ')\s*\(~i', $value, $fetch)) {
            $isRemote = preg_match('~^(?:wp_remote_get|wp_remote_post|curl_exec)$~iD', $fetch[1])
                || isset($variables['address']) || isset($variables['remote']) || preg_match('~https?://~i', $value);

            return $isRemote ? 'remote' : '';
        }
        if (preg_match('~^\s*["\']https?://~i', $value)) {
            return 'address';
        }
        // Follow plain copies and simple text helpers only.
        if ($variables !== [] && preg_match('~^' . self::EVAL_PREFIX . '\s*(?:(?:trim|ltrim|rtrim|substr|stripslashes|str_replace|strtr|implode)\s*\(|\$\w+\s*(?:\[[^\]]{0,64}\]\s*)?(?:\.|$))~i', $value)) {
            foreach (['encoded', 'remote'] as $kind) {
                if (isset($variables[$kind])) {
                    return $kind;
                }
            }
        }

        return '';
    }

    private function hasRemoteCodeExecutionFlow(string $contents): bool
    {
        return (bool) preg_match('~\$\w+\s*=\s*(?:file_get_contents|wp_remote_get|wp_remote_post|curl_exec|fopen)\s*\(\s*["\']https?://[^;]{1,512};.{0,600}\b(?:eval|assert|include|include_once|require|require_once|create_function|call_user_func)\s*\(\s*\$\w+~is', $contents);
    }

    private function hasVariableFunctionExecution(string $contents): bool
    {
        if (!preg_match('~\$_(?:GET|POST|REQUEST|COOKIE)\b~', $contents)) {
            return false;
        }

        return (bool) preg_match('~(?:\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,96}\])\s*\(~i', $contents)
            || (bool) preg_match('~\$\w+\s*=\s*\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,96}\]\s*;[^;]{0,160}\$\w+\s*\(~is', $contents)
            || (bool) preg_match('~\bcall_user_func(?:_array)?\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\s*\[~i', $contents)
            || (bool) preg_match('~(\$\w+)\s*=\s*\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,96}\]\s*;[^;]{0,160}\bcall_user_func(?:_array)?\s*\(\s*\1\s*[,)]~is', $contents)
            || (bool) preg_match('~\$\{\s*\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,96}\]\s*\}\s*\(~i', $contents);
    }

    /** @param array<string,mixed> $file
     * @return array<string,mixed>|null
     */
    public function checksumIssue(array $file, string $component, string $status): ?array
    {
        $path = (string) $file['path'];
        $php = $this->isPhpLikePath($path) || !empty($file['embedded_php']);
        $executable = $php || preg_match('~(?:^|/)(?:\.htaccess|\.user\.ini)$|\.(?:cgi|shtml)$~iD', $path);
        $core = $component === 'core';
        $prefix = 'SX-SCAN-' . strtoupper($component) . '-';
        if ($status === 'mismatch') {
            $severity = $core ? ($php ? 'critical' : 'medium') : ($executable || preg_match('~\.js$~iD', $path) ? 'high' : 'low');
            return $this->issue($prefix . '001', $component . '_file_modified', $severity,
                'File differs from the official WordPress.org ' . $component . ' release. Review the differences before restoring it.', $path, 'SHA-256 mismatch');
        }
        if ($status !== 'unexpected' || ($core ? $this->isUnexpectedAdminAssetPhp($path) : !$executable)) {
            return null;
        }
        return $this->issue($prefix . ($core ? '003' : '002'), 'unexpected_' . $component . '_file', $executable ? 'high' : 'low',
            'File is absent from the official WordPress.org ' . $component . ' release.', $path, 'Not in release manifest');
    }

    private function isPhpLikePath(string $path): bool
    {
        return (bool) preg_match('~\.(?:php[0-9]?|phtml|pht|phps|phar|inc)(?:\.(?:bak|old|orig|save|swp))?$~i', $path);
    }

    private function isTrustedWordPressCompatibilityFile(string $path): bool
    {
        return in_array(WordPressPaths::corePath($path), [
            'wp-includes/class-snoopy.php',
        ], true);
    }

    /**
     * @return array<string,mixed>
     */
    private function issue(string $ruleId, string $type, string $severity, string $description, string $path, string $evidence): array
    {
        return [
            'rule_id' => $ruleId,
            'type' => $type,
            'severity' => $severity,
            'status' => 'active',
            'source' => 'scanner',
            'description' => $description,
            'affected_path' => $path,
            'evidence' => $evidence,
            'threat_id' => self::threatId($ruleId, $path),
        ];
    }

    public static function threatId(string $ruleId, string $path): string
    {
        return 'sx-' . substr(sha1($ruleId . '|' . self::normalizePath($path)), 0, 29);
    }
}
