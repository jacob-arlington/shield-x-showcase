<?php

declare(strict_types=1);

namespace ShieldX\Scanner;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fread,WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Bounded content scanning requires native read streams instead of whole-file buffering.

final class ScanRuleEngine
{
    private const DECODER = '(?:base64_decode|gzinflate|str_rot13|gzuncompress|gzdecode|hex2bin|strrev|convert_uudecode|rawurldecode)';
    private const DANGEROUS_CALLABLE = '(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|include|require|create_function|preg_replace)';
    public const ENGINE_VERSION = 'shieldx-scanner-0.5.1';
    private const FILE_EVALUATION_BUDGET_SECONDS = 0.1;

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

        if (!empty($file['official_core_verified']) || !empty($file['official_plugin_verified'])) {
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

        if ($this->isExecutableUpload($path)) {
            $issues[] = $this->issue(
                'SX-SCAN-UPLOAD-001',
                'executable_upload',
                'high',
                'Executable PHP-like file was found inside uploads.',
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

        if ($phpLike && !$trustedCompatibilityFile && empty($file['stream_window'])) {
            $issues = array_merge($issues, $this->indicatorFindings($path, $this->scanIndicators($contents, [])));
        }

        if ($this->isSuspiciousHtaccess($path, $contents)) {
            $issues[] = $this->issue(
                'SX-SCAN-CONFIG-002',
                'suspicious_htaccess',
                'high',
                'A .htaccess file contains executable PHP handler, auto-prepend, or external rewrite directives.',
                $path,
                '.htaccess directive'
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

        if ($phpLike && !$trustedCompatibilityFile && preg_match('~\b(?:eval|assert)\s*\(\s*' . self::DECODER . '\s*\(~i', $contents)) {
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

        if ($phpLike && !$trustedCompatibilityFile && $this->hasRequestDrivenCommandExecution($contents)) {
            $issues[] = $this->issue(
                'SX-SCAN-MALWARE-002',
                'suspicious_php',
                'high',
                'Request data appears to reach an operating-system command execution function.',
                $path,
                'request-controlled command sink'
            );
        }

        if ($this->fileBudgetExceeded($deadline)) {
            return $issues;
        }

        if ($phpLike && !$trustedCompatibilityFile && $this->hasObfuscationPattern($contents)) {
            $issues[] = $this->issue(
                'SX-SCAN-MALWARE-003',
                'suspicious_php',
                'medium',
                'Obfuscation pattern commonly used by webshells or malware was detected.',
                $path,
                'obfuscation heuristic'
            );
        }

        if ($this->fileBudgetExceeded($deadline)) {
            return $issues;
        }

        if ($phpLike && !$trustedCompatibilityFile && $this->hasWebshellIndicator($contents)) {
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

        if ($phpLike && !$trustedCompatibilityFile && $this->hasHiddenAdminCreation($contents)) {
            $issues[] = $this->issue(
                'SX-SCAN-MALWARE-005',
                'hidden_admin_creator',
                'critical',
                'PHP code appears to create or promote administrator accounts outside a normal onboarding flow.',
                $path,
                'administrator account creation marker'
            );
        }

        if ($phpLike && !$trustedCompatibilityFile && preg_match('~\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b~', $contents)
            && preg_match('~\b(?:wp_insert_user|wp_update_user)\s*\([^;]{0,500}[\'"]role[\'"]\s*=>\s*\$|\b(?:add_role|set_role)\s*\(\s*\$~i', $contents)) {
            $issues[] = $this->issue('SX-SCAN-MALWARE-005', 'dynamic_role_assignment', 'high',
                'Review the source and authorization of the role assigned to this account.', $path, 'variable role and request input');
        }

        if ($this->fileBudgetExceeded($deadline)) {
            return $issues;
        }

        if ($phpLike && !$trustedCompatibilityFile && $this->hasSeoSpamInjection($contents)) {
            $issues[] = $this->issue(
                'SX-SCAN-MALWARE-006',
                'seo_spam_injector',
                'high',
                'PHP code appears to inject hidden SEO spam links or keyword content.',
                $path,
                'SEO spam injection marker'
            );
        }

        if ($this->fileBudgetExceeded($deadline)) {
            return $issues;
        }

        if ($phpLike && !$trustedCompatibilityFile && $this->hasSeoCloaking($contents)) {
            $issues[] = $this->issue(
                'SX-SCAN-MALWARE-007',
                'seo_cloaking',
                'high',
                'PHP code appears to serve different content or redirects to search crawlers.',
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

        if ($phpLike && !$trustedCompatibilityFile && $this->hasRemoteLoader($contents)) {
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

        if ($phpLike && !$trustedCompatibilityFile && $this->isPersistencePath($path) && $this->hasSuspiciousPersistenceContent($contents)) {
            $issues[] = $this->issue(
                'SX-SCAN-PERSISTENCE-001',
                'persistence_indicator',
                'high',
                'Must-use plugin or drop-in contains obfuscated, remote-load, or command-execution behavior.',
                $path,
                'persistent execution path'
            );
        }

        return $issues;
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
            return [
                'issues' => $this->evaluateFile($file),
                'next_offset' => 0,
                'complete' => true,
            ];
        }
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
            && empty($file['official_core_verified']) && empty($file['official_plugin_verified']);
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
                if ($inspect) {
                    $flags = $this->scanIndicators($window, $flags, strlen($overlap) + max(0, $startOffset - $chunkOffset));
                }
                $windowFile = $file;
                $windowFile['stream_window'] = true;
                $windowFile['contents'] = $window;
                $windowFile['content_stream'] = false;
                foreach ($this->evaluateFile($windowFile) as $issue) {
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
        }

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
            'complete' => $complete,
        ];
    }

    /** Store bounded indicator names across scan windows. Never persist source text. */
    private function scanIndicators(string $contents, array $previous, int $overlap = 0): array
    {
        $patterns = [
            'request data' => '~\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER|SESSION|ENV)\b|php://input~i',
            'request' => '~\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|php://input|\bgetallheaders\s*\(~i',
            'dynamic PHP evaluation' => '~\b(?:eval|assert|create_function)\s*\(~i',
            'dynamic include' => '~\b(?:include|require)(?:_once)?\s*\(?\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)|[\'"](?:php://|data:))~i',
            'shell interpolation' => '~\x60[^\x60\r\n]{0,240}\$[^\x60\r\n]{0,240}\x60~',
            'dangerous callback' => '~\b(?:array_map|array_filter|usort|register_shutdown_function)\s*\([^;]{0,160}[\'"](?:system|exec|assert|shell_exec|passthru)[\'"]~i',
            'request-driven write' => '~\b(?:move_uploaded_file|file_put_contents)\s*\([^;]{0,320}\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b~i',
            'conditional authentication' => '~\bif\s*\([^;{}]{0,180}\$_(?:GET|POST|REQUEST|COOKIE)[^;]{0,240}\b(?:wp_set_auth_cookie|wp_set_current_user|wp_signon)\s*\(~is',
            'encoded callable' => '~(\$[a-z_]\w*)\s*=\s*(?:[\'"][a-z]{2,7}[\'"]\s*\.\s*[\'"][a-z]{2,7}[\'"]|"(?:\\\\x[0-9a-f]{2}){3}"|"(?:[^"\\\\]{0,32}\\\\(?:x[0-9a-f]{2}|[0-7]{1,3})){4,}[^"]{0,32}")\s*;[^{}]{0,512}?(?:\1\s*\(|(?:call_user_func(?:_array)?|array_map)\s*\(\s*\1\b)~is',
            'decoder chain' => '~\b' . self::DECODER . '\s*\(\s*' . self::DECODER . '\s*\(~i',
        ];
        $flags = array_intersect_key($previous, $patterns);
        foreach ($patterns as $key => $pattern) {
            if (!empty($flags[$key]) || !preg_match($pattern, $contents, $match)) {
                continue;
            }
            $flags[$key] = true;
        }
        $flags = $this->escapedCallableIndicators($contents, $previous, $flags, $overlap);
        return $this->inlineScriptIndicators($contents, $previous, $flags, $overlap);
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
        return $issues;
    }

    private function fileBudgetExceeded(float $deadline): bool
    {
        return microtime(true) >= $deadline;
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

        return strpos($path, '/') === false && in_array($basename, ['readme.html', 'license.txt'], true);
    }

    private function isExecutableUpload(string $path): bool
    {
        if (strpos('/' . $path, '/uploads/') === false) {
            return false;
        }

        return (bool) preg_match('~\.(?:php[0-9]?|phtml|phar|inc|shtml|cgi)$~i', $path);
    }

    private function isUploadExtensionEvasion(string $path): bool
    {
        if (strpos('/' . $path, '/uploads/') === false) {
            return false;
        }

        return (bool) preg_match('~\.(?:php[0-9]?|phtml|phar|shtml|cgi)\.(?:jpe?g|png|gif|webp|txt|pdf|zip)$~i', $path)
            || (bool) preg_match('~\.(?:jpe?g|png|gif|webp|txt|pdf)\.(?:php[0-9]?|phtml|phar|shtml|cgi)$~i', $path);
    }

    private function isSuspiciousHtaccess(string $path, string $contents): bool
    {
        if (strtolower(basename($path)) !== '.htaccess') {
            return false;
        }

        $contents = $this->withoutKnownGoodHtaccessAutoPrepend($contents);

        return (bool) preg_match('~(?:AddType|AddHandler|SetHandler)\s+application/x-httpd-php~i', $contents)
            || (bool) preg_match('~\b(?:auto_prepend_file|auto_append_file)\b~i', $contents)
            || (bool) preg_match('~RewriteRule\s+\S{1,512}\s+https?://~i', $contents)
            || (bool) preg_match('~\bbase64_decode\s*\(|FilesMatch\s+["]?\.\*\.(?:php|phtml|phar)~i', $contents);
    }

    private function withoutKnownGoodHtaccessAutoPrepend(string $contents): string
    {
        if (!preg_match('~^\s*(?:php_value|php_admin_value)\s+auto_prepend_file\s+["\']?[^"\'\r\n]*wordfence-waf\.php["\']?\s*$~im', $contents)) {
            return $contents;
        }

        $filtered = preg_replace(
            '~^\s*(?:php_value|php_admin_value)\s+auto_prepend_file\s+["\']?[^"\'\r\n]*wordfence-waf\.php["\']?\s*(?:\R|$)~im',
            '',
            $contents
        );

        return is_string($filtered) ? $filtered : $contents;
    }

    private function hasWpConfigCodeExecution(string $path, string $contents): bool
    {
        if (strtolower($path) !== 'wp-config.php') {
            return false;
        }

        return (bool) preg_match('~\b(?:eval|assert|base64_decode|gzinflate|str_rot13|shell_exec|system|passthru|proc_open|popen|exec)\s*\(~i', $contents);
    }

    private function isUnexpectedAdminAssetPhp(string $path): bool
    {
        return (bool) preg_match('~^wp-admin/(?:css|images|js|maint)/[^?]{1,240}\.(?:php[0-9]?|phtml|phar|inc)$~i', $path);
    }

    private function hasRequestDrivenCommandExecution(string $contents): bool
    {
        if (!preg_match('~\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b~', $contents)) {
            return false;
        }

        return (bool) preg_match('~\b(?:shell_exec|system|passthru|proc_open|popen|exec)\s*\(~i', $contents);
    }

    private function hasObfuscationPattern(string $contents): bool
    {
        if (preg_match('~preg_replace\s*\([^;]{0,180}/[a-z]*e[a-z]*[\'"]~is', $contents)) {
            return true;
        }

        if (preg_match('~' . self::DECODER . '\s*\(\s*' . self::DECODER . '\s*\(~i', $contents)) {
            return true;
        }

        preg_match_all('~\bchr\s*\(\s*\d+\s*\)~i', $contents, $matches);

        return count($matches[0]) >= 8;
    }

    private function hasWebshellIndicator(string $contents): bool
    {
        if (preg_match('~\b(?:class|function)\s+\w*(?:wso|c99|r57|b374k|indoxploit|filesman|filemanager|alfacgiapi|minishell)\w*\s*[(\s{]~i', $contents)) {
            return true;
        }

        if (preg_match('~\$_(?:GET|POST|REQUEST|COOKIE)\s*\[\s*["](?:cmd|command|exec|shell|pass|pwd|0)["]\s*\]~i', $contents)
            && preg_match('~\b(?:shell_exec|system|passthru|proc_open|popen|exec)\s*\(~i', $contents)
        ) {
            return true;
        }

        return (bool) preg_match('~\b(?:mass deface|safe_mode bypass|php shell|command shell)\b~i', $contents);
    }

    private function isPersistencePath(string $path): bool
    {
        $basename = strtolower(basename($path));

        return strpos($path, 'wp-content/mu-plugins/') === 0
            || in_array($basename, ['advanced-cache.php', 'db.php', 'object-cache.php', 'sunrise.php'], true);
    }

    private function hasSuspiciousPersistenceContent(string $contents): bool
    {
        return (bool) preg_match('~\b(?:eval|assert|base64_decode|gzinflate|str_rot13|shell_exec|system|passthru|curl_exec|file_get_contents)\s*\(~i', $contents);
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

    private function hasSeoCloaking(string $contents): bool
    {
        if (!preg_match('~\$_SERVER\s*\[\s*["\'](?:HTTP_USER_AGENT|HTTP_REFERER|REMOTE_ADDR)["\']\s*\]~i', $contents)) {
            return false;
        }

        return (bool) preg_match('~\b(?:googlebot|bingbot|slurp|baiduspider|yandexbot|duckduckbot|crawler|spider)\b~i', $contents)
            && (bool) preg_match('~\b(?:wp_redirect|header|include|include_once|require|require_once|readfile|file_get_contents|echo|print)\s*\(~i', $contents);
    }

    private function hasFakePluginHeader(string $path, string $contents): bool
    {
        if (strpos($path, 'wp-content/plugins/') === 0) {
            return false;
        }

        return (bool) preg_match('~(?:^|/\*)\s*Plugin\s+Name\s*:~im', $contents);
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

        if (preg_match('~\b(?:include|include_once|require|require_once)\s*\(\s*["\']https?://[^"\']{1,512}\.(?:php|txt|dat|inc|phtml)(?:\?[^"\']{0,256})?["\']~i', $contents)) {
            return true;
        }

        return $this->hasRemoteCodeExecutionFlow($contents);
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

    private function isPhpLikePath(string $path): bool
    {
        return (bool) preg_match('~\.(?:php[0-9]?|phtml|phar|inc)(?:\.(?:bak|old|orig|save|swp))?$~i', $path);
    }

    private function isTrustedWordPressCompatibilityFile(string $path): bool
    {
        return in_array($path, [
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
            'threat_id' => $this->threatId($ruleId, $path),
        ];
    }

    private function threatId(string $ruleId, string $path): string
    {
        return 'sx-' . substr(sha1($ruleId . '|' . self::normalizePath($path)), 0, 29);
    }
}
