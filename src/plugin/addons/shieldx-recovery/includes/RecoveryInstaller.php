<?php

declare(strict_types=1);

namespace ShieldXRecovery;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.file_system_operations_fileperms,WordPress.WP.AlternativeFunctions.file_system_operations_rename,WordPress.WP.AlternativeFunctions.file_system_operations_tempnam,WordPress.WP.AlternativeFunctions.unlink_unlink,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents,WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- The Recovery module explicitly installs recovery-owned out-of-webroot/MU/early-WAF files after admin confirmation.

final class RecoveryInstaller
{
    private const EARLY_WAF_HEARTBEAT_FILE = 'early-waf-heartbeat.json';
    private const ISOLATED_ENGINE_FILE = 'isolated-restore-engine.php';
    private const GATEWAY_FILE = 'shieldx-recovery-gateway.php';
    private const HTACCESS_START = '# BEGIN SHIELD-X Recovery auto_prepend_file';
    private const HTACCESS_END = '# END SHIELD-X Recovery auto_prepend_file';
    private const USER_INI_START = '; BEGIN SHIELD-X Recovery auto_prepend_file';
    private const USER_INI_END = '; END SHIELD-X Recovery auto_prepend_file';

    /** @var string */
    private $rootDir;

    /** @var string */
    private $contentDir;

    /** @var string */
    private $templatesDir;

    /** @var RecoveryRepository */
    private $repository;

    /** @var string|null */
    private $configuredAutoPrependFile;

    /** @var callable|null */
    private $autoPrependProbeCallback;

    /** @var string */
    private $contentUrl;

    public function __construct(string $rootDir, string $contentDir, string $templatesDir, ?RecoveryRepository $repository = null, ?string $configuredAutoPrependFile = null, ?callable $autoPrependProbeCallback = null, string $contentUrl = '')
    {
        $this->rootDir = rtrim(str_replace('\\', '/', $rootDir), '/');
        $this->contentDir = rtrim(str_replace('\\', '/', $contentDir), '/');
        $this->templatesDir = rtrim(str_replace('\\', '/', $templatesDir), '/');
        $this->repository = $repository ?: new RecoveryRepository(self::defaultVaultDir($this->rootDir));
        $this->configuredAutoPrependFile = $configuredAutoPrependFile;
        $this->autoPrependProbeCallback = $autoPrependProbeCallback;
        $this->contentUrl = trim($contentUrl);
    }

    public static function fromWordPress(): self
    {
        $root = (string) ABSPATH;
        $content = (string) WP_CONTENT_DIR;
        $templates = defined('SHIELDX_RECOVERY_DIR') ? SHIELDX_RECOVERY_DIR . 'templates' : dirname(__DIR__) . '/templates';
        $contentUrl = function_exists('content_url') ? (string) content_url('/') : '';

        return new self($root, $content, $templates, RecoveryRepository::fromWordPress(), null, null, $contentUrl);
    }

    public static function defaultVaultDir(string $rootDir): string
    {
        $root = rtrim(str_replace('\\', '/', $rootDir), '/');
        $candidate = dirname($root) . '/shieldx-recovery';
        if (self::isPathInsideDocumentRoot($candidate)) {
            $documentRoot = self::documentRoot();
            if ($documentRoot !== '') {
                return dirname($documentRoot) . '/shieldx-recovery';
            }
        }

        return $candidate;
    }

    public static function isPathInsideDocumentRoot(string $path): bool
    {
        $documentRoot = self::documentRoot();
        if ($documentRoot === '') {
            return false;
        }

        $path = self::comparisonPath($path);
        $documentRoot = self::comparisonPath($documentRoot);
        if ($path === '' || $documentRoot === '') {
            return false;
        }

        if (DIRECTORY_SEPARATOR === '\\') {
            $path = strtolower($path);
            $documentRoot = strtolower($documentRoot);
        }

        if ($documentRoot === '/') {
            return strpos($path, '/') === 0;
        }

        return $path === $documentRoot || strpos($path, $documentRoot . '/') === 0;
    }

    private static function documentRoot(): string
    {
        if (!isset($_SERVER['DOCUMENT_ROOT']) || !is_scalar($_SERVER['DOCUMENT_ROOT'])) {
            return '';
        }

        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- DOCUMENT_ROOT is a server-provided filesystem path and is normalized immediately below.
        $documentRoot = (string) $_SERVER['DOCUMENT_ROOT'];
        $documentRoot = function_exists('wp_unslash') ? (string) wp_unslash($documentRoot) : $documentRoot;
        $documentRoot = function_exists('sanitize_text_field') ? sanitize_text_field($documentRoot) : $documentRoot;

        return self::comparisonPath($documentRoot);
    }

    private static function comparisonPath(string $path): string
    {
        $path = trim(str_replace('\\', '/', $path));
        if ($path === '' || strpos($path, "\0") !== false) {
            return '';
        }

        $real = realpath($path);
        if (is_string($real) && $real !== '') {
            $path = str_replace('\\', '/', $real);
        }

        return $path === '/' ? '/' : rtrim($path, '/');
    }

    /**
     * @return array<string,mixed>
     */
    public function status(): array
    {
        $vault = $this->repository->vaultDir();
        $earlyWafPath = $vault . '/early-waf.php';
        $heartbeat = $this->earlyWafHeartbeatStatus($vault . '/' . self::EARLY_WAF_HEARTBEAT_FILE);
        $configuredAutoPrependFile = $this->configuredAutoPrependFile();
        $earlyWafInstalled = is_file($earlyWafPath);
        $earlyWafActive = $earlyWafInstalled
            && $configuredAutoPrependFile !== ''
            && self::normalizedPath($configuredAutoPrependFile) === self::normalizedPath($earlyWafPath);
        $earlyWafConfig = $this->earlyWafConfigStatus($earlyWafPath, $configuredAutoPrependFile, $earlyWafActive);
        $manualCandidate = $this->autoPrependConfigCandidateByMethod((string) ($earlyWafConfig['method'] ?? ''), $earlyWafPath);
        if ($manualCandidate === null) {
            $manualCandidate = $this->autoPrependConfigCandidateByMethod('user_ini', $earlyWafPath);
        }

        return [
            'vault_dir' => $vault,
            'vault_ready' => is_file($vault . '/state.json') && is_file($vault . '/secret.key'),
            'mu_path' => $this->muPath(),
            'mu_installed' => is_file($this->muPath()),
            'early_waf_path' => $earlyWafPath,
            'early_waf_installed' => $earlyWafInstalled,
            'early_waf_active' => $earlyWafActive,
            'early_waf_configured_value' => $configuredAutoPrependFile,
            'early_waf_config_file_path' => $earlyWafConfig['path'],
            'early_waf_config_file_readable' => $earlyWafConfig['readable'],
            'early_waf_config_file_value' => $earlyWafConfig['value'],
            'early_waf_config_line_found' => $earlyWafConfig['line_found'],
            'early_waf_config_line_matches' => $earlyWafConfig['line_matches'],
            'early_waf_config_fix_available' => $earlyWafConfig['fix_available'],
            'early_waf_config_label' => $earlyWafConfig['label'],
            'early_waf_config_message' => $earlyWafConfig['message'],
            'early_waf_heartbeat_path' => $heartbeat['path'],
            'early_waf_last_heartbeat_at' => $heartbeat['last_heartbeat_at'],
            'early_waf_seconds_since_heartbeat' => $heartbeat['seconds_since_heartbeat'],
            'early_waf_last_heartbeat_path' => $heartbeat['last_path'],
            'runner_path' => $vault . '/bin/recovery.php',
            'runner_installed' => is_file($vault . '/bin/recovery.php'),
            'isolated_engine_path' => $vault . '/bin/' . self::ISOLATED_ENGINE_FILE,
            'isolated_engine_installed' => is_file($vault . '/bin/' . self::ISOLATED_ENGINE_FILE),
            'gateway_path' => $this->gatewayPath(),
            'gateway_installed' => is_file($this->gatewayPath()),
            'config_path' => $vault . '/config.json',
            'config_installed' => is_file($vault . '/config.json'),
            'token_path' => $this->repository->tokenPath(),
            'token_file_exists' => is_file($this->repository->tokenPath()),
            'user_ini_line' => 'auto_prepend_file = "' . $vault . '/early-waf.php"',
            'htaccess_line' => 'php_value auto_prepend_file "' . $vault . '/early-waf.php"',
            'early_waf_config_method' => $earlyWafConfig['method'],
            'early_waf_config_method_label' => $earlyWafConfig['method_label'],
            'cli_command' => 'php ' . $vault . '/bin/recovery.php status',
            'manual_auto_prepend_path' => is_array($manualCandidate) ? (string) $manualCandidate['path'] : '',
            'manual_auto_prepend_block' => is_array($manualCandidate) ? $this->autoPrependManagedBlock($manualCandidate) : '',
        ];
    }

    /**
     * Confirm that every installed Recovery runtime layer matches the templates
     * shipped by the currently loaded add-on. Layers that have never been
     * installed are deliberately ignored.
     */
    public function installedRuntimeCurrent(): bool
    {
        $status = $this->status();
        if (empty($status['vault_ready'])) {
            return false;
        }

        $templates = [];
        if (!empty($status['early_waf_installed'])) {
            $templates['early-waf.php.tpl'] = $this->repository->vaultDir() . '/early-waf.php';
        }
        if (!empty($status['runner_installed'])) {
            $templates['bin/recovery.php.tpl'] = $this->repository->vaultDir() . '/bin/recovery.php';
        }
        if (!empty($status['mu_installed'])) {
            $templates['mu-bridge.php'] = $this->muPath();
        }
        if (!empty($status['runner_installed']) || !empty($status['gateway_installed'])) {
            $templates['bin/isolated-restore-engine.php.tpl'] = $this->repository->vaultDir() . '/bin/' . self::ISOLATED_ENGINE_FILE;
        }

        foreach ($templates as $relative => $target) {
            if (!$this->templateMatches($relative, $target)) {
                return false;
            }
        }

        if (!empty($status['gateway_installed'])) {
            $expected = $this->gatewayTemplateContents();
            $actual = is_file($this->gatewayPath()) && !is_link($this->gatewayPath())
                ? file_get_contents($this->gatewayPath())
                : false;
            if (!is_string($expected) || !is_string($actual) || !hash_equals(hash('sha256', $expected), hash('sha256', $actual))) {
                return false;
            }
        }

        return true;
    }

    /**
     * @return array{path:string,readable:bool,value:string,line_found:bool,line_matches:bool,fix_available:bool,label:string,message:string,method:string,method_label:string}
     */
    private function earlyWafConfigStatus(string $earlyWafPath, string $configuredAutoPrependFile, bool $earlyWafActive): array
    {
        $candidates = $this->autoPrependConfigCandidates($earlyWafPath);
        $first = $candidates[0];
        $matching = null;
        $conflicting = null;
        $readable = null;
        foreach ($candidates as $candidate) {
            $parsed = $this->readAutoPrependConfigFile($candidate);
            if (!empty($parsed['readable']) && $readable === null) {
                $readable = array_merge($candidate, $parsed);
            }
            if (!empty($parsed['line_found']) && !empty($parsed['line_matches']) && $matching === null) {
                $matching = array_merge($candidate, $parsed);
                continue;
            }
            if (!empty($parsed['line_found']) && empty($parsed['line_matches']) && $conflicting === null) {
                $conflicting = array_merge($candidate, $parsed);
            }
        }
        $canWriteAny = false;
        foreach ($candidates as $candidate) {
            if ($this->canWriteAutoPrependCandidate($candidate)) {
                $canWriteAny = true;
                break;
            }
        }
        $current = is_array($matching) ? $matching : (is_array($conflicting) ? $conflicting : (is_array($readable) ? $readable : array_merge($first, [
            'readable' => false,
            'value' => '',
            'line_found' => false,
            'line_matches' => false,
        ])));

        if ($earlyWafActive && is_array($matching)) {
            return [
                'path' => (string) $matching['path'],
                'readable' => (bool) $matching['readable'],
                'value' => (string) $matching['value'],
                'line_found' => (bool) $matching['line_found'],
                'line_matches' => (bool) $matching['line_matches'],
                'fix_available' => false,
                'label' => 'Active',
                'message' => (string) $matching['label'] . ' contains the expected auto_prepend_file line and PHP loaded it.',
                'method' => (string) $matching['method'],
                'method_label' => (string) $matching['label'],
            ];
        }

        if ($earlyWafActive) {
            return [
                'path' => (string) $current['path'],
                'readable' => (bool) $current['readable'],
                'value' => (string) $current['value'],
                'line_found' => (bool) $current['line_found'],
                'line_matches' => (bool) $current['line_matches'],
                'fix_available' => false,
                'label' => 'Active',
                'message' => 'PHP loaded the helper from server or global PHP config.',
                'method' => (string) $current['method'],
                'method_label' => (string) $current['label'],
            ];
        }

        if (is_array($matching)) {
            return [
                'path' => (string) $matching['path'],
                'readable' => (bool) $matching['readable'],
                'value' => (string) $matching['value'],
                'line_found' => (bool) $matching['line_found'],
                'line_matches' => (bool) $matching['line_matches'],
                'fix_available' => $canWriteAny,
                'label' => 'Line found, not loaded',
                'message' => (string) $matching['label'] . ' contains the expected auto_prepend_file line, but PHP has not loaded it yet. Click Try to fix to safely test .htaccess, php.ini, then .user.ini and write the first working method.',
                'method' => (string) $matching['method'],
                'method_label' => (string) $matching['label'],
            ];
        }

        if (is_array($conflicting)) {
            return [
                'path' => (string) $conflicting['path'],
                'readable' => (bool) $conflicting['readable'],
                'value' => (string) $conflicting['value'],
                'line_found' => (bool) $conflicting['line_found'],
                'line_matches' => (bool) $conflicting['line_matches'],
                'fix_available' => false,
                'label' => 'Line points elsewhere',
                'message' => (string) $conflicting['label'] . ' has auto_prepend_file, but it points to a different file.',
                'method' => (string) $conflicting['method'],
                'method_label' => (string) $conflicting['label'],
            ];
        }

        if (is_array($readable)) {
            return [
                'path' => (string) $readable['path'],
                'readable' => true,
                'value' => '',
                'line_found' => false,
                'line_matches' => false,
                'fix_available' => $canWriteAny,
                'label' => 'Line missing',
                'message' => (string) $readable['label'] . ' is readable, but auto_prepend_file is missing. Click Fix to safely test .htaccess, php.ini, then .user.ini and write the first working method.',
                'method' => (string) $readable['method'],
                'method_label' => (string) $readable['label'],
            ];
        }

        return [
            'path' => $this->rootDir . '/.htaccess, php.ini, ' . basename($this->userIniPath()),
            'readable' => false,
            'value' => '',
            'line_found' => false,
            'line_matches' => false,
            'fix_available' => $canWriteAny,
            'label' => 'Line not found',
            'message' => 'No readable auto_prepend_file config was found. Click Fix to safely test .htaccess, php.ini, then .user.ini and write the first working method.',
            'method' => '',
            'method_label' => 'Auto-detect',
        ];
    }

    /**
     * @return array<string,mixed>
     */
    public function writeAutoPrependConfigLine(): array
    {
        $status = $this->status();
        if (empty($status['early_waf_installed'])) {
            return ['ok' => false, 'message' => 'Install the Early WAF helper before writing auto_prepend_file config.', 'status' => $status];
        }

        if (!empty($status['early_waf_active'])) {
            return ['ok' => true, 'message' => 'Early WAF is already active.', 'status' => $status];
        }

        if (empty($status['early_waf_config_fix_available'])) {
            return [
                'ok' => false,
                'message' => (string) ($status['early_waf_config_message'] ?? 'SHIELD-X Recovery cannot safely update auto_prepend_file config.'),
                'status' => $status,
            ];
        }

        $earlyWafPath = (string) ($status['early_waf_path'] ?? '');
        $probe = $this->detectSupportedAutoPrependMethod($earlyWafPath);
        if (empty($probe['ok'])) {
            return [
                'ok' => false,
                'message' => (string) ($probe['message'] ?? 'SHIELD-X Recovery could not confirm a safe auto_prepend_file method.'),
                'status' => $status,
                'probe' => $probe,
            ];
        }

        $candidate = $this->autoPrependConfigCandidateByMethod((string) ($probe['method'] ?? ''), $earlyWafPath);
        if ($candidate === null) {
            return ['ok' => false, 'message' => 'SHIELD-X Recovery found an unsupported auto_prepend_file method.', 'status' => $status, 'probe' => $probe];
        }

        $existing = is_file($candidate['path']) ? file_get_contents($candidate['path']) : '';
        if (!is_string($existing)) {
            return ['ok' => false, 'message' => 'SHIELD-X Recovery could not read ' . $candidate['label'] . ' before updating it.', 'status' => $status, 'probe' => $probe];
        }

        if ($this->hasUnmanagedAutoPrependLine($existing, $candidate['method'])) {
            return ['ok' => false, 'message' => $candidate['label'] . ' already has an unmanaged auto_prepend_file line. Update it manually.', 'status' => $status, 'probe' => $probe];
        }

        $block = $this->autoPrependManagedBlock($candidate);
        $updated = $this->replaceManagedAutoPrependBlock($existing, $block, $candidate);
        if (!$this->writeHostManagedFile($candidate['path'], $updated)) {
            return ['ok' => false, 'message' => 'SHIELD-X Recovery could not write ' . $candidate['label'] . '. Check filesystem permissions.', 'status' => $status, 'probe' => $probe];
        }

        clearstatcache(false, $candidate['path']);
        $status = $this->status();

        return [
            'ok' => true,
            'message' => 'Recovery auto_prepend_file line was added to ' . $candidate['label'] . '.',
            'status' => $status,
            'probe' => $probe,
        ];
    }

    /**
     * @return array<string,mixed>
     */
    public function writeAutoPrependUserIniLine(): array
    {
        return $this->writeAutoPrependConfigLine();
    }

    /**
     * @return array{path:string,last_heartbeat_at:string,seconds_since_heartbeat:int,last_path:string}
     */
    private function earlyWafHeartbeatStatus(string $path): array
    {
        $lastHeartbeatAt = '';
        $lastPath = '';
        if (is_file($path)) {
            $raw = file_get_contents($path);
            $decoded = is_string($raw) ? json_decode($raw, true) : null;
            if (is_array($decoded)) {
                $lastHeartbeatAt = (string) ($decoded['time'] ?? '');
                $lastPath = substr((string) ($decoded['path'] ?? ''), 0, 180);
            }
            if ($lastHeartbeatAt === '') {
                $modified = filemtime($path);
                if ($modified) {
                    $lastHeartbeatAt = gmdate('c', (int) $modified);
                }
            }
        }

        $timestamp = $lastHeartbeatAt !== '' ? strtotime($lastHeartbeatAt) : false;

        return [
            'path' => $path,
            'last_heartbeat_at' => $lastHeartbeatAt,
            'seconds_since_heartbeat' => $timestamp ? max(0, time() - (int) $timestamp) : 0,
            'last_path' => $lastPath,
        ];
    }

    private function configuredAutoPrependFile(): string
    {
        if ($this->configuredAutoPrependFile !== null) {
            return trim($this->configuredAutoPrependFile);
        }

        return function_exists('ini_get') ? trim((string) ini_get('auto_prepend_file')) : '';
    }

    private function userIniPath(): string
    {
        $name = function_exists('ini_get') ? trim((string) ini_get('user_ini.filename')) : '.user.ini';
        $name = self::safeUserIniFilename($name);

        return $this->rootDir . '/' . $name;
    }

    private static function safeUserIniFilename(string $name): string
    {
        $name = trim($name);
        if (
            $name === ''
            || strpos($name, "\0") !== false
            || strpos($name, '/') !== false
            || strpos($name, '\\') !== false
            || strpos($name, '..') !== false
        ) {
            return '.user.ini';
        }

        return $name;
    }

    /**
     * @return array<int,array{method:string,label:string,path:string,line:string,start:string,end:string}>
     */
    private function autoPrependConfigCandidates(string $earlyWafPath): array
    {
        return [
            [
                'method' => 'htaccess',
                'label' => '.htaccess',
                'path' => $this->rootDir . '/.htaccess',
                'line' => 'php_value auto_prepend_file "' . $earlyWafPath . '"',
                'start' => self::HTACCESS_START,
                'end' => self::HTACCESS_END,
            ],
            [
                'method' => 'php_ini',
                'label' => 'php.ini',
                'path' => $this->rootDir . '/php.ini',
                'line' => 'auto_prepend_file = "' . $earlyWafPath . '"',
                'start' => self::USER_INI_START,
                'end' => self::USER_INI_END,
            ],
            [
                'method' => 'user_ini',
                'label' => basename($this->userIniPath()),
                'path' => $this->userIniPath(),
                'line' => 'auto_prepend_file = "' . $earlyWafPath . '"',
                'start' => self::USER_INI_START,
                'end' => self::USER_INI_END,
            ],
        ];
    }

    /**
     * @return array{method:string,label:string,path:string,line:string,start:string,end:string}|null
     */
    private function autoPrependConfigCandidateByMethod(string $method, string $earlyWafPath): ?array
    {
        foreach ($this->autoPrependConfigCandidates($earlyWafPath) as $candidate) {
            if ($candidate['method'] === $method) {
                return $candidate;
            }
        }

        return null;
    }

    /**
     * @param array{method:string,label:string,path:string,line:string,start:string,end:string} $candidate
     * @return array{readable:bool,value:string,line_found:bool,line_matches:bool}
     */
    private function readAutoPrependConfigFile(array $candidate): array
    {
        $path = $candidate['path'];
        $readable = is_readable($path);
        $value = '';
        $lineFound = false;
        $lineMatches = false;
        if ($readable) {
            $raw = file_get_contents($path);
            $lines = is_string($raw) ? preg_split('/\R/', $raw) : [];
            foreach (is_array($lines) ? $lines : [] as $line) {
                $trimmed = trim((string) $line);
                if ($trimmed === '' || strpos($trimmed, ';') === 0 || strpos($trimmed, '#') === 0) {
                    continue;
                }

                $matched = $candidate['method'] === 'htaccess'
                    ? preg_match('/^\s*php_(?:admin_)?value\s+auto_prepend_file\s+(.+?)\s*$/i', $line, $matches)
                    : preg_match('/^\s*auto_prepend_file\s*=\s*(.+?)\s*$/i', $line, $matches);
                if ($matched !== 1) {
                    continue;
                }

                $lineFound = true;
                $value = $this->cleanIniValue((string) $matches[1]);
                $lineMatches = self::normalizedPath($value) === self::normalizedPath($this->repository->vaultDir() . '/early-waf.php');
                break;
            }
        }

        return [
            'readable' => $readable,
            'value' => $value,
            'line_found' => $lineFound,
            'line_matches' => $lineMatches,
        ];
    }

    /**
     * @param array{method:string,label:string,path:string,line:string,start:string,end:string} $candidate
     */
    private function canWriteAutoPrependCandidate(array $candidate): bool
    {
        return is_file($candidate['path'])
            ? is_writable($candidate['path'])
            : is_writable(dirname($candidate['path']));
    }

    /**
     * @return array<string,mixed>
     */
    private function detectSupportedAutoPrependMethod(string $earlyWafPath): array
    {
        $results = [];
        foreach ($this->autoPrependConfigCandidates($earlyWafPath) as $candidate) {
            if (!$this->canWriteAutoPrependCandidate($candidate)) {
                $results[] = [
                    'method' => $candidate['method'],
                    'label' => $candidate['label'],
                    'ok' => false,
                    'message' => $candidate['label'] . ' is not writable.',
                ];
                continue;
            }

            $result = $this->probeAutoPrependCandidate($candidate);
            $results[] = $result;
            if (!empty($result['ok'])) {
                return [
                    'ok' => true,
                    'method' => $candidate['method'],
                    'label' => $candidate['label'],
                    'message' => $candidate['label'] . ' accepted auto_prepend_file in a safe probe.',
                    'results' => $results,
                ];
            }
        }

        return [
            'ok' => false,
            'message' => 'No auto_prepend_file method passed the safe probe. Tested .htaccess, php.ini, and ' . basename($this->userIniPath()) . '.',
            'results' => $results,
        ];
    }

    /**
     * @param array{method:string,label:string,path:string,line:string,start:string,end:string} $candidate
     * @return array<string,mixed>
     */
    private function probeAutoPrependCandidate(array $candidate): array
    {
        if (is_callable($this->autoPrependProbeCallback)) {
            $result = call_user_func($this->autoPrependProbeCallback, $candidate['method'], $candidate, $this);
            if (is_array($result)) {
                return array_merge([
                    'method' => $candidate['method'],
                    'label' => $candidate['label'],
                    'ok' => false,
                ], $result);
            }

            return [
                'method' => $candidate['method'],
                'label' => $candidate['label'],
                'ok' => (bool) $result,
                'message' => (bool) $result ? 'Probe callback passed.' : 'Probe callback failed.',
            ];
        }

        if (!function_exists('wp_remote_get') || !function_exists('home_url') || !function_exists('wp_remote_retrieve_response_code') || !function_exists('wp_remote_retrieve_body')) {
            return [
                'method' => $candidate['method'],
                'label' => $candidate['label'],
                'ok' => false,
                'message' => 'WordPress HTTP functions are unavailable for the safe probe.',
            ];
        }

        $token = $this->randomProbeToken();
        $probeDirName = 'shieldx-recovery-probe-' . $token;
        $probeDir = $this->rootDir . '/' . $probeDirName;
        if (!mkdir($probeDir, 0755, true) && !is_dir($probeDir)) {
            return [
                'method' => $candidate['method'],
                'label' => $candidate['label'],
                'ok' => false,
                'message' => 'Could not create the temporary probe directory.',
            ];
        }

        try {
            $prependPath = $probeDir . '/prepend.php';
            $indexPath = $probeDir . '/index.php';
            $prependMarker = 'SHIELDX_RECOVERY_PREPEND_' . $token;
            $bodyMarker = 'SHIELDX_RECOVERY_BODY_' . $token;
            file_put_contents($prependPath, '<?php echo "' . $prependMarker . '\n";');
            file_put_contents($indexPath, '<?php echo "' . $bodyMarker . '\n";');
            $probeConfig = $candidate;
            $probeConfig['path'] = $probeDir . '/' . $this->probeConfigFileName($candidate['method']);
            $probeConfig['line'] = $candidate['method'] === 'htaccess'
                ? 'php_value auto_prepend_file "' . $prependPath . '"'
                : 'auto_prepend_file = "' . $prependPath . '"';
            file_put_contents($probeConfig['path'], $this->autoPrependManagedBlock($probeConfig));

            try {
                $url = rtrim(home_url('/'), '/') . '/' . $probeDirName . '/index.php?shieldx_recovery_probe=' . rawurlencode($token);
                $response = wp_remote_get($url, [
                    'timeout' => 6,
                    'redirection' => 0,
                    'headers' => ['Cache-Control' => 'no-cache'],
                ]);
            } catch (\Throwable $error) {
                return [
                    'method' => $candidate['method'],
                    'label' => $candidate['label'],
                    'ok' => false,
                    'message' => $error->getMessage(),
                ];
            }
            if (function_exists('is_wp_error') && is_wp_error($response)) {
                return [
                    'method' => $candidate['method'],
                    'label' => $candidate['label'],
                    'ok' => false,
                    'message' => $response->get_error_message(),
                ];
            }

            $code = (int) wp_remote_retrieve_response_code($response);
            $body = (string) wp_remote_retrieve_body($response);

            return [
                'method' => $candidate['method'],
                'label' => $candidate['label'],
                'ok' => $code >= 200 && $code < 300 && strpos($body, $prependMarker) !== false && strpos($body, $bodyMarker) !== false,
                'message' => 'Probe HTTP status ' . $code . '.',
                'status_code' => $code,
            ];
        } finally {
            $this->removePath($probeDir);
        }
    }

    private function randomProbeToken(): string
    {
        if (function_exists('wp_generate_password')) {
            return strtolower(preg_replace('/[^a-z0-9]/i', '', wp_generate_password(12, false, false)) ?: 'probe');
        }

        try {
            return bin2hex(random_bytes(6));
        } catch (\Exception $e) {
            return substr(md5((string) microtime(true)), 0, 12);
        }
    }

    private function probeConfigFileName(string $method): string
    {
        if ($method === 'htaccess') {
            return '.htaccess';
        }
        if ($method === 'php_ini') {
            return 'php.ini';
        }

        return basename($this->userIniPath());
    }

    private function cleanIniValue(string $value): string
    {
        $value = trim($value);
        if ($value !== '' && ($value[0] === '"' || $value[0] === "'")) {
            $quote = $value[0];
            $end = strpos($value, $quote, 1);
            if ($end !== false) {
                return substr($value, 1, $end - 1);
            }
        }

        $commentAt = strcspn($value, ';#');

        return trim(substr($value, 0, $commentAt), " \t\n\r\0\x0B\"'");
    }

    private function hasUnmanagedAutoPrependLine(string $contents, string $method): bool
    {
        $start = $method === 'htaccess' ? self::HTACCESS_START : self::USER_INI_START;
        $end = $method === 'htaccess' ? self::HTACCESS_END : self::USER_INI_END;
        $withoutManaged = preg_replace(
            $this->managedAutoPrependBlockPattern($start, $end),
            '',
            $contents
        );
        $withoutManaged = is_string($withoutManaged) ? $withoutManaged : $contents;
        $lines = preg_split('/\R/', $withoutManaged);
        foreach (is_array($lines) ? $lines : [] as $line) {
            $trimmed = trim((string) $line);
            if ($trimmed === '' || strpos($trimmed, ';') === 0 || strpos($trimmed, '#') === 0) {
                continue;
            }

            $matched = $method === 'htaccess'
                ? preg_match('/^\s*php_(?:admin_)?value\s+auto_prepend_file\s+/i', $line)
                : preg_match('/^\s*auto_prepend_file\s*=/i', $line);
            if ($matched === 1) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array{method:string,label:string,path:string,line:string,start:string,end:string} $candidate
     */
    private function autoPrependManagedBlock(array $candidate): string
    {
        return $candidate['start'] . "\n"
            . $candidate['line'] . "\n"
            . $candidate['end'] . "\n";
    }

    /**
     * @param array{method:string,label:string,path:string,line:string,start:string,end:string} $candidate
     */
    private function replaceManagedAutoPrependBlock(string $contents, string $block, array $candidate): string
    {
        $lineEnding = strpos($contents, "\r\n") !== false ? "\r\n" : "\n";
        $replacement = str_replace("\n", $lineEnding, rtrim($block, "\r\n")) . $lineEnding;
        $pattern = $this->managedAutoPrependBlockPattern($candidate['start'], $candidate['end']);
        if (preg_match($pattern, $contents) === 1) {
            $updated = preg_replace_callback(
                $pattern,
                static function () use ($replacement): string {
                    return $replacement;
                },
                $contents,
                1
            );

            return is_string($updated) ? $updated : $contents;
        }

        $contents = rtrim($contents, "\r\n");

        return ($contents !== '' ? $contents . $lineEnding . $lineEnding : '') . $replacement;
    }

    private function managedAutoPrependBlockPattern(string $start, string $end): string
    {
        return '/^[\\t ]*' . preg_quote($start, '/') . '[\\t ]*(?:\\r\\n|\\n|\\r)(?s:.*?)^[\\t ]*'
            . preg_quote($end, '/') . '[\\t ]*(?:\\r\\n|\\n|\\r|$)/m';
    }

    /**
     * @return array{ok:bool,removed:array<int,string>}
     */
    private function removeManagedAutoPrependBlocks(): array
    {
        $earlyWafPath = $this->repository->vaultDir() . '/early-waf.php';
        $updates = [];
        foreach ($this->autoPrependConfigCandidates($earlyWafPath) as $candidate) {
            $path = $candidate['path'];
            if (!file_exists($path) && !is_link($path)) {
                continue;
            }

            if (is_link($path) || !is_file($path) || !is_readable($path) || !is_writable($path)) {
                return ['ok' => false, 'removed' => []];
            }

            $contents = file_get_contents($path);
            if (!is_string($contents)) {
                return ['ok' => false, 'removed' => []];
            }

            $updated = preg_replace(
                $this->managedAutoPrependBlockPattern($candidate['start'], $candidate['end']),
                '',
                $contents
            );
            if (!is_string($updated)) {
                return ['ok' => false, 'removed' => []];
            }
            if ($updated !== $contents) {
                $updates[] = ['path' => $path, 'contents' => $updated];
            }
        }

        $removed = [];
        foreach ($updates as $update) {
            if (!$this->writeHostManagedFile((string) $update['path'], (string) $update['contents'])) {
                return ['ok' => false, 'removed' => $removed];
            }
            $removed[] = (string) $update['path'];
        }

        return ['ok' => true, 'removed' => $removed];
    }

    private function writeHostManagedFile(string $path, string $contents): bool
    {
        global $wp_filesystem;

        if (!function_exists('WP_Filesystem') && defined('ABSPATH')) {
            $file = rtrim((string) ABSPATH, '/\\') . '/wp-admin/includes/file.php';
            if (is_readable($file)) {
                require_once $file;
            }
        }

        if (function_exists('WP_Filesystem')) {
            WP_Filesystem(false, false, true);
            if (is_object($wp_filesystem) && method_exists($wp_filesystem, 'put_contents')) {
                return (bool) $wp_filesystem->put_contents($path, $contents, defined('FS_CHMOD_FILE') ? FS_CHMOD_FILE : 0644);
            }
        }

        return $this->writeFileAtomically($path, $contents, $this->existingFileMode($path, 0644));
    }

    private function writeFileAtomically(string $path, string $contents, int $fallbackMode = 0644): bool
    {
        if (is_link($path)) {
            return false;
        }

        $parent = dirname($path);
        if (!is_dir($parent) || !is_writable($parent)) {
            return false;
        }

        $temporary = tempnam($parent, '.shieldx-recovery-');
        if (!is_string($temporary) || $temporary === '' || is_link($temporary)) {
            return false;
        }

        try {
            if (file_put_contents($temporary, $contents, LOCK_EX) === false) {
                return false;
            }
            \ShieldX\Storage\FilesystemAdapter::nativeChmod($temporary, $this->existingFileMode($path, $fallbackMode), $this->rootDir);
            if (!@rename($temporary, $path)) {
                return false;
            }

            $temporary = '';

            return true;
        } finally {
            if ($temporary !== '' && (is_file($temporary) || is_link($temporary))) {
                @unlink($temporary);
            }
        }
    }

    private function existingFileMode(string $path, int $fallback): int
    {
        $mode = is_file($path) ? @fileperms($path) : false;

        return is_int($mode) ? ($mode & 0777) : $fallback;
    }

    private static function normalizedPath(string $path): string
    {
        $real = realpath($path);

        return rtrim(str_replace('\\', '/', is_string($real) && $real !== '' ? $real : $path), '/');
    }

    /**
     * @param array<int,string> $components
     * @param array<string,mixed> $pulseProfile
     * @return array<string,mixed>
     */
    public function install(array $components, array $pulseProfile = []): array
    {
        $components = array_values(array_intersect(array_map('strval', $components), ['vault', 'mu', 'early_waf', 'runner', 'gateway']));
        if ($components === []) {
            $components = ['vault'];
        }

        $validation = $this->validateVaultPath($this->repository->vaultDir());
        if (empty($validation['ok'])) {
            return $validation;
        }

        $writable = $this->validateVaultWritable($this->repository->vaultDir());
        if (empty($writable['ok'])) {
            return $writable;
        }

        $vaultDir = $this->repository->vaultDir();
        if (is_dir($vaultDir) && !$this->preparePrivateRuntimeDirectory()) {
            return [
                'ok' => false,
                'message' => 'Recovery vault runtime files are not writable by the current PHP process. No site files or parent-directory permissions were changed.',
            ];
        }

        if (!$this->repository->ensure()) {
            return [
                'ok' => false,
                'message' => 'Recovery vault could not be created or written at ' . $this->repository->vaultDir() . '. Check ownership and filesystem permissions for the PHP user.',
            ];
        }
        if (!$this->preparePrivateRuntimeDirectory()) {
            return [
                'ok' => false,
                'message' => 'Recovery vault runtime files are not writable by the current PHP process. No site files or parent-directory permissions were changed.',
            ];
        }

        $this->repository->ensureConfirmationToken();
        $state = $this->repository->readState();
        $state['pulse_profile'] = $pulseProfile;
        $this->repository->writeState($state);

        $installed = ['vault'];
        $errors = [];
        if (in_array('early_waf', $components, true) && !$this->copyTemplate('early-waf.php.tpl', $this->repository->vaultDir() . '/early-waf.php')) {
            $errors[] = 'early_waf';
        } elseif (in_array('early_waf', $components, true)) {
            $installed[] = 'early_waf';
        }

        if (in_array('runner', $components, true) && !$this->copyTemplate('bin/recovery.php.tpl', $this->repository->vaultDir() . '/bin/recovery.php')) {
            $errors[] = 'runner';
        } elseif (in_array('runner', $components, true)) {
            $installed[] = 'runner';
            @chmod($this->repository->vaultDir() . '/bin/recovery.php', 0700);
        }

        if (
            (in_array('runner', $components, true) || in_array('gateway', $components, true))
            && !$this->copyTemplate('bin/isolated-restore-engine.php.tpl', $this->repository->vaultDir() . '/bin/' . self::ISOLATED_ENGINE_FILE)
        ) {
            $errors[] = 'isolated_engine';
        } elseif (in_array('runner', $components, true) || in_array('gateway', $components, true)) {
            @chmod($this->repository->vaultDir() . '/bin/' . self::ISOLATED_ENGINE_FILE, 0600);
        }

        if (in_array('runner', $components, true) || in_array('gateway', $components, true)) {
            // Recovery remains available if experimental backup protection cannot be installed.
            $this->copyTemplate('bin/targeted-quarantine.php.tpl', $this->repository->vaultDir() . '/bin/targeted-quarantine.php');
        }

        if (in_array('gateway', $components, true) && !$this->copyGatewayTemplate()) {
            $errors[] = 'gateway';
        } elseif (in_array('gateway', $components, true)) {
            $installed[] = 'gateway';
            \ShieldX\Storage\FilesystemAdapter::nativeChmod($this->gatewayPath(), 0644, $this->rootDir);
        }

        if (in_array('mu', $components, true)) {
            $muDir = dirname($this->muPath());
            if (!is_dir($muDir) && !mkdir($muDir, 0755, true)) {
                $errors[] = 'mu';
            } elseif (!$this->copyTemplate('mu-bridge.php', $this->muPath())) {
                $errors[] = 'mu';
            } else {
                $installed[] = 'mu';
            }
        }

        $config = $this->writeSignedConfig($pulseProfile);
        if (empty($config['ok'])) {
            $errors[] = 'config';
        }

        if ($errors === [] && function_exists('update_option')) {
            try {
                update_option(RecoveryRepository::SETTINGS_OPTION, [
                    'vault_dir' => $this->repository->vaultDir(),
                    'installed_at' => gmdate('c'),
                    'runtime_version' => defined('SHIELDX_RECOVERY_VERSION') ? (string) SHIELDX_RECOVERY_VERSION : '',
                ], false);
            } catch (\Throwable $error) {
                $errors[] = 'settings';
                \ShieldX\Support\ErrorLog::write('SHIELD-X Recovery settings write failed: ' . $error->getMessage());
            }
        }

        return [
            'ok' => $errors === [],
            'message' => $errors === [] ? 'Selected Recovery layers installed.' : 'Some Recovery layers could not be installed: ' . implode(', ', $errors),
            'installed' => $installed,
            'errors' => $errors,
            'status' => $this->status(),
        ];
    }

    /**
     * Refreshes only the Recovery layers that are already installed in the
     * out-of-webroot vault. This lets the private Updates add-on keep the live
     * runner, Early WAF, and MU bridge in sync after the Recovery add-on files
     * are replaced, without enabling new layers unexpectedly.
     *
     * @return array<string,mixed>
     */
    public function refreshInstalledLayers(): array
    {
        $status = $this->status();
        $components = [];
        if (!empty($status['vault_ready'])) {
            $components[] = 'vault';
        }
        if (!empty($status['early_waf_installed'])) {
            $components[] = 'early_waf';
        }
        if (!empty($status['runner_installed'])) {
            $components[] = 'runner';
        }
        if (!empty($status['gateway_installed'])) {
            $components[] = 'gateway';
        }
        if (!empty($status['mu_installed'])) {
            $components[] = 'mu';
        }

        if ($components === []) {
            return [
                'ok' => true,
                'status' => 'skipped',
                'message' => 'Recovery vault is not installed; no layers were refreshed.',
                'refreshed' => [],
            ];
        }

        $state = $this->repository->readState();
        $pulseProfile = isset($state['pulse_profile']) && is_array($state['pulse_profile']) ? $state['pulse_profile'] : [];
        $result = $this->install($components, $pulseProfile);
        $result['status'] = !empty($result['ok']) ? 'refreshed' : 'failed';
        $result['refreshed'] = $components;
        if (!empty($result['ok'])) {
            $result['message'] = 'Installed Recovery layers refreshed from the latest add-on package.';
        }

        return $result;
    }

    /**
     * Install or refresh the two controllers required for a safe full restore.
     *
     * @return array<string,mixed>
     */
    public function ensureIsolatedRestoreRuntime(): array
    {
        $status = $this->status();
        $state = $this->repository->readState();
        $pulseProfile = isset($state['pulse_profile']) && is_array($state['pulse_profile'])
            ? $state['pulse_profile']
            : [];
        $components = ['vault', 'runner', 'gateway'];
        foreach (['early_waf', 'mu'] as $component) {
            $installedKey = $component . '_installed';
            if (!empty($status[$installedKey])) {
                $components[] = $component;
            }
        }

        return $this->install(array_values(array_unique($components)), $pulseProfile);
    }

    /**
     * @param array<string,mixed> $pulseProfile
     * @return array<string,mixed>
     */
    public function writeSignedConfig(array $pulseProfile = []): array
    {
        $secret = $this->repository->secret();
        if ($secret === '') {
            return ['ok' => false, 'message' => 'Recovery secret is missing.'];
        }

        $payload = [
            'format' => 'shieldx-recovery-config-v1',
            'updated_at' => gmdate('c'),
            'mode' => 'manual',
            'site_root' => $this->rootDir,
            'document_root' => isset($_SERVER['DOCUMENT_ROOT']) && is_string($_SERVER['DOCUMENT_ROOT'])
                // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- realpath validates the host directory before recording it in private recovery state.
                ? (string) (realpath($_SERVER['DOCUMENT_ROOT']) ?: '') : '',
            'site_url' => function_exists('site_url') ? (string) site_url('/') : '',
            'content_dir' => $this->contentDir,
            'vault_dir' => $this->repository->vaultDir(),
            'state_file' => $this->repository->statePath(),
            'restore_points_dir' => $this->restorePointsDir(),
            'pulse_profile' => $pulseProfile,
        ];
        $document = [
            'payload' => $payload,
            'signature' => self::signPayload($payload, $secret),
        ];
        $configPath = $this->repository->vaultDir() . '/config.json';
        $json = wp_json_encode($document, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if (!is_string($json) || !$this->writeFileAtomically($configPath, $json, 0600)) {
            return ['ok' => false, 'message' => 'Recovery config could not be written.'];
        }

        return ['ok' => true, 'path' => $configPath];
    }

    /**
     * @param array<string,mixed> $payload
     */
    public static function signPayload(array $payload, string $secret): string
    {
        return hash_hmac('sha256', wp_json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) ?: '', $secret);
    }

    /**
     * @return array<string,mixed>
     */
    public static function verifiedConfig(string $configPath, string $secret): array
    {
        $raw = is_file($configPath) ? file_get_contents($configPath) : '';
        $decoded = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($decoded) || !isset($decoded['payload']) || !is_array($decoded['payload'])) {
            return ['ok' => false, 'payload' => []];
        }

        $signature = (string) ($decoded['signature'] ?? '');
        $expected = self::signPayload($decoded['payload'], $secret);

        return [
            'ok' => $signature !== '' && hash_equals($expected, $signature),
            'payload' => $decoded['payload'],
        ];
    }

    /**
     * @return array<string,mixed>
     */
    public function uninstall(bool $deleteSnapshots = false, bool $deleteVaultMetadata = false): array
    {
        $autoPrependCleanup = $this->removeManagedAutoPrependBlocks();
        if (empty($autoPrependCleanup['ok'])) {
            return [
                'ok' => false,
                'message' => 'Recovery could not remove its managed auto_prepend_file block. The Early WAF helper was left in place to avoid a broken PHP configuration.',
                'removed' => (array) ($autoPrependCleanup['removed'] ?? []),
                'snapshots_preserved' => !$deleteSnapshots,
            ];
        }

        $removed = (array) ($autoPrependCleanup['removed'] ?? []);
        $paths = [
            $this->muPath(),
            $this->repository->vaultDir() . '/early-waf.php',
            $this->repository->vaultDir() . '/' . self::EARLY_WAF_HEARTBEAT_FILE,
            $this->repository->vaultDir() . '/bin/recovery.php',
            $this->repository->vaultDir() . '/bin/' . self::ISOLATED_ENGINE_FILE,
            $this->gatewayPath(),
            $this->repository->vaultDir() . '/config.json',
        ];
        if ($deleteVaultMetadata) {
            $paths[] = $this->repository->statePath();
            $paths[] = $this->repository->secretPath();
            $paths[] = $this->repository->tokenPath();
        }

        foreach ($paths as $path) {
            if (is_file($path) && unlink($path)) {
                $removed[] = $path;
            }
        }

        if ($deleteSnapshots) {
            $this->removePath($this->repository->vaultDir());
            $removed[] = $this->repository->vaultDir();
        }

        return [
            'ok' => true,
            'message' => 'SHIELD-X Recovery layers uninstalled.',
            'removed' => $removed,
            'snapshots_preserved' => !$deleteSnapshots,
        ];
    }

    /**
     * @return array<string,mixed>
     */
    public function uninstallComponent(string $component, bool $deleteSnapshots = false): array
    {
        $component = (string) preg_replace('/[^a-z0-9_]/i', '', $component);
        $paths = [];
        $label = '';

        if ($component === 'vault') {
            $paths = [
                $this->repository->statePath(),
                $this->repository->secretPath(),
                $this->repository->tokenPath(),
                $this->repository->vaultDir() . '/config.json',
            ];
            $label = 'Recovery vault';
        } elseif ($component === 'runner') {
            $paths = [$this->repository->vaultDir() . '/bin/recovery.php'];
            $label = 'Independent PHP CLI runner';
        } elseif ($component === 'gateway') {
            $paths = [$this->gatewayPath()];
            $label = 'Independent browser restore gateway';
        } elseif ($component === 'early_waf') {
            $paths = [
                $this->repository->vaultDir() . '/early-waf.php',
                $this->repository->vaultDir() . '/' . self::EARLY_WAF_HEARTBEAT_FILE,
            ];
            $label = 'Early WAF helper';
        } elseif ($component === 'mu') {
            $paths = [$this->muPath()];
            $label = 'MU recovery bridge';
        } else {
            return [
                'ok' => false,
                'message' => 'Unknown Recovery layer.',
                'removed' => [],
                'snapshots_preserved' => true,
            ];
        }

        $autoPrependCleanup = ['ok' => true, 'removed' => []];
        if ($component === 'early_waf') {
            $autoPrependCleanup = $this->removeManagedAutoPrependBlocks();
            if (empty($autoPrependCleanup['ok'])) {
                return [
                    'ok' => false,
                    'message' => 'Recovery could not remove its managed auto_prepend_file block. The Early WAF helper was left in place to avoid a broken PHP configuration.',
                    'removed' => (array) ($autoPrependCleanup['removed'] ?? []),
                    'snapshots_preserved' => true,
                ];
            }
        }

        $removed = (array) ($autoPrependCleanup['removed'] ?? []);
        foreach ($paths as $path) {
            if (is_file($path) && unlink($path)) {
                $removed[] = $path;
            }
        }

        if ($component === 'vault' && $deleteSnapshots) {
            $this->removePath($this->repository->vaultDir());
            $removed[] = $this->repository->vaultDir();
        }

        return [
            'ok' => true,
            'message' => $label . ' uninstalled.',
            'removed' => $removed,
            'snapshots_preserved' => !$deleteSnapshots,
        ];
    }

    /**
     * @return array<string,mixed>
     */
    public function validateVaultPath(string $vault): array
    {
        $vault = rtrim(str_replace('\\', '/', $vault), '/');
        $rootReal = realpath($this->rootDir);
        $contentReal = realpath($this->contentDir);
        $parentReal = realpath(dirname($vault));
        if (!is_string($rootReal) || !is_string($parentReal)) {
            return ['ok' => false, 'message' => 'Recovery vault parent path does not exist.'];
        }

        $root = rtrim(str_replace('\\', '/', $rootReal), '/') . '/';
        $content = is_string($contentReal) ? rtrim(str_replace('\\', '/', $contentReal), '/') . '/' : '';
        $vaultNormalized = rtrim(str_replace('\\', '/', $vault), '/') . '/';
        $default = rtrim(self::defaultVaultDir($this->rootDir), '/') . '/';

        if (self::isPathInsideDocumentRoot($vault)) {
            return ['ok' => false, 'message' => 'Recovery vault must be outside the web document root. Use ' . rtrim(self::defaultVaultDir($this->rootDir), '/') . ' or another private absolute path.'];
        }

        if ($vaultNormalized !== $default) {
            return ['ok' => false, 'message' => 'Recovery vault must live one level above the WordPress root in shieldx-recovery/.'];
        }

        if (is_link($vault) || is_link(dirname($vault))) {
            return ['ok' => false, 'message' => 'Recovery vault cannot be a symlink.'];
        }

        if (strpos($vaultNormalized, $root) === 0 || ($content !== '' && strpos($vaultNormalized, $content) === 0)) {
            return ['ok' => false, 'message' => 'Recovery vault must not be inside the public WordPress tree.'];
        }

        $uploads = $content !== '' ? $content . 'uploads/' : '';
        if ($uploads !== '' && strpos($vaultNormalized, $uploads) === 0) {
            return ['ok' => false, 'message' => 'Recovery vault must not be inside uploads.'];
        }

        return ['ok' => true, 'message' => 'Recovery vault path is valid.'];
    }

    /**
     * @return array<string,mixed>
     */
    private function validateVaultWritable(string $vault): array
    {
        $vault = rtrim(str_replace('\\', '/', $vault), '/');
        if ($vault === '') {
            return ['ok' => false, 'message' => 'Recovery vault path is missing.'];
        }

        if (file_exists($vault) && !is_dir($vault)) {
            return [
                'ok' => false,
                'message' => 'Recovery vault path is not a directory: ' . $vault . '. Remove or rename that file before installing Recovery.',
            ];
        }

        if (is_dir($vault)) {
            if (!is_writable($vault)) {
                return [
                    'ok' => false,
                    'message' => 'Recovery vault exists but is not writable: ' . $vault . '. Update ownership or permissions for the PHP user.',
                ];
            }

            return ['ok' => true, 'message' => 'Recovery vault path is writable.'];
        }

        $parent = dirname($vault);
        if (!is_dir($parent)) {
            return [
                'ok' => false,
                'message' => 'Recovery vault parent path does not exist: ' . $parent . '. Create the parent outside the WordPress document root before installing Recovery.',
            ];
        }

        if (!is_writable($parent)) {
            return [
                'ok' => false,
                'message' => 'Recovery vault parent is not writable: ' . $parent . '. Create ' . $vault . ' outside the WordPress document root and make it writable by the PHP user.',
            ];
        }

        return ['ok' => true, 'message' => 'Recovery vault parent is writable.'];
    }

    private function muPath(): string
    {
        return $this->contentDir . '/mu-plugins/shieldx-recovery-boot.php';
    }

    private function restorePointsDir(): string
    {
        if (class_exists('\\ShieldX\\Storage\\FileStorage')) {
            return \ShieldX\Storage\FileStorage::fromWordPress()->baseDir() . '/restore-points';
        }

        return '';
    }

    private function copyTemplate(string $relative, string $target): bool
    {
        $source = $this->templatesDir . '/' . trim(str_replace('\\', '/', $relative), '/');
        if (!is_file($source) || is_link($target)) {
            return false;
        }

        $parent = dirname($target);
        if (!is_dir($parent) && !mkdir($parent, 0750, true)) {
            return false;
        }

        $contents = file_get_contents($source);
        if (!is_string($contents)) {
            return false;
        }

        $sourceMode = @fileperms($source);
        $mode = is_int($sourceMode) ? ($sourceMode & 0777) : 0644;

        return $this->writeFileAtomically($target, $contents, $mode);
    }

    private function templateMatches(string $relative, string $target): bool
    {
        $source = $this->templatesDir . '/' . trim(str_replace('\\', '/', $relative), '/');
        if (!is_file($source) || !is_readable($source) || !is_file($target) || !is_readable($target) || is_link($target)) {
            return false;
        }

        $sourceHash = hash_file('sha256', $source);
        $targetHash = hash_file('sha256', $target);

        return is_string($sourceHash) && is_string($targetHash) && hash_equals($sourceHash, $targetHash);
    }

    /**
     * Recover only SHIELD-X's private vault runtime directory when an older
     * process created it with an incompatible owner or as an unsafe path.
     * Existing paths are preserved under a quarantine name; permissions and
     * ownership are never changed, and nothing outside the dedicated vault is
     * touched.
     */
    private function preparePrivateRuntimeDirectory(): bool
    {
        $vault = rtrim(str_replace('\\', '/', $this->repository->vaultDir()), '/');
        if ($vault === '' || !is_dir($vault) || !is_writable($vault)) {
            return false;
        }

        $runtime = $vault . '/bin';
        $needsReplacement = is_link($runtime)
            || (file_exists($runtime) && !is_dir($runtime))
            || (is_dir($runtime) && !is_writable($runtime));

        if ($needsReplacement) {
            $suffix = substr(hash('sha256', $runtime . '|' . microtime(true) . '|' . wp_rand()), 0, 12);
            $quarantine = $vault . '/bin-unavailable-' . gmdate('Ymd-His') . '-' . $suffix;
            if (!@rename($runtime, $quarantine)) {
                return false;
            }
        }

        if (!is_dir($runtime) && !@mkdir($runtime, 0750)) {
            return false;
        }

        return is_dir($runtime) && !is_link($runtime) && is_writable($runtime);
    }

    private function copyGatewayTemplate(): bool
    {
        $target = $this->gatewayPath();
        if (is_link($target)) {
            return false;
        }

        $contents = $this->gatewayTemplateContents();
        if (!is_string($contents)) {
            return false;
        }

        return $this->writeFileAtomically($target, $contents, 0644);
    }

    private function gatewayTemplateContents(): ?string
    {
        $source = $this->templatesDir . '/web/recovery-gateway.php.tpl';
        if (!is_file($source) || !is_readable($source)) {
            return null;
        }

        $contents = file_get_contents($source);
        if (!is_string($contents)) {
            return null;
        }

        $vault = str_replace('\\', '/', $this->repository->vaultDir());
        $contentScheme = function_exists('wp_parse_url')
            ? (string) wp_parse_url($this->contentUrl, PHP_URL_SCHEME)
            : (string) parse_url($this->contentUrl, PHP_URL_SCHEME);

        return str_replace(
            ['__SHIELDX_RECOVERY_VAULT__', '__SHIELDX_RECOVERY_COOKIE_SECURE__'],
            [addcslashes($vault, "\\'"), strtolower($contentScheme) === 'https' ? 'true' : 'false'],
            $contents
        );
    }

    private function gatewayPath(): string
    {
        return $this->contentDir . '/' . self::GATEWAY_FILE;
    }

    private function removePath(string $path): void
    {
        if (!file_exists($path)) {
            return;
        }

        if (is_file($path) || is_link($path)) {
            unlink($path);
            return;
        }

        if (!is_dir($path) || !is_readable($path)) {
            return;
        }

        $items = scandir($path);
        if (!is_array($items)) {
            return;
        }

        foreach ($items as $item) {
            if ($item !== '.' && $item !== '..') {
                $this->removePath($path . '/' . $item);
            }
        }

        $remaining = scandir($path);
        if (!is_array($remaining) || count(array_diff($remaining, ['.', '..'])) > 0 || !$this->pathWritable(dirname($path))) {
            return;
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- Recovery removes only its own validated out-of-webroot vault paths after explicit uninstall confirmation.
        rmdir($path);
    }

    private function pathWritable(string $path): bool
    {
        if (function_exists('wp_is_writable')) {
            return wp_is_writable($path);
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Unit tests can run without WordPress; production uses wp_is_writable() above.
        return is_writable($path);
    }
}
