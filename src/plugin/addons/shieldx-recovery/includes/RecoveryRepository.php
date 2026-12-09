<?php

declare(strict_types=1);

namespace ShieldXRecovery;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_mkdir,WordPress.WP.AlternativeFunctions.file_system_operations_chmod,WordPress.WP.AlternativeFunctions.unlink_unlink,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents,WordPress.WP.AlternativeFunctions.rename_rename -- Recovery keeps a private out-of-webroot vault that must also be readable by the standalone CLI runner.

final class RecoveryRepository
{
    public const SETTINGS_OPTION = 'shieldx_recovery_settings';
    private const STATE_FILE = 'state.json';
    private const SECRET_FILE = 'secret.key';
    private const TOKEN_FILE = '.confirm-token';

    /** @var string */
    private $vaultDir;

    public function __construct(string $vaultDir)
    {
        $this->vaultDir = rtrim(str_replace('\\', '/', $vaultDir), '/');
    }

    public static function fromWordPress(): self
    {
        $settings = function_exists('get_option') ? get_option(self::SETTINGS_OPTION, []) : [];
        $vault = is_array($settings) ? (string) ($settings['vault_dir'] ?? '') : '';
        $root = defined('ABSPATH') ? (string) ABSPATH : (string) getcwd();
        $defaultVault = RecoveryInstaller::defaultVaultDir($root);

        // The option can be changed outside the installer, so apply the same
        // private, out-of-webroot vault contract every time it is read.
        if (!self::configuredVaultPathIsValid($vault, $root)) {
            $vault = $defaultVault;
        }

        return new self($vault);
    }

    public function vaultDir(): string
    {
        return $this->vaultDir;
    }

    public function statePath(): string
    {
        return $this->vaultDir . '/' . self::STATE_FILE;
    }

    public function secretPath(): string
    {
        return $this->vaultDir . '/' . self::SECRET_FILE;
    }

    public function tokenPath(): string
    {
        return $this->vaultDir . '/' . self::TOKEN_FILE;
    }

    private static function configuredVaultPathIsValid(string $vault, string $root): bool
    {
        $vault = rtrim(str_replace('\\', '/', trim($vault)), '/');
        $root = rtrim(str_replace('\\', '/', trim($root)), '/');
        if ($vault === '' || $root === '' || strpos($vault, "\0") !== false) {
            return false;
        }

        $default = rtrim(str_replace('\\', '/', RecoveryInstaller::defaultVaultDir($root)), '/');
        if ($vault !== $default || RecoveryInstaller::isPathInsideDocumentRoot($vault) || is_link($vault) || is_link(dirname($vault))) {
            return false;
        }

        $rootReal = realpath($root);
        $parentReal = realpath(dirname($vault));
        if (!is_string($rootReal) || !is_string($parentReal)) {
            return false;
        }

        $rootReal = rtrim(str_replace('\\', '/', $rootReal), '/') . '/';
        $vaultNormalized = $vault . '/';

        return strpos($vaultNormalized, $rootReal) !== 0;
    }

    public function ensure(): bool
    {
        if ($this->vaultDir === '' || RecoveryInstaller::isPathInsideDocumentRoot($this->vaultDir) || is_link($this->vaultDir) || is_link(dirname($this->vaultDir))) {
            return false;
        }

        foreach ([$this->vaultDir, $this->vaultDir . '/logs', $this->vaultDir . '/snapshots', $this->vaultDir . '/bin'] as $dir) {
            if (!is_dir($dir) && !mkdir($dir, 0750, true)) {
                return false;
            }
        }

        if (!$this->writeProtectionFiles()) {
            return false;
        }

        $secretPath = $this->secretPath();
        $secretIsValid = is_file($secretPath) && is_readable($secretPath) && $this->secret() !== '';
        if ((file_exists($secretPath) || is_link($secretPath)) && !$secretIsValid) {
            if (!$this->quarantinePrivatePath($secretPath, 'secret')) {
                return false;
            }
        }

        if (!is_file($secretPath)) {
            $secret = bin2hex(random_bytes(32));
            if (file_put_contents($secretPath, $secret, LOCK_EX) === false) {
                return false;
            }
            @chmod($secretPath, 0600);
        }

        if (!is_file($this->statePath())) {
            return $this->writeState(self::emptyState());
        }

        @chmod($this->statePath(), 0600);

        return true;
    }

    /**
     * @return array<string,mixed>
     */
    public static function emptyState(): array
    {
        return [
            'format' => 'shieldx-recovery-state-v1',
            'created_at' => gmdate('c'),
            'updated_at' => '',
            'pulse_profile' => [],
            'known_good' => [
                'restore_id' => '',
                'created_at' => '',
                'marked_at' => '',
            ],
            'candidates' => [],
            'last_pulse_at' => '',
            'last_status' => 'idle',
        ];
    }

    /**
     * @return array<string,mixed>
     */
    public function readState(): array
    {
        if (!is_file($this->statePath())) {
            return self::emptyState();
        }

        $raw = file_get_contents($this->statePath());
        $decoded = is_string($raw) ? json_decode($raw, true) : null;

        return is_array($decoded) ? array_replace_recursive(self::emptyState(), $decoded) : self::emptyState();
    }

    /**
     * @param array<string,mixed> $state
     */
    public function writeState(array $state): bool
    {
        if ($this->vaultDir === '' || RecoveryInstaller::isPathInsideDocumentRoot($this->vaultDir)) {
            return false;
        }

        if (!is_dir($this->vaultDir) && !mkdir($this->vaultDir, 0750, true)) {
            return false;
        }

        $state['format'] = 'shieldx-recovery-state-v1';
        $state['updated_at'] = gmdate('c');
        $json = wp_json_encode($state, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        if (!is_string($json)) {
            return false;
        }

        $temporary = $this->vaultDir . '/.state-' . bin2hex(random_bytes(4)) . '.tmp';
        if (file_put_contents($temporary, $json, LOCK_EX) === false) {
            return false;
        }
        @chmod($temporary, 0600);

        if (!rename($temporary, $this->statePath())) {
            if ($this->windowsWriteFallback($temporary, $this->statePath())) {
                @unlink($temporary);
                @chmod($this->statePath(), 0600);

                return true;
            }

            @unlink($temporary);
            return false;
        }
        @chmod($this->statePath(), 0600);

        return true;
    }

    private function writeProtectionFiles(): bool
    {
        $files = [
            '.htaccess' => "# SHIELD-X private storage\n"
                . "<IfModule mod_authz_core.c>\n"
                . "    Require all denied\n"
                . "</IfModule>\n"
                . "<IfModule !mod_authz_core.c>\n"
                . "    Order allow,deny\n"
                . "    Deny from all\n"
                . "</IfModule>\n",
            'web.config' => "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                . "<configuration>\n"
                . "  <system.webServer>\n"
                . "    <directoryBrowse enabled=\"false\" />\n"
                . "    <security>\n"
                . "      <authorization>\n"
                . "        <remove users=\"*\" roles=\"\" verbs=\"\" />\n"
                . "        <add accessType=\"Deny\" users=\"*\" />\n"
                . "      </authorization>\n"
                . "    </security>\n"
                . "  </system.webServer>\n"
                . "</configuration>\n",
            'index.php' => "<?php\n// Silence is golden.\n",
        ];

        foreach ($files as $name => $contents) {
            $path = $this->vaultDir . '/' . $name;
            if (is_link($path) || (file_exists($path) && !is_file($path))) {
                return false;
            }
            if (file_put_contents($path, $contents, LOCK_EX) === false) {
                return false;
            }
            @chmod($path, 0644);
        }

        return true;
    }

    private function windowsWriteFallback(string $temporary, string $target): bool
    {
        if (DIRECTORY_SEPARATOR !== '\\' && (!defined('PHP_OS_FAMILY') || PHP_OS_FAMILY !== 'Windows')) {
            return false;
        }

        $contents = file_get_contents($temporary);
        if (!is_string($contents)) {
            return false;
        }

        return file_put_contents($target, $contents, LOCK_EX) !== false;
    }

    public function secret(): string
    {
        $secret = is_file($this->secretPath()) && is_readable($this->secretPath())
            ? file_get_contents($this->secretPath())
            : '';
        $secret = is_string($secret) ? trim($secret) : '';

        return preg_match('/^[a-f0-9]{64}$/', $secret) === 1 ? $secret : '';
    }

    public function ensureConfirmationToken(): string
    {
        $state = $this->readState();
        $tokenPath = $this->tokenPath();
        if ((string) ($state['confirm_token_hash'] ?? '') !== '' && is_file($tokenPath) && is_readable($tokenPath)) {
            return '';
        }
        if ((file_exists($tokenPath) || is_link($tokenPath)) && (!is_file($tokenPath) || !is_readable($tokenPath))) {
            if (!$this->quarantinePrivatePath($tokenPath, 'token')) {
                return '';
            }
        }

        $secret = $this->secret();
        if ($secret === '') {
            return '';
        }

        $token = 'sxr-' . bin2hex(random_bytes(18));
        $state['confirm_token_hash'] = self::tokenHash($token, $secret);
        $state['confirm_token_created_at'] = gmdate('c');
        if (!$this->writeState($state)) {
            return '';
        }

        file_put_contents($tokenPath, $token . PHP_EOL, LOCK_EX);
        @chmod($tokenPath, 0600);

        return $token;
    }

    /**
     * Preserve an incompatible private vault file without changing its owner
     * or permissions. The rename stays inside SHIELD-X's dedicated vault and
     * never touches the WordPress root or its parent directory.
     */
    private function quarantinePrivatePath(string $path, string $label): bool
    {
        $vault = rtrim(str_replace('\\', '/', $this->vaultDir), '/');
        $path = str_replace('\\', '/', $path);
        if ($vault === '' || dirname($path) !== $vault || !is_dir($vault) || !is_writable($vault)) {
            return false;
        }

        try {
            $entropy = bin2hex(random_bytes(6));
        } catch (\Throwable $error) {
            $entropy = substr(hash('sha256', $path . '|' . microtime(true)), 0, 12);
        }
        $target = $vault . '/' . preg_replace('/[^a-z0-9_-]/', '', strtolower($label))
            . '-unavailable-' . gmdate('Ymd-His') . '-' . $entropy;

        return !file_exists($target) && !is_link($target) && @rename($path, $target);
    }

    public static function tokenHash(string $token, string $secret): string
    {
        return hash_hmac('sha256', trim($token), $secret);
    }

    public function tokenMatches(string $token): bool
    {
        $secret = $this->secret();
        $state = $this->readState();
        $expected = (string) ($state['confirm_token_hash'] ?? '');
        if ($secret === '' || $expected === '' || trim($token) === '') {
            return false;
        }

        return hash_equals($expected, self::tokenHash($token, $secret));
    }

    /**
     * @return array<string,mixed>
     */
    public function summary(): array
    {
        $state = $this->readState();
        if (is_file($this->statePath()) && is_file($this->secretPath())) {
            $tokenHash = (string) ($state['confirm_token_hash'] ?? '');
            if ($tokenHash === '' || !is_file($this->tokenPath())) {
                $this->ensureConfirmationToken();
                $state = $this->readState();
            }
        }

        $candidates = isset($state['candidates']) && is_array($state['candidates']) ? $state['candidates'] : [];
        $open = 0;
        foreach ($candidates as $candidate) {
            if (is_array($candidate) && in_array((string) ($candidate['status'] ?? ''), ['prepared', 'pending'], true)) {
                $open++;
            }
        }
        $tokenReady = (string) ($state['confirm_token_hash'] ?? '') !== '' && is_file($this->tokenPath());

        return [
            'enabled' => true,
            'vault_dir' => $this->vaultDir,
            'vault_ready' => is_file($this->statePath()) && is_file($this->secretPath()),
            'known_good_restore_id' => (string) ($state['known_good']['restore_id'] ?? ''),
            'last_pulse_at' => (string) ($state['last_pulse_at'] ?? ''),
            'candidate_count' => count($candidates),
            'open_candidates' => $open,
            'token_ready' => $tokenReady,
            'token_redacted' => $tokenReady ? '********' : '',
        ];
    }
}
