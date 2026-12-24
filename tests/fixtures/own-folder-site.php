<?php

declare(strict_types=1);

// A site with home / and WordPress in /wp. Usage: own-folder-site.php <base> <front|admin|cron|cli|wp-cli> <action> [argument]
[, $base, $context, $action] = $argv;
$argument = $argv[4] ?? '';
// A test can name another WordPress folder and a storage folder from wp-config.php in these two files.
define('ABSPATH', $base . '/html/' . (is_file($base . '/core-folder') ? file_get_contents($base . '/core-folder') : 'wp/'));
if (is_file($base . '/configured-storage')) {
    define('SHIELDX_STORAGE_DIR', file_get_contents($base . '/configured-storage'));
}
// The content folder can also be next to the WordPress folder. Then a test names it in this file.
// A site can also name its content folder through a link to the site folder, for example current -> releases/7.
define('WP_CONTENT_DIR', $base . (is_link($base . '/current') ? '/current/' : '/html/') . (is_file($base . '/content-folder') ? file_get_contents($base . '/content-folder') : 'wp/wp-content'));
define('WPMU_PLUGIN_DIR', WP_CONTENT_DIR . '/mu-plugins');
define('WPINC', 'wp-includes');
$_SERVER['DOCUMENT_ROOT'] = is_dir($base . '/served') ? $base . '/served' : $base . '/html';

$optionFile = $base . '/options.json';
$GLOBALS['shieldx_test_options'] = is_file($optionFile) ? json_decode((string) file_get_contents($optionFile), true) : [];
$GLOBALS['shieldx_test_options'] += ['home' => 'http://example.test', 'siteurl' => 'http://example.test/wp', 'shieldx_schema_version' => '', 'shieldx_restore_point_settings' => ['enabled' => false]];

if ($context === 'admin') {
    // WordPress loads this function only for admin requests.
    function get_home_path(): string
    {
        if (is_file($GLOBALS['base'] . '/core-folder')) {
            return ABSPATH;
        }
        return is_dir($GLOBALS['base'] . '/served/wp') ? $GLOBALS['base'] . '/served/' : dirname(ABSPATH) . '/';
    }
}
function is_admin(): bool
{
    return $GLOBALS['argv'][2] === 'admin';
}
function wp_doing_cron(): bool
{
    return $GLOBALS['argv'][2] === 'cron';
}
function wp_doing_ajax(): bool
{
    return false;
}
function wp_upload_dir($time = null, $create = true): array
{
    return ['basedir' => WP_CONTENT_DIR . '/uploads'];
}
require dirname(__DIR__) . '/bootstrap.php';
if ($context === 'cli') {
    // WP-CLI and the system cron do not know which folder the web server serves.
    unset($_SERVER['DOCUMENT_ROOT']);
} elseif ($context === 'wp-cli') {
    // WP-CLI names the WordPress folder, whatever folder the web server serves.
    $_SERVER['DOCUMENT_ROOT'] = realpath(ABSPATH);
} else {
    define('ShieldX\\Support\\PHP_SAPI', 'fpm-fcgi');
}

/** The two scanner tables with only the queries that these tests need. */
final class OwnFolderDatabase
{
    public $prefix = 'wp_';
    public $last_error = '';
    public $threats = [];
    public $files = [];

    public function prepare(string $sql, ...$args): string
    {
        return (string) json_encode([$sql, isset($args[0]) && is_array($args[0]) ? $args[0] : $args]);
    }

    public function get_results($query, $format = null): array
    {
        [$sql, $args] = json_decode((string) $query, true);
        if (strpos($sql, 'shieldx_files') !== false) {
            return array_values(array_filter($this->files, static function (array $row) use ($args): bool {
                return in_array(hash('sha256', $row['file_path']), $args, true);
            }));
        }

        return array_values(array_filter($this->threats, static function (array $row) use ($sql, $args): bool {
            return array_intersect([$row['affected_path'], $row['threat_id']], $args) !== []
                && (strpos($sql, "status = 'active'") === false || $row['status'] === 'active');
        }));
    }

    public function get_row($query, $format = null)
    {
        return $this->get_results($query)[0] ?? null;
    }

    public function get_var($query)
    {
        $rows = $this->get_results($query);

        return strpos((string) $query, 'COUNT(') !== false ? count($rows) : ($rows[0]['id'] ?? null);
    }

    public function update(string $table, array $data, array $where)
    {
        $changed = 0;
        foreach ($this->threats as $index => $row) {
            if (array_intersect_assoc($where, $row) === $where) {
                $this->threats[$index] = $data + $row;
                ++$changed;
            }
        }

        return $changed;
    }

    public function query($query)
    {
        [$sql, $args] = json_decode((string) $query, true);
        $changed = 0;
        foreach (strpos($sql, 'UPDATE') === 0 && strpos($sql, "'resolved'") !== false ? $this->threats : [] as $index => $row) {
            if ($row['status'] === 'active' && in_array($row['affected_path'], $args, true) && !in_array($row['threat_id'], array_diff($args, [$row['affected_path']]), true)) {
                $this->threats[$index]['status'] = 'resolved';
                ++$changed;
            }
        }

        return $changed;
    }
}

use ShieldX\Scanner\ScannerRemediation;
use ShieldX\Scanner\ScanRepository;
use ShieldX\Scanner\ScanRuleEngine;
use ShieldX\Storage\FileStorage;
use ShieldX\Support\WordPressPaths;

$result = [];
if ($action === 'finding') {
    // The argument lists the names that hold a finding, and the content that was found.
    [$names, $hash] = explode('#', $argument);
    $database = new OwnFolderDatabase();
    $rule = 'SX-SCAN-MALWARE-001';
    $id = new ReflectionMethod(ScanRuleEngine::class, 'threatId');
    if (PHP_VERSION_ID < 80100) {
        $id->setAccessible(true);
    }
    foreach (explode(',', $names) as $index => $name) {
        $database->threats[] = ['id' => $index + 1, 'threat_id' => $id->invoke(new ScanRuleEngine(), $rule, $name), 'rule_id' => $rule, 'type' => 'suspicious_php', 'severity' => 'critical',
            'status' => 'active', 'source' => 'scanner', 'description' => 'Test', 'affected_path' => $name, 'content_hash' => $hash, 'last_detected' => '2026-01-01 00:00:00'];
    }
    $repository = new ScanRepository($database);
    $adopted = [];
    foreach (explode(',', $names) as $name) {
        $adopted[] = method_exists($repository, 'adoptCurrentPath') ? $repository->adoptCurrentPath($name) : $name;
    }
    $GLOBALS['shieldx_test_valid_nonces'] = ['quarantine' => 'n'];
    $open = array_values(array_filter($database->threats, static function (array $row): bool {
        return $row['status'] === 'active';
    }));
    $remediation = new ScannerRemediation($repository, new FileStorage($base . '/storage-' . bin2hex(random_bytes(4))), WordPressPaths::root());
    // Without a content hash, and back to the name that an older scan used.
    $current = ShieldX\Scanner\ScanFile::currentPath(explode(',', $names)[0]);
    $result = ['adopted' => $adopted, 'names' => [$current, ShieldX\Scanner\ScanFile::olderName($adopted[0])], 'open' => array_column($open, 'affected_path'),
        'quarantine' => $remediation->quarantine((string) $open[0]['threat_id'], 1, 'quarantine', 'n', $hash)];
} elseif ($action === 'seed') {
    // Create a storage folder as an earlier version left it: <folder>#<exposed 0|1>#<file>.
    [$folder, $exposed, $file] = explode('#', $argument);
    $storage = new FileStorage($folder, $exposed === '1');
    $storage->ensure();
    update_option(FileStorage::FALLBACK_NAMES_OPTION, 1);
    file_put_contents($storage->sensitiveFile($folder . '/' . $file, true), 'data');
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($folder, FilesystemIterator::SKIP_DOTS)) as $item) {
        touch($item->getPathname(), time() - 7200);
    }
} elseif ($action === 'scan') {
    $root = WordPressPaths::root();
    $scanner = new ShieldX\Scanner\LocalScanner($found = new class extends ScanRepository {
        public $paths = [];

        public function upsertIssue(array $issue): void
        {
            $this->paths[] = $issue['affected_path'];
        }
    }, new ScanRuleEngine(), $root, WordPressPaths::contentDir(), null, null, null, new FileStorage($base . '/scan-storage'));
    foreach (['quick', 'progressive'] as $mode) {
        if ($mode === 'quick') {
            $scan = $scanner->runQuickScan(50, explode(',', $argument));
        } else {
            $scan = $scanner->startProgressiveScan(50, explode(',', $argument));
            for ($step = 0; $step < 20 && in_array($scan['status'] ?? '', ['running', 'queued'], true); ++$step) {
                $scan = $scanner->runProgressiveScanBatch((string) $scan['scan_id']);
            }
        }
        $paths = array_values(array_unique($found->paths));
        sort($paths);
        $result[$mode] = $paths;
        $found->paths = [];
    }
    $core = new ShieldX\Scanner\CoreFileVerifier(new FileStorage($base . '/scan-storage'), $root, '7.0');
    $plugins = new ShieldX\Scanner\PluginFileVerifier(new FileStorage($base . '/scan-storage'), $root, WordPressPaths::contentDir() . '/plugins');
    $result['core'] = [$core->isCorePath('wp/wp-admin/admin.php'), $core->isCorePath('wp/index.php'), $core->isCorePath('index.php'), $core->isCorePath('wp-admin/admin.php')];
    $result['plugin'] = [$plugins->isPluginPath('wp/wp-content/plugins/demo/a.php'), $plugins->isPluginPath('wp-content/plugins/demo/a.php')];
} elseif ($action === 'shadow') {
    // An older scan outside the admin area kept the copy under the name below the WordPress folder.
    $storage = new FileStorage($base . '/shadow-storage');
    $file = ABSPATH . $argument;
    $first = hash_file('sha256', $file);
    (new ShieldX\Maintenance\FileShadowCopyManager($storage, rtrim(ABSPATH, '/')))->ensureTrusted($argument, $file, $first);
    file_put_contents($file, '<?php // second');
    $manager = new ShieldX\Maintenance\FileShadowCopyManager($storage, WordPressPaths::root());
    $manager->markChanged('wp/' . $argument, $file, $first, hash_file('sha256', $file));
    $manager = new ShieldX\Maintenance\FileShadowCopyManager($storage, WordPressPaths::root());
    $result = ['pending' => array_column($manager->allPending(), 'path'), 'recent' => array_column($manager->recent(), 'path'), 'copy' => $manager->hasTrustedCopy('wp/' . $argument)];
} elseif ($action === 'review') {
    // The list of changed files and the page for one protected file, for names below the site root.
    function get_plugins(): array
    {
        return ['demo/demo.php' => ['Name' => 'Demo', 'Version' => '1.0']];
    }
    $manager = new ShieldX\Maintenance\FileShadowCopyManager(new FileStorage($base . '/shadow-storage'), WordPressPaths::root());
    $selection = ShieldX\Admin\ShadowReviewList::select($manager, [['path' => $argument, 'current_hash' => str_repeat('a', 64)]], 'scan', '', '', 1, '');
    $page = (new ReflectionClass(ShieldX\Admin\AdminPage::class))->newInstanceWithoutConstructor();
    $repair = new ReflectionMethod($page, 'buildProtectedFileRepair');
    PHP_VERSION_ID < 80100 && $repair->setAccessible(true);
    $core = new ShieldX\Scanner\CoreFileVerifier(new FileStorage($base . '/scan-storage'), WordPressPaths::root(), '7.0');
    $config = $repair->invoke($page, 'wp/wp-config.php', $core);
    $result = ['groups' => array_column($selection['groups'], 'name'), 'counts' => array_filter($selection['counts']),
        'config' => $config['config'], 'cleanup' => $config['config_cleanup']['path'] ?? null, 'drop_in' => $repair->invoke($page, 'wp/wp-content/db.php', $core)['drop_in']];
} elseif (in_array($action, ['plugin', 'approve', 'approved'], true)) {
    // Approve the plugin demo, check the approval, or check it with a scan, the review list and the review page. The argument is the content folder.
    function get_plugins(): array
    {
        return ['demo/demo.php' => ['Name' => 'Demo', 'Version' => '1.0']];
    }
    $GLOBALS['shieldx_test_valid_nonces'] = ['trust' => 'n'];
    $storage = FileStorage::fromWordPress();
    $storage->ensure();
    $plugins = ShieldX\Scanner\PluginFileVerifier::fromWordPress();
    if ($action === 'approve') {
        $plugins->trustInstalledPluginVersion('demo', 'trust', 'n');
    }
    $name = $argument . '/plugins/demo/demo.php';
    $result = ['storage' => $storage->baseDir(), 'warning' => $storage->locationWarning(), 'match' => $plugins->isOfficialPluginMatch($name)];
    if ($action === 'plugin') {
        $scanner = new ShieldX\Scanner\LocalScanner($found = new class extends ScanRepository {
            public $issues = [];

            public function upsertIssue(array $issue): void
            {
                $this->issues[] = $issue['affected_path'] . ' ' . $issue['rule_id'];
            }
        }, new ScanRuleEngine(), WordPressPaths::root(), WordPressPaths::contentDir(), null, null, null, $storage, $plugins);
        $scanner->runQuickScan(50, ['plugins', 'mu-plugins']);
        $manager = new ShieldX\Maintenance\FileShadowCopyManager($storage, WordPressPaths::root());
        $select = static function (string $path) use ($manager): array {
            $item = ['path' => $path, 'current_hash' => hash_file('sha256', WordPressPaths::root() . '/' . $path)];
            $selection = ShieldX\Admin\ShadowReviewList::select($manager, [$item], 'scan', '', '', 1, '');

            return [array_column($selection['groups'], 'name')[0], array_keys(array_filter($selection['counts']))[0]];
        };

        // A signed add-on file.
        $addon = $argument . '/plugins/xerotact-shield-x-extensions/addons/shieldx-test';
        mkdir($base . '/html/' . $addon, 0755, true);
        file_put_contents($base . '/html/' . $addon . '/addon.php', '<?php // add-on');
        $files = ['shieldx-test/addon.php' => hash_file('sha256', $base . '/html/' . $addon . '/addon.php')];
        $payload = hash('sha256', "shieldx-test/addon.php\0" . $files['shieldx-test/addon.php'] . "\n");
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_sign($payload, $signature, $key, OPENSSL_ALGO_SHA256);
        define('SHIELDX_ADDON_SIGNING_PUBLIC_KEY', openssl_pkey_get_details($key)['key']);
        file_put_contents($base . '/html/' . $addon . '/shieldx-signature.json', json_encode(['algorithm' => 'sha256-rsa', 'payload_sha256' => $payload,
            'signature' => base64_encode($signature), 'files' => $files], JSON_UNESCAPED_SLASHES));

        $page = (new ReflectionClass(ShieldX\Admin\AdminPage::class))->newInstanceWithoutConstructor();
        $repair = new ReflectionMethod($page, 'buildProtectedFileRepair');
        PHP_VERSION_ID < 80100 && $repair->setAccessible(true);
        $core = new ShieldX\Scanner\CoreFileVerifier($storage, WordPressPaths::root(), '7.0');
        $result += ['issues' => $found->issues, 'list' => $select($name), 'addon' => $select($addon . '/addon.php'), 'drop_in' => $repair->invoke($page, $argument . '/db.php', $core)['drop_in'],
            'plugin_folder' => (static function (ScanRuleEngine $engine) use ($argument): bool {
                $check = new ReflectionMethod($engine, 'isPluginFolder');
                PHP_VERSION_ID < 80100 && $check->setAccessible(true);

                return $check->invoke($engine, $argument . '/mu-plugins/x.php');
            })(new ScanRuleEngine()),
            'core' => array_map([$core, 'isCorePath'], [$name, 'wp/wp-admin/admin.php'])];
    }
} elseif ($action === 'config') {
    // Which of these names offer the guided cleanup: the function itself, the repair page and the review page.
    foreach (['esc_html', 'esc_html__', 'esc_attr', 'esc_url', 'esc_js', 'admin_url', 'add_query_arg', 'remove_query_arg', 'wp_nonce_field', '_n', 'wp_date', 'checked', 'disabled', 'submit_button'] as $function) {
        function_exists($function) || eval('function ' . $function . '($text = "") { return is_string($text) ? htmlspecialchars($text, ENT_QUOTES) : ""; }');
    }
    $page = (new ReflectionClass(ShieldX\Admin\AdminPage::class))->newInstanceWithoutConstructor();
    $repair = new ReflectionMethod($page, 'buildProtectedFileRepair');
    $review = new ReflectionMethod($page, 'renderFileReview');
    PHP_VERSION_ID < 80100 && $repair->setAccessible(true);
    PHP_VERSION_ID < 80100 && $review->setAccessible(true);
    $core = new ShieldX\Scanner\CoreFileVerifier(new FileStorage($base . '/scan-storage'), WordPressPaths::root(), '7.0');
    foreach (explode(',', $argument) as $name) {
        $preview = ScannerRemediation::fromWordPress()->previewProtectedConfigCleanup($name);
        ob_start();
        $review->invoke($page, ['path' => $name]);
        $result[$name] = [$preview['ok'], $preview['candidate_count'], $repair->invoke($page, $name, $core)['config_cleanup']['ok'] ?? null, strpos((string) ob_get_clean(), 'Guided wp-config cleanup') !== false];
    }
} elseif ($action === 'settings') {
    $call = static function (string $class, string $method) {
        $type = new ReflectionClass($class);
        $object = $type->newInstanceWithoutConstructor();
        foreach (['rootDir' => WordPressPaths::root(), 'contentDir' => WordPressPaths::contentDir()] as $name => $value) {
            if ($type->hasProperty($name)) {
                $property = $type->getProperty($name);
                PHP_VERSION_ID < 80100 && $property->setAccessible(true);
                $property->setValue($object, $value);
            }
        }
        $function = $type->getMethod($method);
        PHP_VERSION_ID < 80100 && $function->setAccessible(true);

        return $function->invoke($object);
    };
    $result = ['config' => $call(ShieldX\Security\Hardening::class, 'wpConfigPath'), 'repair' => $call(ShieldX\Security\Lockdown::class, 'permissionFixRootTargets')];
} elseif ($action === 'protected') {
    foreach (explode(',', $argument) as $name) {
        $result[$name] = [ScannerRemediation::isProtectedQuarantinePath($name), ScannerRemediation::isProtectedShadowPath($name)];
    }
} else {
    $storage = FileStorage::fromWordPress();
    $storage->ensure();
    $result = ['root' => WordPressPaths::root(), 'upgrade' => WordPressPaths::adminIncludesPath('upgrade.php'), 'storage' => $storage->baseDir(), 'exposed' => $storage->isExposed(),
        'warning' => method_exists($storage, 'locationWarning') ? $storage->locationWarning() : ''];
    if ($action === 'write') {
        file_put_contents($storage->sensitiveFile($storage->baseDir() . '/' . $argument, true), 'data');
    } elseif ($action === 'read') {
        $result['content'] = (string) @file_get_contents($storage->sensitiveFile($storage->baseDir() . '/' . $argument));
    }
}
file_put_contents($optionFile, json_encode($GLOBALS['shieldx_test_options']));
echo json_encode($result);
