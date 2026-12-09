<?php
declare(strict_types=1);
$siteRoot = getenv('SHIELDX_REVIEWED_SITE_ROOT') === '/var/www/html/site' ? '/var/www/html/site' : '/var/www/html';
$fixtureUrl = $siteRoot === '/var/www/html/site' ? 'http://127.0.0.1:18102' : 'http://127.0.0.1:18101';
$storageDir = $siteRoot === '/var/www/html/site' ? '/var/www/html/shield-x-reviewed-fixture' : '/var/www/shield-x-reviewed-fixture';
$_SERVER['DOCUMENT_ROOT'] = $siteRoot;
require $siteRoot . '/wp-load.php';
if (getenv('SHIELDX_REVIEWED_FIXTURE') !== 'yes' || DB_NAME !== 'shieldx_cas_verify' || get_option('siteurl') !== $fixtureUrl) {
    throw new RuntimeException('Only the disposable reviewed-file site is permitted.');
}
$mode = $argv[1] ?? '';
if ($mode === 'install' || $mode === 'update-page') {
    $mu = WP_CONTENT_DIR . '/mu-plugins';
    $target = WP_PLUGIN_DIR . '/shieldx-fixture-target';
    foreach ([$mu, $target, $storageDir] as $dir) {
        if (!is_dir($dir) && !mkdir($dir, 0700, true)) { throw new RuntimeException('The fixture directory is unavailable.'); }
    }
    $muFile = $mu . '/shieldx-reviewed-fixture.php';
    if (($mode === 'install' && file_exists($muFile)) || is_link($muFile)) { throw new RuntimeException('The fixture MU plugin already exists.'); }
    $contents = <<<'PHP'
<?php
define('SHIELDX_REVIEWED_FIXTURE', true);
define('DISALLOW_FILE_EDIT', false);
define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
define('SHIELDX_STORAGE_DIR', '__FIXTURE_STORAGE__');
define('SHIELDX_RECOVERY_DIR', WP_CONTENT_DIR . '/plugins/xerotact-shield-x-security/addons/shieldx-recovery/');
require_once SHIELDX_RECOVERY_DIR . 'includes/RecoveryInstaller.php';
require_once SHIELDX_RECOVERY_DIR . 'includes/RecoveryRepository.php';
define('SHIELDX_AI_DIR', WP_CONTENT_DIR . '/plugins/xerotact-shield-x-security/addons/shieldx-ai/');
define('SHIELDX_AI_VERSION', 'fixture');
spl_autoload_register(function ($class) {
    if (strpos($class, 'ShieldXAI\\') !== 0) { return; }
    $file = SHIELDX_AI_DIR . 'includes/' . str_replace('\\', '/', substr($class, strlen('ShieldXAI\\'))) . '.php';
    if (is_file($file)) { require_once $file; }
});
add_action('plugins_loaded', function () { \ShieldXAI\AiPlugin::instance()->boot(); }, 20);
add_action('admin_menu', function () {
    add_management_page('Reviewed file fixture', 'Reviewed file fixture', 'manage_options', 'shieldx-reviewed-fixture', function () {
        $file = WP_PLUGIN_DIR . '/shieldx-fixture-target/demo.php';
        $relative = substr($file, strlen(rtrim(ABSPATH, '/')) + 1);
        $script = plugins_url('assets/js/reviewed-file-job.js', SHIELDX_PLUGIN_FILE);
        wp_enqueue_script('shieldx-reviewed-fixture', $script, [], 'fixture', true);
        echo '<div class="wrap"><h1>Reviewed file fixture</h1>';
        $page = (new ReflectionClass(\ShieldX\Admin\AdminPage::class))->newInstanceWithoutConstructor();
        $render = new ReflectionMethod($page, 'renderPluginCompare');
        $render->setAccessible(true);
        $render->invoke($page, ['path' => $relative, 'eligible' => true, 'local_exists' => true, 'clean_exists' => true,
            'matches' => false, 'text_comparable' => true, 'local_hash' => hash_file('sha256', $file)]);
        $review = \ShieldXAI\AiReviewRepository::fromWordPress()->latestForThreat('sx-aaaaaaaaaaaaaaaa');
        if (is_array($review)) {
            $prepared = (new \ShieldXAI\ScannerFileTriageTask())->prepare(['threat_id' => 'sx-aaaaaaaaaaaaaaaa',
                'model_context_length' => PHP_INT_MAX, 'expected_file_hash' => (string) $review['file_hash']]);
            if (!empty($prepared['ok'])) {
                $method = new ReflectionMethod(\ShieldXAI\AiPlugin::class, 'renderStoredReview');
                $method->setAccessible(true);
                $method->invoke(\ShieldXAI\AiPlugin::instance(), $review, $prepared);
            }
        }
        echo '</div>';
    });
});
PHP;
    $contents = str_replace('__FIXTURE_STORAGE__', $storageDir, $contents);
    if (file_put_contents($muFile, $contents, LOCK_EX) !== strlen($contents)
        || ($mode === 'install' && file_put_contents($target . '/demo.php', "<?php\n// reviewed fixture before\n", LOCK_EX) === false)) {
        throw new RuntimeException('The fixture files could not be written.');
    }
    echo "PASS fixture installed\n";
    exit;
}
if ($mode === 'seed-ai' && defined('SHIELDX_REVIEWED_FIXTURE')) {
    wp_set_current_user(1);
    $relative = 'wp-content/plugins/shieldx-fixture-target/demo.php';
    $file = ABSPATH . $relative;
    $threat = 'sx-aaaaaaaaaaaaaaaa';
    $scanner = \ShieldX\Scanner\ScanRepository::fromWordPress();
    $scanner->upsertIssue(['threat_id' => $threat, 'rule_id' => 'fixture-rule', 'affected_path' => $relative,
        'description' => 'Fixture finding', 'severity' => 'medium', 'type' => 'scanner']);
    $review = ['threat_id' => $threat, 'relative_path' => $relative, 'file_hash' => hash_file('sha256', $file),
        'created_at' => gmdate('c'), 'task' => 'scanner_file_triage', 'model' => 'fixture-model',
        'result' => ['recommended_remediation' => 'replace_file', 'cleaned_file_content' => "<?php\n// reviewed AI candidate\n"]];
    if (!is_array($scanner->issueByThreatId($threat)) || !\ShieldXAI\AiReviewRepository::fromWordPress()->save($review)) {
        throw new RuntimeException('The AI review fixture could not be seeded.');
    }
    echo "PASS AI review seeded\n";
    exit;
}
if ($mode === 'initialize' && defined('SHIELDX_REVIEWED_FIXTURE')) {
    wp_set_current_user(1);
    $storage = \ShieldX\Storage\FileStorage::fromWordPress();
    $storage->ensure();
    if (!\ShieldXRecovery\RecoveryRepository::fromWordPress()->ensure()) { throw new RuntimeException('The fixture recovery vault is unavailable.'); }
    \ShieldX\Maintenance\TargetedMutationFence::initializeFromWordPress();
    echo "PASS fixture protection initialized\n";
    exit;
}
if ($mode === 'inspect' && defined('SHIELDX_REVIEWED_FIXTURE')) {
    $snapshot = new \ShieldX\Maintenance\TargetedFileSnapshot(\ShieldX\Storage\FileStorage::fromWordPress(), ABSPATH, wp_salt('auth'));
    $id = (string) ($argv[2] ?? '');
    $method = new ReflectionMethod($snapshot, 'fileOwner');
    $method->setAccessible(true);
    $owner = $method->invoke($snapshot, $id);
    unset($owner['token']);
    echo json_encode(['snapshot' => $snapshot->inspect($id), 'owner' => $owner, 'current' => lstat(WP_PLUGIN_DIR . '/shieldx-fixture-target/demo.php')]) . "\n";
    exit;
}
if ($mode === 'mount-check' && defined('SHIELDX_REVIEWED_FIXTURE')) {
    $storage = \ShieldX\Storage\FileStorage::fromWordPress();
    $snapshot = new \ShieldX\Maintenance\TargetedFileSnapshot($storage, ABSPATH, wp_salt('auth'));
    $state = $snapshot->start('wp-content/plugins/shieldx-fixture-target/demo.php');
    $directory = $storage->baseDir() . '/restore-points/targeted-files/' . $state['id'];
    $method = new ReflectionMethod($snapshot, 'assertPrivateSameDevice');
    $method->setAccessible(true);
    try {
        $method->invoke($snapshot, $directory, 'wp-content/plugins/shieldx-fixture-target/demo.php');
        throw new RuntimeException('Distinct fixture mounts must not be accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'same-mount') === false) { throw $error; }
        echo "PASS distinct same-device volume mounts rejected\n";
    }
    exit;
}
throw new RuntimeException('The reviewed-file fixture mode is invalid.');
