<?php
declare(strict_types=1);
require '/var/www/html/wp-load.php';
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== 'shieldx_cas_verify' || DB_NAME !== 'shieldx_cas_verify'
    || get_option('siteurl') !== 'http://127.0.0.1:18099') {
    throw new RuntimeException('This fixture only applies to the disposable update browser site.');
}
update_option(\ShieldX\Maintenance\RestorePointSettings::OPTION_NAME, ['enabled' => false], false);
$directory = WP_CONTENT_DIR . '/mu-plugins';
if (!is_dir($directory) && !mkdir($directory, 0755, true)) { throw new RuntimeException('Could not create fixture MU directory.'); }
$path = $directory . '/shieldx-update-notice-fixture.php';
if (file_exists($path) || is_link($path)) { throw new RuntimeException('The browser fixture already exists.'); }
$contents = "<?php\ndefine('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);\ndefine('SHIELDX_EXPERIMENTAL_ATOMIC_CACHE_VERSION', true);\n";
if (file_put_contents($path, $contents, LOCK_EX) !== strlen($contents)) { throw new RuntimeException('Could not install fixture flags.'); }
echo "PASS disposable update notice flags installed\n";
