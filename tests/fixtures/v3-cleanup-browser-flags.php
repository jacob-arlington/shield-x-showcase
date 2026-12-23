<?php
// Disposable local fixture only; never package or deploy this file.
if ((getenv('WORDPRESS_DB_NAME') ?: '') !== 'shieldx_cas_verify') { return; }
define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
define('SHIELDX_EXPERIMENTAL_V3_BACKUP_CATALOG', true);
define('SHIELDX_STORAGE_DIR', '/var/www/shield-x-v3-cleanup-fixture-v3');
define('SHIELDX_V3_DEPLOYMENT_FINGERPRINT', hash('sha256', 'fixture-deployment'));
define('SHIELDX_V3_CLEANUP_EXCLUSION_PROVIDER', 'ShieldxBrowserCleanupExclusionFixture');
add_action('plugins_loaded', static function (): void {
    require_once WP_CONTENT_DIR . '/shield-x-fixtures/v3-cleanup-exclusion-fixture.php';
}, 30);
