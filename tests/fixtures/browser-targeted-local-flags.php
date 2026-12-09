<?php
// Loaded only in the disposable benchmark WordPress container.
define('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', true);
define('SHIELDX_EXPERIMENTAL_ATOMIC_CACHE_VERSION', true);
define('SHIELDX_STORAGE_DIR', '/var/www/shield-x-storage');
define('SHIELDX_RECOVERY_DIR', WP_CONTENT_DIR . '/plugins/xerotact-shield-x-security/addons/shieldx-recovery/');
require_once SHIELDX_RECOVERY_DIR . 'includes/RecoveryInstaller.php';
require_once SHIELDX_RECOVERY_DIR . 'includes/RecoveryRepository.php';
