<?php

// Mounted only into the disposable browser project.
foreach (['SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS', 'SHIELDX_EXPERIMENTAL_ATOMIC_CACHE_VERSION', 'SHIELDX_EXPERIMENTAL_TARGETED_DRIVE'] as $flag) {
    if (!defined($flag)) { define($flag, true); }
}
define('SHIELDX_STORAGE_DIR', '/var/www/shield-x-storage');
define('SHIELDX_RECOVERY_DIR', WP_CONTENT_DIR . '/plugins/xerotact-shield-x-security/addons/shieldx-recovery/');
require_once SHIELDX_RECOVERY_DIR . 'includes/RecoveryInstaller.php';
require_once SHIELDX_RECOVERY_DIR . 'includes/RecoveryRepository.php';
