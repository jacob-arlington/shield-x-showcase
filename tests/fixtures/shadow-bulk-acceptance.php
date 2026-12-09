<?php

defined('ABSPATH') || exit;

use ShieldX\Maintenance\FileShadowCopyManager;
use ShieldX\Scanner\ScanRepository;
use ShieldX\Support\Json;

$operation = isset($args[0]) ? (string) $args[0] : '';
$sessionId = 'feedfacefeedfacefeedfacefeedface';
$relativeDirectory = 'wp-content/uploads/shieldx-e2e-shadow-bulk';
$backupOption = 'shieldx_e2e_shadow_previous_last';
$lastScanOption = 'shieldx_last_admin_shadow_scan';
$manager = FileShadowCopyManager::fromWordPress();
$repository = ScanRepository::fromWordPress();

$cleanupFixture = static function () use ($manager, $relativeDirectory, $sessionId, $backupOption, $lastScanOption): void {
    $summary = $manager->summary();
    $indexPath = isset($summary['index_path']) ? (string) $summary['index_path'] : '';
    if ($indexPath !== '' && is_file($indexPath)) {
        $contents = file_get_contents($indexPath);
        $decoded = is_string($contents) ? Json::decodeArray($contents) : null;
        $items = is_array($decoded) && isset($decoded['items']) && is_array($decoded['items'])
            ? $decoded['items']
            : [];

        foreach ($items as $path => $item) {
            if (strpos((string) $path, $relativeDirectory . '/') !== 0) {
                continue;
            }

            $shadowPath = is_array($item) ? (string) ($item['shadow_path'] ?? '') : '';
            if ($shadowPath !== '' && is_file($shadowPath)) {
                unlink($shadowPath);
            }
            unset($items[$path]);
        }

        $payload = [
            'format' => 'shieldx-shadow-index-v1',
            'updated_at' => gmdate('c'),
            'items' => $items,
        ];
        file_put_contents($indexPath, wp_json_encode($payload) . "\n", LOCK_EX);
    }

    global $wpdb;
    $table = $wpdb->prefix . 'shieldx_files';
    $wpdb->query($wpdb->prepare(
        "DELETE FROM {$table} WHERE file_path LIKE %s",
        $wpdb->esc_like($relativeDirectory . '/') . '%'
    ));
    $wpdb->delete($wpdb->prefix . 'shieldx_scans', ['scan_id' => $sessionId]);

    $directory = ABSPATH . $relativeDirectory;
    if (is_dir($directory)) {
        $files = glob($directory . '/*');
        foreach (is_array($files) ? $files : [] as $file) {
            if (is_file($file)) {
                unlink($file);
            }
        }
        rmdir($directory);
    }

    $backup = get_option($backupOption, '__shieldx_missing__');
    if ($backup !== '__shieldx_missing__') {
        if (is_array($backup) && !empty($backup['exists'])) {
            update_option($lastScanOption, $backup['value'], false);
        } else {
            delete_option($lastScanOption);
        }
        delete_option($backupOption);
    }
};

if (in_array($operation, ['seed', 'seed-missing', 'seed-protected'], true)) {
    $fileCount = $operation === 'seed-protected' ? 469 : 1005;
    // Interrupted browser runs must not leave this fixed fixture ID or its
    // shadow index entries in a state that poisons a later release campaign.
    $cleanupFixture();
    $previous = get_option($lastScanOption, '__shieldx_missing__');
    update_option($backupOption, [
        'exists' => $previous !== '__shieldx_missing__',
        'value' => $previous === '__shieldx_missing__' ? null : $previous,
    ], false);

    $scanItems = [];
    $manager->beginIndexBatch();
    try {
        for ($index = 1; $index <= $fileCount; $index++) {
            $relativePath = sprintf('%s/file-%03d.txt', $relativeDirectory, $index);
            $absolutePath = ABSPATH . $relativePath;
            wp_mkdir_p(dirname($absolutePath));
            if ($operation === 'seed-protected' && $index <= 5) {
                file_put_contents($absolutePath, $index === 1 ? "previous-1\n" : str_repeat(chr(64 + $index), 3 * 1024 * 1024));
                $manager->ensureTrusted($relativePath, $absolutePath, hash_file('sha256', $absolutePath));
            }
            file_put_contents($absolutePath, $operation === 'seed-protected' && $index === 6 ? str_repeat('Z', 3 * 1024 * 1024) : 'current-' . $index . "\n");

            $result = $manager->markChanged(
                $relativePath,
                $absolutePath,
                hash('sha256', 'previous-' . $index . "\n"),
                (string) hash_file('sha256', $absolutePath),
                [
                    'scan_id' => $sessionId,
                    'scan_started_at' => gmdate('c'),
                ]
            );
            if (isset($result['item']) && is_array($result['item'])) {
                $scanItems[] = $result['item'];
            }
        }
    } finally {
        $manager->commitIndexBatch();
    }

    if ($operation === 'seed-missing') {
        for ($index = 1; $index <= 5; $index++) {
            $path = sprintf('%s/file-%03d.txt', $relativeDirectory, $index);
            // Keep the deleted rows in the first displayed page of this large session.
            $manager->markChanged($path, ABSPATH . $path, hash('sha256', 'previous-' . $index . "\n"),
                (string) hash_file('sha256', ABSPATH . $path), ['scan_id' => $sessionId]);
            unlink(ABSPATH . $path);
        }
    }

    update_option($lastScanOption, [
        'scan_id' => $sessionId,
        'changes' => $fileCount,
        'completed_at' => gmdate('c'),
        'scope_label' => 'Controlled bulk acceptance test',
    ], false);

    $repository->startScan($sessionId, 'file');
    $repository->finishScan($sessionId, 'completed', $fileCount, $fileCount, 0, [
        'scan_mode' => 'shadow',
        'scope_label' => 'Controlled bulk acceptance test',
        'shadow_changed_items' => $scanItems,
    ]);

    echo wp_json_encode([
        'session_id' => $sessionId,
        'pending' => count($manager->allChangedForScan($sessionId)),
    ]);
    return;
}

if ($operation === 'large-sample') {
    $entry = $manager->withRestoreEntry($relativeDirectory . '/file-002.txt', static function (?array $item, string $path): array {
        return ['hash' => hash_file('sha256', $path)];
    });
    echo $entry['hash'];
    return;
}

if ($operation === 'sample') {
    $relative = $relativeDirectory . '/file-001.txt';
    $entry = $manager->withRestoreEntry($relative, static function (?array $item, string $path): array {
        return ['bytes' => file_get_contents($path)];
    });
    echo $entry['bytes'];
    return;
}

if ($operation === 'count') {
    echo (string) count($manager->allChangedForScan($sessionId));
    return;
}

if ($operation === 'accept') {
    $_POST = [
        'action' => 'shieldx_confirm_shadow_session',
        'shadow_scan' => $sessionId,
        'confirm_scope' => 'all',
        '_wpnonce' => wp_create_nonce('shieldx_confirm_shadow_session'),
    ];
    $_REQUEST = $_POST;
    do_action('admin_post_shieldx_confirm_shadow_session');
    return;
}

if ($operation === 'cleanup') {
    $cleanupFixture();
    echo wp_json_encode(['cleaned' => true]);
    return;
}

fwrite(STDERR, "Use seed, count, accept, or cleanup.\n");
exit(1);
