<?php
if (get_option('blogname') !== 'SHIELD-X long export test') {
    throw new RuntimeException('The isolated long-export site is required.');
}
$job = \ShieldX\Core\SetupModeJob::fromWordPress()->status();
$id = (string) $job['restore_id'];
$storage = \ShieldX\Storage\FileStorage::fromWordPress();
$manager = \ShieldX\Maintenance\RestorePointManager::fromWordPress();
$manifestPath = $storage->baseDir() . '/restore-points/' . $id . '/manifest.json';
$output = ['auth_salt_sha256' => hash('sha256', wp_salt('auth')), 'secure_salt_sha256' => hash('sha256', wp_salt('secure_auth')), 'abspath' => ABSPATH, 'base' => $storage->baseDir(), 'manifest_readable' => is_readable($manifestPath), 'completed_manifest' => $manager->completedLocalManifest($id, true) !== []];
try {
    $artifact = \ShieldX\Maintenance\SetupScopeJournal::fromWordPress()->sealedArtifact($id);
    $output['receipt_size'] = $artifact['size'];
    $output['receipt_sha256'] = $artifact['sha256'];
} catch (Throwable $error) {
    $output['receipt_error'] = $error->getMessage();
}
echo wp_json_encode($output) . "\n";
