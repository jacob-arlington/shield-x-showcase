<?php
declare(strict_types=1);

// This creates a real committed-but-unreconciled job only on the disposable browser site.
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';
require '/var/www/html/wp-load.php';
if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== 'shieldx_cas_verify' || DB_NAME !== 'shieldx_cas_verify'
    || get_option('siteurl') !== 'http://127.0.0.1:18098') { throw new RuntimeException('Disposable browser site required.'); }
$fake = getenv('SHIELDX_BROWSER_FAKE_DRIVE_DIR');
if (!is_string($fake) || preg_match('~^/tmp/shieldx-browser-fake-[a-f0-9]{16}$~D', $fake) !== 1) { throw new RuntimeException('Disposable fake Drive required.'); }
@unlink($fake . '/pause-once');
global $wpdb;
wp_set_current_user(1);
if (!current_user_can('manage_options')) { throw new RuntimeException('Disposable administrator required.'); }
$storage = \ShieldX\Storage\FileStorage::fromWordPress();
$journal = \ShieldX\Maintenance\TargetedOptionJournal::fromWordPress();
$scope = serialize([(string) DB_NAME, $wpdb->options, (int) get_current_blog_id()]);
$key = (string) wp_salt('auth');
$jobs = new \ShieldX\Maintenance\GuardedWriteJob($storage, ABSPATH, $scope, $key);
$fence = \ShieldX\Maintenance\TargetedMutationFence::fromWordPress();
$current = \ShieldX\Security\RateLimitOptionStore::read();
$raw = $current['exists'] ? $current['value'] : [];
if (!is_array($raw)) { throw new RuntimeException('Unexpected fixture rate settings.'); }
$normalized = (new \ShieldX\Security\RateLimitSettings($raw))->all();
$old = array_key_exists('request_limit', $raw) ? ['exists' => true, 'value' => $raw['request_limit']] : ['exists' => false];
$new = (int) $normalized['request_limit'] + 1;
$target = ['option' => \ShieldX\Security\RateLimitSettings::OPTION_NAME, 'path' => ['request_limit'], 'before' => $old,
    'after' => ['exists' => true, 'value' => $new], 'option_before_exists' => $current['exists'], 'missing_parents' => [], 'request_id' => bin2hex(random_bytes(16))];
$desired = '';
$prepared = \ShieldX\Maintenance\ExperimentalGuardedRateFactory::change()->prepare('pre_hardening_rate_save', [$target], $current,
    static function (string $id) use ($raw, $new, &$desired): string {
        $raw['request_limit'] = $new;
        $raw[\ShieldX\Security\RateLimitSettings::TARGETED_FIELD_REVISIONS][\ShieldX\Security\RateLimitSettings::targetedFieldKey(['request_limit'])] = $id;
        return $desired = serialize($raw);
    }, 1);
$id = $prepared['restore_id'];
// Binding the folder first ensures the uploaded prepared receipt is sufficient for UI resumption.
\ShieldX\Maintenance\ExperimentalTargetedDriveFactory::sequence($id);
$drive = \ShieldX\Maintenance\ExperimentalTargetedDriveFactory::recovery();
$upload = $drive->startUpload($id);
for ($i = 0; $i < 2000 && $upload['status'] !== 'completed'; $i++) { $upload = $drive->step($upload['id']); }
if ($upload['status'] !== 'completed') { throw new RuntimeException('Fixture remote preparation did not complete.'); }
$writer = new \ShieldX\Maintenance\TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
$jobs->attachWriterSession($prepared['job_id'], $writer->reserveForGuardedWrite());
$job = $jobs->read($prepared['job_id']);
$fence->beginGuardedWrite($job['fence'], $job['id'], $job['token']);
$journal->beginWrite($id);
\ShieldX\Maintenance\GuardedCacheInvalidationSql::applyRate($writer, $wpdb->options, $job['id'], $key, $current, $desired);
$writer->close();
// Move the three fixture-owned local artifacts aside, simulating local loss without deleting them.
$base = $storage->baseDir();
$catalogRoot = $base . '/remote-storage/targeted-catalog-' . $journal->siteIdentity();
$catalogSentinel = $base . '/remote-storage/.targeted-catalog-' . $journal->siteIdentity() . '-initialized';
$receipt = $base . '/restore-points/targeted-options/' . $id . '/options.receipt';
$jobFile = $base . '/restore-points/guarded-option-jobs/' . $job['id'] . '.job';
foreach (['receipt' => $receipt, 'job' => $jobFile, 'catalog' => $catalogRoot, 'catalog-init' => $catalogSentinel] as $label => $path) {
    if (is_link($path) || !file_exists($path) || !rename($path, $fake . '/lost-' . $label)) { throw new RuntimeException('Could not simulate local fixture loss: ' . $label); }
}
file_put_contents($fake . '/pause-list-once', '1');
echo wp_json_encode(['id' => $id, 'value' => $new, 'previous' => $normalized['request_limit']]) . "\n";
