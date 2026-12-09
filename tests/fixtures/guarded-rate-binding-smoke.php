<?php

declare(strict_types=1);

require '/var/www/html/wp-load.php';
$_SERVER['DOCUMENT_ROOT'] = '/var/www/html';

use ShieldX\Maintenance\GuardedCacheInvalidationSql;
use ShieldX\Maintenance\GuardedWriteJob;
use ShieldX\Maintenance\TargetedMutationFence;
use ShieldX\Maintenance\TargetedOptionJournal;
use ShieldX\Maintenance\TargetedWriteConnection;
use ShieldX\Maintenance\TargetedMutationContext;
use ShieldX\Security\RateLimitSettings;
use ShieldX\Storage\FileStorage;

if (getenv('SHIELDX_RATE_CAS_TEST_DATABASE') !== DB_NAME || DB_NAME !== 'shieldx_cas_verify') {
    throw new RuntimeException('This test requires the disposable fixture database.');
}
$base = '/tmp/shieldx-rate-binding-' . bin2hex(random_bytes(12));
$storage = new FileStorage($base);
$storage->ensure();
$key = 'binding-test-key';
$scope = 'disposable-binding-test';
$writer = new TargetedWriteConnection(DB_USER, DB_PASSWORD, DB_NAME, DB_HOST);
$writer->suppress_errors(true);
$count = 0;
$assert = static function (bool $ok, string $message) use (&$count): void {
    $count++;
    if (!$ok) { throw new RuntimeException($message); }
};
try {
    $session = $writer->reserveForGuardedWrite();
    $fence = new TargetedMutationFence($storage, ABSPATH, $scope, $key);
    $fenceState = $fence->initialize();
    $journal = new TargetedOptionJournal($storage, $key, static function (): bool { return false; }, static function (): string { return 'fixture-site'; });
    $jobs = new GuardedWriteJob($storage, ABSPATH, $scope, $key, ABSPATH);
    $servedJobs = new GuardedWriteJob($storage, ABSPATH, $scope, $key, '/tmp');
    try {
        $servedJobs->prepare($fenceState, 'target-20261201-120000-' . str_repeat('b', 32));
        throw new RuntimeException('A private job under DOCUMENT_ROOT was accepted.');
    } catch (RuntimeException $error) {
        if ($error->getMessage() === 'A private job under DOCUMENT_ROOT was accepted.') { throw $error; }
    }
    $assert(true, 'A private job under DOCUMENT_ROOT was rejected.');
    $before = ['request_limit' => 120, 'login' => ['locked' => false]];
    $expected = ['exists' => true, 'raw' => serialize($before), 'autoload' => 'off'];
    $target = ['option' => RateLimitSettings::OPTION_NAME, 'path' => ['request_limit'],
        'before' => ['exists' => true, 'value' => 120], 'after' => ['exists' => true, 'value' => 121],
        'option_before_exists' => true, 'missing_parents' => [], 'request_id' => str_repeat('a', 32)];
    $id = $journal->create('pre_hardening_save', [$target], $fenceState);
    $after = $before;
    $after['request_limit'] = 121;
    $after[RateLimitSettings::TARGETED_FIELD_REVISIONS] = [RateLimitSettings::targetedFieldKey(['request_limit']) => $id];
    $raw = serialize($after);
    $digest = GuardedCacheInvalidationSql::rateIntentDigest('wp_fixture_options', $expected, $raw, $key);
    $created = $jobs->prepareRate($fenceState, $id, $digest);
    $jobs->attachCommitMarker($created['id'], GuardedCacheInvalidationSql::rateCommitMarker('wp_fixture_options', $created['id'], $key, $expected, $raw));
    $journal->bindWriteJob($id, $created['id'], $digest);
    $assert(!array_key_exists('writer_session', $jobs->read($created['id'])), 'The prepared remote job depended on a live session.');
    $jobs->attachWriterSession($created['id'], $session);
    $jobs->attachWriterSession($created['id'], $session);
    $job = $jobs->read($created['id']);
    GuardedWriteJob::assertRateBinding($job, $journal->read($id), 'wp_fixture_options', $expected, $raw, $key);
    $assert($job['writer_session'] === $session && $job['intent_digest'] === $digest, 'The durable job lost its binding.');
    $receipt = $journal->read($id);
    $calls = 0;
    $write = static function () use (&$calls): bool { $calls++; return true; };
    TargetedMutationContext::withOwner($fence, $job, $receipt, 'wp_fixture_options', $expected, $raw, $key, $write,
        static function () use ($fence, $job, $receipt, $expected, $raw, $key, $write, &$calls): void {
            $other = $job;
            $other['token'] = str_repeat('c', 64);
            try {
                TargetedMutationContext::withOwner($fence, $other, $receipt, 'wp_fixture_options', $expected, $raw, $key, $write, static function (): void {});
                throw new RuntimeException('A different owner was accepted.');
            } catch (RuntimeException $error) {
                if (strpos($error->getMessage(), 'Another guarded mutation') === false) { throw $error; }
            }
            TargetedMutationContext::withOwner($fence, $job, $receipt, 'wp_fixture_options', $expected, $raw, $key, $write,
                static function () use ($expected, $raw): void {
                    if (!TargetedMutationContext::writeRate($expected, ['exists' => true, 'value' => unserialize($raw, ['allowed_classes' => false])])) {
                        throw new RuntimeException('The owned write failed.');
                    }
                    try {
                        TargetedMutationContext::writeRate($expected, ['exists' => true, 'value' => unserialize($raw, ['allowed_classes' => false])]);
                        throw new RuntimeException('The owned write was repeated.');
                    } catch (RuntimeException $error) {
                        if (strpos($error->getMessage(), 'no matching guarded owner') === false) { throw $error; }
                    }
                });
        });
    $assert($calls === 1, 'Nested owner did not execute exactly one bound write.');
    $fence->finishLongMutation($job['id'], $job['token'], static function (): bool { return true; });
    $bytes = file_get_contents($base . '/restore-points/guarded-option-jobs/' . $created['id'] . '.job');
    $assert(is_string($bytes) && strpos($bytes, $created['token']) === false, 'The durable job is not private.');
    $id2 = $journal->create('pre_hardening_save', [$target], $fenceState);
    $after[RateLimitSettings::TARGETED_FIELD_REVISIONS][RateLimitSettings::targetedFieldKey(['request_limit'])] = $id2;
    $after['login']['locked'] = true;
    $uncoveredRaw = serialize($after);
    $uncoveredDigest = GuardedCacheInvalidationSql::rateIntentDigest('wp_fixture_options', $expected, $uncoveredRaw, $key);
    $created2 = $jobs->prepareRate($fenceState, $id2, $uncoveredDigest, $session);
    $jobs->attachCommitMarker($created2['id'], GuardedCacheInvalidationSql::rateCommitMarker('wp_fixture_options', $created2['id'], $key, $expected, $uncoveredRaw));
    $journal->bindWriteJob($id2, $created2['id'], $uncoveredDigest);
    try {
        GuardedWriteJob::assertRateBinding($jobs->read($created2['id']), $journal->read($id2), 'wp_fixture_options', $expected, $uncoveredRaw, $key);
        throw new RuntimeException('An uncovered field was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'does not cover') === false) { throw $error; }
    }
    $assert(true, 'The uncovered field was rejected.');
    $changed = $journal->read($id);
    $changed['targets'][0]['writer_session'] = $session;
    $changed['targets'][0]['writer_session']['id']++;
    try {
        GuardedWriteJob::assertRateBinding($job, $changed, 'wp_fixture_options', $expected, $raw, $key);
        throw new RuntimeException('A different writer session was accepted.');
    } catch (RuntimeException $error) {
        if (strpos($error->getMessage(), 'does not match the original') === false) { throw $error; }
    }
    $assert(true, 'The different writer session was rejected.');
    echo "PASS {$count} guarded rate receipt binding checks\n";
} finally {
    $writer->close();
    $storage->remove();
}
