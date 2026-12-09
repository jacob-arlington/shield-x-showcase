<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Storage\DurableJobStore;

final class DurableJobStoreTest extends TestCase
{
    protected function setUp(): void
    {
        $GLOBALS['shieldx_test_options'] = [];
    }

    protected function tearDown(): void
    {
        $GLOBALS['shieldx_test_options'] = [];
    }

    public function testPersistsLargeJobPayloadAcrossStoreInstances(): void
    {
        $payload = [
            'status' => 'running',
            'rows' => str_repeat('database-row-', 60000),
        ];

        self::assertTrue((new DurableJobStore())->save('database_backup', 'db-20260728-090000-aabbccddeeff00112233445566778899', $payload, 3600));
        self::assertSame($payload, (new DurableJobStore())->read('database_backup', 'db-20260728-090000-aabbccddeeff00112233445566778899'));
    }

    public function testDeleteRemovesDurableJobPayload(): void
    {
        $store = new DurableJobStore();
        $jobId = 'restore-20260728-090000-aabbccddeeff00112233445566778899';

        self::assertTrue($store->save('restore_point', $jobId, ['status' => 'completed'], 3600));
        $store->delete('restore_point', $jobId);

        self::assertNull((new DurableJobStore())->read('restore_point', $jobId));
    }

    public function testExpiredJobsAreNotReturned(): void
    {
        $store = new DurableJobStore();

        self::assertTrue($store->save('scan', 'c0ffee00112233445566778899aabbcc', ['status' => 'running'], 0));

        self::assertNull((new DurableJobStore())->read('scan', 'c0ffee00112233445566778899aabbcc'));
    }
}
