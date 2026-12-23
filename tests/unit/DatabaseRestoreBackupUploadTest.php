<?php

declare(strict_types=1);

namespace ShieldX\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ReflectionClass;
use ShieldX\Maintenance\DatabaseRestoreBackupUpload;
use ShieldX\Maintenance\GoogleDriveClient;
use ShieldX\Support\PortableDigest;

final class DatabaseRestoreBackupUploadTest extends TestCase
{
    /** @var string */
    private $path = '';

    protected function setUp(): void
    {
        $this->path = (string) tempnam(sys_get_temp_dir(), 'sxu');
        file_put_contents($this->path, random_bytes(700001));
    }

    protected function tearDown(): void
    {
        @unlink($this->path);
    }

    public function testChecksTheWholeArchiveInOneStep(): void
    {
        $next = $this->step($this->state(0));

        self::assertSame('session', $next['phase']);
        self::assertSame(700001, $next['digest_offset']);
        self::assertSame(hash_file('sha256', $this->path), $next['sha256']);
        self::assertSame(hash_file('md5', $this->path), $next['md5']);
    }

    public function testFinishesADigestThatAnOlderVersionStarted(): void
    {
        $first = (string) file_get_contents($this->path, false, null, 0, 262144);
        $state = $this->state(262144);
        $state['sha_context'] = PortableDigest::update($state['sha_context'], $first);
        $state['md5_context'] = PortableDigest::update($state['md5_context'], $first);
        for ($step = 0; $step < 30 && $state['phase'] === 'digest'; $step++) {
            $state = array_replace($state, $this->step($state));
        }

        self::assertSame(hash_file('sha256', $this->path), $state['sha256']);
        self::assertSame(hash_file('md5', $this->path), $state['md5']);
    }

    public function testRefusesAnArchiveThatChanged(): void
    {
        $state = $this->state(0);
        file_put_contents($this->path, 'changed', FILE_APPEND);

        $this->expectException(\RuntimeException::class);
        $this->step($state);
    }

    private function step(array $state): array
    {
        $drive = (new ReflectionClass(GoogleDriveClient::class))->newInstanceWithoutConstructor();
        return DatabaseRestoreBackupUpload::step($drive, '', $this->path, $state);
    }

    private function state(int $offset): array
    {
        clearstatcache();
        return [
            'phase' => 'digest',
            'identity' => array_intersect_key((array) lstat($this->path), ['dev' => 1, 'ino' => 1, 'size' => 1, 'mtime' => 1, 'ctime' => 1]),
            'digest_offset' => $offset,
            'sha_context' => PortableDigest::create('sha256'),
            'md5_context' => PortableDigest::create('md5'),
        ];
    }
}
