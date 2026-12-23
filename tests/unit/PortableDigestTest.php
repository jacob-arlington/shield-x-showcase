<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Support\PortableDigest;

final class PortableDigestTest extends TestCase
{
    public function testStandardVectorsAndCheckpointBoundaries(): void
    {
        $vectors = [
            ['', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'd41d8cd98f00b204e9800998ecf8427e'],
            ['abc', 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', '900150983cd24fb0d6963f7d28e17f72'],
            ['message digest', 'f7846f55cf23e14eebeab5b4e1550cad5b509e3348fbc4efa3a1413d393cb650', 'f96b697d7cb7938d525a2f31aaf161d0'],
            [str_repeat('a', 1000000), 'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0', '7707d6ae4e027c70eea2a935c2296f21'],
        ];
        foreach ($vectors as [$message, $sha256, $md5]) {
            foreach (['sha256' => $sha256, 'md5' => $md5] as $algorithm => $expected) {
                $state = PortableDigest::create($algorithm);
                foreach (str_split($message, 10001) as $fragment) {
                    $state = PortableDigest::update($state, $fragment);
                    $state = json_decode((string) json_encode($state), true);
                }
                self::assertSame($expected, PortableDigest::finish($state), $algorithm);
            }
        }
    }

    public function testRandomInputsAtBlockAndPaddingBoundaries(): void
    {
        foreach ([0,1,55,56,57,63,64,65,119,120,127,128,129,4097,131113] as $length) {
            $data = $length > 0 ? random_bytes($length) : '';
            foreach (['sha256', 'md5'] as $algorithm) {
                $state = PortableDigest::create($algorithm);
                $offset = 0;
                while ($offset < $length) {
                    $size = min($length - $offset, 1 + (($offset * 13 + $length) % 193));
                    $state = PortableDigest::update($state, substr($data, $offset, $size));
                    $state = json_decode((string) json_encode($state), true);
                    $offset += $size;
                }
                self::assertSame(hash($algorithm, $data), PortableDigest::finish($state), $algorithm . ':' . $length);
            }
        }
    }

    public function testMalformedStatesAreRejected(): void
    {
        $valid = PortableDigest::update(PortableDigest::create('sha256'), 'abc');
        $invalid = [
            array_merge($valid, ['version' => 2]),
            array_merge($valid, ['algorithm' => 'other']),
            array_merge($valid, ['bytes' => -1]),
            array_merge($valid, ['bytes' => 4]),
            array_merge($valid, ['buffer' => '???']),
            array_merge($valid, ['words' => [1, 2, 3]]),
            array_merge($valid, ['words' => array_fill(0, 8, -1)]),
        ];
        foreach ($invalid as $state) {
            try {
                PortableDigest::finish($state);
                self::fail('Malformed state was accepted.');
            } catch (\RuntimeException $error) {
                self::assertStringContainsString('digest', $error->getMessage());
            }
        }
    }

    public function testLengthEncodingBeyond512MiB(): void
    {
        // Checkpoints produced by hashing 512 MiB of zero bytes with PHP's
        // native hash implementation; suffix digests were computed separately.
        $cases = [
            'sha256' => [[3247723286,248528400,1309697257,797640274,3844568237,106865193,3385049670,235716722], 'd4e0bae5d5e7b87e751b8de01b2a619de4c6bc74bfa793c594e98b2fefe4c428'],
            'md5' => [[4030756232,2922712292,1993860534,371049071], '17c44814a201aac98f1ec55352381fc6'],
        ];
        foreach ($cases as $algorithm => [$words, $expected]) {
            $state = PortableDigest::create($algorithm);
            $state['words'] = $words;
            $state['bytes'] = 536870912;
            $state = PortableDigest::update($state, 'boundary');
            self::assertSame($expected, PortableDigest::finish($state), $algorithm);
        }
    }

    public function testLengthCheckpointMatchesNativeDigest(): void
    {
        if (PHP_VERSION_ID < 80000 || !method_exists(hash_init('sha256'), '__serialize')) {
            self::markTestSkipped('Native hash context state is available only on PHP 8+.');
        }
        $chunk = str_repeat("\0", 1048576);
        foreach (['sha256', 'md5'] as $algorithm) {
            $native = hash_init($algorithm);
            for ($i = 0; $i < 512; $i++) {
                hash_update($native, $chunk);
            }
            $raw = $native->__serialize();
            $state = PortableDigest::create($algorithm);
            $start = $algorithm === 'sha256' ? 0 : 2;
            $count = $algorithm === 'sha256' ? 8 : 4;
            $state['words'] = array_map(static function ($word): int { return $word & 0xffffffff; }, array_slice($raw[2], $start, $count));
            $state['bytes'] = 536870912;
            self::assertSame(hash_final($native), PortableDigest::finish($state), $algorithm);
        }
    }
}
