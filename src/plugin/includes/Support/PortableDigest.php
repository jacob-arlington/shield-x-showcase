<?php

declare(strict_types=1);

namespace ShieldX\Support;

defined('ABSPATH') || exit;

/** Serializable streaming digests for integrity checks on PHP 7.4+. */
final class PortableDigest
{
    private const MASK = 0xffffffff;
    private const MAX_BYTES = 2305843009213693951;
    private const SHA_CONSTANTS = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
    ];
    private const MD5_CONSTANTS = [
        0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
        0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
        0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
        0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
        0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
        0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
        0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
        0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391,
    ];
    private const MD5_SHIFTS = [
        7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
        5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
        4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
        6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21,
    ];

    /** @return array<string,mixed> */
    public static function create(string $algorithm): array
    {
        if (PHP_INT_SIZE < 8 || !in_array($algorithm, ['sha256', 'md5'], true)) {
            throw new \RuntimeException('Portable digest requires a supported algorithm and 64-bit PHP.');
        }
        return [
            'version' => 1,
            'algorithm' => $algorithm,
            'bytes' => 0,
            'buffer' => '',
            'words' => $algorithm === 'sha256'
                ? [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]
                : [0x67452301,0xefcdab89,0x98badcfe,0x10325476],
        ];
    }

    /** @param array<string,mixed> $state @return array<string,mixed> */
    public static function update(array $state, string $input): array
    {
        $buffer = self::validate($state);
        $length = strlen($input);
        if ($state['bytes'] > self::MAX_BYTES - $length) {
            throw new \RuntimeException('Portable digest input is too large.');
        }
        $state['bytes'] += $length;
        $data = $buffer . $input;
        $processed = strlen($data) - (strlen($data) % 64);
        for ($offset = 0; $offset < $processed; $offset += 64) {
            $block = substr($data, $offset, 64);
            $state['words'] = $state['algorithm'] === 'sha256'
                ? self::shaBlock($state['words'], $block)
                : self::md5Block($state['words'], $block);
        }
        $state['buffer'] = base64_encode(substr($data, $processed));
        return $state;
    }

    /** @param array<string,mixed> $state */
    public static function finish(array $state): string
    {
        $buffer = self::validate($state);
        $bytes = $state['bytes'];
        $padding = "\x80" . str_repeat("\0", (55 - ($bytes % 64) + 64) % 64);
        $high = intdiv($bytes, 536870912) & self::MASK;
        $low = ($bytes << 3) & self::MASK;
        $length = $state['algorithm'] === 'sha256' ? pack('N2', $high, $low) : pack('V2', $low, $high);
        $final = self::update($state, $padding . $length);
        if ($final['buffer'] !== '') {
            throw new \RuntimeException('Portable digest finalization failed.');
        }
        $format = $state['algorithm'] === 'sha256' ? 'N*' : 'V*';
        return bin2hex(pack($format, ...$final['words']));
    }

    /** @param array<string,mixed> $state */
    private static function validate(array $state): string
    {
        if (PHP_INT_SIZE < 8 || ($state['version'] ?? null) !== 1
            || !in_array($state['algorithm'] ?? '', ['sha256', 'md5'], true)
            || !isset($state['bytes']) || !is_int($state['bytes']) || $state['bytes'] < 0 || $state['bytes'] > self::MAX_BYTES
            || !isset($state['buffer']) || !is_string($state['buffer'])
            || !isset($state['words']) || !is_array($state['words'])
            || count($state['words']) !== (($state['algorithm'] ?? '') === 'sha256' ? 8 : 4)
            || array_keys($state['words']) !== range(0, count($state['words']) - 1)) {
            throw new \RuntimeException('Invalid portable digest state.');
        }
        foreach ($state['words'] as $word) {
            if (!is_int($word) || $word < 0 || $word > self::MASK) {
                throw new \RuntimeException('Invalid portable digest state.');
            }
        }
        $buffer = base64_decode($state['buffer'], true);
        if (!is_string($buffer) || base64_encode($buffer) !== $state['buffer'] || strlen($buffer) !== ($state['bytes'] % 64)) {
            throw new \RuntimeException('Invalid portable digest state.');
        }
        return $buffer;
    }

    /** @param array<int,int> $words @return array<int,int> */
    private static function shaBlock(array $words, string $block): array
    {
        $schedule = array_values(unpack('N16', $block));
        for ($i = 16; $i < 64; $i++) {
            $x = $schedule[$i - 15];
            $y = $schedule[$i - 2];
            $s0 = self::right($x, 7) ^ self::right($x, 18) ^ ($x >> 3);
            $s1 = self::right($y, 17) ^ self::right($y, 19) ^ ($y >> 10);
            $schedule[$i] = ($schedule[$i - 16] + $s0 + $schedule[$i - 7] + $s1) & self::MASK;
        }
        [$a,$b,$c,$d,$e,$f,$g,$h] = $words;
        for ($i = 0; $i < 64; $i++) {
            $s1 = self::right($e, 6) ^ self::right($e, 11) ^ self::right($e, 25);
            $choice = ($e & $f) ^ ((~$e) & $g);
            $t1 = ($h + $s1 + $choice + self::SHA_CONSTANTS[$i] + $schedule[$i]) & self::MASK;
            $s0 = self::right($a, 2) ^ self::right($a, 13) ^ self::right($a, 22);
            $majority = ($a & $b) ^ ($a & $c) ^ ($b & $c);
            $t2 = ($s0 + $majority) & self::MASK;
            $h = $g; $g = $f; $f = $e; $e = ($d + $t1) & self::MASK;
            $d = $c; $c = $b; $b = $a; $a = ($t1 + $t2) & self::MASK;
        }
        foreach ([$a,$b,$c,$d,$e,$f,$g,$h] as $i => $word) {
            $words[$i] = ($words[$i] + $word) & self::MASK;
        }
        return $words;
    }

    /** @param array<int,int> $words @return array<int,int> */
    private static function md5Block(array $words, string $block): array
    {
        $message = array_values(unpack('V16', $block));
        [$a,$b,$c,$d] = $words;
        for ($i = 0; $i < 64; $i++) {
            if ($i < 16) {
                $f = ($b & $c) | ((~$b) & $d); $index = $i;
            } elseif ($i < 32) {
                $f = ($d & $b) | ((~$d) & $c); $index = (5 * $i + 1) % 16;
            } elseif ($i < 48) {
                $f = $b ^ $c ^ $d; $index = (3 * $i + 5) % 16;
            } else {
                $f = $c ^ ($b | (~$d)); $index = (7 * $i) % 16;
            }
            $value = ($a + $f + self::MD5_CONSTANTS[$i] + $message[$index]) & self::MASK;
            $shift = self::MD5_SHIFTS[$i];
            $rotated = (($value << $shift) | ($value >> (32 - $shift))) & self::MASK;
            $a = $d; $d = $c; $c = $b; $b = ($b + $rotated) & self::MASK;
        }
        foreach ([$a,$b,$c,$d] as $i => $word) {
            $words[$i] = ($words[$i] + $word) & self::MASK;
        }
        return $words;
    }

    private static function right(int $value, int $shift): int
    {
        return (($value >> $shift) | (($value << (32 - $shift)) & self::MASK)) & self::MASK;
    }
}
