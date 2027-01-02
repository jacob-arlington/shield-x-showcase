<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

use ShieldX\Support\CryptoBox;

// phpcs:disable WordPress.WP.AlternativeFunctions -- Offline recovery has no WordPress filesystem or database.

/** Versioned, sequential authenticated records. No source-site credentials needed to read them. */
final class PortableBackup
{
    private const MAGIC = "SXB1";
    private const BLOCK = 262144;

    public static function key(string $path, bool $create = false): string
    {
        if ($create) {
            $file = self::exclusive($path);
            try {
                self::write($file, random_bytes(32));
            } finally {
                fclose($file);
            }
        }
        if (!is_file($path) || is_link($path) || (DIRECTORY_SEPARATOR === '/' && (fileperms($path) & 0077))) {
            throw new \RuntimeException('Use a private recovery key file.');
        }
        $key = file_get_contents($path, false, null, 0, 33);
        if (!is_string($key) || strlen($key) !== 32) {
            throw new \RuntimeException('Invalid recovery key.');
        }
        return $key;
    }

    public static function fingerprint(string $key): string
    {
        return substr(hash('sha256', $key), 0, 16);
    }

    /** @return resource */
    private static function exclusive(string $path)
    {
        $mask = umask(0077);
        try {
            $file = @fopen($path, 'xb');
        } finally {
            umask($mask);
        }
        if (!$file) {
            throw new \RuntimeException('Cannot create a private file. Use a new path.');
        }
        return $file;
    }

    /** @param resource $file */
    private static function write($file, string $data): void
    {
        if (fwrite($file, $data) !== strlen($data) || !fflush($file)) {
            throw new \RuntimeException('Incomplete write.');
        }
    }

    public static function seal(string $path, string $key, string $scope, callable $source): void
    {
        if (strlen($key) !== 32 || !CryptoBox::isAvailable() || $scope === '') {
            throw new \RuntimeException('Portable encryption unavailable.');
        }
        $out = self::exclusive($path);
        $complete = false;
        try {
            $header = self::MAGIC . self::fingerprint($key) . bin2hex(random_bytes(16));
            self::write($out, $header);
            $number = 0;
            $record = static function (string $plain) use ($out, $key, $header, &$number): void {
                $box = CryptoBox::protect($plain, $key, 'sxb:' . strtolower($header) . ':' . $number++);
                if (!CryptoBox::isV3($box) || strlen($box) > 400000) {
                    throw new \RuntimeException('Encryption failed.');
                }
                self::write($out, pack('N', strlen($box)) . $box);
            };
            $record('S' . $scope);
            $result = $source(static function (string $name, ?array $data, string $file = '', string $digest = '') use ($record): void {
                self::validateName($name);
                $record('F' . $name);
                if ($data !== null) {
                    $json = wp_json_encode($data, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION);
                    if (!is_string($json)) {
                        throw new \RuntimeException('Cannot encode recovery data.');
                    }
                    for ($i = 0; $i < strlen($json); $i += self::BLOCK) {
                        $record('D' . substr($json, $i, self::BLOCK));
                    }
                } else {
                    $in = fopen($file, 'rb');
                    if (!$in) {
                        throw new \RuntimeException('Source unavailable.');
                    }
                    try {
                        $hash = hash_init('sha256');
                        while (!feof($in)) {
                            $chunk = fread($in, self::BLOCK);
                            if ($chunk === false || ($chunk === '' && !feof($in))) {
                                throw new \RuntimeException('Incomplete read.');
                            }
                            hash_update($hash, $chunk);
                            $record('D' . $chunk);
                        }
                        if (!hash_equals($digest, hash_final($hash))) {
                            throw new \RuntimeException('Source changed.');
                        }
                    } finally {
                        fclose($in);
                    }
                }
                $record('E');
            });
            if (($result['status'] ?? '') !== 'verified' || $number < 3) {
                throw new \RuntimeException('Source verification failed.');
            }
            $record('Z');
            fclose($out);
            self::read($path, $key, $scope);
            $complete = true;
        } finally {
            if (is_resource($out)) {
                fclose($out);
            }
            if (!$complete) {
                @unlink($path);
            }
        }
    }

    private static function validateName(string $name): void
    {
        if (strlen($name) > 4096 || preg_match('~[\\\\:\x00-\x1f]|(?:^|/)\.{0,2}(?:/|$)|[. ](?:/|$)~', $name)) {
            throw new \RuntimeException('Unsafe archive path.');
        }
    }

    /** Read once without writing before allowing extraction to a fresh private directory. */
    public static function recover(string $path, string $key, string $scope, string $target): void
    {
        self::read($path, $key, $scope);
        if (!@mkdir($target, 0700)) {
            throw new \RuntimeException('Use a new recovery directory.');
        }
        $marker = $target . '/.incomplete';
        fclose(self::exclusive($marker));
        self::read($path, $key, $scope, $target);
        if (!unlink($marker)) {
            throw new \RuntimeException('Recovery could not finish.');
        }
    }

    private static function read(string $path, string $key, string $scope, string $target = ''): void
    {
        $in = fopen($path, 'rb');
        $invalid = new \RuntimeException('Recovery key, source identity or archive is invalid.');
        if (!$in) {
            throw $invalid;
        }
        $out = null;
        try {
            $header = fread($in, 52);
            if (!is_string($header) || strlen($header) !== 52 || substr($header, 0, 20) !== self::MAGIC . self::fingerprint($key)
                || !preg_match('/^[0-9a-f]{32}$/D', substr($header, 20))) {
                throw $invalid;
            }
            $active = false;
            for ($number = 0; ; $number++) {
                $size = fread($in, 4);
                if (!is_string($size) || strlen($size) !== 4) {
                    throw $invalid;
                }
                $length = unpack('N', $size)[1];
                if ($length < 1 || $length > 400000) {
                    throw $invalid;
                }
                $box = fread($in, $length);
                if (!is_string($box) || strlen($box) !== $length || !CryptoBox::isV3($box) || trim($box) !== $box) {
                    throw $invalid;
                }
                $plain = CryptoBox::reveal($box, $key, 'sxb:' . strtolower($header) . ':' . $number);
                $type = substr($plain, 0, 1);
                if (!$number && $plain === 'S' . $scope) {
                    continue;
                }
                if (!$number) {
                    throw $invalid;
                }
                if ($type === 'F' && !$active) {
                    $name = substr($plain, 1);
                    self::validateName($name);
                    if ($target !== '') {
                        $file = $target . '/' . $name;
                        if (!is_dir(dirname($file)) && !mkdir(dirname($file), 0700, true)) {
                            throw $invalid;
                        }
                        $out = self::exclusive($file);
                    }
                    $active = true;
                } elseif ($type === 'D' && $active) {
                    if (is_resource($out)) {
                        self::write($out, substr($plain, 1));
                    }
                } elseif ($plain === 'E' && $active) {
                    if (is_resource($out)) {
                        fclose($out);
                    }
                    $active = false;
                } elseif ($plain === 'Z' && !$active && $number > 2 && fread($in, 1) === '' && feof($in)) {
                    return;
                } else {
                    throw $invalid;
                }
            }
        } finally {
            fclose($in);
            if (is_resource($out)) {
                fclose($out);
            }
        }
    }
}
