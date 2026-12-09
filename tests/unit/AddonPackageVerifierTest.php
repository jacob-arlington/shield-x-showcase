<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Core\AddonPackageVerifier;

final class AddonPackageVerifierTest extends TestCase
{
    /** @var string */
    private $baseDir;

    /** @var string */
    private $publicKey;

    /** @var mixed */
    private $privateKey;

    protected function setUp(): void
    {
        if (!function_exists('openssl_pkey_new')) {
            self::markTestSkipped('OpenSSL is required for add-on package verification.');
        }

        $this->baseDir = sys_get_temp_dir() . '/shieldx-addon-package-' . bin2hex(random_bytes(6));
        self::assertTrue(mkdir($this->baseDir, 0777, true));
        $this->privateKey = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        self::assertNotFalse($this->privateKey);
        $details = openssl_pkey_get_details($this->privateKey);
        self::assertIsArray($details);
        $this->publicKey = (string) ($details['key'] ?? '');
        self::assertNotSame('', $this->publicKey);
    }

    protected function tearDown(): void
    {
        $this->removePath($this->baseDir);
    }

    public function testSignedPackageFilesVerifyBeforeExecution(): void
    {
        $package = $this->writePackage('shieldx-test', [
            'addon.php' => "<?php\n// trusted addon\n",
            'includes/Runtime.php' => "<?php\n// trusted runtime\n",
        ]);
        $this->signPackage($package, 'shieldx-test', true);
        $verifier = new AddonPackageVerifier($this->publicKey);

        self::assertTrue($verifier->verifyFile($package, $package . '/addon.php'));
        self::assertTrue($verifier->verifyFile($package, $package . '/includes/Runtime.php'));
    }

    public function testTamperedOrUnlistedPhpIsRejected(): void
    {
        $package = $this->writePackage('shieldx-test', [
            'addon.php' => "<?php\n// trusted addon\n",
        ]);
        $this->signPackage($package, 'shieldx-test', true);
        file_put_contents($package . '/addon.php', "<?php\n// tampered addon\n");
        file_put_contents($package . '/rogue.php', "<?php\n// unlisted executable\n");
        $verifier = new AddonPackageVerifier($this->publicKey);

        self::assertFalse($verifier->verifyFile($package, $package . '/addon.php'));
        self::assertFalse($verifier->verifyFile($package, $package . '/rogue.php'));
    }

    public function testLegacyWholePackageSignatureRemainsSupported(): void
    {
        $package = $this->writePackage('shieldx-legacy', [
            'addon.php' => "<?php\n// legacy addon\n",
            'includes/Runtime.php' => "<?php\n// legacy runtime\n",
        ]);
        $this->signPackage($package, 'shieldx-legacy', false);
        $verifier = new AddonPackageVerifier($this->publicKey);

        self::assertTrue($verifier->verifyFile($package, $package . '/addon.php'));
        self::assertTrue($verifier->verifyFile($package, $package . '/includes/Runtime.php'));
    }

    public function testAddonBootstrapsDelegateExecutableLoadsToTheVerifier(): void
    {
        $root = dirname(__DIR__, 2);
        foreach ((array) glob($root . '/src/plugin/addons/*/addon.php') as $addonFile) {
            $source = (string) file_get_contents($addonFile);
            self::assertStringContainsString('AddonRegistry::requireVerifiedAddonFile(__DIR__, $file)', $source, $addonFile);
            self::assertStringNotContainsString('require_once $file;', $source, $addonFile);
        }

        $packager = (string) file_get_contents($root . '/scripts/package-plugin.ps1');
        self::assertStringContainsString("define('SHIELDX_EXTENSIONS_PACKAGE_SIGNATURES_REQUIRED', true);", $packager);
        self::assertStringContainsString('AddonRegistry::requireVerifiedAddonFile(dirname($realFile), $realFile)', $packager);
    }

    /** @param array<string,string> $files */
    private function writePackage(string $id, array $files): string
    {
        $package = $this->baseDir . '/' . $id;
        foreach ($files as $relative => $contents) {
            $path = $package . '/' . $relative;
            $directory = dirname($path);
            if (!is_dir($directory)) {
                self::assertTrue(mkdir($directory, 0777, true));
            }
            file_put_contents($path, $contents);
        }

        return $package;
    }

    private function signPackage(string $package, string $id, bool $includeFiles): void
    {
        $entries = [];
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($package, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::LEAVES_ONLY
        );
        foreach ($iterator as $file) {
            if (!$file instanceof \SplFileInfo || !$file->isFile() || $file->getFilename() === 'shieldx-signature.json') {
                continue;
            }
            $path = str_replace('\\', '/', $file->getPathname());
            $relative = ltrim(substr($path, strlen(str_replace('\\', '/', $package))), '/');
            $entries[$id . '/' . $relative] = (string) hash_file('sha256', $path);
        }
        ksort($entries, SORT_STRING);
        $manifest = '';
        foreach ($entries as $name => $hash) {
            $manifest .= $name . "\0" . $hash . "\n";
        }
        $payloadHash = hash('sha256', $manifest);
        $signature = '';
        self::assertTrue(openssl_sign($payloadHash, $signature, $this->privateKey, OPENSSL_ALGO_SHA256));
        $metadata = [
            'algorithm' => 'sha256-rsa',
            'payload_sha256' => $payloadHash,
            'signature' => base64_encode($signature),
        ];
        if ($includeFiles) {
            $metadata['files'] = $entries;
        }
        file_put_contents($package . '/shieldx-signature.json', (string) json_encode($metadata, JSON_UNESCAPED_SLASHES));
    }

    private function removePath(string $path): void
    {
        if (!file_exists($path)) {
            return;
        }
        if (is_file($path) || is_link($path)) {
            unlink($path);
            return;
        }
        foreach ((array) scandir($path) as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $this->removePath($path . '/' . $item);
        }
        rmdir($path);
    }
}
