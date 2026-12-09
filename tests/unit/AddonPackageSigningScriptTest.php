<?php

declare(strict_types=1);

namespace ShieldX\Tests {

    use PHPUnit\Framework\TestCase;

    final class AddonPackageSigningScriptTest extends TestCase
    {
        /** @var string */
        private $dir;

        protected function setUp(): void
        {
            $this->dir = sys_get_temp_dir() . '/shieldx-addon-package-signing-' . bin2hex(random_bytes(4));
            self::assertTrue(mkdir($this->dir, 0777, true));
        }

        protected function tearDown(): void
        {
            $this->removePath($this->dir);
        }

        public function testSignerCreatesEmbeddedMetadataBoundToTrustedPublicKey(): void
        {
            $stage = $this->writeAddonStage();
            [$privateKey, $publicKey] = $this->writeKeyPair('trusted');

            $result = $this->runSigner($stage, $privateKey, $publicKey);

            self::assertSame(0, $result['exit'], implode("\n", $result['output']));
            $signaturePath = $stage . '/shieldx-signature.json';
            self::assertFileExists($signaturePath);

            $metadata = json_decode((string) file_get_contents($signaturePath), true);
            self::assertIsArray($metadata);
            self::assertSame('sha256-rsa', $metadata['algorithm'] ?? null);

            $addonHash = (string) hash_file('sha256', $stage . '/addon.php');
            $manifest = "shieldx-pulse/addon.php\0" . $addonHash . "\n";
            $payloadHash = hash('sha256', $manifest);
            self::assertSame($payloadHash, $metadata['payload_sha256'] ?? null);

            $encodedSignature = $metadata['signature'] ?? null;
            self::assertIsString($encodedSignature);
            $binarySignature = base64_decode($encodedSignature, true);
            self::assertIsString($binarySignature);

            $publicKeyPem = file_get_contents($publicKey);
            self::assertIsString($publicKeyPem);
            $public = openssl_pkey_get_public($publicKeyPem);
            self::assertNotFalse($public);
            self::assertSame(1, openssl_verify($payloadHash, $binarySignature, $public, OPENSSL_ALGO_SHA256));
        }

        public function testSignerRejectsPrivateKeyThatDoesNotMatchTrustedPublicKey(): void
        {
            $stage = $this->writeAddonStage();
            [, $trustedPublicKey] = $this->writeKeyPair('trusted');
            [$untrustedPrivateKey] = $this->writeKeyPair('untrusted');

            $result = $this->runSigner($stage, $untrustedPrivateKey, $trustedPublicKey);

            self::assertNotSame(0, $result['exit']);
            self::assertStringContainsString('does not match', implode("\n", $result['output']));
            self::assertFileDoesNotExist($stage . '/shieldx-signature.json');
        }

        /**
         * @return array{0:string,1:string}
         */
        private function writeKeyPair(string $name): array
        {
            $key = openssl_pkey_new([
                'private_key_bits' => 2048,
                'private_key_type' => OPENSSL_KEYTYPE_RSA,
            ]);
            self::assertNotFalse($key);

            $privatePem = '';
            self::assertTrue(openssl_pkey_export($key, $privatePem));
            $details = openssl_pkey_get_details($key);
            self::assertIsArray($details);
            self::assertIsString($details['key'] ?? null);

            $privatePath = $this->dir . '/' . $name . '.private.pem';
            $publicPath = $this->dir . '/' . $name . '.public.pem';
            self::assertNotFalse(file_put_contents($privatePath, $privatePem));
            self::assertNotFalse(file_put_contents($publicPath, $details['key']));

            return [$privatePath, $publicPath];
        }

        private function writeAddonStage(): string
        {
            $stage = $this->dir . '/stage';
            self::assertTrue(mkdir($stage, 0777, true));
            self::assertNotFalse(file_put_contents($stage . '/addon.php', '<?php // signed add-on fixture'));

            return $stage;
        }

        /**
         * @return array{exit:int,output:list<string>}
         */
        private function runSigner(string $stage, string $privateKey, string $publicKey): array
        {
            $script = dirname(__DIR__, 2) . '/scripts/sign-addon-package.php';
            $command = escapeshellarg(PHP_BINARY)
                . ' ' . escapeshellarg($script)
                . ' ' . escapeshellarg($stage)
                . ' ' . escapeshellarg('shieldx-pulse')
                . ' ' . escapeshellarg($privateKey)
                . ' ' . escapeshellarg($publicKey)
                . ' 2>&1';
            $output = [];
            $exit = 0;
            exec($command, $output, $exit);

            return [
                'exit' => $exit,
                'output' => $output,
            ];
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

            $items = scandir($path);
            if (is_array($items)) {
                foreach ($items as $item) {
                    if ($item !== '.' && $item !== '..') {
                        $this->removePath($path . DIRECTORY_SEPARATOR . $item);
                    }
                }
            }

            rmdir($path);
        }
    }
}
