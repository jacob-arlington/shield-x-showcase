<?php

declare(strict_types=1);

/**
 * @return array{server_build:string,updates_version:string,products:array<int,string>}
 */
function shieldx_verify_update_server_artifact(string $directory, bool $requireDeploymentSecret = false): array
{
    $directory = realpath($directory) ?: '';
    if ($directory === '' || !is_dir($directory)) {
        throw new RuntimeException('Update-server artifact directory was not found.');
    }

    $requiredFiles = [
        'version.php',
        'threat-intelligence.php',
        '.htaccess',
        'web.config',
        'shield-x-app-icon-128.png',
        'shield-x-app-icon-256.png',
    ];
    if ($requireDeploymentSecret) {
        $requiredFiles[] = 'shieldx-update-secret.php';
    }
    foreach ($requiredFiles as $file) {
        shieldx_verify_update_assert_file($directory . DIRECTORY_SEPARATOR . $file, $file);
    }
    shieldx_verify_update_icon($directory . DIRECTORY_SEPARATOR . 'shield-x-app-icon-128.png', 128);
    shieldx_verify_update_icon($directory . DIRECTORY_SEPARATOR . 'shield-x-app-icon-256.png', 256);

    $versionScript = $directory . DIRECTORY_SEPARATOR . 'version.php';
    $versionSource = file_get_contents($versionScript);
    if (!is_string($versionSource)) {
        throw new RuntimeException('Could not read update-server version.php.');
    }
    $serverBuild = shieldx_verify_update_constant($versionSource, 'SHIELDX_UPDATE_SERVER_BUILD');
    if (preg_match('/^[0-9]{8}\.[0-9]+$/', $serverBuild) !== 1) {
        throw new RuntimeException('Update-server build must use YYYYMMDD.sequence format.');
    }
    if (!function_exists('shieldx_update_scan_packages')) {
        require $versionScript;
    }
    if (!function_exists('shieldx_update_scan_packages') || !function_exists('shieldx_update_feed_request')) {
        throw new RuntimeException('Update-server contract functions are unavailable.');
    }
    $threatIntelligenceSource = file_get_contents($directory . DIRECTORY_SEPARATOR . 'threat-intelligence.php');
    if (!is_string($threatIntelligenceSource)
        || strpos($threatIntelligenceSource, 'shieldx_update_license_decision') === false
        || strpos($threatIntelligenceSource, 'threat-intelligence/current.json') === false
        || strpos($threatIntelligenceSource, 'threat-intelligence/catalog/current.json') === false
        || strpos($threatIntelligenceSource, "\$resource === 'repository'") === false
    ) {
        throw new RuntimeException('Update-server threat-intelligence endpoint contract is invalid.');
    }
    shieldx_verify_update_threat_repositories($directory);

    shieldx_verify_update_no_private_keys($directory);
    foreach ([
        'shield-x_*.zip*',
        '*.signatures.json',
        '*.next.signature.json',
    ] as $unsupportedPattern) {
        $unsupportedFiles = glob($directory . DIRECTORY_SEPARATOR . $unsupportedPattern);
        if (is_array($unsupportedFiles) && $unsupportedFiles !== []) {
            throw new RuntimeException(
                'Update-server artifact contains an unsupported file: ' . basename((string) $unsupportedFiles[0])
            );
        }
    }

    $expectedProducts = [
        'shield-x',
        'shieldx-ai',
        'shieldx-cloudflare',
        'shieldx-notifications',
        'shieldx-pulse',
        'shieldx-recovery',
        'shieldx-scheduler',
        'shieldx-threat-intelligence',
        'shieldx-updates',
    ];
    $products = shieldx_update_scan_packages($directory);
    foreach ($expectedProducts as $productId) {
        if (!isset($products[$productId]) || !is_array($products[$productId])) {
            throw new RuntimeException('Update-server artifact is missing product ' . $productId . '.');
        }
    }

    $seenProducts = [];
    $zipFiles = glob($directory . DIRECTORY_SEPARATOR . '*.zip');
    if (!is_array($zipFiles)) {
        throw new RuntimeException('Could not enumerate update-server ZIP packages.');
    }
    foreach ($zipFiles as $zipFile) {
        $filename = basename($zipFile);
        $package = shieldx_update_package_from_filename($filename);
        if ($package === []) {
            throw new RuntimeException('Update-server ZIP has an unsupported filename: ' . $filename);
        }
        $productId = (string) $package['id'];
        if (isset($seenProducts[$productId])) {
            throw new RuntimeException('Update-server artifact contains multiple ZIPs for ' . $productId . '.');
        }
        $seenProducts[$productId] = true;
    }
    if (count($zipFiles) !== count($expectedProducts)) {
        throw new RuntimeException('Update-server artifact must contain exactly one ZIP for every published product.');
    }

    foreach ($expectedProducts as $productId) {
        $product = $products[$productId];
        $version = (string) ($product['version'] ?? '');
        $expectedFilename = $productId === 'shield-x'
            ? 'xerotact-shield-x-security.zip'
            : $productId . '_' . $version . '.zip';
        if ((string) ($product['file'] ?? '') !== $expectedFilename) {
            throw new RuntimeException('Update-server package filename mismatch for ' . $productId . '.');
        }
        shieldx_verify_update_zip_root((string) $product['file_path'], $productId);
    }

    $main = $products['shield-x'];
    $mainHash = (string) ($main['sha256'] ?? '');
    $mainSignature = isset($main['package_signature']) && is_array($main['package_signature']) ? $main['package_signature'] : [];
    if (
        $mainSignature === []
        || !hash_equals($mainHash, (string) ($mainSignature['payload_sha256'] ?? ''))
        || !is_file((string) ($main['file_path'] ?? '') . '.signature.json')
    ) {
        throw new RuntimeException('Update-server main package signature is missing or invalid.');
    }

    $updatesVersion = (string) $products['shieldx-updates']['version'];

    return [
        'server_build' => $serverBuild,
        'updates_version' => $updatesVersion,
        'products' => array_keys($products),
    ];
}

function shieldx_verify_update_threat_repositories(string $directory): void
{
    $catalogPath = $directory . DIRECTORY_SEPARATOR . 'threat-intelligence' . DIRECTORY_SEPARATOR . 'catalog' . DIRECTORY_SEPARATOR . 'current.json';
    if (!is_file($catalogPath)) {
        return;
    }
    $raw = file_get_contents($catalogPath);
    $catalog = is_string($raw) ? json_decode($raw, true) : null;
    if (!is_array($catalog) || (string) ($catalog['schema'] ?? '') !== 'shieldx.virtual-patch-catalog.v1'
        || empty($catalog['signature']) || filesize($catalogPath) > 262144) {
        throw new RuntimeException('The staged threat repository catalog is invalid.');
    }
    foreach ((array) ($catalog['repositories'] ?? []) as $entry) {
        if (!is_array($entry)) {
            throw new RuntimeException('The staged threat repository catalog contains an invalid entry.');
        }
        $repositoryId = (string) ($entry['repository_id'] ?? '');
        $component = isset($entry['component']) && is_array($entry['component']) ? $entry['component'] : [];
        $type = (string) ($component['type'] ?? '');
        $slug = (string) ($component['slug'] ?? '');
        if ($repositoryId === 'platform' && $type === 'platform' && $slug === 'platform') {
            $relative = ['platform', 'current.json'];
        } elseif (in_array($type, ['plugin', 'theme'], true)
            && preg_match('/^[a-z0-9][a-z0-9._-]{0,190}$/', $slug) === 1
            && hash_equals($type . ':' . $slug, $repositoryId)) {
            $relative = [$type, $slug, 'current.json'];
        } else {
            throw new RuntimeException('The staged threat repository identifier is invalid.');
        }
        $path = $directory . DIRECTORY_SEPARATOR . 'threat-intelligence' . DIRECTORY_SEPARATOR . 'repositories'
            . DIRECTORY_SEPARATOR . implode(DIRECTORY_SEPARATOR, $relative);
        shieldx_verify_update_assert_file($path, 'threat repository ' . $repositoryId);
        $bytes = filesize($path);
        if ($bytes === false || $bytes !== (int) ($entry['bytes'] ?? 0)
            || !hash_equals((string) ($entry['sha256'] ?? ''), hash_file('sha256', $path))) {
            throw new RuntimeException('The staged threat repository artifact does not match its catalog entry.');
        }
        $repositoryRaw = file_get_contents($path);
        $repository = is_string($repositoryRaw) ? json_decode($repositoryRaw, true) : null;
        if (!is_array($repository) || (string) ($repository['schema'] ?? '') !== 'shieldx.virtual-patch-repository.v1'
            || !hash_equals($repositoryId, (string) ($repository['repository_id'] ?? '')) || empty($repository['signature'])) {
            throw new RuntimeException('The staged threat repository payload is invalid.');
        }
    }
}

function shieldx_verify_update_assert_file(string $path, string $label): void
{
    if (!is_file($path) || !is_readable($path) || filesize($path) === 0) {
        throw new RuntimeException('Update-server artifact file is missing or empty: ' . $label);
    }
}

function shieldx_verify_update_icon(string $path, int $expectedSize): void
{
    $image = @getimagesize($path);
    if (
        !is_array($image)
        || (int) ($image[0] ?? 0) !== $expectedSize
        || (int) ($image[1] ?? 0) !== $expectedSize
        || (int) ($image[2] ?? 0) !== IMAGETYPE_PNG
    ) {
        throw new RuntimeException('Update-server icon must be a valid ' . $expectedSize . 'x' . $expectedSize . ' PNG: ' . basename($path));
    }
}

function shieldx_verify_update_constant(string $source, string $name): string
{
    $pattern = '/\bconst\s+' . preg_quote($name, '/') . '\s*=\s*[\'\"]([^\'\"]+)[\'\"]\s*;/';
    if (preg_match($pattern, $source, $match) !== 1) {
        throw new RuntimeException('Update-server constant was not found: ' . $name);
    }

    return trim((string) $match[1]);
}

function shieldx_verify_update_no_private_keys(string $directory): void
{
    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($directory, FilesystemIterator::SKIP_DOTS)
    );
    foreach ($iterator as $file) {
        if (!$file instanceof SplFileInfo || !$file->isFile()) {
            continue;
        }
        $name = strtolower($file->getFilename());
        if (preg_match('/\.(?:pem|key|p12|pfx)$/', $name) === 1 || strpos($name, 'private-key') !== false) {
            throw new RuntimeException('Private signing-key material must not be deployed: ' . $file->getFilename());
        }
    }
}

function shieldx_verify_update_zip_root(string $path, string $expectedRoot): void
{
    if (!class_exists(ZipArchive::class)) {
        throw new RuntimeException('ZipArchive is required to verify update-server packages.');
    }
    $archive = new ZipArchive();
    if ($archive->open($path) !== true) {
        throw new RuntimeException('Could not open update-server package: ' . basename($path));
    }
    try {
        if ($archive->numFiles < 1) {
            throw new RuntimeException('Update-server package is empty: ' . basename($path));
        }
        $prefix = $expectedRoot === 'shield-x' ? 'xerotact-shield-x-security/' : $expectedRoot . '/';
        $signatureEntry = $prefix . 'shieldx-signature.json';
        $hasSignature = false;
        for ($index = 0; $index < $archive->numFiles; $index++) {
            $name = (string) $archive->getNameIndex($index);
            $normalizedName = str_replace('\\', '/', $name);
            if ($normalizedName === $signatureEntry) {
                $hasSignature = true;
            }
            if ($name !== '' && strpos($normalizedName, $prefix) !== 0) {
                throw new RuntimeException('Update-server package has an unexpected archive root: ' . basename($path));
            }
        }
        if ($expectedRoot !== 'shield-x' && !$hasSignature) {
            throw new RuntimeException('Update-server add-on package is missing embedded signature metadata: ' . basename($path));
        }
    } finally {
        $archive->close();
    }
}

if (PHP_SAPI === 'cli' && realpath((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__) {
    $directory = isset($argv[1]) ? (string) $argv[1] : '';
    $requireSecret = isset($argv[2]) && (string) $argv[2] === '--require-deployment-secret';
    try {
        $report = shieldx_verify_update_server_artifact($directory, $requireSecret);
        echo 'Update-server artifact verified: build ' . $report['server_build']
            . ', Updates ' . $report['updates_version']
            . ', add-ons ' . implode(', ', $report['products'])
            . PHP_EOL;
    } catch (Throwable $error) {
        fwrite(STDERR, 'Update-server artifact verification failed: ' . $error->getMessage() . PHP_EOL);
        exit(1);
    }
}
