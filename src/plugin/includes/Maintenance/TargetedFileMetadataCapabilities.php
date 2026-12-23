<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/**
 * Inventory a site-owner-selected capability. This is not publication
 * authorization: no bundled production provider has yet been verified.
 */
final class TargetedFileMetadataCapabilities
{
    /** @var FileMetadataCapabilityProvider */
    private $provider;

    public function __construct(FileMetadataCapabilityProvider $provider)
    {
        $this->provider = $provider;
    }

    public static function fromWordPress(): self
    {
        $class = defined('SHIELDX_FILE_METADATA_PROVIDER') ? SHIELDX_FILE_METADATA_PROVIDER : null;
        if (!is_string($class) || $class === '' || !class_exists($class)
            || !is_subclass_of($class, FileMetadataCapabilityProvider::class)) {
            throw new \RuntimeException('No site-owner-selected file metadata capability is registered.');
        }
        $provider = new $class();
        if (!$provider instanceof FileMetadataCapabilityProvider) {
            throw new \RuntimeException('The registered file metadata capability is invalid.');
        }
        return new self($provider);
    }

    /** @return array{available:bool,reason:string} */
    public function inspect(string $path): array
    {
        clearstatcache(true, $path);
        $stat = @lstat($path);
        if (!is_array($stat) || is_link($path) || !is_file($path) || (int) ($stat['nlink'] ?? 0) !== 1) {
            return ['available' => false, 'reason' => 'The file identity is unavailable or unsupported.'];
        }
        $identity = [];
        foreach (['dev', 'ino', 'size', 'mtime', 'ctime', 'mode', 'uid', 'gid'] as $field) {
            $identity[$field] = (int) $stat[$field];
        }
        $report = $this->provider->inspect($path, $identity);
        clearstatcache(true, $path);
        $after = @lstat($path);
        foreach ($identity as $field => $value) {
            if (!is_array($after) || (int) ($after[$field] ?? -1) !== $value) {
                return ['available' => false, 'reason' => 'The file changed during metadata inspection.'];
            }
        }
        if (is_link($path) || (int) ($after['nlink'] ?? 0) !== 1 || ($report['identity'] ?? null) !== $identity
            || ($report['privileged_inspection'] ?? null) !== true || ($report['all_xattr_namespaces'] ?? null) !== true
            || ($report['acl_inspected'] ?? null) !== true || ($report['security_labels_inspected'] ?? null) !== true
            || ($report['safe_to_replace'] ?? null) !== true) {
            return ['available' => false, 'reason' => 'Complete privileged ACL, security-label, and extended-attribute inspection was not established.'];
        }
        return ['available' => true, 'reason' => 'The configured provider attested complete metadata inspection; publication remains disabled.'];
    }
}
