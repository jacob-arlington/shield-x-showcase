<?php

declare(strict_types=1);

namespace ShieldX\Tests;

use PHPUnit\Framework\TestCase;
use ShieldX\Maintenance\FileMetadataCapabilityProvider;
use ShieldX\Maintenance\TargetedFileMetadataCapabilities;

final class TargetedFileMetadataCapabilitiesTest extends TestCase
{
    public function testIncompleteUnprivilegedXattrInspectionIsRejected(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'shieldx-metadata-');
        try {
            $provider = new class implements FileMetadataCapabilityProvider {
                public function inspect(string $path, array $identity): array
                {
                    return ['identity' => $identity, 'all_xattr_namespaces' => true, 'acl_inspected' => true,
                        'security_labels_inspected' => true, 'safe_to_replace' => true];
                }
            };
            self::assertFalse((new TargetedFileMetadataCapabilities($provider))->inspect($path)['available']);
        } finally { unlink($path); }
    }

    public function testProviderAttestationMustMatchStableFileIdentity(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'shieldx-metadata-');
        try {
            $provider = new class implements FileMetadataCapabilityProvider {
                public function inspect(string $path, array $identity): array
                {
                    file_put_contents($path, 'changed');
                    return ['identity' => $identity, 'privileged_inspection' => true, 'all_xattr_namespaces' => true,
                        'acl_inspected' => true, 'security_labels_inspected' => true, 'safe_to_replace' => true];
                }
            };
            self::assertFalse((new TargetedFileMetadataCapabilities($provider))->inspect($path)['available']);
        } finally { unlink($path); }
    }

    public function testCompleteProviderAttestationDoesNotEnablePublication(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'shieldx-metadata-');
        try {
            $provider = new class implements FileMetadataCapabilityProvider {
                public function inspect(string $path, array $identity): array
                {
                    return ['identity' => $identity, 'privileged_inspection' => true, 'all_xattr_namespaces' => true,
                        'acl_inspected' => true, 'security_labels_inspected' => true, 'safe_to_replace' => true];
                }
            };
            $result = (new TargetedFileMetadataCapabilities($provider))->inspect($path);
            self::assertTrue($result['available']);
            self::assertStringContainsString('publication remains disabled', $result['reason']);
        } finally { unlink($path); }
    }

    /** @runInSeparateProcess */
    public function testNoProviderIsRegisteredByDefault(): void
    {
        $this->expectExceptionMessage('No site-owner-selected');
        TargetedFileMetadataCapabilities::fromWordPress();
    }

    public function testReviewedFileEndpointRemainsClosedUntilProductionCapabilityIsVerified(): void
    {
        self::assertFalse(\ShieldX\Admin\ReviewedFileEditAjax::ready());
    }

    /** @runInSeparateProcess */
    public function testSiteOwnerCanSelectAProviderClassForInspection(): void
    {
        define('SHIELDX_FILE_METADATA_PROVIDER', ConfiguredFixtureMetadataProvider::class);
        $path = tempnam(sys_get_temp_dir(), 'shieldx-metadata-');
        try {
            $result = TargetedFileMetadataCapabilities::fromWordPress()->inspect($path);
            self::assertTrue($result['available']);
            self::assertStringContainsString('publication remains disabled', $result['reason']);
        } finally { unlink($path); }
    }
}

final class ConfiguredFixtureMetadataProvider implements FileMetadataCapabilityProvider
{
    public function inspect(string $path, array $identity): array
    {
        return ['identity' => $identity, 'privileged_inspection' => true, 'all_xattr_namespaces' => true,
            'acl_inspected' => true, 'security_labels_inspected' => true, 'safe_to_replace' => true];
    }
}
