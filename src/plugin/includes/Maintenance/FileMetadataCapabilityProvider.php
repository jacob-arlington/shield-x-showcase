<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/**
 * A site-owner-selected provider is trusted code, not a substitute for review.
 * Its inspection must cover POSIX ACLs, security labels and every xattr
 * namespace; an unprivileged empty list is insufficient. The caller checks
 * that its attested file identity still matches the path.
 */
interface FileMetadataCapabilityProvider
{
    /** @return array<string,mixed> Inspection and identity attestation. */
    public function inspect(string $path, array $identity): array;
}
