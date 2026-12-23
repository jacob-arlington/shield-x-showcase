<?php

declare(strict_types=1);

namespace ShieldX\Security;

defined('ABSPATH') || exit;

final class RateLimitOptionConflict extends \RuntimeException
{
    public static function between(string $expected, string $stored): self
    {
        return new self(sprintf(
            /* translators: 1: stored database option name, 2: expected database option name. */
            __('The database option "%1$s" conflicts with "%2$s". Back up and correct the conflicting row before saving.', 'xerotact-shield-x-security'),
            $stored,
            $expected
        ));
    }
}
