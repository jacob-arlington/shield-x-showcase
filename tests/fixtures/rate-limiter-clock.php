<?php

declare(strict_types=1);

namespace ShieldX\Security;

/** The clock of the rate limiter in tests that run in their own process. */
function time(): int
{
    return (int) $GLOBALS['shieldx_test_clock'];
}
