<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

// Exercise the existing fallback while leaving the fixture free to build ZIP inputs.
function extension_loaded(string $name): bool
{
    return $name !== 'zip' && \extension_loaded($name);
}
