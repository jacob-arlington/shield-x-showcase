<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** Stop setup when an affected option cannot be backed up or verified. */
final class SetupOptionBackupFailure extends \RuntimeException
{
}
