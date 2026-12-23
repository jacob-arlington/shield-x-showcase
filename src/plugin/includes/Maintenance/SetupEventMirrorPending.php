<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** More committed visitor changes must be copied before the safe cutover. */
final class SetupEventMirrorPending extends \RuntimeException
{
}
