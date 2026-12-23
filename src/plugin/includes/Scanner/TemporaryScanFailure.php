<?php

declare(strict_types=1);

namespace ShieldX\Scanner;

defined('ABSPATH') || exit;

/** A database error during a scan. The saved checkpoint is still good, so the same step can run again. */
final class TemporaryScanFailure extends \RuntimeException
{
}
