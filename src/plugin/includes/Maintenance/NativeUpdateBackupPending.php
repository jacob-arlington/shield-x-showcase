<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

final class NativeUpdateBackupPending extends \RuntimeException
{
    public $restoreId;
    public $captureId;

    public function __construct(string $message, string $restoreId, string $captureId = '')
    {
        parent::__construct($message);
        $this->restoreId = $restoreId;
        $this->captureId = $captureId;
    }
}
