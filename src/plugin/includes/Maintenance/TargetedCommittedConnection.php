<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** A verification-only connection must not terminate the current request if it fails. */
final class TargetedCommittedConnection extends \wpdb
{
    public function db_connect($allow_bail = true)
    {
        unset($allow_bail);
        return parent::db_connect(false);
    }

    public function query($query)
    {
        return ScopedDatabaseQuery::run($this, $query, function () use ($query) {
            return parent::query($query);
        });
    }

    public function close()
    {
        if (function_exists('remove_filter')) {
            remove_filter('query', [$this, 'remove_placeholder_escape'], 0);
        }
        return parent::close();
    }
}
