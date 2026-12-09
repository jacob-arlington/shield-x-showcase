<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Security\RateLimitOptionStore;

defined('ABSPATH') || exit;

/**
 * Experimental dedicated connection: never retry a query after a disconnect.
 *
 * This class does not authorize writes or resolve ambiguous outcomes. Callers
 * must keep the durable mutation lease active until completion is proven.
 */
final class TargetedWriteConnection extends \wpdb
{
    /** @var bool */
    private $queryFailed = false;
    /** @var bool */
    private $connectAttempted = false;
    /** @var bool */
    private $queryAttempted = false;
    /** @var bool */
    private $claimed = false;
    /** @var int */
    private $queryCount = 0;
    /** @var int|null */
    private $reservedAt;

    public function db_connect($allow_bail = true)
    {
        unset($allow_bail);
        if ($this->connectAttempted) {
            $this->queryFailed = true;
            return false;
        }
        $this->connectAttempted = true;
        return parent::db_connect(false);
    }

    public function check_connection($allow_bail = true)
    {
        unset($allow_bail);
        $this->queryFailed = true;
        return false;
    }

    public function query($query)
    {
        $this->queryAttempted = true;
        $this->queryCount++;
        try {
            $result = ScopedDatabaseQuery::run($this, $query, function () use ($query) {
                return parent::query($query);
            });
        } catch (\Throwable $error) {
            $this->queryFailed = true;
            throw $error;
        }
        if ($result === false) {
            $this->queryFailed = true;
        }
        return $result;
    }

    public function hasFailedQuery(): bool
    {
        return $this->queryFailed;
    }

    /** Reserve a newly constructed connection before starting an isolated transaction. */
    public function claimPristine(): void
    {
        if ($this->claimed && $this->reservedAt !== null && $this->reservedAt === $this->queryCount && !$this->queryFailed && $this->ready) {
            $this->reservedAt = null;
            return;
        }
        if ($this->claimed || $this->queryAttempted || $this->queryFailed || !$this->ready) {
            throw new \RuntimeException('The dedicated write connection is not pristine.');
        }
        $this->claimed = true;
    }

    /** Reserve the session before persisting its identity in the durable job. */
    public function reserveForGuardedWrite(): array
    {
        $this->claimPristine();
        GuardedCacheInvalidationSql::requireSafeQueryHooks();
        $identity = RateLimitOptionStore::dedicatedSessionIdentity($this);
        if ($this->queryFailed) {
            throw new \RuntimeException('The dedicated write session cannot be verified.');
        }
        $this->reservedAt = $this->queryCount;
        return $identity;
    }

    public function close()
    {
        if (function_exists('remove_filter')) {
            remove_filter('query', [$this, 'remove_placeholder_escape'], 0);
        }
        return parent::close();
    }
}
