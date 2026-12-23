<?php
namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/**
 * One non-autoloaded receipt for the exclusively locked writer. Each bit proves
 * that a specific item committed in the current 25-record packet. No row data.
 */
final class CleanupCommit
{
    public const OPTION = 'shieldx_cleanup_commit';
    private $token;
    private $bits = 0;

    public function __construct(array $state)
    {
        $this->token = hash('sha256', implode('|', [
            $state['job_id'], $state['phase'], $state['attempt'] ?? '', $state['part'],
        ]));
        $db = new CleanupInventory();
        global $wpdb;
        $row = $db->rows("SELECT option_value FROM $wpdb->options WHERE option_name=%s", [self::OPTION]);
        if (!$row) {
            return;
        }
        $values = explode(':', $row[0]['option_value']);
        if ($values[0] !== $this->token) {
            return;
        }
        if (count($values) !== 3 || !hash_equals($this->encode((int) $values[1]), $row[0]['option_value'])) {
            throw new \RuntimeException('verification');
        }
        $this->bits = (int) $values[1];
    }

    public function pendingFrom(int $offset): bool
    {
        return ($this->bits >> $offset) !== 0;
    }

    private function encode(int $bits): string
    {
        $body = $this->token . ':' . $bits;
        return $body . ':' . hash_hmac('sha256', $body, wp_salt('auth'));
    }

    public function includes(int $offset): bool
    {
        return ($this->bits & (1 << $offset)) !== 0;
    }

    /** Called only between START TRANSACTION and COMMIT on the same wpdb. */
    public function mark(array $offsets): void
    {
        global $wpdb;
        foreach ($offsets as $offset) {
            $this->bits |= 1 << $offset;
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- A cached option write would escape the row transaction.
        $written = $wpdb->replace($wpdb->options, [
            'option_name' => self::OPTION, 'option_value' => $this->encode($this->bits), 'autoload' => 'no',
        ]);
        if (!$written) {
            throw new \RuntimeException('database');
        }
    }
}
