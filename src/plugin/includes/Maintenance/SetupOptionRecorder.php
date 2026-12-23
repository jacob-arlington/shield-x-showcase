<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** Records the actual WordPress option writes made by a setup operation. */
final class SetupOptionRecorder
{
    /** @var SetupDatabaseSnapshot */
    private $database;
    /** @var SetupScopeJournal */
    private $journal;
    /** @var string */
    private $restoreId;
    /** @var array<string,bool> */
    private $names;

    public function __construct(SetupDatabaseSnapshot $database, SetupScopeJournal $journal, string $restoreId)
    {
        $this->database = $database;
        $this->journal = $journal;
        $this->restoreId = $restoreId;
        $this->names = array_fill_keys(SetupDatabaseSnapshot::optionNames(), true);
    }

    public function register(): void
    {
        if (!function_exists('add_action')) {
            throw new \RuntimeException('WordPress option hooks are unavailable.');
        }
        add_action('update_option', [$this, 'beforeUpdate'], PHP_INT_MAX, 3);
        add_action('updated_option', [$this, 'afterWrite'], PHP_INT_MIN, 1);
        add_action('add_option', [$this, 'beforeAdd'], PHP_INT_MAX, 2);
        add_action('added_option', [$this, 'afterWrite'], PHP_INT_MIN, 1);
        add_action('delete_option', [$this, 'beforeDelete'], PHP_INT_MAX, 1);
        add_action('deleted_option', [$this, 'afterWrite'], PHP_INT_MIN, 1);
    }

    public function unregister(): void
    {
        if (!function_exists('remove_action')) {
            return;
        }
        remove_action('update_option', [$this, 'beforeUpdate'], PHP_INT_MAX);
        remove_action('updated_option', [$this, 'afterWrite'], PHP_INT_MIN);
        remove_action('add_option', [$this, 'beforeAdd'], PHP_INT_MAX);
        remove_action('added_option', [$this, 'afterWrite'], PHP_INT_MIN);
        remove_action('delete_option', [$this, 'beforeDelete'], PHP_INT_MAX);
        remove_action('deleted_option', [$this, 'afterWrite'], PHP_INT_MIN);
    }

    /** @param mixed $oldValue @param mixed $newValue */
    public function beforeUpdate(string $name, $oldValue, $newValue): void
    {
        $this->beginWrite($name, $newValue);
    }

    /** @param mixed $value */
    public function beforeAdd(string $name, $value): void
    {
        $this->beginWrite($name, $value);
    }

    public function beforeDelete(string $name): void
    {
        if (!isset($this->names[$name])) {
            return;
        }
        $this->record(function () use ($name): void {
            $row = $this->database->captureOptions([$name])[$name];
            $this->journal->beginOption($this->restoreId, 'option.' . $name, $row, null);
        });
    }

    public function afterWrite(string $name): void
    {
        if (!isset($this->names[$name])) {
            return;
        }
        $this->record(function () use ($name): void {
            $row = $this->database->captureOptions([$name])[$name];
            $this->journal->completeOption($this->restoreId, 'option.' . $name, ['row' => $row]);
        });
    }

    public function recordAutoload(string $stage, string $name, string $desired = 'on'): void
    {
        if (!isset($this->names[$name])) {
            throw new \RuntimeException('The setup option is outside the recorded scope.');
        }
        $this->record(function () use ($name, $stage, $desired): void {
            $row = $this->database->captureOptions([$name])[$name];
            if ($stage === 'begin' && $row !== null) {
                $intended = array_replace($row, ['autoload' => $desired]);
                $this->journal->beginOption($this->restoreId, 'option.' . $name, $row, $intended, true);
            } elseif ($stage === 'complete') {
                $this->journal->completeOption($this->restoreId, 'option.' . $name, ['row' => $row]);
            } else {
                throw new \RuntimeException('The setup option autoload change is invalid.');
            }
        });
    }

    /** @param mixed $value */
    private function beginWrite(string $name, $value): void
    {
        if (!isset($this->names[$name])) {
            return;
        }
        if (!function_exists('maybe_serialize')) {
            throw new \RuntimeException('WordPress option serialization is unavailable.');
        }
        $this->record(function () use ($name, $value): void {
            $row = $this->database->captureOptions([$name])[$name];
            $this->journal->beginOption(
                $this->restoreId,
                'option.' . $name,
                $row,
                ['value' => base64_encode((string) maybe_serialize($value)), 'autoload' => $row['autoload'] ?? 'no']
            );
        });
    }

    private function record(callable $write): void
    {
        try {
            $write();
        } catch (\Throwable $error) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- The cause stays attached for diagnostics; setup displays the fixed message.
            throw new SetupOptionBackupFailure('An affected setup setting could not be backed up or verified.', 0, $error);
        }
    }
}
