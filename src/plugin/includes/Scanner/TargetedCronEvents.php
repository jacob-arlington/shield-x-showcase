<?php

declare(strict_types=1);

namespace ShieldX\Scanner;

use ShieldX\Maintenance\SetupFieldDiff;

defined('ABSPATH') || exit;

/** Snapshot only the event slots selected by a database scanner finding. */
final class TargetedCronEvents
{
    public static function capture(string $raw, string $hook, string $signature): array
    {
        $cron = self::decode($raw);
        $scope = [];
        foreach ($cron as $timestamp => $hooks) {
            if (!is_array($hooks) || !array_key_exists($hook, $hooks)) {
                continue;
            }
            if (!is_int($timestamp) || $timestamp < 0) {
                throw new \RuntimeException('The selected cron hook has an incompatible timestamp.');
            }
            $events = $hooks[$hook];
            if (!is_array($events)) {
                if ($signature === '') {
                    $scope[] = ['time' => $timestamp, 'key' => null, 'before' => $events, 'after' => ['exists' => false]];
                }
                continue;
            }
            foreach ($events as $key => $event) {
                if ($signature === '' || DatabaseScanner::cronEventSignature($key, $event) === $signature) {
                    $scope[] = ['time' => $timestamp, 'key' => $key, 'before' => $event, 'after' => ['exists' => false]];
                }
            }
        }
        // Validate the recorded values before writing a receipt or restoring them.
        SetupFieldDiff::capture([], $scope);
        return $scope;
    }

    public static function project(string $raw, string $hook, array $scope, bool $restore): string
    {
        $cron = self::decode($raw);
        $current = $restore ? $cron : [];
        foreach ($scope as $item) {
            $time = $item['time'];
            $key = $item['key'];
            if (array_key_exists($time, $cron) && !is_array($cron[$time])) {
                throw new \RuntimeException('The cron schedule changed at the protected timestamp.');
            }
            $hooks = $cron[$time] ?? [];
            $exists = array_key_exists($hook, $hooks);
            if ($key === null) {
                if ($restore ? $exists : (!$exists || $hooks[$hook] !== $item['before'])) {
                    throw new \RuntimeException('A protected cron hook changed after the backup.');
                }
                if ($restore) {
                    $hooks[$hook] = $item['before'];
                } else {
                    unset($hooks[$hook]);
                }
            } else {
                if ($exists && !is_array($hooks[$hook])) {
                    throw new \RuntimeException('A protected cron hook has an incompatible value.');
                }
                $events = $hooks[$hook] ?? [];
                $occupied = array_key_exists($key, $events);
                if ($restore && !$occupied) {
                    $signature = DatabaseScanner::cronEventSignature($key, $item['before']);
                    foreach ((array) ($current[$time][$hook] ?? []) as $liveKey => $liveEvent) {
                        if ($signature !== '' && DatabaseScanner::cronEventSignature($liveKey, $liveEvent) === $signature) {
                            $occupied = true;
                            break;
                        }
                    }
                }
                if ($restore ? $occupied : (!$occupied || $events[$key] !== $item['before'])) {
                    throw new \RuntimeException('A protected cron event changed after the backup.');
                }
                if ($restore) {
                    $events[$key] = $item['before'];
                } else {
                    unset($events[$key]);
                }
                if ($events === []) {
                    unset($hooks[$hook]);
                } else {
                    $hooks[$hook] = $events;
                }
            }
            if ($hooks === []) {
                unset($cron[$time]);
            } else {
                $cron[$time] = $hooks;
            }
        }
        if ($restore) {
            uksort($cron, 'strnatcasecmp');
        }
        return serialize($cron);
    }

    private static function decode(string $raw): array
    {
        $cron = @unserialize($raw, ['allowed_classes' => false, 'max_depth' => 32]);
        if (!is_array($cron) || serialize($cron) !== $raw) {
            throw new \RuntimeException('The stored cron schedule cannot be edited safely.');
        }
        return $cron;
    }
}
