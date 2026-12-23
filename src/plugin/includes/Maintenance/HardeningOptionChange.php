<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Security\HardeningSettings;

defined('ABSPATH') || exit;

/** Project Hardening's persisted fields from the normalized admin settings. */
final class HardeningOptionChange
{
    /** @return array{name:string,before:?array,after:array,scope:array} */
    public static function plan(HardeningSettings $current, HardeningSettings $proposed): array
    {
        $before = $current->all();
        $after = $proposed->all();
        unset($before['admin_entry_url'], $after['admin_entry_url']);
        $key = $before['admin_gate_key'];
        $normalize = static function (array $raw) use ($key): array {
            $raw['admin_gate_key'] = $raw['admin_gate_key'] ?? $key;
            $settings = (new HardeningSettings($raw))->all();
            unset($settings['admin_entry_url']);
            return $settings;
        };
        $required = $after['admin_gate_enabled'] ? ['admin_gate_key' => $after['admin_gate_key']] : [];
        $plan = ScopedOptionChange::plan(HardeningSettings::OPTION_NAME, $before, $after, $normalize, $required);
        if ($plan === null) {
            throw new \RuntimeException('The Hardening settings did not produce a stored change.');
        }
        return $plan;
    }
}
