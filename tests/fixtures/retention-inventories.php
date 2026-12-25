<?php

declare(strict_types=1);

/**
 * Generated backup lists for the automatic cleanup, with the points that must be left.
 *
 * A point is [age in days, kind, database, base, state]. The kinds are site (complete), folder (the whole site folder of a
 * site with other folders elsewhere), small (a part of the site), space (what fitted on a full disk), selected (chosen
 * paths), old (a small point that version 2.7.16 marked as a full site), database (a small point without files), other (made
 * by another site) and change. The states are ok, cut (a file is missing), failed and pending.
 *
 * @param string[] $kinds
 * @param string[] $states
 * @param string[] $strangers Kinds that nothing proves to be made by this site.
 * @return array<string,array{0:array<string,mixed>,1:array<string,array<int,mixed>>,2:string[]}>
 */
function shieldx_test_retention_inventories(array $kinds, array $states, int $cases, array $strangers = []): array
{
    $list = [];
    for ($case = 0; $case < $cases; $case++) {
        $pick = static function (string $what, int $limit) use ($case): int {
            return crc32($case . '|' . $what) % $limit;
        };
        $limit = 1 + $pick('limit', 4);
        $days = $pick('mode', 2) === 0;
        $policy = $days ? ['retention_mode' => 'days', 'retention_days' => $limit * 5] : ['retention_mode' => 'count', 'retention_count' => $limit];
        $points = [];
        // Half of the lists has only points that are older than every limit in days.
        $age = ($pick('old', 2) === 0 ? 30 : 0) + 0.5;
        // Newest first. Some lists have one kind only.
        $only = $pick('only', 3) === 0 ? $kinds[$pick('kind', count($kinds))] : '';
        for ($i = 0, $n = 1 + $pick('size', 9); $i < $n; $i++) {
            $kind = $only ?: $kinds[$pick('kind' . $i, count($kinds))];
            $state = $pick('state' . $i, 3) === 0 ? $states[$pick('which' . $i, count($states))] : 'ok';
            // An unfinished change point has its own cleanup.
            $state = $kind === 'change' && $state === 'cut' ? 'ok' : $state;
            $points['p' . $i] = [$age, $kind, $kind === 'database' || ($kind !== 'change' && $pick('db' . $i, 2) === 0), '', $state];
            $age += 1 + $pick('step' . $i, 6);
        }
        foreach ($points as $name => $point) {
            foreach (array_slice($points, (int) array_search($name, array_keys($points), true) + 1, null, true) as $older => $base) {
                if ($point[1] === $base[1] && in_array($point[1], ['site', 'folder', 'small', 'selected'], true) && $base[4] === 'ok' && $pick('base' . $name, 2) === 0) {
                    $points[$name][3] = $older;
                    break;
                }
            }
        }
        $list['list ' . $case] = [$policy, $points, shieldx_test_retention_left($policy, $points, $strangers)];
    }

    return $list;
}

/**
 * The copies that the owner would miss most, with their bases: the newest usable one of the most complete kind, and the same
 * among those with a database. Cleanup must never remove one of them.
 *
 * @return string[]
 */
function shieldx_test_retention_best(array $points, array $strangers = []): array
{
    $value = ['site' => 4, 'folder' => 3, 'small' => 2, 'space' => 2, 'selected' => 2, 'old' => 2, 'database' => 1];
    $best = [];
    foreach ([false, true] as $needsDatabase) {
        $found = '';
        // Newest first, so only a more complete one is better than the one before.
        foreach ($points as $name => [, $kind, $database, , $state]) {
            if ($state === 'ok' && isset($value[$kind]) && !in_array($kind, $strangers, true) && ($database || !$needsDatabase)
                && ($found === '' || $value[$kind] > $value[$points[$found][1]])) {
                $found = $name;
            }
        }
        for (; $found !== ''; $found = $points[$found][3]) {
            $best[] = $found;
        }
    }

    return array_values(array_unique($best));
}

/** The rule in its simplest form: the limit, and the newest usable point of every kind of content, with all their bases. */
function shieldx_test_retention_left(array $policy, array $points, array $strangers = []): array
{
    $keep = [];
    $seen = ['site' => 0, 'folder' => 0, 'part' => 0, 'change' => 0];
    $found = [];
    foreach ($points as $name => [$age, $kind, $database, , $state]) {
        if (in_array($kind, $strangers, true)) {
            $keep[$name] = true;
            continue;
        }
        if ($state === 'failed') {
            continue;
        }
        $group = $kind === 'change' ? 'change' : (in_array($kind, ['site', 'folder'], true) && $state !== 'cut' ? $kind : 'part');
        if ($state === 'pending') {
            $keep[$name] = true;
            continue;
        }
        $limit = $group === 'change' ? max(20, $policy['retention_count'] ?? 0) : ($policy['retention_count'] ?? 0);
        if ($policy['retention_mode'] === 'days' ? $age < $policy['retention_days'] : ++$seen[$group] <= $limit) {
            $keep[$name] = true;
        }
        if ($state !== 'ok') {
            continue;
        }
        $files = !in_array($kind, ['change', 'database'], true);
        foreach (['any' => true, 'files' => $files, 'database' => $database, 'both' => $files && $database] as $role => $has) {
            if ($has && !isset($found[$group][$role])) {
                $found[$group][$role] = $keep[$name] = true;
            }
        }
    }
    foreach (array_keys($keep) as $name) {
        for ($base = $points[$name][4] === 'failed' ? '' : $points[$name][3]; $base !== ''; $base = $points[$base][3]) {
            $keep[$base] = true;
        }
    }
    $names = array_keys($keep);
    sort($names);

    return $names;
}
