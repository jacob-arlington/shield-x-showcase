<?php
// Test-only MU plugin; install solely in the disposable long-export site.
if (get_option('blogname') !== 'SHIELD-X long export test') {
    return;
}
add_filter('query', static function ($sql) {
    if (!is_string($sql) || !preg_match('/^SELECT \* FROM `sxsetup_e_[a-f0-9]+` /i', $sql)) {
        return $sql;
    }
    $counter = fopen(sys_get_temp_dir() . '/shieldx-long-query-counter', 'c+');
    if (!$counter || !flock($counter, LOCK_EX)) {
        throw new RuntimeException('Could not record the isolated delay count.');
    }
    $count = (int) stream_get_contents($counter);
    rewind($counter);
    ftruncate($counter, 0);
    fwrite($counter, (string) ($count + 1));
    fflush($counter);
    flock($counter, LOCK_UN);
    fclose($counter);
    if ($count >= 65) {
        return $sql;
    }
    return preg_replace('/^SELECT \* FROM (`sxsetup_e_[a-f0-9]+`) /i', 'SELECT $1.* FROM $1 JOIN (SELECT SLEEP(2) AS delay) AS sxdelay ON sxdelay.delay = 0 ', $sql, 1) . ' /* shieldx_long_event_export */';
}, PHP_INT_MAX);
