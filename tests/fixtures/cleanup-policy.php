<?php
// Run with wp eval-file after loading WordPress.
use ShieldX\Maintenance\CleanupInventory;

if (wp_get_environment_type() !== 'local') {
    throw new RuntimeException('Local tests only.');
}
$rules = CleanupInventory::policy([]);
$now = 2000000000;
foreach ([[10, 31, false], [11, 30, false], [11, 31, true], [500, 2, false]] as $case) {
    [$rank, $age, $expected] = $case;
    if (CleanupInventory::eligible($rank, $now - $age * DAY_IN_SECONDS, $now, $rules) !== $expected) {
        throw new RuntimeException('Retention boundary failed.');
    }
}
echo "Retention passed\n";
