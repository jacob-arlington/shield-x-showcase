<?php
namespace ShieldX\Maintenance;

use ShieldX\Core\NotificationManager;
use ShieldX\Security\AuditLogger;
use ShieldX\Storage\FileStorage;

defined('ABSPATH') || exit;

final class CleanupReports
{
    public const OPTION = 'shieldx_cleanup_reports';
    public const HOOK = 'shieldx_cleanup_report_continue';

    public static function settings(): array
    {
        return (array) get_option(self::OPTION, []) + ['cadence'=>'off','notify'=>false,'due'=>0,'job'=>''];
    }

    public static function configure(string $cadence, bool $notify): void
    {
        if (!in_array($cadence, ['off','weekly','monthly'], true)) {
            throw new \RuntimeException('session');
        }
        $previous = self::settings();
        $next = ['cadence'=>$cadence, 'notify'=>$notify, 'due'=>$cadence === 'off' ? 0 : self::next($cadence)];
        if (!\ShieldX\Core\RequestCache::confirmOptionWrite(self::OPTION, $next, update_option(self::OPTION, $next, false))) {
            throw new \RuntimeException('database');
        }
        wp_clear_scheduled_hook(self::HOOK);
        if ($previous['job']) {
            $job = new DatabaseCleanup();
            $row = DatabaseCleanup::history()[$previous['job']] ?? [];
            if (($row['phase'] ?? '') === 'scan' && !empty($row['scheduled'])) {
                $job->run($previous['job'], 'cancel');
            }
        }
    }

    private static function next(string $cadence): int
    {
        $now = current_datetime();
        if ($cadence === 'weekly') {
            return $now->modify('+7 days')->getTimestamp();
        }
        $start = $now->modify('first day of next month');
        return $start->modify('+' . (min((int) $now->format('j'), (int) $start->format('t')) - 1) . ' days')->getTimestamp();
    }

    /** Driven by SHIELD-X hourly maintenance, including the Scheduler add-on. */
    public static function tick(): void
    {
        try {
            $config = self::settings();
            $enabled = $config['cadence'] !== 'off' && $config['due'] <= time();
            if (!$enabled && !DatabaseCleanup::history()) {
                return;
            }
            $job = new DatabaseCleanup();
            $job->purge();
            // Release lost read-only reports, including interrupted multi-batch scans.
            foreach (DatabaseCleanup::history() as $id => $row) {
                if ($id !== $config['job'] && !empty($row['scheduled'])
                    && ($row['phase'] ?? '') === 'scan') {
                    $job->run((string) $id, 'cancel', [], true);
                }
            }
            if (!$enabled) {
                return;
            }
            if (!$config['job']) {
                $s = $job->start(DatabaseCleanup::policy(), true);
                $config['job'] = $s['job_id'];
                update_option(self::OPTION, $config, false);
                if (self::settings()['job'] !== $config['job']) {
                    $job->run($config['job'], 'cancel', [], true);
                    throw new \RuntimeException('database');
                }
            }
            $row = DatabaseCleanup::history()[$config['job']] ?? [];
            if (empty($row['scheduled']) || !empty($row['paused'])) {
                // No report was produced. Leave interrupted scans for the orphan
                // cleanup above and allow the next hourly tick to start afresh.
                $config['job'] = '';
                $config['due'] = time() + 1800;
                update_option(self::OPTION, $config, false);
                return;
            }
            if ($row['phase'] === 'scan') {
                $s = $job->run($config['job'], 'step', [], true);
                if ($s['phase'] === 'scan') {
                    if (!wp_next_scheduled(self::HOOK)) {
                        wp_schedule_single_event(time() + 30, self::HOOK);
                    }
                    return;
                }
                if ($config['notify']) {
                    $report = $job->response($s, true);
                    NotificationManager::fromWordPress()->notify('cleanup.report', [
                        'database_bytes'=>$s['total'],'estimated_bytes'=>array_sum(array_column($s['stats'],'bytes')),
                        'eligible'=>array_sum(array_column($s['stats'],'count')),'elementor_revisions'=>$s['builders'],
                        'autoload_bytes'=>$report['info']['autoload']['bytes'],'failed_actions'=>$report['info']['actions']['failed'] ?? 0,
                    ]);
                }
            }
            $config['due'] = self::next($config['cadence']);
            $config['job'] = '';
            update_option(self::OPTION, $config, false);
        } catch (\Throwable $e) {
            if (DatabaseCleanup::reason($e) !== 'busy') {
                (new AuditLogger(FileStorage::fromWordPress()))->warning('maintenance.cleanup_report_failed', ['reason'=>DatabaseCleanup::reason($e)]);
            }
        }
    }
}
