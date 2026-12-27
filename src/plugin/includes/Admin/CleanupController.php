<?php
namespace ShieldX\Admin;

use ShieldX\Core\Plugin;
use ShieldX\Maintenance\LogRotator;
use ShieldX\Maintenance\DatabaseCleanup;
use ShieldX\Maintenance\CleanupReports;
use ShieldX\Core\NotificationManager;

defined('ABSPATH') || exit;

final class CleanupController
{
    private const ACTIONS = ['start','step','view','preview','refine','confirm','pause','resume','cancel','restore','records','schedule','status','reset','details','health'];

    public static function register(): void
    {
        foreach (self::ACTIONS as $action) {
            add_action('wp_ajax_shieldx_cleanup_' . $action, static function () use ($action) {
                self::request($action);
            });
        }
    }

    public static function render(): void
    {
        ?>
        <section class="sx-clean" data-sx-clean data-ajax="<?php echo esc_url(admin_url('admin-ajax.php')); ?>"
            data-timezone="<?php echo esc_attr(wp_timezone_string()); ?>" data-nonce="<?php echo esc_attr(wp_create_nonce('shieldx_content_cleanup')); ?>">
            <p role="status" aria-live="polite"><?php esc_html_e('Loading cleanup history…', 'xerotact-shield-x-security'); ?></p>
        </section>
        <?php
    }

    private static function request(string $action): void
    {
        if (!current_user_can('manage_options') || (defined('SHIELDX_MANAGE_CAPABILITY') && !current_user_can(SHIELDX_MANAGE_CAPABILITY)) ||
            !check_ajax_referer('shieldx_content_cleanup', 'nonce', false)) {
            wp_send_json_error(['reason'=>'permission'], 403);
        }
        $raw = isset($_POST['payload']) && is_string($_POST['payload']) ? sanitize_text_field(wp_unslash($_POST['payload'])) : '';
        $data = \ShieldX\Support\Json::decodeArrayRaw($raw, 131072, 5);
        if (!is_array($data) || strlen($raw) > 131072) {
            wp_send_json_error(['reason'=>'session'], 400);
        }
        $args = [];
        foreach (['exclude','pages','groups'] as $field) {
            $args[$field] = array_map('sanitize_key', array_map('strval', array_filter((array) ($data[$field] ?? []), 'is_scalar')));
        }
        foreach (['job','confirmation','only','cadence'] as $field) {
            $args[$field] = sanitize_key(is_string($data[$field] ?? null) ? $data[$field] : '');
        }
        foreach (['days'=>30,'keep'=>10,'part'=>0] as $key=>$default) {
            $args[$key] = isset($data[$key]) && is_scalar($data[$key]) ? absint($data[$key]) : $default;
        }
        try {
            if ($action === 'schedule') {
                CleanupReports::configure($args['cadence'], !empty($data['notify']));
            }
            if (in_array($action, ['status','schedule'], true)) {
                $payload = ['history'=>DatabaseCleanup::summaries(), 'policy'=>DatabaseCleanup::policy(),
                    'reports'=>CleanupReports::settings(), 'readonly'=>is_multisite(), 'user'=>get_current_user_id(),
                    'mail'=>NotificationManager::notificationsAddonActive(), 'woo'=>class_exists('WooCommerce'),
                    'tools'=>admin_url('admin.php?page=wc-status&tab=tools'), 'health'=>admin_url('site-health.php'),
                    'actions'=>admin_url('admin.php?page=wc-status&tab=action-scheduler')];
            } else {
                $service = new DatabaseCleanup();
                $s = $action === 'start' ? $service->start($args, false, ($data['scope'] ?? '') === 'all') : $service->run($args['job'], $action, $args);
                $complete = $action === 'step' && $s['phase'] === 'ready';
                $payload = $service->response($s, $action === 'view' || $complete);
                if ($complete && $service->currentTempPreview() !== null) {
                    // Refresh the existing panels with the same snapshot. Do not walk the site again.
                    ob_start();
                    $restoreReturnPage = AdminPage::useReturnPage(['page' => 'shield-x-log-rotation']);
                    try {
                        $page = new AdminPage(Plugin::instance());
                        $page->renderCleanupFiles(LogRotator::fromWordPress()->status(), $service->currentTempPreview());
                        $payload['filesHtml'] = ob_get_contents();
                    } catch (\Throwable $error) {
                        $payload['filesHtml'] = '';
                    } finally {
                        $restoreReturnPage();
                        ob_end_clean();
                    }
                }
            }
        } catch (\Throwable $error) {
            wp_send_json_error(['reason'=>DatabaseCleanup::reason($error)], 409);
        }
        wp_send_json_success($payload);
    }
}
