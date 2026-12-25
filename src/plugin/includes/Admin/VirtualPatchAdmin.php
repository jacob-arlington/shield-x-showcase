<?php

declare(strict_types=1);

namespace ShieldX\Admin;

defined('ABSPATH') || exit;

use ShieldX\Security\VirtualPatchRepository;
use ShieldX\Security\WafSettings;

final class VirtualPatchAdmin
{
    public const PAGE_SLUG = 'shield-x-virtual-patches';

    /** @var VirtualPatchRepository */
    private $repository;

    public function __construct(?VirtualPatchRepository $repository = null)
    {
        $this->repository = $repository ?: new VirtualPatchRepository();
    }

    public function register(): void
    {
        add_action('admin_menu', [$this, 'registerMenu'], 40);
        add_action('admin_post_shieldx_virtual_patch_state', [$this, 'changeState']);
        add_action('admin_notices', [$this, 'notice']);
    }

    public function registerMenu(): void
    {
        // Register a hidden admin page. Threat Intelligence owns the only
        // navigation link, while WordPress still authorizes the page route.
        $hook = add_submenu_page(
            null,
            __('Virtual Patches', 'xerotact-shield-x-security'),
            __('Virtual Patches', 'xerotact-shield-x-security'),
            $this->capability(),
            self::PAGE_SLUG,
            [$this, 'render']
        );
        AdminPageLoader::titleHiddenPage($hook, __('Virtual Patches', 'xerotact-shield-x-security'));
    }

    public function render(): void
    {
        if (!current_user_can($this->capability())) {
            wp_die(esc_html__('You are not allowed to access this page.', 'xerotact-shield-x-security'));
        }
        $records = $this->repository->installedRecords();
        $catalog = $this->repository->catalogState();
        $feed = $catalog !== [] ? $catalog : $this->repository->feedState();
        $requested = self::blockingRequests($records);
        $enforced = count(array_intersect($requested, $this->enforcedPatchIds()));
        $logOnly = self::firewallIsLogOnly();
        $statusTone = 'good';
        if ($records === []) {
            $statusTone = 'info';
            $statusLabel = __('No patches', 'xerotact-shield-x-security');
        } elseif ($requested === []) {
            $statusLabel = __('Monitoring', 'xerotact-shield-x-security');
        } elseif ($logOnly) {
            $statusTone = 'warn';
            $statusLabel = __('Monitoring - firewall is in Log only mode', 'xerotact-shield-x-security');
        } elseif ($enforced === count($requested)) {
            $statusLabel = __('Protection active', 'xerotact-shield-x-security');
        } else {
            $statusTone = 'warn';
            $statusLabel = $enforced > 0
                ? __('Some patches do not block', 'xerotact-shield-x-security')
                : __('Not blocking', 'xerotact-shield-x-security');
        }
        ?>
        <div class="wrap shieldx-admin shieldx-virtual-patches-page" data-shieldx-admin>
            <header class="shieldx-header">
                <div>
                    <span class="shieldx-kicker"><?php esc_html_e('Threat intelligence', 'xerotact-shield-x-security'); ?></span>
                    <h1 class="shieldx-title-row">
                        <span><?php esc_html_e('SHIELD-X Virtual Patches', 'xerotact-shield-x-security'); ?></span>
                        <span class="<?php echo esc_attr('shieldx-status-pill shieldx-status-pill--' . $statusTone); ?>">
                            <?php echo esc_html($statusLabel); ?>
                        </span>
                    </h1>
                    <p><?php esc_html_e('Verified threat definitions for components installed on this site enter monitor mode first. Challenge or block enforcement requires your confirmation.', 'xerotact-shield-x-security'); ?></p>
                </div>
                <div class="shieldx-header-meta">
                    <a class="shieldx-header-button shieldx-header-button--icon" href="<?php echo esc_url(admin_url('admin.php?page=shield-x-threat-intelligence')); ?>" title="<?php echo esc_attr__('Back to Threat Intelligence', 'xerotact-shield-x-security'); ?>">
                        <span class="dashicons dashicons-arrow-left-alt2" aria-hidden="true"></span>
                        <span class="shieldx-screen-reader-text"><?php esc_html_e('Back to Threat Intelligence', 'xerotact-shield-x-security'); ?></span>
                    </a>
                </div>
            </header>
            <?php self::renderLogOnlyNotice($this->repository); ?>
            <div class="card" style="max-width:none">
                <h2><?php esc_html_e('Definition status', 'xerotact-shield-x-security'); ?></h2>
                <p>
                    <?php
                    echo esc_html(sprintf(
                        /* translators: 1: definition version, 2: sequence number, 3: verified date */
                        __('Version %1$s, sequence %2$d. Last verified: %3$s.', 'xerotact-shield-x-security'),
                        (string) ($feed['version'] ?? __('None', 'xerotact-shield-x-security')),
                        (int) ($feed['sequence'] ?? 0),
                        (string) ($feed['verified_at'] ?? __('Never', 'xerotact-shield-x-security'))
                    ));
                    ?>
                </p>
            </div>
            <table class="widefat striped" style="margin-top:16px">
                <thead><tr>
                    <th><?php esc_html_e('Patch', 'xerotact-shield-x-security'); ?></th>
                    <th><?php esc_html_e('Component', 'xerotact-shield-x-security'); ?></th>
                    <th><?php esc_html_e('State', 'xerotact-shield-x-security'); ?></th>
                    <th><?php esc_html_e('Expires', 'xerotact-shield-x-security'); ?></th>
                    <th><?php esc_html_e('Action', 'xerotact-shield-x-security'); ?></th>
                </tr></thead>
                <tbody>
                <?php if ($records === []) : ?>
                    <tr><td colspan="5"><?php esc_html_e('No verified virtual patches apply to components installed on this site.', 'xerotact-shield-x-security'); ?></td></tr>
                <?php else : ?>
                    <?php foreach ($records as $id => $record) :
                        $definition = isset($record['definition']) && is_array($record['definition']) ? $record['definition'] : [];
                        $component = isset($definition['component']) && is_array($definition['component']) ? $definition['component'] : [];
                        $state = (string) ($record['state'] ?? 'monitor');
                        ?>
                        <tr>
                            <td><strong><?php echo esc_html((string) ($definition['title'] ?? $id)); ?></strong><br><code><?php echo esc_html((string) $id); ?></code></td>
                            <td><?php echo esc_html((string) ($component['type'] ?? '') . ':' . (string) ($component['slug'] ?? '')); ?></td>
                            <td>
                                <?php echo esc_html($state); ?>
                                <?php if (in_array((string) $id, $requested, true) && $logOnly) : ?>
                                    <br><?php esc_html_e('Does not block yet: the firewall is in Log only mode.', 'xerotact-shield-x-security'); ?>
                                <?php elseif (in_array((string) $id, $requested, true) && !in_array((string) $id, $this->enforcedPatchIds(), true)) : ?>
                                    <br><?php esc_html_e('Does not block: the patch does not apply to the installed version, or a firewall rule setting turns it off or only logs it.', 'xerotact-shield-x-security'); ?>
                                <?php endif; ?>
                            </td>
                            <td><?php echo esc_html((string) ($definition['expires_at'] ?? '')); ?></td>
                            <td><?php $this->renderActions((string) $id, $state); ?></td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
                </tbody>
            </table>
        </div>
        <?php
    }

    public function changeState(): void
    {
        if (!current_user_can($this->capability())) {
            wp_die(esc_html__('You are not allowed to perform this action.', 'xerotact-shield-x-security'));
        }
        check_admin_referer('shieldx_virtual_patch_state');
        $id = isset($_POST['patch_id']) ? sanitize_text_field(wp_unslash((string) $_POST['patch_id'])) : '';
        $state = isset($_POST['patch_state']) ? sanitize_key(wp_unslash((string) $_POST['patch_state'])) : '';
        $ok = $this->repository->setState($id, $state, get_current_user_id());
        if ($ok) {
            do_action('shieldx_audit_event', 'info', 'virtual_patch.state_changed', [
                'patch_id' => $id,
                'state' => $state,
                'user_id' => get_current_user_id(),
            ], ['time' => gmdate('c')]);
        }
        $result = $ok ? 'updated' : 'blocked';
        if ($ok && in_array($state, ['challenge', 'block'], true) && self::firewallIsLogOnly()) {
            $result = 'updated_log_only';
        }
        $redirectUrl = add_query_arg(
            [
                'shieldx_virtual_patch' => $result,
                '_wpnonce' => wp_create_nonce('shieldx_virtual_patch_notice'),
            ],
            admin_url('admin.php?page=' . self::PAGE_SLUG)
        );
        wp_safe_redirect($redirectUrl);
        exit;
    }

    public function notice(): void
    {
        $noticeNonce = isset($_GET['_wpnonce'])
            ? sanitize_text_field(wp_unslash((string) $_GET['_wpnonce']))
            : '';
        if (
            $noticeNonce !== ''
            && wp_verify_nonce($noticeNonce, 'shieldx_virtual_patch_notice') !== false
            && isset($_GET['shieldx_virtual_patch'])
        ) {
            $status = sanitize_key(wp_unslash((string) $_GET['shieldx_virtual_patch']));
            $class = $status === 'updated' ? 'notice notice-success is-dismissible' : 'notice notice-error is-dismissible';
            $message = $status === 'updated'
                ? __('The virtual patch state was updated.', 'xerotact-shield-x-security')
                : __('That patch cannot enter the requested state. It may be expired, revoked, fixed, or superseded.', 'xerotact-shield-x-security');
            if ($status === 'updated_log_only') {
                $class = 'notice notice-warning is-dismissible';
                $message = __('The virtual patch state was saved, but the patch does not block yet because the firewall is in Log only mode.', 'xerotact-shield-x-security');
            }
            echo '<div class="' . esc_attr($class) . '"><p>' . esc_html($message);
            if ($status === 'updated_log_only') {
                self::renderFirewallModeLink();
            }
            echo '</p></div>';
        }

        $screen = function_exists('get_current_screen') ? get_current_screen() : null;
        $screenId = is_object($screen) && isset($screen->id) ? (string) $screen->id : '';
        if ($screenId !== '' && strpos($screenId, 'shield-x') === false) {
            return;
        }
        $records = $this->repository->installedRecords();
        // In Log only mode a patch that is set to Block also only monitors.
        $available = self::firewallIsLogOnly() ? count(self::blockingRequests($records)) : 0;
        foreach ($records as $record) {
            if (is_array($record) && (string) ($record['state'] ?? '') === 'monitor') {
                $available++;
            }
        }
        if ($available < 1) {
            return;
        }
        $url = admin_url('admin.php?page=shield-x-threat-intelligence');
        echo '<div class="notice notice-info"><p>'
            . esc_html(sprintf(
                /* translators: %d: number of monitored virtual patches */
                _n('%d verified virtual patch is monitoring traffic.', '%d verified virtual patches are monitoring traffic.', $available, 'xerotact-shield-x-security'),
                $available
            ))
            . ' <a href="' . esc_url($url) . '">' . esc_html__('Review in Threat Intelligence', 'xerotact-shield-x-security') . '</a></p></div>';
    }

    /** Tells the administrator that patches set to Block or Challenge do nothing until the firewall mode changes. */
    public static function renderLogOnlyNotice(VirtualPatchRepository $repository): void
    {
        $count = self::firewallIsLogOnly() ? count(self::blockingRequests($repository->installedRecords())) : 0;
        if ($count < 1) {
            return;
        }
        echo '<div class="notice notice-warning inline"><p>'
            . esc_html(sprintf(
                /* translators: %d: number of virtual patches set to Block or Challenge */
                _n('%d virtual patch is set to Block or Challenge, but it does not block yet because the firewall is in Log only mode.', '%d virtual patches are set to Block or Challenge, but they do not block yet because the firewall is in Log only mode.', $count, 'xerotact-shield-x-security'),
                $count
            ));
        self::renderFirewallModeLink();
        echo '</p></div>';
    }

    private static function renderFirewallModeLink(): void
    {
        echo ' <a href="' . esc_url(admin_url('admin.php?page=shield-x-waf#shieldx-waf-mode')) . '">'
            . esc_html__('Change the firewall mode', 'xerotact-shield-x-security') . '</a>';
    }

    private static function firewallIsLogOnly(): bool
    {
        return !in_array(WafSettings::fromWordPress()->mode(), ['enforce', 'temporary'], true);
    }

    /**
     * @param array<string,mixed> $records
     * @return array<int,string> Patches that the administrator set to Block or Challenge.
     */
    private static function blockingRequests(array $records): array
    {
        return array_map('strval', array_keys(array_filter($records, static function ($record): bool {
            return is_array($record) && in_array((string) ($record['state'] ?? ''), ['challenge', 'block'], true);
        })));
    }

    /** @return array<int,string> Patches that really stop a matching request with the current firewall settings. */
    private function enforcedPatchIds(): array
    {
        if (self::firewallIsLogOnly()) {
            return [];
        }
        $rules = array_filter(WafSettings::fromWordPress()->applyToRules($this->repository->activeRules()), static function (array $rule): bool {
            return !empty($rule['enabled']) && in_array($rule['action'] ?? '', ['challenge', 'block'], true);
        });

        return array_map('strval', array_column($rules, 'id'));
    }

    private function renderActions(string $id, string $state): void
    {
        if (in_array($state, ['revoked', 'expired-monitor', 'fixed-monitor', 'superseded'], true)) {
            esc_html_e('Enforcement unavailable', 'xerotact-shield-x-security');
            return;
        }
        foreach (['monitor' => __('Monitor', 'xerotact-shield-x-security'), 'challenge' => __('Challenge', 'xerotact-shield-x-security'), 'block' => __('Block', 'xerotact-shield-x-security'), 'disabled' => __('Disable', 'xerotact-shield-x-security')] as $target => $label) {
            if ($target === $state) {
                continue;
            }
            ?>
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="display:inline-block;margin:0 4px 4px 0">
                <input type="hidden" name="action" value="shieldx_virtual_patch_state">
                <input type="hidden" name="patch_id" value="<?php echo esc_attr($id); ?>">
                <input type="hidden" name="patch_state" value="<?php echo esc_attr($target); ?>">
                <?php wp_nonce_field('shieldx_virtual_patch_state'); ?>
                <button type="submit" class="button<?php echo $target === 'block' ? ' button-primary' : ''; ?>"><?php echo esc_html($label); ?></button>
            </form>
            <?php
        }
    }

    private function capability(): string
    {
        return defined('SHIELDX_MANAGE_CAPABILITY') ? (string) SHIELDX_MANAGE_CAPABILITY : 'manage_options';
    }
}
