<?php

declare(strict_types=1);

namespace ShieldXCloudflare;

defined('ABSPATH') || exit;

use ShieldX\Security\VirtualPatchRepository;

final class CloudflareVirtualPatchAdapter
{
    private const PREVIEW_OPTION = 'shieldx_cloudflare_virtual_patch_preview';
    private const NONCE_PREPARE = 'shieldx_cloudflare_virtual_patch_prepare';
    private const NONCE_APPLY = 'shieldx_cloudflare_virtual_patch_apply';
    private const PREVIEW_TTL = 900;

    public function register(): void
    {
        add_filter('shieldx_virtual_patch_edge_adapters', [$this, 'registerAdapter']);
        add_action('admin_post_shieldx_cloudflare_virtual_patch_prepare', [$this, 'prepare']);
        add_action('admin_post_shieldx_cloudflare_virtual_patch_apply', [$this, 'apply']);
    }

    /** @param array<string,mixed> $adapters
     * @return array<string,mixed> */
    public function registerAdapter(array $adapters): array
    {
        $adapters['cloudflare'] = [
            'label' => 'SHIELD-X Cloudflare',
            'compatible' => [$this, 'compatible'],
        ];

        return $adapters;
    }

    /** @param array<string,mixed> $definition */
    public function compatible(array $definition): bool
    {
        $expression = trim((string) ($definition['edge']['cloudflare_expression'] ?? ''));

        return $expression !== '' && strlen($expression) <= 4096;
    }

    public function prepare(): void
    {
        $this->assertAdmin();
        check_admin_referer(self::NONCE_PREPARE);
        $id = isset($_POST['patch_id']) ? sanitize_text_field(wp_unslash((string) $_POST['patch_id'])) : '';
        $record = $this->record($id);
        if ($record === null || !$this->recordMayEnforce($record)) {
            $this->redirect('virtual_patch_unavailable');
        }
        $definition = (array) $record['definition'];
        if (!$this->compatible($definition)) {
            $this->redirect('virtual_patch_local_only');
        }
        $settings = CloudflareSettings::fromWordPress();
        if (!$settings->connected() || !$settings->hasSelectedZone()) {
            $this->redirect('virtual_patch_connect_required');
        }
        $audit = (new CloudflareApiClient($settings->token()))->audit($settings->zoneId());
        if (empty($audit['ok'])) {
            $this->redirect('virtual_patch_audit_failed');
        }
        $state = (string) ($record['state'] ?? 'monitor');
        $change = [
            'id' => 'virtual-patch.' . strtolower((string) $definition['id']),
            'type' => 'create_rule',
            'phase' => CloudflarePolicy::CUSTOM_PHASE,
            'rule' => [
                'action' => $state === 'challenge' ? 'managed_challenge' : 'block',
                'description' => 'SHIELD-X Cloudflare | virtual-patch-' . strtolower((string) $definition['id']) . ' | r' . (int) ($definition['revision'] ?? 1),
                'expression' => '(' . (string) $definition['edge']['cloudflare_expression'] . ') and (' . CloudflarePolicy::protectedPathExpression() . ')',
                'enabled' => true,
            ],
        ];
        update_option(self::PREVIEW_OPTION, [
            'id' => hash('sha256', (string) $definition['id'] . '|' . (string) $definition['definition_hash'] . '|' . microtime(true)),
            'patch_id' => (string) $definition['id'],
            'definition_hash' => (string) $definition['definition_hash'],
            'state' => $state,
            'fingerprint' => CloudflarePolicy::fingerprint($audit),
            'change' => $change,
            'created_at' => time(),
        ], false);
        do_action('shieldx_audit_event', 'info', 'virtual_patch.cloudflare_preview_created', ['patch_id' => (string) $definition['id']], ['time' => gmdate('c')]);
        $this->redirect('virtual_patch_preview_ready');
    }

    public function apply(): void
    {
        $this->assertAdmin();
        check_admin_referer(self::NONCE_APPLY);
        if (empty($_POST['confirm_apply'])) {
            $this->redirect('virtual_patch_confirmation_required');
        }
        $preview = get_option(self::PREVIEW_OPTION, []);
        if (!is_array($preview) || time() - (int) ($preview['created_at'] ?? 0) > self::PREVIEW_TTL) {
            $this->redirect('virtual_patch_preview_expired');
        }
        $record = $this->record((string) ($preview['patch_id'] ?? ''));
        $definition = is_array($record) && isset($record['definition']) && is_array($record['definition']) ? $record['definition'] : [];
        if ($record === null || !$this->recordMayEnforce($record)
            || !hash_equals((string) ($preview['definition_hash'] ?? ''), (string) ($definition['definition_hash'] ?? ''))
            || (string) ($preview['state'] ?? '') !== (string) ($record['state'] ?? '')) {
            $this->redirect('virtual_patch_preview_stale');
        }
        $settings = CloudflareSettings::fromWordPress();
        $client = new CloudflareApiClient($settings->token());
        $audit = $client->audit($settings->zoneId());
        if (empty($audit['ok']) || !hash_equals((string) ($preview['fingerprint'] ?? ''), CloudflarePolicy::fingerprint($audit))) {
            $this->redirect('virtual_patch_preview_stale');
        }
        $change = isset($preview['change']) && is_array($preview['change']) ? $preview['change'] : [];
        $repository = CloudflareRepository::fromWordPress();
        $snapshotResult = $repository->createSnapshot([
            'zone_id' => $settings->zoneId(),
            'summary' => 'Virtual patch ' . (string) $definition['id'],
            'operations' => [],
        ]);
        if (empty($snapshotResult['ok'])) {
            $this->redirect('virtual_patch_apply_failed');
        }
        $snapshot = $repository->snapshot((string) $snapshotResult['id']);
        $result = $client->applyChange($settings->zoneId(), $change);
        if (empty($result['ok'])) {
            $snapshot['status'] = 'failed';
            $snapshot['failure'] = (string) ($result['message'] ?? 'Cloudflare rejected the virtual patch rule.');
            $repository->saveSnapshot($snapshot);
            $this->redirect('virtual_patch_apply_failed');
        }
        $snapshot['status'] = 'applied';
        $snapshot['operations'] = [[
            'type' => 'created_rule',
            'phase' => (string) ($change['phase'] ?? ''),
            'ruleset_id' => (string) ($result['ruleset_id'] ?? ''),
            'rule_id' => (string) ($result['result']['id'] ?? ''),
            'result' => 'applied',
        ]];
        $repository->saveSnapshot($snapshot);
        delete_option(self::PREVIEW_OPTION);
        do_action('shieldx_audit_event', 'info', 'virtual_patch.cloudflare_applied', ['patch_id' => (string) $definition['id'], 'snapshot_id' => (string) $snapshotResult['id']], ['time' => gmdate('c')]);
        $this->redirect('virtual_patch_applied');
    }

    public function render(): void
    {
        $records = (new VirtualPatchRepository())->installedRecords();
        $compatible = [];
        foreach ($records as $record) {
            $definition = is_array($record) && isset($record['definition']) && is_array($record['definition']) ? $record['definition'] : [];
            if (is_array($record) && $this->recordMayEnforce($record) && $this->compatible($definition)) {
                $compatible[] = $record;
            }
        }
        $preview = get_option(self::PREVIEW_OPTION, []);
        ?>
        <section class="shieldx-grid shieldx-grid--two" style="margin-top:24px">
            <article class="shieldx-panel shieldx-panel--full">
                <div class="shieldx-section-title"><div><span class="shieldx-kicker">Virtual patching</span><h2>Threat Intelligence edge rules</h2></div></div>
                <p>Only signed definitions with an explicit Cloudflare matcher appear here. Audit and preview happen before a separate confirmed apply.</p>
                <?php if ($compatible === []) : ?>
                    <p class="shieldx-empty">No approved local virtual patch has a compatible Cloudflare matcher.</p>
                <?php else : ?>
                    <?php foreach ($compatible as $record) : $definition = (array) $record['definition']; ?>
                        <div class="shieldx-cloudflare-control-row">
                            <strong><?php echo esc_html((string) ($definition['title'] ?? $definition['id'])); ?></strong>
                            <span><?php echo esc_html('Local state: ' . (string) ($record['state'] ?? 'monitor')); ?></span>
                            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
                                <?php wp_nonce_field(self::NONCE_PREPARE); ?>
                                <input type="hidden" name="action" value="shieldx_cloudflare_virtual_patch_prepare">
                                <input type="hidden" name="patch_id" value="<?php echo esc_attr((string) $definition['id']); ?>">
                                <button type="submit" class="button">Audit and preview</button>
                            </form>
                        </div>
                    <?php endforeach; ?>
                <?php endif; ?>
                <?php if (is_array($preview) && !empty($preview['patch_id']) && time() - (int) ($preview['created_at'] ?? 0) <= self::PREVIEW_TTL) : ?>
                    <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" style="margin-top:16px">
                        <?php wp_nonce_field(self::NONCE_APPLY); ?>
                        <input type="hidden" name="action" value="shieldx_cloudflare_virtual_patch_apply">
                        <label><input type="checkbox" name="confirm_apply" value="1" required> I reviewed the current Cloudflare audit and approve this SHIELD-X-owned rule.</label>
                        <p><button type="submit" class="button button-primary">Apply reviewed edge patch</button></p>
                    </form>
                <?php endif; ?>
            </article>
        </section>
        <?php
    }

    /** @return array<string,mixed>|null */
    private function record(string $id): ?array
    {
        $records = (new VirtualPatchRepository())->installedRecords();

        return isset($records[$id]) && is_array($records[$id]) ? $records[$id] : null;
    }

    /** @param array<string,mixed> $record */
    private function recordMayEnforce(array $record): bool
    {
        return in_array((string) ($record['state'] ?? ''), ['challenge', 'block'], true);
    }

    private function assertAdmin(): void
    {
        if (!current_user_can(defined('SHIELDX_MANAGE_CAPABILITY') ? (string) SHIELDX_MANAGE_CAPABILITY : 'manage_options')) {
            wp_die('You do not have permission to manage SHIELD-X Cloudflare.');
        }
    }

    private function redirect(string $notice): void
    {
        wp_safe_redirect(add_query_arg('shieldx_cloudflare', $notice, admin_url('admin.php?page=' . CloudflarePlugin::PAGE)));
        exit;
    }
}
