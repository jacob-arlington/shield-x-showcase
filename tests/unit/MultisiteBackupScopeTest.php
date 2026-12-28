<?php

declare(strict_types=1);

namespace {
    function is_multisite(): bool
    {
        return true;
    }

    function is_super_admin(): bool
    {
        return !empty($GLOBALS['shieldx_scope_superadmin']);
    }

    function get_current_blog_id(): int
    {
        return $GLOBALS['shieldx_scope_blog'] ?? 1;
    }

    function get_site($site)
    {
        return in_array((int) $site, [2, 12], true) ? (object) ['blog_id' => (int) $site] : null;
    }

    function get_current_network_id(): int
    {
        return $GLOBALS['shieldx_scope_network'] ?? 1;
    }
}

namespace ShieldX\Tests {
    use PHPUnit\Framework\TestCase;
    use ShieldX\Maintenance\BackupScope;
    use ShieldX\Maintenance\DatabaseBackupManager;
    use ShieldX\Storage\FileStorage;

    final class MultisiteBackupScopeTest extends TestCase
    {
        protected function tearDown(): void
        {
            unset($GLOBALS['shieldx_scope_superadmin'], $GLOBALS['shieldx_scope_blog'], $GLOBALS['shieldx_scope_network']);
        }

        public function testNetworkAuthorityAndTableOwnershipAreSeparateChecks(): void
        {
            $db = $this->database();
            self::assertFalse(BackupScope::currentUserAllowed());
            $GLOBALS['shieldx_scope_superadmin'] = true;
            self::assertTrue(BackupScope::currentUserAllowed());
            self::assertSame(['wp_posts', 'wp_options'], BackupScope::siteTables($db));
            self::assertFalse(BackupScope::allowsTables($db, ['wp_posts', 'wp_2_posts']));
            self::assertFalse(BackupScope::allowsTables($db, ['wp_users']));
            self::assertTrue(BackupScope::allowsTables($db, ['wp_posts']));

            $GLOBALS['shieldx_scope_blog'] = 2;
            self::assertSame(['wp_2_posts', 'wp_2_options'], BackupScope::siteTables($db));
            self::assertFalse(BackupScope::allowsTables($db, ['wp_posts']));
        }

        public function testPluginTablesBelongToTheirSiteAndOtherSitesNeverLeakIn(): void
        {
            $db = $this->listingDatabase([
                'wp_posts', 'wp_options', 'wp_wc_orders', 'wp_users', 'wp_usermeta', 'wp_blogs',
                'wp_1_log', 'wp_12_posts', 'wp_12_wc_orders', 'wp_99_posts', 'wp_sxrp_0123456789',
                'wp_shop_options', 'wp_shop_posts', 'wp_shop_postmeta', 'wp_shop_orders',
            ]);
            self::assertSame(['wp_posts', 'wp_options', 'wp_wc_orders'], BackupScope::siteTables($db));
            // Shared, orphaned and foreign tables are named. Tables of the existing site 12 are simply out of scope.
            self::assertSame([
                'wp_users', 'wp_usermeta', 'wp_blogs', 'wp_1_log', 'wp_99_posts',
                'wp_shop_options', 'wp_shop_posts', 'wp_shop_postmeta', 'wp_shop_orders',
            ], BackupScope::excludedTables($db));
            // A table that no longer exists can still be restored for its own site.
            self::assertTrue(BackupScope::allowsTables($db, ['wp_posts', 'wp_wc_orders', 'wp_removed_plugin']));
            foreach (['wp_users', 'WP_USERS', 'wp_blogs', 'wp_12_posts', 'wp_1_log', 'wp_', 'other_posts'] as $foreign) {
                self::assertFalse(BackupScope::allowsTables($db, ['wp_posts', $foreign]), $foreign);
            }

            $GLOBALS['shieldx_scope_blog'] = 1;
            $db = $this->listingDatabase(['wp_1_posts', 'wp_1_orders', 'wp_12_posts', 'wp_12_orders', 'wp_users'], 'wp_1_');
            self::assertSame(['wp_1_posts', 'wp_1_orders'], BackupScope::siteTables($db));
            self::assertTrue(BackupScope::allowsTables($db, ['wp_1_orders']));
            self::assertFalse(BackupScope::allowsTables($db, ['wp_12_orders']));
            self::assertFalse(BackupScope::allowsTables($db, ['wp_posts']));

            $manager = new DatabaseBackupManager($this->listingDatabase(['wp_posts', 'wp_wc_orders', 'wp_users']), new FileStorage(sys_get_temp_dir()));
            $notice = new \ReflectionMethod(DatabaseBackupManager::class, 'scopeNotice');
            if (PHP_VERSION_ID < 80100) {
                $notice->setAccessible(true);
            }
            self::assertStringContainsString('wp_users', $notice->invoke($manager));
            self::assertStringNotContainsString('wp_wc_orders', $notice->invoke($manager));
        }

        public function testIssue1438AnotherPrefixHidesNoTableOfTheNetworkSite(): void
        {
            $db = $this->listingDatabase([
                'wp_posts', 'wp_options', 'wp_term_relationships', 'wp_term_taxonomy', 'wp_wc_orders',
                'wp_term_options', 'wp_term_posts', 'wp_term_postmeta', 'wp_term_orders',
                'wp_wc_options', 'wp_wc_posts', 'wp_wc_postmeta',
            ]);
            self::assertSame(['wp_posts', 'wp_options', 'wp_term_relationships', 'wp_term_taxonomy', 'wp_wc_orders'], array_slice(BackupScope::siteTables($db), 0, 5));
            self::assertSame(['wp_wc_orders'], array_values(array_intersect(BackupScope::unclearTables($db), ['wp_wc_orders', 'wp_term_relationships', 'wp_term_orders'])));
            self::assertContains('wp_term_orders', BackupScope::excludedTables($db));
            self::assertNotContains('wp_term_taxonomy', BackupScope::excludedTables($db));
        }

        public function testServersThatFoldTableNamesListTheTablesOfAPrefixWithCapitals(): void
        {
            $tables = ['wpx_posts', 'wpx_options', 'wpx_wc_orders', 'wpx_users', 'wpx_2_posts', 'wpx_99_posts',
                'wpx_shop_options', 'wpx_shop_posts', 'wpx_shop_postmeta', 'wpy_posts'];
            foreach (['1', '2'] as $folds) {
                $db = $this->listingDatabase($tables, 'WpX_', 'WpX_', $folds);
                self::assertSame(['WpX_posts', 'WpX_options', 'WpX_wc_orders'], BackupScope::siteTables($db));
                self::assertTrue(BackupScope::allowsTables($db, BackupScope::siteTables($db)));
                self::assertSame(['WpX_users', 'WpX_99_posts', 'WpX_shop_options', 'WpX_shop_posts', 'WpX_shop_postmeta'], BackupScope::excludedTables($db));
                $GLOBALS['shieldx_scope_blog'] = 2;
                self::assertSame(['WpX_2_posts'], BackupScope::siteTables($this->listingDatabase($tables, 'WpX_2_', 'WpX_', $folds)));
                $GLOBALS['shieldx_scope_blog'] = 1;
            }
            // A case-sensitive server can hold a second installation with the same letters. Its tables stay out.
            $db = $this->listingDatabase(array_merge(['WpX_posts'], $tables), 'WpX_', 'WpX_', '0');
            self::assertSame(['WpX_posts'], BackupScope::siteTables($db));
            self::assertFalse(BackupScope::allowsTables($db, ['wpx_posts']));
            self::assertSame(['wpx_posts', 'WpX_a'], BackupScope::configuredNames($db, ['wpx_posts', 'WpX_a']));
        }

        public function testForeignKeysToAnotherSiteAreCheckedLiveOrNamed(): void
        {
            $names = ['wp_posts', 'wp_nw_shared', 'wp_users', 'wp_2_posts', 'wp_2_link', 'wp_2_part'];
            $link = static function (string $child, string $parent): array {
                return ['child_local' => 1, 'child_name' => $child, 'parent_local' => 1, 'parent_name' => $parent,
                    'fk_name' => 'lk', 'child_column' => 's', 'parent_column' => 'id'];
            };
            $call = static function (object $db, string $method, array $arguments = []) {
                $target = new \ReflectionMethod(DatabaseBackupManager::class, $method);
                if (PHP_VERSION_ID < 80100) {
                    $target->setAccessible(true);
                }
                return $target->invokeArgs(new DatabaseBackupManager($db, new FileStorage(sys_get_temp_dir())), $arguments);
            };
            // Site 2 holds the referring table: its rows are compared with the live table of the other site.
            $GLOBALS['shieldx_scope_blog'] = 2;
            $db = $this->listingDatabase($names, 'wp_2_');
            $db->links = [$link('wp_2_link', 'wp_nw_shared'), $link('wp_2_part', 'wp_users')];
            $keys = $call($db, 'foreignKeys', [['wp_2_posts', 'wp_2_link', 'wp_2_part']]);
            self::assertSame([true, true], array_column($keys, 'live_parent'));
            self::assertContains('wp_nw_shared', $call($db, 'sharedNetworkTables'));
            $notice = $call($db, 'scopeNotice');
            self::assertStringContainsString('must still hold the related rows when you restore this backup: wp_2_link (wp_nw_shared).', $notice);
            self::assertStringNotContainsString('wp_2_part (', $notice);
            // A linked table of the same site, a leftover recovery copy and another database are still refused.
            $foreign = ['parent_local' => 0] + $link('wp_2_link', 'elsewhere');
            foreach ([$link('wp_2_link', 'wp_2_part'), $link('wp_2_link', 'wp_nw_sxrp_0123456789'), $foreign] as $row) {
                $db->links = [$row];
                try {
                    $call($db, 'foreignKeys', [['wp_2_posts', 'wp_2_link']]);
                    self::fail('The selection must be refused for ' . $row['parent_name']);
                } catch (\RuntimeException $error) {
                    self::assertStringContainsString('Table wp_2_link is linked to table ' . $row['parent_name'], $error->getMessage());
                }
            }

            // Site 1 owns the referenced table. Replacing it would break the other site.
            $GLOBALS['shieldx_scope_blog'] = 1;
            $db = $this->listingDatabase($names);
            $db->links = [$link('wp_2_link', 'wp_nw_shared')];
            self::assertStringContainsString('leave these tables out when you restore this backup: wp_nw_shared (wp_2_link).', $call($db, 'scopeNotice'));
            self::assertNotContains('wp_2_link', $call($db, 'sharedNetworkTables'));
            self::assertSame([], $call($db, 'foreignKeys', [['wp_posts']]));
            $this->expectExceptionMessage('Table wp_nw_shared is linked to table wp_2_link by a foreign key, but wp_2_link is not selected. Select both tables, or leave wp_nw_shared out');
            $call($db, 'foreignKeys', [['wp_posts', 'wp_nw_shared']]);
        }

        public function testBackupSignatureAndTableSetAreBoundToTheSiteAndNetwork(): void
        {
            $file = tempnam(sys_get_temp_dir(), 'shieldx-multisite-');
            self::assertIsString($file);
            $id = 'db-20261211-123456-1234567890abcdef1234567890abcdef';
            $manager = new DatabaseBackupManager($this->database(), new FileStorage(dirname($file)));
            $sign = new \ReflectionMethod(DatabaseBackupManager::class, 'signPayload');
            if (PHP_VERSION_ID < 80100) {
                $sign->setAccessible(true);
            }
            $archive = ['backup_id' => $id, 'tables' => [['name' => 'wp_posts']]];
            $archive['signature'] = ['value' => $sign->invoke($manager, $archive)];

            try {
                file_put_contents($file, wp_json_encode($archive));
                self::assertTrue($manager->verifyDownloadedArchive($file, $id, 'json'));
                $GLOBALS['shieldx_scope_network'] = 2;
                self::assertFalse($manager->verifyDownloadedArchive($file, $id, 'json'));
                $GLOBALS['shieldx_scope_network'] = 1;
                $GLOBALS['shieldx_scope_blog'] = 2;
                self::assertFalse($manager->verifyDownloadedArchive($file, $id, 'json'));

                $GLOBALS['shieldx_scope_blog'] = 1;
                $archive['tables'][] = ['name' => 'wp_2_posts'];
                $archive['signature'] = ['value' => $sign->invoke($manager, $archive)];
                file_put_contents($file, wp_json_encode($archive));
                self::assertFalse($manager->verifyDownloadedArchive($file, $id, 'json'));
            } finally {
                unlink($file);
            }
        }

        private function listingDatabase(array $tables, string $prefix = 'wp_', string $base = 'wp_', string $folds = '0'): object
        {
            return new class($tables, $prefix, $base, $folds) {
                public $prefix;
                public $base_prefix;
                public $last_error = '';
                public $links = [];
                private $names;
                private $folds;

                public function __construct(array $names, string $prefix, string $base, string $folds)
                {
                    $this->names = $names;
                    $this->prefix = $prefix;
                    $this->base_prefix = $base;
                    $this->folds = $folds;
                }

                public function get_var(string $query): string
                {
                    return $this->folds;
                }

                public function tables(string $scope, bool $prefixed = true): array
                {
                    $result = [];
                    foreach (['users', 'usermeta', 'blogs', 'site'] as $name) {
                        $result[$name] = $prefixed ? $this->base_prefix . $name : $name;
                    }
                    return $result;
                }

                public function esc_like(string $value): string
                {
                    return addcslashes($value, '_%\\');
                }

                public function prepare(string $sql, string $like): string
                {
                    return stripslashes(substr($like, 0, -1));
                }

                public function get_results(string $prefix, $format = null): array
                {
                    if (strpos($prefix, 'KEY_COLUMN_USAGE') !== false) {
                        return $this->links;
                    }
                    $rows = [];
                    foreach ($this->names as $name) {
                        // SHOW TABLES LIKE ignores case, also on a server with case-sensitive names.
                        if (stripos($name, $prefix) === 0) {
                            $rows[] = [$name, 'BASE TABLE'];
                        }
                    }
                    $rows[] = [$prefix . 'a_view', 'VIEW'];
                    return $rows;
                }
            };
        }

        private function database(): object
        {
            return new class {
                public function tables(string $scope, bool $prefixed, int $blogId): array
                {
                    $prefix = $blogId === 1 ? 'wp_' : 'wp_' . $blogId . '_';
                    return ['posts' => $prefix . 'posts', 'options' => $prefix . 'options'];
                }
            };
        }
    }
}
