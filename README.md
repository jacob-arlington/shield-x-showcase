# SHIELD-X (Xerotact): showcase

> **Showcase copy.** This is a public snapshot of the SHIELD-X 2.7.13 Core plugin, a WordPress security plugin I designed and built end to end, from product concept and UX to architecture, code, testing and release. The production repository is private. This copy does not include the production repository's commit history, and the commercial add-ons, the licensing module, internal security reviews and deployment tooling have been removed, so it is **not meant to be built or installed as-is**. The product is live at **[xerotact.com](https://xerotact.com/)**.
>
> Built by **[Amirreza Vossough (Jacob A.)](https://github.com/jacob-arlington)**, Product Builder & Design Engineer.

![SHIELD-X admin](screenshot/screenshot-1.png)

## What I built

- **Product and UX:** a shared-hosting-first security product for WordPress site owners who aren't security experts, including a setup assistant, a plain-language issue tracker, and safe-by-default hardening with restore points.
- **Web application firewall (WAF):** a rule catalog, request rate limiting, login brute-force lockouts and two-factor authentication.
- **Scanners:** a local file and malware scanner, a database scanner, and a vulnerability scanner that checks against public vulnerability feeds.
- **Recovery:** restore points and update safety, so changes can be rolled back.
- **Add-on architecture:** Core supports separately packaged commercial add-ons (AI prioritisation, Cloudflare, notifications, Pulse, recovery, scheduler, threat intelligence, updates) with signed update packages. Their source code is private and not included here.
- **Engineering quality:** PHP 7.4–8.3 compatible, PHPUnit unit tests, Playwright browser tests, PHPStan and PHPCS, all running in a Dockerised WordPress/MySQL dev stack.
- **AI-assisted workflow:** designed, specified and built with AI coding agents as an engineering partner.

**Stack:** PHP · WordPress APIs · JavaScript · Docker · MySQL · PHPUnit · Playwright · Cloudflare Workers

---

## Original project README

### SHIELD-X WordPress Plugin MVP

SHIELD-X is a shared-hosting-first WordPress security plugin scaffold based on `SHIELD-X_Architecture_v2_Shared_Hosting.md`.

This MVP includes:

- Pinned WordPress PHP 8.3 Apache Docker source from docker-library commit `862322ddbba563563ae63e1dcee31d477626eb8e`.
- Docker Compose services for WordPress, MySQL, WP-CLI, and Composer.
- PHP 7.4-compatible plugin runtime code.
- An add-on registry for separately packaged commercial add-ons (not included in this copy).
- Activation schema installer, file storage, audit logging, WAF controls, local/database/vulnerability scanners, issue tracking, request rate limiting, login brute-force lockouts, admin pages, REST status endpoint, and WP-CLI commands.
- PHPUnit unit tests and smoke scripts that run inside containers.

## Licensing

SHIELD-X is licensed under the GNU General Public License, version 3 only (GPL-3.0-only). The verbatim license text is in [LICENSE](LICENSE). Third-party notices for bundled material are in [THIRD_PARTY.txt](THIRD_PARTY.txt).

## Quickstart

```powershell
Copy-Item .env.example .env
.\scripts\dev-up.ps1
```

Open https://localhost:8080 and sign in with the credentials from `.env`.

## Common Commands

```powershell
# Start or rebuild the local WordPress stack
.\scripts\dev-up.ps1

# Install WordPress and activate SHIELD-X
.\scripts\install-wordpress.ps1

# Run syntax checks, PHPUnit, WP-CLI status, and REST status smoke check
.\scripts\smoke.ps1

# Run Playwright browser smoke checks against the local WP admin
.\scripts\test-playwright.ps1

# Select and run only the tests needed for current changed paths
.\scripts\test-impact.ps1

# Preview the selected tests for explicit paths without running them
.\scripts\test-impact.ps1 -DryRun src/plugin/includes/Security/LoginSecurity.php src/plugin/assets/js/admin.js

# Verify uninstall cleanup
.\scripts\test-uninstall.ps1

# Build the installable plugin ZIP. This first checks and renews the private feed if due.
.\scripts\package-plugin.ps1

# Refresh pinned upstream WordPress Docker files
.\scripts\refresh-upstream.ps1
```

`test-impact.ps1` auto-detects changed files from Git when metadata is available. In exported or copied trees without usable `.git` metadata, pass explicit paths as shown above.

Packaging and submission checks can publish a due [private feed renewal](scripts/threat-intelligence/README.md#private-renewal-before-build), including when reached through smoke tests. Use the dry run above to preview test selection without building.

For WordPress.org submission or manual upload, use only `dist\xerotact-shield-x-security.zip`. The WordPress.org package does not bundle or install recovery helper files; those live in private add-ons when needed.

## Public Interfaces

- REST: `GET /wp-json/shield-x/v2/status`
- WP-CLI: `wp shield-x status`, `wp shield-x scan ...`, `wp shield-x db ...`, `wp shield-x waf ...`, `wp shield-x lockdown ...`, and `wp shield-x log ...`
- Admin: `WP Admin -> SHIELD-X`, with submenus for Setup, Overview, Firewall, Login Security, Malware/Virus, Hardening, Lockdown, Activity, Log Rotation, and System.

The REST endpoint requires an authenticated administrator. The smoke script verifies it with `rest_do_request` under an admin user.

## Setup Assistant

The Setup submenu is the first SHIELD-X admin section. It gives administrators a baseline checklist and an Overview progress indicator for system readiness, WAF baseline, login security, recovery URL, first scan, scheduled scans, hardening, restore points, and log rotation. Optional advanced steps cover Lockdown and the opt-in Visitor Profiler.

## Compatibility Checks

The System submenu includes a compatibility report for SHIELD-X. It lists PHP version, WordPress version, writable storage, required PHP functions, PHP extensions, optional accelerators such as Redis/APCu/inotify, and per-module readiness so an administrator can see which SHIELD-X features are ready, degraded, or missing dependencies.

## WAF Rule Catalog

The bundled PHP WAF rule catalog is SHIELD-X managed and tuned for common WordPress request-hardening signals. It ships as local PHP patterns, does not download remote rule feeds, and does not require any external WAF runtime. The WordPress.org build runs as a pure plugin after WordPress starts loading; optional pre-WordPress helpers are private Recovery add-on functionality. Matched scores are diagnostic unless an administrator enables advanced score thresholds.

## Local Scanner

The Malware/Virus submenu runs a SHIELD-X-owned quick scanner that builds a first local file baseline and reports active issues in the existing `shieldx_scans`, `shieldx_files`, and `shieldx_threats` tables. Scans are incremental: SHIELD-X checks file modified time first, hashes only files whose modified time changed, and runs content rules only for new files or files whose hash changed.

The admin can choose scan areas with folder cards. Site root, WordPress core admin files, WordPress core includes, plugins, themes, uploads, MU plugins, and other `wp-content` are selected by default, and each card shows the current file count for that folder. SHIELD-X tracks all discovered files in selected areas, while content heuristics read only text-like files. The first pass checks for sensitive backup/config files, executable PHP in uploads, public metadata files, encoded dynamic execution, request-driven command execution, obfuscation patterns, and file hash changes from the previous baseline.

File and database scans are intentionally local and non-destructive until the administrator chooses a remediation action. Remediation creates a restore point first for high-risk file/database changes.

## Vulnerability Scanner

The Vulnerability Scanner section inventories WordPress core, plugins, themes, PHP, the detected web/database server, and common runtime libraries such as curl, ImageMagick, Redis, Memcached, and SQLite. It checks WordPress.org update metadata, flags stale or abandoned components, highlights risky version gaps, and matches installed versions against a vulnerability feed.

The default feed is the keyless WPVulnerability API, including its core, plugin, theme, and runtime software endpoints. SHIELD-X can also use a custom SHIELD-X JSON feed. Feed data is cached under `wp-content/uploads/.shield-x/cache/`; live feeds auto-refresh when the cache is empty, from a different source, or older than 12 hours. High/critical, actively exploited, automatable, public-exploit, or unfixed advisories create virtual-patch recommendations for WAF tuning.

## Restore Points and Update Safety

The Malware/Virus page includes Restore Points for full pre-change snapshots. A restore point includes critical WordPress files plus a JSON database backup, with shared-hosting caps on file count and total bytes.

SHIELD-X creates restore points before core-file replacement, file quarantine, protected config cleanup, database remediation, database backup restore, Lockdown enable/reapply/disable, and WordPress core/plugin/theme update flows. During updates, SHIELD-X suspends Lockdown, reapplies it after success, and attempts restore-point rollback after failed install hooks.

Restore point policy is included in SHIELD-X settings export/import. Runtime restore-point history and backup contents are intentionally local to each site and are not exported.

Useful WP-CLI commands:

```bash
wp shield-x db backup
wp shield-x db backups
wp shield-x db restore <backup-id>
wp shield-x db restore-point --reason=before-maintenance
wp shield-x db restore-points
wp shield-x db restore-point-restore <restore-id>
```

If wp-admin is inaccessible but WordPress still loads through WP-CLI, an administrator can restore a setup-only point using an SSH or hosting terminal:

```bash
wp shield-x db restore-points --user=<administrator>
wp shield-x db restore-setup start <restore-id> --user=<administrator>
wp shield-x db restore-setup step --user=<administrator>
```

Repeat the step command until it reports completed; `restore-setup status` shows progress, and `restore-setup resume` resumes a paused job. Review the current site state before using `restore-setup acknowledge` for an uncertain result. The setup point covers only settings, visitor events, and managed file changes affected by setup. This route requires WordPress and the plugin to load; it cannot repair a broken PHP or WordPress bootstrap.

## Stealth Hardening

SHIELD-X can suppress common WordPress signature leaks and gate `wp-admin` / `wp-login.php` behind an admin keyword. The default keyword is:

```text
secretpath
```

When the admin gate is enabled, enter through:

```text
/wp-admin/?secretpath
```

Direct `/wp-admin/` and `/wp-login.php` requests without the keyword cookie return a plain 404 response. `admin-ajax.php` and `admin-post.php` stay available for WordPress compatibility.

The Hardening page also reports PHP `disable_functions` coverage for high-risk process execution helpers such as `exec`, `shell_exec`, `system`, `passthru`, `proc_open`, and `popen`. This directive is `PHP_INI_SYSTEM`, so SHIELD-X shows the recommended `php.ini`, hosting panel, or Docker `conf.d` line but does not pretend it can toggle the setting from WordPress at runtime. Do not use `.user.ini` for this directive; apply it at the server/container PHP configuration level and reload PHP.

## Rate Limiting and Login Protection

The Hardening submenu includes shared-hosting-safe request rate limiting backed by `wp-content/uploads/.shield-x/cache/rate-limit-state.json`. General request limits default to log-only mode, while login brute-force protection can enforce timed lockouts for repeated failures against the same IP and username pair.

## Notes

The local Docker image uses PHP 8.3 to match the requested WordPress image source. Runtime plugin code is written for PHP 7.4 compatibility so the shared-hosting target remains intact.
