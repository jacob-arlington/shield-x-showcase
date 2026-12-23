# SHIELD-X Main Plugin Handbook Alignment Review

Audit date: 2026-07-23

## Scope

This review covers only the SHIELD-X plugin intended for WordPress.org:

- `src/plugin/`, excluding `src/plugin/addons/`

All add-on implementations, generated ZIP files, the private update server, and
the MU plugin are out of scope. This report assesses source alignment only; it
does not use a generated artifact as the implementation authority.

The review uses the official
[WordPress Plugin Handbook](https://developer.wordpress.org/plugins/),
[Detailed Plugin Guidelines](https://developer.wordpress.org/plugins/wordpress-org/detailed-plugin-guidelines/),
and [Common Issues](https://developer.wordpress.org/plugins/wordpress-org/common-issues/)
as the baseline.

This is a technical review, not legal advice or a guarantee of WordPress.org
approval.

## Verdict

**The main SHIELD-X plugin aligns with the reviewed WordPress Plugin Handbook
requirements within this source-only scope.**

The main plugin now provides WordPress personal-data exporter and eraser
callbacks, uses a 134-character plugin description, exposes its uninstall data
policy on the Cleanup page, and keeps the public readme focused on the submitted
main plugin. Plugin Check, WordPress Coding Standards, PHPCompatibilityWP,
PHPStan, syntax validation, focused tests, and the main-plugin test suite pass
with `src/plugin/addons` excluded.

## Findings

### 1. Personal-Data Export And Erasure

**Priority: high**
**Status: implemented**

`Plugin::registerPrivacyPolicyContent()` correctly registers suggested privacy
policy text with `wp_add_privacy_policy_content()`. The readme also documents
the User Profiler, external services, retention, and locally stored data.

The main plugin now registers:

- `wp_privacy_personal_data_exporters`
- `wp_privacy_personal_data_erasers`

The exporter returns paginated authenticated User Profiler activity,
threat-resolution actions attributed to the user, and non-secret SHIELD-X user
settings. It deliberately excludes 2FA secrets and recovery-code hashes.

The eraser anonymizes User Profiler rows linked to the user, clears
`resolved_by` attribution on threat records, and deletes SHIELD-X user metadata
including 2FA secrets and recovery-code hashes. It reports that security audit
logs are unchanged by the eraser and remain subject to the site's configured
log-retention policy.

Official reference:
[Privacy](https://developer.wordpress.org/plugins/privacy/).

### 2. SHIELD-X-Page Notice Suppression Is Accepted

**Priority: informational**
**Status: accepted scoped behavior**

`Plugin::boot()` registers `AdminPageLoader::suppressForeignAdminNotices()` on
`admin_head`.

On a SHIELD-X screen, that method loops through `admin_notices`,
`all_admin_notices`, `network_admin_notices`, and `user_admin_notices`, then
removes every callback it does not identify as belonging to SHIELD-X. The
`shieldx_suppress_foreign_admin_notices` filter defaults to `true`.

The behavior is guarded by `isShieldXAdminScreen()`. It applies only while an
administrator is viewing a SHIELD-X page and does not suppress notices on the
WordPress Dashboard, Plugins screen, Updates screen, or another plugin's page.
The behavior can also be disabled through the
`shieldx_suppress_foreign_admin_notices` filter.

The project accepts this SHIELD-X-screen-only behavior. Preserve the screen
guard and opt-out filter, and add a focused regression test so suppression
cannot expand to unrelated WordPress admin screens.

### 3. Plugin Header Description

**Priority: medium**
**Status: corrected**

The synchronized plugin-header and readme short description is now 134
characters, within the handbook's 140-character limit.

Current text:

> Shared-hosting security with WAF logging, opt-in enforcement, malware
> scanning, login protection, hardening, backups, and audit tools.

Official reference:
[Header Requirements](https://developer.wordpress.org/plugins/plugin-basics/header-requirements/).

### 4. Uninstall Preserves Plugin Data By Default

**Priority: medium**
**Status: explicit administrator choice**

The plugin has a guarded `uninstall.php`, supports multisite, clears scheduled
tasks, removes the administrator capability, reverts Lockdown, and has tested
full-purge logic.

The default remains non-destructive for delete/reinstall maintenance. The
Cleanup page now exposes **Delete all SHIELD-X data when WordPress deletes the
plugin**. Its description lists the settings, tables, logs, backups, restore
points, and private storage affected by the purge choice. Deactivation remains
non-destructive, and the managed-deployment constant remains supported.

Official reference:
[Uninstall Methods](https://developer.wordpress.org/plugins/plugin-basics/uninstall-methods/).

### 5. Public Readme Scope

**Priority: low**
**Status: corrected**

The public FAQ and changelog no longer describe private add-ons, signing keys,
private update feeds, or update-server packaging. The root and packaged
readmes are synchronized.

## Alignment Matrix

| Area | Status | Main-plugin evidence |
| --- | --- | --- |
| Plugin header | Aligns | Identity, versions, requirements, license, URI, text domain, and domain path are present. The description is 134 characters. |
| Readme metadata | Aligns | Contributor, five tags, stable version, WordPress/PHP requirements, and GPL metadata are present. |
| GPL and third-party licensing | Aligns | GPLv3 text, Cap.js Apache-2.0 notices, Iconoir attribution, and third-party notices are included. |
| Human-readable source | Aligns | Readable Cap.js source and `package.json` are present beside the browser bundle. |
| Namespacing | Aligns | PHP implementation uses the `ShieldX` namespace and SHIELD-X-prefixed hooks, options, tables, and assets. |
| Direct file access | Aligns | Main-plugin PHP entry points use the normal `ABSPATH`/WordPress guards; Plugin Check reports no errors. |
| Activation/deactivation | Aligns | Main-file lifecycle hooks are registered and scheduled/runtime state has cleanup paths. |
| Uninstall | Aligns | Correct `uninstall.php`, multisite support, purge logic, and an explicit Cleanup-page data-deletion policy are present. |
| Capabilities | Aligns | Administration uses `manage_shieldx`, mapped to `manage_options`, with target-user checks where required. |
| Nonces and CSRF | Aligns | Main admin-post handlers have explicit guards. AJAX is authenticated and nonce protected. REST writes require capability and `wp_rest` nonce checks. |
| Public endpoints | Aligns | No `admin_post_nopriv` or `wp_ajax_nopriv` handler is registered. Recovery and external runners use dedicated signed credentials, throttling, and fail-closed checks. |
| Input handling | Aligns by automated evidence | WPCS security rules and Plugin Check pass; upload, recovery, settings import, REST, and scanner boundaries have focused tests. |
| Output escaping | Aligns by automated evidence | WordPress Coding Standards passes across the 91 main-plugin PHP files. |
| REST API | Aligns | Every SHIELD-X REST route has a permission callback; write routes require authorization and a nonce. |
| Database access | Aligns | Tables use the WordPress prefix and `dbDelta()`. Dynamic values use prepared queries or documented identifier handling. |
| WordPress HTTP API | Aligns | External and loopback requests use `wp_remote_get()`, `wp_remote_post()`, or `wp_remote_request()`. |
| External services | Aligns | The readme documents triggers, endpoint families, data sent, optionality, and privacy/terms links. |
| Tracking | Aligns | User Profiler is disabled by default and local. No automatic Xerotact analytics or visitor telemetry path was found. |
| Licensing | Aligns, reviewer-sensitive | License requests are documented. No WAF, scanner, hardening, backup, login-security, or Lockdown feature is gated by license status. |
| Private updater | Aligns in main source | No private update hook, update feed, signature verifier, or updater implementation is present outside the excluded add-on directory. |
| WordPress.org package boundary | Must be release-gated | The public ZIP must contain only the main plugin and must exclude add-ons, private updater code, feeds, signatures, keys, tests, and internal tooling. |
| Remote code | Aligns | Custom feeds are parsed as data. Executable comparison packages are limited to official WordPress.org archives and are not loaded as plugin runtime code. |
| Privacy policy content | Aligns | Suggested policy text is registered with `wp_add_privacy_policy_content()`. |
| Privacy exporter/eraser | Aligns | Both WordPress personal-data hooks are registered; export, erasure, retained-data reporting, and no-match behavior are tested. |
| Cron | Aligns | Scheduled work uses WP-Cron and has deactivation/uninstall cleanup. |
| Internationalization | Aligns with minor polish | Slug and text domain match, JavaScript translations are registered, and a POT file is packaged. Translator-comment warnings remain non-blocking polish. |
| Admin experience | Accepted/scoped | Foreign notices are suppressed only on SHIELD-X screens. Dashboard, Plugins, Updates, and unrelated admin pages remain unaffected; a filter can disable the behavior. |
| PHP support | Aligns | Main plugin passes PHPCompatibilityWP for PHP 7.4 and newer. |

## Fresh Validation

The following checks were run directly against the current main-plugin source
with `src/plugin/addons` excluded:

### WordPress Plugin Check

```text
Success: Checks complete. No errors found.
```

Command:

```powershell
docker compose run --rm wpcli plugin check xerotact-shield-x-security --slug=xerotact-shield-x-security --mode=new --format=strict-json --exclude-directories=addons
```

## WordPress.org Package Boundary

Source alignment does not prove that the generated WordPress.org artifact has
the correct boundary. Before upload, inspect the exact
`dist/xerotact-shield-x-security.zip` produced by the release gate and confirm:

- Root directory: `xerotact-shield-x-security/`
- No `addons/` directory or paid extension PHP
- No private updater implementation, update feed, or update-server files
- No package signatures, signing metadata, or private key-like files
- No tests, fixtures, scripts, internal review notes, or scratch files
- `readme.txt` and `uninstall.php` are present
- Readable Cap.js source and required third-party notices/licenses are present
- The ZIP contains the current version and a synchronized `Stable tag`

This boundary is important because a WordPress.org directory plugin must not
use its own updater to install code from outside WordPress.org. The private
`shieldx-updates` add-on and private update infrastructure must remain outside
the public ZIP.

Official references:
[Detailed Plugin Guidelines](https://developer.wordpress.org/plugins/wordpress-org/detailed-plugin-guidelines/)
and [Common Issues](https://developer.wordpress.org/plugins/wordpress-org/common-issues/).

### WordPress Coding Standards

```text
91 / 91 PHP files passed
```

The run used the repository security-focused PHPCS rules and ignored
`src/plugin/addons`.

### PHP Compatibility And Syntax

- PHPCompatibilityWP for PHP 7.4 and newer: passed
- PHPStan against the main plugin source: passed with no errors
- PHP syntax check for main-plugin PHP files: passed

### Main-Plugin Tests

```text
901 tests, 7,214 assertions: passed
```

The add-on registry/lifecycle, add-on implementation, and private update-server
test classes were excluded from this scoped run.

```text
6 focused privacy and uninstall-policy tests, 33 assertions: passed
```

The live WordPress runtime also confirmed that both privacy callbacks are
registered, the default purge policy is off, and a real export callback
completes against the current database schema without exposing record contents.

Automated checks reduce submission risk, but they do not replace a WordPress
Plugins Team review or a manual privacy and data-flow review.

## Full Release Gate

The source-only checks above are current. The complete artifact-producing gate
was not run after these corrections because generated ZIPs and private update
artifacts were outside this task's scope.

Before a WordPress.org upload, run `scripts/submission-check.ps1` against this
exact source state. The complete gate must cover:

- Full repository PHPUnit suite
- PHP 7.4 compatibility checks
- PHPStan WordPress analysis
- WordPress Coding Standards
- Plugin Check in new-submission mode
- Playwright admin tests
- Public package construction and boundary validation
- Uninstall preserve and purge smoke tests
- Notification delivery smoke tests
- Private update-server generation and signing checks outside the public ZIP

Do not reuse the earlier `1,055 tests / 8,018 assertions` result as current
artifact evidence: the source changed after that run.

## Required Before Submission

No source-alignment blocker remains from this scoped review. Before submission:

1. Bump the plugin version for the WordPress.org release and keep `Stable tag`
   synchronized.
2. Run `scripts/submission-check.ps1` against the exact commit intended for
   upload.
3. Inspect the newly generated public ZIP against every package-boundary rule
   above.
4. Reconfirm that the public ZIP contains no paid extension code, updater code,
   update feed, signatures, private keys, or code-download path.
5. Review generated screenshots, translations, and the final readme before SVN
   upload.

## Ongoing Release Rules

- Bump the plugin version for every WordPress.org release and keep `Stable tag`
  synchronized.
- Document every new external service before release, including when it is
  called, what is sent, and links to terms and privacy information.
- Keep optional visitor profiling disabled by default.
- Use WordPress capabilities for authorization and nonces only for CSRF
  protection; a nonce is not authorization.
- Use WordPress HTTP, filesystem, cron, database, REST, escaping, sanitization,
  and translation APIs wherever they apply.
- Include readable source and license notices for every distributed minified or
  bundled third-party component.
- Keep private add-ons and update infrastructure out of the WordPress.org ZIP.
- Run the full submission gate against the exact artifact intended for upload.

## Official References

- [Plugin Handbook](https://developer.wordpress.org/plugins/)
- [Header Requirements](https://developer.wordpress.org/plugins/plugin-basics/header-requirements/)
- [Activation And Deactivation Hooks](https://developer.wordpress.org/plugins/plugin-basics/activation-deactivation-hooks/)
- [Uninstall Methods](https://developer.wordpress.org/plugins/plugin-basics/uninstall-methods/)
- [Plugin Security](https://developer.wordpress.org/plugins/security/)
- [Nonces](https://developer.wordpress.org/apis/security/nonces/)
- [Roles And Capabilities](https://developer.wordpress.org/plugins/users/roles-and-capabilities/)
- [Privacy](https://developer.wordpress.org/plugins/privacy/)
- [HTTP API](https://developer.wordpress.org/plugins/http-api/)
- [Detailed Plugin Guidelines](https://developer.wordpress.org/plugins/wordpress-org/detailed-plugin-guidelines/)
- [Common Issues](https://developer.wordpress.org/plugins/wordpress-org/common-issues/)
