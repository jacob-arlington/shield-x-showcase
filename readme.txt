=== Xerotact SHIELD-X Security ===
Contributors: xerotact
Tags: security, firewall, malware scanner, login security, hardening
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 2.9.5
License: GPLv3
License URI: https://www.gnu.org/licenses/gpl-3.0.html

Local-first WordPress security for shared hosting: PHP firewall, malware and vulnerability scans, 2FA, hardening, backups and restore points.

== Description ==

**Xerotact SHIELD-X Security is a free, local-first WordPress security plugin built for shared hosting.** The core plugin includes a PHP firewall (WAF), malware and vulnerability scans, two-factor authentication (2FA), login protection, hardening, database backups and restore points. You can use these features without a paid license or a cloud account. SHIELD-X is made by [XEROTACT](https://xerotact.com/about/).

SHIELD-X gives you a clearer way to protect your WordPress site without turning security into a server-admin job. From one workspace, you can see what is happening, spot what needs attention, and take practical next steps with confidence.

Start with the guided Setup Assistant, then choose the protections that fit your site. SHIELD-X is built for everyday WordPress sites and shared hosting: it works with normal WordPress tools, starts conservatively, and lets you review what it finds before you enable stronger actions.

= What you get with the free SHIELD-X plugin =

* A guided security baseline that helps you get protected quickly.
* A firewall that watches suspicious traffic in Log only mode first, with temporary and permanent blocking available when you are ready.
* Malware, changed-file, database, and vulnerability scans that help you find issues before they become bigger problems.
* Login protection with rate limits, 2FA, human challenges, and recovery controls.
* Practical hardening for safer file access, security headers, and common WordPress attack surfaces.
* Restore points and database backups before important changes, plus clear activity and security-posture views to help you stay in control.

= Eight optional premium add-ons =

The [Annual plan](https://xerotact.com/product/shield-x-subscription/) and the one-time [Lifetime license](https://xerotact.com/product/shield-x-lifetime/) each include all eight premium add-ons for one WordPress site.

* **AI Gateway** explains a selected finding or prepares a security report when you ask, using your own OpenRouter account.
* **Threat Intelligence** downloads new firewall rules from a signed feed. New rules start in monitor mode and can block traffic only after you approve them.
* **Notifications** sends immediate security alerts or groups events into email digests.
* **Cloudflare** audits a connected zone and lets you review and apply changes to its security settings.
* **Pulse** monitors uptime, speed, content changes, traffic, email and WordPress cron health.
* **Recovery** provides an isolated workflow for incident recovery and full-site restores.
* **Scheduler** manages recurring SHIELD-X tasks using WordPress cron or system cron.
* **Updates** lets you check for and install licensed add-on updates in WordPress.

= Your data stays with your site =

SHIELD-X stores its security records locally by default. Optional services and add-ons are clearly disclosed and are used only when an administrator enables or uses the matching feature.

= Guides and documentation =

* [SHIELD-X setup guide](https://xerotact.com/shield-x-setup-guide/)
* [WordPress security for shared hosting](https://xerotact.com/wordpress-security-for-shared-hosting/)
* [How to clean a hacked WordPress site](https://xerotact.com/how-to-clean-a-hacked-wordpress-site/)
* Features: [firewall (WAF)](https://xerotact.com/wordpress-firewall-waf/), [malware scanner](https://xerotact.com/wordpress-malware-scanner/), [vulnerability scanner](https://xerotact.com/wordpress-vulnerability-scanner/), [login security and 2FA](https://xerotact.com/wordpress-login-security-2fa/), [hardening and lockdown](https://xerotact.com/wordpress-hardening-lockdown/), [backups and restore points](https://xerotact.com/wordpress-backup-restore-points/)
* Comparisons: [SHIELD-X vs Wordfence](https://xerotact.com/shield-x-vs-wordfence/), [SHIELD-X vs Solid Security](https://xerotact.com/shield-x-vs-solid-security/), [SHIELD-X vs Sucuri](https://xerotact.com/shield-x-vs-sucuri/)
* [Full changelog](https://xerotact.com/shield-x-changelog/)

== External services ==

SHIELD-X does not send visitor profiler records, WAF logs, scanner findings, database backups, restore points, or site recovery tokens to SHIELD-X.

The following features can contact external services when an administrator uses or enables them.

* **WPVulnerability API**: The Vulnerability Scanner uses WPVulnerability by default when an administrator runs or schedules a vulnerability scan with feed refresh enabled. Requests are sent to `https://www.wpvulnerability.net/core/{version}/`, `https://www.wpvulnerability.net/plugin/{slug}/`, `https://www.wpvulnerability.net/theme/{slug}/`, and software endpoints such as `https://www.wpvulnerability.net/php/{version}/`, `https://www.wpvulnerability.net/apache/{version}/`, or `https://www.wpvulnerability.net/mysql/{version}/` when SHIELD-X can detect those local versions. These requests include the installed WordPress version, installed plugin/theme slugs, and detected runtime component versions in the URL path so SHIELD-X can fetch matching advisory records. No visitor logs, WAF events, database backups, restore points, or recovery tokens are sent. Service information: https://www.wpvulnerability.com/. Privacy information: https://www.wpvulnerability.com/privacy/.
* **Custom JSON feed**: If the administrator enters a custom SHIELD-X advisory feed URL, SHIELD-X downloads JSON from that URL and caches it locally. The site owner is responsible for reviewing the custom feed provider's terms and privacy policy.
* **Xerotact licensing**: If an administrator activates, checks, or deactivates a site license, SHIELD-X uses the Xerotact WC Key Manager API at `https://xerotact.com`. The exact request data is listed in the **Privacy** section below. Service information: https://wckeymanager.com/docs/licensing-api/. Xerotact terms: https://xerotact.com/terms-conditions/. Xerotact privacy policy: https://xerotact.com/privacy-policy/.
* **Cloudflare**: If an administrator connects the optional Cloudflare extension, SHIELD-X sends administrator-selected API requests to `https://api.cloudflare.com/client/v4/` using the administrator's restricted Cloudflare API token. Requests can read the selected zone's security settings and rules, and can write only the individually reviewed changes that the administrator applies. The encrypted token, selected-zone metadata, audit records, and encrypted rollback snapshots stay on the WordPress site. SHIELD-X does not send visitor profiler records, WAF logs, scanner findings, backups, restore points, or recovery tokens to Cloudflare. Service information: https://www.cloudflare.com/. Privacy information: https://www.cloudflare.com/privacypolicy/.
* **Google Drive backup storage**: If an administrator enables Google Drive storage, SHIELD-X uses `https://oauth2.googleapis.com/` and `https://www.googleapis.com/drive/v3/` with the `drive.file` scope. The exact request data is listed in the **Privacy** section below. Each administrator supplies their own Google Cloud OAuth client; SHIELD-X does not bundle shared credentials. Service information: https://developers.google.com/drive/api/guides/about-sdk. Privacy information: https://policies.google.com/privacy.
* **Optional reputation feed**: If the administrator enables Firewall reputation feeds and enters a public HTTPS JSON feed URL, SHIELD-X downloads cached IP, hostname, and user-agent block entries from that URL. Administrators can keep the feature disabled, refresh it manually, and add local allowlist exceptions to control false positives. The site owner is responsible for reviewing the custom feed provider's terms and privacy policy.
* **Optional human challenge**: SHIELD-X uses Cap.js Challenge (Captcha) with a bundled widget and local WordPress verification endpoint by default. Administrators may instead configure their own Cap-compatible endpoint. When enabled for login, password reset, or selected firewall challenge flows, SHIELD-X sends the visitor `cap-token` to the configured endpoint `/siteverify` URL with the saved site secret. Challenge features are disabled by default. Cap project information and source: https://github.com/tiagozip/cap.
* **WordPress.org APIs and release archives**: SHIELD-X uses normal WordPress.org plugin/theme/core update metadata through WordPress APIs during vulnerability inventory checks, and downloads official WordPress release archives and official WordPress.org plugin packages when an administrator requests a core or plugin hash refresh/comparison. After an update, a scan or file review can download the matching official core package, or the package of a plugin whose official hashes the administrator had already prepared. These packages are cached locally to build clean file hashes and reduce scanner false positives. WordPress.org privacy policy: https://wordpress.org/about/privacy/.

The Vulnerability Scanner can be set to **Local cache only** to avoid live advisory feed requests.

= Services used by the premium add-ons =

The premium add-ons come in a separate package that is not part of the WordPress.org download. When they are installed and in use, they can also contact these services:

* **OpenRouter (AI Gateway)**: Connecting an account sends your OpenRouter API key to `https://openrouter.ai` to check the key, usage and available models. When an administrator confirms a review, the evidence shown in the preview is sent to OpenRouter and the selected model provider. Depending on the review, this can be a complete flagged file, or redacted firewall evidence that includes the visitor's IP address. Scans never send files automatically. Terms: https://openrouter.ai/terms. Privacy information: https://openrouter.ai/privacy.
* **Xerotact update server (Threat Intelligence and Updates)**: These add-ons send the license key, this site's instance URL and the add-on version to `https://xerotact.com/update-server/`. Threat Intelligence checks every six hours and also sends the identifier of each rule set it requests. Xerotact terms: https://xerotact.com/terms-conditions/. Xerotact privacy policy: https://xerotact.com/privacy-policy/.
* **Cloudflare Easy Setup (Cloudflare)**: When an administrator starts Easy Setup, the license key, this site's instance and callback URLs, and short-lived sign-in values are sent to `https://connect.xerotact.com`. The add-on then exchanges the authorization with `https://dash.cloudflare.com`. Cloudflare access tokens are not sent to Xerotact. The Cloudflare and Xerotact terms and privacy links above apply.

== Bundled third-party code ==

SHIELD-X bundles the Cap.js browser widget for the optional Human Challenge feature so the challenge can run without loading JavaScript or CSS from a CDN. The bundled runtime file is `assets/vendor/cap/cap.min.js`, based on `cap-widget` 0.1.56 from https://github.com/tiagozip/cap. Readable upstream `cap-widget` source is included under `assets/vendor/cap/cap-widget-src/` for reviewer verification. The upstream GitHub README says: "This project is licensed under the Apache-2.0 License, please see the LICENSE file for details." SHIELD-X patches the browser bundle only to remove upstream CDN fallbacks; upstream attribution is preserved in the bundled JavaScript header, `assets/vendor/cap/NOTICE.md`, `assets/vendor/cap/LICENSE-CAP-WIDGET.txt`, and `assets/vendor/cap/LICENSE-APACHE-2.0.txt`.

SHIELD-X is licensed GPLv3-only because the bundled Apache-2.0 Cap.js component is GPLv3-compatible. The complete GNU GPL version 3 text is included in `LICENSE`.

Third-party notices for the bundled Cap.js and Iconoir material are included in `THIRD_PARTY.txt`; component-specific Cap.js notices remain under `assets/vendor/cap/`.

== Privacy ==

SHIELD-X stores security data locally in your WordPress database and private SHIELD-X storage. It prefers a `SHIELDX_STORAGE_DIR` path or an outside-webroot `shield-x-storage` directory and falls back to `wp-content/uploads/.shield-x/` only when outside-webroot storage is unavailable.

By default, the optional User Profiler is disabled. If a site administrator enables it, SHIELD-X sets a first-party `shieldx_visitor` cookie and stores recent request metadata locally for security review. Stored metadata can include visitor identifier, IP address, country header when provided by a proxy or CDN, browser label, user agent, URL path, redacted query string, referrer, admin-surface flag, logged-in user ID, and visit time. The profiler retention period is 30 days. Anonymous public GET requests are sampled so busy front-end traffic does not write a row for every visit.

SHIELD-X registers with the WordPress personal-data export and erasure tools. Exports can include authenticated User Profiler activity, threat-resolution actions attributed to the user, and non-secret SHIELD-X user settings. Two-factor secrets and recovery-code hashes are never exported.

Erasure anonymizes User Profiler rows linked to the user, removes user attribution from resolved threat records, and deletes SHIELD-X user metadata including two-factor secrets and recovery-code hashes. Security audit logs are not changed by the eraser and remain subject to the site's configured log-retention policy. WordPress reports that retained-data status during erasure.

### External-service data

SHIELD-X contacts the following services only when an administrator uses or enables the corresponding optional feature:

* **`xerotact.com` license API**: activation, validation, and deactivation requests send the license action, activation code, this site's instance URL, and a `SHIELD-X/{version}` user-agent. When an activation code is stored, SHIELD-X automatically re-checks its status at most once per day and once per admin session on SHIELD-X pages; these checks send the same data as a manual license check. It does not send visitor profiler records, WAF events, scanner findings, backup or restore-point contents, recovery tokens, or WordPress user data.
* **`oauth2.googleapis.com`**: Google Drive device authorization sends the administrator-configured OAuth client ID and requested `drive.file` scope. Completing device authorization sends the client ID, client secret, device code, and grant type; later token refreshes send the client ID, client secret, refresh token, and grant type.
* **`www.googleapis.com` Google Drive API**: SHIELD-X sends an OAuth access token plus the folder/file metadata needed to manage its own backup folder, including names, parent or file IDs, MIME type, and size. When an administrator enables remote backup or restore, it uploads or downloads the selected database-backup or restore-point archive contents. It does not send visitor profiler records, WAF events, scanner findings, license keys, recovery tokens, or unrelated WordPress user data.

No executable code is loaded from vulnerability feeds. Feed data is parsed as JSON advisory metadata.

== Installation ==

1. Upload the `xerotact-shield-x-security` directory to `/wp-content/plugins/`, or install the ZIP from the WordPress Plugins screen.
2. Activate SHIELD-X from the WordPress Plugins screen.
3. Open **SHIELD-X > Setup** in the WordPress admin menu and follow the Setup Assistant.
4. Review the **System** page for PHP extensions, filesystem writability, human challenge settings, file type policy, and configuration portability.
5. Review **Firewall**, **Malware/Virus**, **Login Security**, **Hardening**, and **Lockdown** before enabling enforcement-style controls.

For shared hosting, start with log-only mode and review events before enabling blocking or lockdown actions.

== Runtime requirements ==

SHIELD-X requires PHP 7.4 or newer and WordPress 6.5 or newer. For full optional feature coverage, enable the PHP extensions normally present on supported WordPress hosts:

* OpenSSL for encrypted 2FA secrets, signed recovery flows, and secure local tokens.
* PCRE for the regular-expression WAF and malware signature engine.
* JSON for settings import/export, scanner metadata, and local logs.
* ZipArchive for official WordPress core and plugin package comparison.

When an optional extension is missing, SHIELD-X shows the affected extension on the System page before enabling related features.

== Frequently Asked Questions ==

= Is SHIELD-X free? =

Yes. The WordPress.org plugin includes a firewall, malware and vulnerability scans, 2FA, login protection, hardening, database backups and restore points. You can use the free plugin without a paid license.

= Which features require a paid plan? =

Annual and Lifetime each include the same eight optional add-ons for one site. These are AI Gateway, Threat Intelligence, Notifications, Cloudflare, Pulse, Recovery, Scheduler and Updates. The free plugin already includes database backups and restore points. The Recovery add-on provides a separate full-site recovery workflow.

= How does the firewall handle editor saves and alternate cron? =

For signed-in users with unfiltered_html, a valid editor nonce and a matching origin (scheme, host and port) exempt the editor body from SQL injection and cross-site scripting checks. Other rule families and request surfaces are still inspected. Visitor redirects generated by ALTERNATE_WP_CRON are inspected. A verified local WordPress cron spawn qualifies for the cron exemption.

= What happens when my role requires authenticator enrolment? =

You can sign in and visit the front end. Opening the dashboard takes you to your personal authenticator setup. Until you verify a code, SHIELD-X restricts authenticated REST, XML-RPC, AJAX, and admin form actions. WordPress heartbeat and your enrolment form remain available.

= Does SHIELD-X require a cloud account? =

No cloud account is required for the core plugin. Vulnerability advisory feeds are optional and configurable. Some optional integrations require an external account. AI Gateway uses your own OpenRouter account and the Cloudflare add-on requires a connected Cloudflare zone.

= Does the WAF block traffic by default? =

New installations start in log-only mode. Choosing Normal setup enables enforcement. Existing sites keep their saved firewall mode on upgrade. Matched scores are diagnostic by default; score-threshold challenge/block behavior is an advanced opt-in setting.

= Does the WAF inspect complete request bodies and long headers? =

Long headers and cookies are read up to 64 KB. Request bodies are read up to a limit, for shared-hosting safety: 32 KB by default, configurable up to 128 KB. In Enforce mode a longer body is refused, except from administrators and from editors who save in the block editor or Elementor. Login, comment, admin-post/admin-ajax, WooCommerce, and contact form bodies are inspected as redacted key/value text so passwords, nonces, tokens, payment fields, and session fields are not stored. Multipart uploads are inspected through form fields, filenames, MIME types, sizes, and part headers, not binary file contents. Country blocking uses country headers supplied by a trusted proxy or CDN, such as Cloudflare, and does not bundle a GeoIP database.

= Does the WAF run before WordPress loads? =

No. The WordPress.org package is a pure WordPress plugin, so request inspection runs after WordPress begins loading.

= What does SHIELD-X not replace? =

SHIELD-X does not replace host-level malware cleanup, a server firewall, CDN edge protection, off-site backups, or emergency hosting support. It adds WordPress-level monitoring, hardening, recovery, and investigation tools that work inside the permissions available to a WordPress plugin.

= Does SHIELD-X scan vendored libraries inside other plugins? =

Yes. File scans check `vendor/` folders, `wp-content/cache/`, `wp-content/upgrade/`, and SHIELD-X itself with the malware rules, because an attacker can place files there. They skip only `node_modules/` and `.git/` folders and SHIELD-X private storage.

Files in `wp-content/cache/` and `wp-content/upgrade/` change all the time. SHIELD-X reports a changed file there only when its content matches a malware rule or could not be checked completely. New entries in the PHP error log are not reported as a changed file.

= Which database content does the scanner inspect? =

The database scanner inspects bounded batches from `wp_options`, recent post/page content, post metadata, comments, administrator accounts, administrator capability metadata, widgets, redirects, and WP-Cron payloads. It is a local security review tool, not a full database export scanner.

= Which files can the scanner skip by design? =

For performance and safe shared-hosting behavior, SHIELD-X skips `node_modules/` and `.git/` folders, its private storage, and unchanged files where metadata proves they did not change since the trusted baseline. This keeps routine scans responsive while focusing deeper checks on new or modified files.

= Does the User Profiler track visitors automatically? =

No. The User Profiler is opt-in. When enabled, it uses a first-party cookie and stores recent request metadata locally for security investigation.

= Can I move SHIELD-X settings to another site? =

No. Settings exports are signed with this site's WordPress auth salts, so they can only be restored on the same WordPress site that created them.

= Can I compare modified WordPress core files with clean copies? =

Yes. The scanner can download the matching official WordPress release archive from WordPress.org for core files and official WordPress.org plugin packages for installed plugins. SHIELD-X uses those hashes to avoid flagging unmodified official files as suspicious.

= Can I use SHIELD-X on shared hosting? =

Yes. SHIELD-X is designed for PHP-only shared hosting. Optional features such as filesystem lockdown depend on host permissions and PHP configuration.

= What happens if a plugin update is interrupted? =

On LiteSpeed, opening Plugins or Updates as an administrator prepares the WordPress .htaccess rules that let plugin updates finish after a browser disconnects. SHIELD-X checks both update routes with signed requests to your own site. These checks send no login cookies or plugin selections.

WP Toolkit can give wp-admin separate rewrite rules. If the site confirms that disconnect protection is missing and both Toolkit asset restrictions are active, SHIELD-X tests a fallback and adds a marked block to wp-admin/.htaccess. It checks both restrictions and update routes again and rolls back its change if verification fails. Deactivation removes unchanged SHIELD-X blocks unless you keep hardening rules. If the host blocks the checks, keep the page open until updates finish.

When a vendor declines an update or supplies no download, the SHIELD-X update dialog can continue to the next plugin with its normal backup settings. If the server never confirms the result, check the installed version and restore point before retrying. SHIELD-X leaves maintenance cleanup to WordPress to protect updates still in progress.

= Can WP-CLI change hardening files? =

Only with explicit confirmation. SHIELD-X hardening writes from WP-CLI require an administrator-gated command and `SHIELDX_CLI_CONFIRM=yes`, so direct `wp eval` calls cannot silently modify `wp-config.php` or `.htaccess`.

= What happens on uninstall? =

SHIELD-X treats plugin delete/reinstall as a maintenance path by default. When WordPress runs the plugin uninstaller, SHIELD-X removes scheduled events and reverts active Lockdown state. It keeps SHIELD-X settings, database findings, audit/activity data, backups, restore points, local logs, and private storage so a plugin upload, replacement, or reinstall does not erase customer data. To remove all SHIELD-X data on plugin deletion, enable **Delete all SHIELD-X data when WordPress deletes the plugin** on **SHIELD-X > Cleanup** before using WordPress' Delete action. The `SHIELDX_PURGE_ON_UNINSTALL` constant remains available for managed deployments.

== What SHIELD-X does NOT do ==

* It is not a server-level WAF. SHIELD-X inspects requests inside PHP after WordPress begins loading. For true network-edge filtering, use a host-provided or reverse-proxy WAF alongside SHIELD-X.
* It does not bundle a GeoIP database. Country blocking relies on proxy-supplied headers from trusted services such as Cloudflare or Sucuri and falls back to allowing traffic when no trusted header is present.
* It does not include a daemon or long-running background process. Scheduled scans, backups, restore points, and reputation feed refreshes use WordPress cron or the opt-in external runner endpoint.
* It does not apply Apache `.htaccess` rules on hosts that do not support Apache directives. On Nginx or IIS, SHIELD-X can still run PHP-level protections, but server-level rules must be configured at the server or proxy layer.
* It does not scan `node_modules/` or `.git/` folders.

== Screenshots ==

1. Overview dashboard with security posture, security metrics, and attention items.
2. Setup Assistant with completion status and Normal, Extreme, and Panic profile reviews.
3. Hardening controls with stealth protections and the security-measure checklist.
4. Backup workspace with restore points, database backups, and file shadow copies.
5. Pulse monitoring for website, traffic, mail, and WordPress cron health.
6. Scheduler controlling recurring SHIELD-X security and maintenance tasks.

== Changelog ==

= 2.9.5 =

* The firewall finds many more attacks: hidden or split SQL, script and command attacks, attacks in long addresses, cookies and headers, and attacks inside WordPress batch requests.
* The firewall no longer stops many ordinary requests, such as order notes with numbers, "--" or "#", backticks used as apostrophes, passwords like "Cat@123", media uploads by editors, and visits with advertising cookies.
* XML-RPC: when XML-RPC is set to "Allow all", which is also the setting when nothing was chosen, the firewall no longer refuses it. Pingbacks and multicall stay blocked, and wrong passwords still lock the login. To close XML-RPC, choose this under Hardening.
* The request limits recognize WooCommerce logins, password resets and more ways to log in. A new limit for WooCommerce checkout and coupons is off until you turn it on.
* The Firewall page warns when the site sees a proxy instead of its visitors, and offers one button for Cloudflare. Automatic blocks no longer hit a shared proxy.
* The warning that LiteSpeed protection for plugin updates could not be verified no longer appears by mistake right after the rules were written.
* The Hardening page can test more server rules while Lockdown keeps folders read-only. When a rule cannot be tested, the page says why.
* Google Drive copies of update backups finish sooner on sites where a server job runs the scheduled tasks every few minutes, and the upload of a full backup shows its progress.
* WP-CLI: "wp plugin install --force" and "wp theme install --force" work again, with a SHIELD-X backup first.
* When the firewall stops a request because its check took too long, the log shows where the time went.

= 2.9.0 =

* Security fixes: the hidden login page, the login challenge and the request limits recognize every way to write an address. The firewall checks every file name of an upload with several files. On a network, the administrator of one site can no longer switch off the 2FA check of a network administrator.
* When two WordPress sites share one database, backups and restores leave out the tables of the other site. Back up each site separately.
* Fix full restores after a Setup profile was applied, with emoji on older database settings, and after a slow step or a short connection drop. A missing table no longer blocks a database restore.
* Fix full backups that stopped, and database backups that could not be restored, on sites with many medium-sized tables. Make a new database backup after updating.
* Full restores of large sites need far fewer requests and finish much sooner. The restore page shows during every step that it still works.
* File scans find more backdoors, upload scripts and hidden administrators. A file that only mentions a risky function, for example in a comment, is shown as Medium instead of High. The first scan after updating reads every file again.
* File scans need less memory, and a scheduled scan that the server stopped continues by itself.
* New optional setting "Keep shop pages open during cart refreshes" under Hardening, Rate Limiting: WooCommerce cart refreshes in many open tabs no longer use up the whole request limit. The setting is off until you turn it on.
* Switching Lockdown off on WordPress 7.0 makes all files writable again.
* "Block sensitive files" no longer blocks compressed pages of a page cache, and "Block direct core access" works when WordPress has its own folder.
* Authors and editors can save relative links, and editors can save code examples in the block editor, while the firewall is in Enforce mode.
* Scheduled backups stay small while Google Drive is full or signed out, and show the real reason.
* One failing advisory no longer stops the vulnerability check, and short severity letters are understood.

= 2.8.4 =

* New optional Hardening setting "Protect paths outside WordPress": the web server itself refuses hidden files, error logs, keys and leftover installers, and answers missing images and .well-known paths without starting WordPress. The setting is off until you turn it on. SHIELD-X puts the earlier rules back when an important address stops working.
* The download folders of UpdraftPlus, All-in-One WP Migration and BackUpWordPress can be closed for visitors.
* File scans on large sites need much less memory.
* Google Drive uploads and scheduled scans share the time of one request, so servers with strict time limits stop them less often.
* A Hardening restore can test the earlier rules in your browser when the server cannot reach its own website.

== Upgrade Notice ==

= 2.9.5 =

The firewall stops more attacks and fewer ordinary visitors. If XML-RPC is set to "Allow all" or was never set, the firewall now lets it through: close it under Hardening if you do not use it.

= 2.9.0 =

Security fixes for the hidden login page, uploads and network sites, more reliable restores, and better malware detection. The first scan after updating reads every file again.

= 2.8.4 =

Less memory for file scans on large sites, and an optional protection for files outside WordPress.

= 2.8.3 =

Log rotation also removes old scan result folders that versions before 2.7.0 left behind.

= 2.8.2 =

Faster Google Drive copies of update backups when a server job runs the scheduled tasks, and a tidier restore point history.

= 2.8.1 =

Security fix for WordPress networks. Also fixes Setup profiles, database restores and sites stopped by a damaged extension file. Reload open SHIELD-X pages after updating.

= 2.8.0 =

New admin design and complete site restore points. The first backup and the first scan after updating take longer, and the backup needs more space.

= 2.7.16 =

Gives each site on the same hosting account its own Recovery folder. Update every site on the account.

= 2.7.15 =

Fixes the hourly failed refresh of Recovery files on sites that use system cron.

= 2.7.14 =

Fixes restore points that could miss files, false firewall blocks and false scan findings. The first scan after updating takes longer.

= 2.7.13 =

Fixes site outages after removing Early WAF, and malware that Recheck could hide. Run a new file scan after updating. The first scan takes longer.

= 2.7.12 =

Improves backup, restore and Google Drive reliability, scanner accuracy and firewall handling. Create a full backup before updating.

= 2.7.11 =

Improves LiteSpeed plugin update checks and keeps scheduled backups tied to your configured WordPress address.

= 2.7.10 =

Improve plugin update reliability on LiteSpeed sites with WP Toolkit. Open Plugins or Updates to run the automatic checks.

= 2.7.9 =

Keep plugin updates running after browser disconnects on supported hosts and continue a batch after a licence error.

= 2.7.8 =

Reduce interruptions during bulk plugin updates while keeping pre-update backups enabled.

= 2.7.7 =

Update to protect settings during concurrent edits and improve recurring task reliability.

= 2.7.6 =

Update to prevent scanner false positives and improve reliability when importing settings and scheduling scans.

= 2.7.5 =

Update for more reliable advisory scans, fewer false alerts and improved recurring task scheduling.

= 2.7.4 =

Update to reduce rate-limit errors when several WooCommerce customers use the same network.

= 2.7.3 =

Update to reduce intermittent firewall blocks during checkout and preserve existing preferences when importing incomplete settings.

= 2.7.2 =

Update for more reliable scheduled tasks, backup handling and reporting, and to avoid an extra page request from Human Challenge.

= 2.7.1 =

Choose trusted XML-RPC access to restore verified Jetpack and WordPress.com callbacks while blocking other clients.

= 2.7.0 =

Update for more reliable Google Drive backups, scan results and scheduled reports.

= 2.1.0 =

Update for more reliable scheduled jobs, backup transfers and restore points.

= 2.0.257 =

Update before the next rule renewal. Review changed or expired rules.

= 2.0.256 =

Review scheduled scan recipients and digest settings after importing a configuration.

= 2.0.255 =

Firewall and rate limit settings are preserved. Check trusted proxy settings if visitor addresses are missing.

= 2.0.254 =

Run a new Cleanup scan to measure live Elementor layouts. All cleanup still requires manual confirmation.

= 2.0.253 =

Cleanup previews require a fresh scan after 24 hours or a change to saved retention rules. Confirm the final record selection manually.

= 2.0.252 =

Database cleanup requires manual confirmation. Keep private storage and WordPress authentication salts available for recovery.

= 2.0.251 =

Rescan outdated shadow files before approval. Existing trusted copies stay available if a replacement cannot be saved.

= 0.1.0 =

Initial public release. Review settings carefully before enabling blocking or lockdown features.
