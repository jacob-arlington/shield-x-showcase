# SHIELD-X Landing Page Content

Use this as the first-pass website copy for SHIELD-X. The positioning is based on the current plugin project, WordPress.org readme, and submission handoff state.

## Page Meta

**SEO title**
SHIELD-X - Shared-Hosting WordPress Security Toolkit

**Meta description**
SHIELD-X is a local-first WordPress security plugin for shared hosting, with WAF controls, malware and vulnerability scanning, login protection, hardening, lockdown, backups, restore points, and audit tools.

**Suggested URL slug**
`/shield-x`

**Primary keyword theme**
WordPress security plugin for shared hosting

## Hero

**Eyebrow**
WordPress security for shared hosting

**Headline**
Protect WordPress locally, without needing server daemons or a cloud account.

**Subheadline**
SHIELD-X gives site owners a practical security console for firewall rules, malware and vulnerability scans, login protection, hardening, lockdown, backups, restore points, and activity review. It is built for PHP-only hosting environments where control, compatibility, and recovery matter.

**Primary CTA**
Download SHIELD-X

**Secondary CTA**
View setup guide

**Trust bullets**
- Built for WordPress 6.2+ and PHP 7.4+
- Starts conservatively with log and learning modes
- Stores security data locally on your WordPress site
- Designed with rollback, recovery, and shared-hosting limits in mind

## Hero Visual Direction

Show the SHIELD-X WordPress admin interface as the primary visual: Overview, Setup Assistant, Firewall, Malware/Virus, Login Security, or System compatibility. Avoid abstract padlock graphics as the main image. The product UI should be the first thing visitors understand.

## Problem Section

**Section headline**
Security plugins often assume more control than shared hosting gives you.

**Body copy**
Many WordPress sites run on shared hosting, managed panels, or locked-down PHP environments. You may not have root access, a dedicated security daemon, or safe control over every server directive. SHIELD-X is designed for that reality. It helps you inspect risk, enable protection gradually, and keep recovery paths available before turning on stricter controls.

**Problem bullets**
- Blocking traffic too early can lock out real administrators.
- File repairs and permission changes can fail silently on host-managed files.
- Full scans can become expensive after the first baseline.
- Recovery links and tokens need careful handling.
- Shared hosts vary in support for `.htaccess`, `.user.ini`, `auto_prepend_file`, and PHP extensions.

## Core Positioning

**Section headline**
Local-first protection with a cautious rollout path.

**Body copy**
SHIELD-X combines firewall controls, scanners, login security, hardening, lockdown, restore points, and audit tools inside WordPress. It is designed to help administrators see what is ready, what needs configuration, and what should stay in review mode until the site is safe to enforce.

**Three value pillars**

**1. Protect without overreaching**
Start with log or learning mode, review events, then choose when to enforce. SHIELD-X is built to avoid surprise lockouts and preserve compatibility paths like `admin-ajax.php`, `admin-post.php`, and recovery flows.

**2. Scan locally and act carefully**
Build a local file baseline, compare WordPress core and plugin files against official packages, inspect database findings, and use review, ignore, recheck, quarantine, restore, and remediation workflows with safety checks.

**3. Keep recovery close**
Use restore points, database backups, recovery codes, recovery email flows, optional private Recovery layers, and rollback-aware lockdown controls so security changes do not become a new outage.

## Feature Blocks

## Admin Module Coverage

Make sure the website explicitly covers every SHIELD-X admin module:

- Setup
- Overview
- Firewall
- Login Security
- Malware/Virus
- Backup
- Hardening
- Lockdown
- Incident/Activities
- Cleanup

### Web Application Firewall

**Headline**
Firewall controls that can start in observation mode.

**Copy**
Use SHIELD-X managed WAF rules with log, learning, and enforce modes. Review matched rules before moving into stricter blocking, and tune controls around your actual site traffic.

**Bullets**
- Managed firewall rules for common WordPress and application attack patterns
- Log, learning, and enforce modes
- Manual IP, country, browser, referrer, hostname, and temporary blocking controls
- Optional challenge actions when Cap.js Challenge is configured
- WP-CLI support for firewall status and management

### Malware and File Scanner

**Headline**
Local malware scanning with baseline-aware performance.

**Copy**
SHIELD-X scans selected WordPress areas locally, builds a baseline, and keeps later scans efficient by checking file metadata before hashing or running content rules.

**Bullets**
- Site root, core, plugins, themes, uploads, MU plugins, and `wp-content` scan areas
- First-pass checks for suspicious PHP, backup/config exposure, encoded execution, command execution patterns, and file changes
- Metadata-first incremental scans after baseline
- Official WordPress core and plugin package comparison to reduce false positives
- Review, recheck, ignore, trust, quarantine, and restore workflows

### Vulnerability Scanner

**Headline**
Inventory WordPress, plugins, themes, and runtime risk.

**Copy**
SHIELD-X inventories installed components and checks advisory data so administrators can see vulnerable, stale, abandoned, or risky versions before they become incidents.

**Bullets**
- WordPress core, plugin, theme, PHP, web server, database, and common runtime library inventory
- Default keyless WPVulnerability feed support
- Optional custom SHIELD-X JSON advisory feed
- Local cache-only mode for administrators who want to avoid live advisory requests
- Virtual patch recommendations for high-risk advisories

### Login Security

**Headline**
Protect administrator access without trapping the owner.

**Copy**
SHIELD-X adds authenticator-based 2FA, recovery codes, recovery email controls, brute-force lockouts, and optional Cap.js Challenge protection for login and password reset flows.

**Bullets**
- Authenticator 2FA setup for administrators
- Downloadable recovery codes and recovery email reset flow
- Login brute-force protection with timed lockouts
- Optional Cap.js Challenge for login and password reset
- Recovery guidance for lost authenticator scenarios

### Hardening

**Headline**
Reduce WordPress exposure with transparent controls.

**Copy**
Use SHIELD-X to apply practical hardening where WordPress can safely manage it, and get clear guidance where the setting belongs at the host or server level.

**Bullets**
- Security headers
- WordPress signature suppression
- Admin gate keyword for `wp-admin` and `wp-login.php`
- SSL and file editor restriction controls
- PHP `disable_functions` coverage report and recommended server-level configuration
- Settings import and export for repeatable setup

### Lockdown

**Headline**
Add stricter filesystem protections with rollback in mind.

**Copy**
SHIELD-X Lockdown helps protect sensitive directories and direct PHP access while keeping policy previews, recovery instructions, and revert paths visible.

**Bullets**
- Direct PHP access protection for high-risk paths
- Read-only policy previews
- Controlled enable, reapply, suspend, and disable flows
- Manifest-based rollback for SHIELD-X-created files and managed permissions
- Optional emergency disable path for recovery

### Backups and Restore Points

**Headline**
Create safety checkpoints before risky actions.

**Copy**
SHIELD-X can create restore points and database backups before selected remediation, update, lockdown, and restore operations.

**Bullets**
- Restore points for critical files and database snapshots
- Database backup, list, restore, and restore-point commands
- Pre-change restore points before quarantine, config cleanup, database remediation, lockdown, and updates
- Shared-hosting caps for file count and total bytes
- Local storage under the site-controlled SHIELD-X storage area

### Activity and System Visibility

**Headline**
See what happened and what your host supports.

**Copy**
The SHIELD-X admin area includes activity review, log rotation, setup progress, and compatibility checks so administrators can understand system readiness before enabling stricter controls.

**Bullets**
- Setup Assistant with baseline completion progress
- Overview dashboard with security and module status
- Incident and activity timeline
- System compatibility report for PHP, WordPress, storage, extensions, and optional accelerators
- REST status endpoint for authenticated administrators
- WP-CLI commands for status, scan, WAF, lockdown, logs, and database tools

## Workflow Section

**Section headline**
From installed to protected, one careful step at a time.

**Steps**

**1. Run the Setup Assistant**
Review readiness, required modules, optional helpers, recovery state, and the remaining baseline checklist.

**2. Check system compatibility**
Confirm PHP version, WordPress version, writable storage, required functions, and optional extensions before turning on advanced features.

**3. Build the first scan baseline**
Run local file, database, and vulnerability scans. Review findings before choosing any remediation action.

**4. Watch the firewall before enforcing**
Use log or learning mode first, then move rules or mode toward enforcement when traffic looks clean.

**5. Add login recovery before stricter login rules**
Set up 2FA, save recovery codes, configure recovery email, and optionally enable Cap.js Challenge.

**6. Enable lockdown only when rollback is clear**
Preview filesystem policy, confirm the recovery path, and use restore points around changes.

## Privacy Section

**Section headline**
Your security data stays local by default.

**Body copy**
SHIELD-X does not send visitor profiler records, WAF logs, scanner findings, database backups, restore points, or site recovery tokens to SHIELD-X. Security data is stored locally in the WordPress database and under `wp-content/uploads/.shieldx/`.

**Optional external services copy**
Some vulnerability features can contact administrator-selected services such as WPVulnerability, a custom JSON feed, or WordPress.org package APIs. These requests are used for advisory and official package comparison data. Administrators can use local cache-only mode for vulnerability scans when live feed requests are not desired.

## Audience Section

**Section headline**
Built for practical WordPress operators.

**Audience cards**

**Site owners on shared hosting**
Get a security toolkit that respects the limits of shared hosting and explains what your environment can safely support.

**Agencies and maintainers**
Use setup progress, system checks, WP-CLI commands, restore points, and local audit tools to manage security without inventing a custom process for every site.

**Developers and technical administrators**
Review WAF hits, scan findings, file changes, vulnerability feeds, backups, and lockdown state with enough detail to make informed decisions.

**Recovery-minded administrators**
Keep rollback and recovery visible before enabling stricter controls that can affect login, filesystem behavior, or updates.

## Differentiators

**Section headline**
Why SHIELD-X is different

## Top 7 Reasons Section

Use this SearchWP-inspired heading pattern:

**Eyebrow**
Why site owners choose SHIELD-X

**Headline**
Top 7 reasons why WordPress site owners love SHIELD-X

Suggested visual treatment: place a heart icon between "owners" and "SHIELD-X" in the website design. Do not claim a user count such as "50,000+" until there is real public proof.

**Reason cards**
- Built for shared hosting
- Local-first by default
- Firewall without surprise lockouts
- Smarter scans after baseline
- Recovery before risky actions
- Login protection with fallbacks
- One console for every module

**Differentiator copy**
- Shared-hosting-first, not daemon-first
- Local data storage by default
- Conservative WAF rollout with log and learning modes
- Metadata-first incremental scanning after baseline
- Official package comparisons to reduce noisy scanner results
- Recovery codes, recovery email, restore points, and rollback-aware lockdown
- Clear compatibility reporting before advanced features are enabled
- Optional advisory feeds with documented external services

## Screenshot Captions

Use these captions for the website gallery:

1. Setup Assistant with baseline progress and remaining security steps.
2. Overview dashboard with module status, activity, and recovery readiness.
3. Firewall controls with rule modes, blocking tools, and review-first enforcement.
4. Malware/Virus scanner with file, database, and vulnerability findings.
5. Login Security with authenticator setup, recovery codes, and challenge controls.
6. System compatibility report with PHP, WordPress, storage, extension, and helper status.

## FAQ

### Does SHIELD-X require a cloud account?

No. Core firewall, scanner, hardening, login security, backups, restore points, activity logs, and system checks are local to your WordPress site.

### Does SHIELD-X block traffic immediately after activation?

No. SHIELD-X is designed to start conservatively. Use log or learning modes first, review events, and move into enforcement when you are ready.

### Can SHIELD-X run on shared hosting?

Yes. SHIELD-X is designed for PHP-only shared hosting and supports WordPress 6.2+ with PHP 7.4+. Some advanced features depend on host permissions and PHP configuration.

### Where does SHIELD-X store security data?

SHIELD-X stores plugin data locally in your WordPress database and under `wp-content/uploads/.shieldx/`.

### Does the vulnerability scanner contact external services?

Only when vulnerability feed refresh or official package comparison features are used. SHIELD-X documents the supported services and includes a local cache-only mode for advisory scans.

### What happens if a host blocks file permission changes?

SHIELD-X is designed to fail closed and report what could not be changed, rather than pretending the repair worked. Host-managed file writes use WordPress filesystem access where credentials may be required.

### Can SHIELD-X help if a security action breaks access?

SHIELD-X includes recovery-oriented controls such as restore points, database backups, recovery codes, recovery email flows, optional private Recovery layers, and lockdown rollback paths. Administrators should review recovery status before enabling stricter controls.

### Are private Recovery layers required?

No. SHIELD-X works as a normal WordPress plugin. Private Recovery layers can be installed explicitly by the add-on when a site owner wants an MU bridge, early WAF heartbeat, or standalone CLI runner.

## CTA Section

**Headline**
Give your WordPress site a safer security baseline.

**Body copy**
Start with visibility, build a baseline, review what SHIELD-X finds, and enable stronger protection when your site is ready.

**Primary CTA**
Download SHIELD-X

**Secondary CTA**
Read installation steps

**Small print**
Advanced hardening and lockdown features can affect site behavior. Review compatibility, recovery paths, and restore points before enabling enforcement controls.

## Short Copy Variants

**One-line tagline**
Local-first WordPress security for shared hosting.

**Two-line tagline**
Firewall, scanning, login protection, hardening, lockdown, backups, and audit tools for WordPress sites that need practical security without server daemons or a cloud account.

**Product description**
SHIELD-X is a shared-hosting-first WordPress security plugin that combines WAF controls, local malware and vulnerability scanning, login security, hardening, lockdown, backups, restore points, and activity review in one administrator-focused toolkit.

**Social preview copy**
Protect WordPress locally with SHIELD-X: firewall controls, scanner workflows, login security, hardening, lockdown, restore points, and audit tools built for shared hosting.

## Navigation Labels

- Overview
- Features
- Workflow
- Privacy
- Compatibility
- FAQ
- Download

## Claim Guardrails

Use these claims:
- "Designed for shared hosting"
- "Local-first"
- "No cloud account required for core features"
- "Starts conservatively with log and learning modes"
- "Stores security data locally by default"
- "Built for WordPress 6.2+ and PHP 7.4+"
- "Includes rollback and recovery-oriented workflows"

Avoid these claims unless you add new proof:
- "Stops all attacks"
- "Guarantees malware removal"
- "Enterprise-grade"
- "AI-powered"
- "Zero false positives"
- "Fully automated cleanup"
- "No configuration required"
- "Replaces all server security"
