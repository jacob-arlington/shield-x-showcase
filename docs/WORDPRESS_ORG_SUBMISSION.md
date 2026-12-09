# WordPress.org Submission Checklist

Use this checklist before uploading `dist\xerotact-shield-x-security.zip` to the WordPress.org plugin submission form.

## Package

- Run `powershell -ExecutionPolicy Bypass -File scripts\package-plugin.ps1`.
- Submit `dist\xerotact-shield-x-security.zip`.
- Do not submit `dist\xerotact-shield-x-security-mu-plugin.zip`; it is a convenience artifact for manual MU-helper installation only.
- Confirm the zip root is `xerotact-shield-x-security/` and contains no `vendor/`, `tests/`, Docker files, local database dumps, reference plugins, or development-only files.

## Required Metadata

- Confirm `src/plugin/readme.txt` has the correct WordPress.org account in `Contributors`.
- Confirm `Stable tag` matches the plugin header `Version`.
- Confirm `Requires at least`, `Requires PHP`, and `Tested up to` match the tested release.
- Confirm the plugin header has `Text Domain: xerotact-shield-x-security`.
- Confirm the plugin remains GPL-compatible and bundled third-party code has attribution.

## Privacy And External Services

- Keep the `== External services ==` section in `readme.txt`.
- Document every remote service, endpoint, trigger, data sent, and terms/privacy link before submission.
- Keep User Profiler disabled by default.
- Keep visitor profiler, WAF logs, scanner findings, backups, and restore points local unless a future release adds explicit opt-in transfer.

## Optional Helpers

- The WordPress.org package must not install files into `wp-content/mu-plugins`.
- Early WAF, MU bridge, and auto-prepend layers live only in private add-ons.
- Auto-prepend must remain optional because shared hosts differ in whether `.htaccess`, `php.ini`, or `.user.ini` is honored.

## Assets After Approval

Prepare these for the WordPress.org SVN `assets/` directory after the plugin is approved:

- `banner-772x250.png`
- `banner-1544x500.png`
- `icon-128x128.png`
- `icon-256x256.png`
- Screenshots matching the numbered `== Screenshots ==` section in `readme.txt`

## Final Validation

Run the full automated submission gate before upload:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\submission-check.ps1
```

This generates `languages\xerotact-shield-x-security.pot`, lints PHP, runs the PHPUnit suite, runs Plugin Check in new-submission mode, audits PHPCS waivers for inline justifications, validates the packaged zip, verifies uninstall cleanup, and reactivates SHIELD-X afterward.

Manual equivalents, useful when debugging one stage:

```powershell
docker compose run --rm wpcli i18n make-pot wp-content/plugins/xerotact-shield-x-security wp-content/plugins/xerotact-shield-x-security/languages/xerotact-shield-x-security.pot --domain=xerotact-shield-x-security --exclude=assets/icons
docker compose exec -T wordpress sh -lc "find /var/www/html/wp-content/plugins/xerotact-shield-x-security /var/www/html/wp-content/mu-plugins -name '*.php' -print0 | xargs -0 -n1 php -l >/tmp/shieldx-lint.log && tail -n 1 /tmp/shieldx-lint.log"
docker compose run --rm composer test
docker compose run --rm wpcli plugin check xerotact-shield-x-security --slug=xerotact-shield-x-security --mode=new --format=strict-json
powershell -ExecutionPolicy Bypass -File scripts\test-uninstall.ps1
powershell -ExecutionPolicy Bypass -File scripts\package-plugin.ps1
```

The POT generator may report missing `translators:` comments for some placeholder strings. Treat those as string-freeze polish before a public release even when the automated gate passes.
