# Database cleanup

Use **SHIELD-X → Cleanup**. A scan measures the current site's records. It stores a private report without removing content. The estimate counts eligible content and metadata bytes. Table data and index figures come from the storage engine and may lag behind changes. This tool does not rebuild tables or guarantee an immediate reduction in disk usage.

## Scan from Overview

Choose **Scan for cleanup** on Overview to check all five sections in one session. Open any result to review its tab. The Database row excludes Elementor revisions so the same history appears only once. Database Insights reports possible issues for review. The storage and eligible-item totals cover the database, including Elementor. File sizes and temporary candidates appear separately.

Files & Logs discovers runtime logs and previews temporary files using the existing exclusion and age rules. History & Recovery checks available archives and flags failed checks and upcoming expirations. Scanning does not rotate logs, delete files or restore records. A partial or unavailable file check is marked in the results. Site-wide file checks on multisite require network administrator access.

Scans started from a database tab and scheduled reports keep their database-only scope. An earlier report without file and recovery results can be refreshed from Overview.

After a scan, **Scan again** appears beside the scope and timestamp. **Review needed** identifies findings to inspect. **Partial** and **Unavailable** flag incomplete checks. A completed scan can still have findings. Open **Scheduled reports** to see or change the reporting frequency.

Recommendations list eligible categories by estimated saving. Expand **No eligible items** for the remaining categories and **Protected records** for the reasons records were kept. The preview bar totals category and individual page selections once and separates recoverable history from disposable transients.

## Read the dashboard

**Cleanup health** shows the percentage of applicable checks that passed the selected Overview scan, rounded to the nearest whole number. Each check has equal weight. The score covers scan coverage, file retention findings, autoload size and potential orphan links. Failed scheduled actions and archive verification count when applicable. Incomplete file coverage earns no credit for a clean file list. Each issue links to the section where you can investigate it. The score describes maintenance findings only. You can keep revision history without lowering the score.

**Storage trends** compares up to eight retained scans ending with the selected report. The most recent two determine the change in database allocation and Elementor revision count. Open **Compare recent scans** for individual measurements. Eligible data reflects the rules in effect at scan time. Removed data shows the logical size of records removed during that session, even if you subsequently restored them.

**Largest Elementor layouts** lists up to ten posts, pages and shared templates by the size of their saved layout data. It includes documents without revisions. Only byte counts and document identifiers, types and titles enter this report. Use **Find history** for the exact document, or sort the history table by size, metadata, number of revisions, eligible count or estimated savings. The layout itself and shared templates stay protected. Run a new scan to add layout measurements to an older report.

## Review and run

Open **How the score works** to see all six results. Unavailable checks do not count toward the score. Each bar column in **Compare recent scans** uses its own maximum. A layout of at least 1 MB or a page with at least 50 revisions gets a review prompt in Elementor. These thresholds are advisory and leave retention rules unchanged.

The selection and preview show a warning at 1,000 items or 100 MB of logical data. Refining the preview recalculates the warning and clears approval. Low private storage still blocks confirmation.

**Recovery overview** counts all sessions before search and date filters. Available archives have pending records and can be reviewed now. Verified archives passed a check in the last 24 hours. The seven-day expiry count includes fully restored archives. Failed or isolated archives require investigation. Use the corresponding session filter to inspect each group.

1. Open Database to set revision retention. The default protects each post's newest 10 saved revisions and all revisions from the last 30 days. Enter excluded post or page IDs separated by commas. Unsaved edits survive changing Cleanup tabs and choosing records within the open page. Use **Save rules and scan** to apply them. Leaving or reloading the page discards the draft. Scans on other tabs use the saved rules.
2. Choose whole categories in Overview or individual documents under Database or Elementor. Leave the corresponding category unchecked for a partial selection. Shared templates, autosaves, unsupported post types, comments with replies and uncertain timestamps are protected.
3. In Preview, expand **Selected pages and posts** to check titles, eligible counts and oldest dates. Expand **Inspect selected records** to review individual IDs in batches. Compare the private storage estimate with free space and confirm within 15 minutes. The estimate allows space for encryption, record overhead and a reserve. Actual storage needs vary. SHIELD-X checks capacity again when you confirm and before writing each packet. Use a fresh manual scan for a new cleanup. Scheduled and multisite reports are for review only.
4. Keep the page open while processing. After an interruption, return to Cleanup and resume. Cancel stops future work. Changes already completed remain in History & Recovery.
5. Check the result. Changed, oversized and conflicting records are skipped. The archive stores only selected content records and metadata. Expired transient values are disposable and have no recovery copy.

In **History & Recovery**, the cleanup report preserves the initial selection, outcomes, estimated logical bytes of successful removals and archive expiration. Database allocation is sampled at confirmation and at completion or cancellation. Table statistics may lag or be unavailable. A later restore keeps the original measurements and adds its own results.

Open **Compare selection and results** on a new cleanup report for the original count and estimated bytes per category, the removed count and logical bytes, and the number left untouched. Check the outcome reasons for skipped or failed items. Older sessions keep their original totals.

**Pending recovery** counts removed records still available to review. Disposable cache values are excluded. **Check archive** reads and authenticates the archive. A passing check within 24 hours marks the archive ready for review. The time remaining updates while History & Recovery is open. Restoration checks the archive again and skips conflicts. A successful check cannot guarantee that the original record IDs are still free.

### Select records in a preview

**Select all eligible** includes all eligible database categories, including Elementor and transient pairs. **Clear selection** clears category and page choices. To remove a few records, start with their categories or pages, open **Preview cleanup** and expand **Inspect selected records**. Use **Clear all records** to deselect every batch, then check the individual records to remove. Alternatively, uncheck records to keep them. Previous and Next page through the original scope, including unchecked records. The preview totals reflect only checked records.

Each change invalidates the previous confirmation. The server reads record identities and sizes from the private scan and rejects choices outside the preview. Leaving a refined preview resets category and page selections. A scan older than 24 hours or a change to saved retention rules requires a fresh scan. A preview expires 15 minutes after creation. Refining it does not extend that time.

The Database tab compares allocated storage by likely owner and shows estimated savings by category on a separate scale. During scanning the progress bar remains indeterminate until a batch total is available. Archive, verification, deletion and restoration show completed and remaining batches.

### Export session summaries

In **History & Recovery**, choose inclusive dates in the browser's local time zone, apply the session filter and search, then choose **Export CSV**. The file includes only matching session summaries. Dates in the file are UTC. No record content, option values or archive keys are exported.

## Interrupted or blocked jobs

If the browser closes or PHP stops, return to Cleanup. SHIELD-X checks a signed database receipt against the last saved batch. It verifies committed changes before continuing, so it can count a completed deletion or restoration only once. Uncommitted changes still need to pass the normal record checks.

If progress has stopped for 15 minutes or the job is paused, an administrator can choose **Reset job**. Reset stops a readable job and keeps its recovery history. If the job is unreadable, first check the site address, authentication keys and private storage. Resetting an unreadable job isolates it and preserves its files for investigation. Isolated sessions cannot resume or restore through the dashboard and are excluded from normal archive expiry. Reset cannot interrupt an active database writer.

## Recovery and limits

Search History & Recovery by session ID or date. Filter for failures, scheduled reports, archives or sessions expiring in the next seven days. **Check archive** verifies the encrypted packets on demand without restoring anything. Restore verifies them again before changing content. If a check fails, recover the original files and WordPress keys from a trusted backup, then retry the check.

Use History & Recovery to review batches, restore one record or restore a session. Restoring a revision adds it to the original document's history. It does not overwrite the live document. Comments return with their original moderation status and timestamps. Other retention policies, including WordPress trash cleanup, still apply.

Recovery lasts 30 days from cleanup completion or cancellation. It depends on the same site URL, table prefix, private storage and WordPress authentication salts. Preserve these with your normal site backups. Private storage must be writable and outside the web root. The archive uses authenticated encryption. Keep OpenSSL available. A missing or unreadable archive stops the operation. The writer requires WordPress's standard database connection and transactional InnoDB tables. Records over 8 MiB of measured content and metadata are skipped. Multisite reporting is site-specific and never permits cleanup.

A weekly or monthly report uses SHIELD-X maintenance. Enable the Notifications add-on and its database cleanup event to receive optional summaries. Report scheduling does not authorize deletion. Expired archive files are removed in bounded maintenance batches. Database Insights never modifies orders, shopping sessions, scheduled actions, options, tables or suspected orphaned records.

## Local regression fixtures

Run the PHP fixtures only in a disposable local WordPress site named **Cleanup**. They insert test documents, orders, comments and transients. The site must have the relevant test plugins installed. The Docker entry point loads WordPress, sets a test administrator, defines `SHIELDX_CLEANUP_TEST` and includes a fixture from the mounted `tests/fixtures` directory. Do not run these on a real site.

- `cleanup-overview.php` checks pause and resume, file discovery, temporary candidates, damaged and repaired recovery archives and the distinction between manual and scheduled scans.
- `cleanup-policy.php` checks the exact age and rank cutoffs.
- `cleanup-docker.php` exercises selection, archive verification, stale records, cancellation boundaries and individual and bulk restoration.
- `cleanup-retention.php` checks classic content, exclusions and cache refresh races.
- `cleanup-guards.php` injects corruption and a failed deletion, checks locks and expiry and exercises weekly and monthly reporting.
- `cleanup-capacity.php` checks low space at preview, between preview and confirmation and during archive writing.
- `cleanup-stale.php` advances the maintenance clock for a single request to check abandoned job detection and administrator-only reset.
- `cleanup-integrations.php` saves Elementor documents and verifies WooCommerce data. Run under both order storage modes after synchronizing the fixture store.
- `cleanup-mail.php` uses the local extension fixture and intercepts outgoing notification mail.
- `cleanup-load.php` inserts 10,000 revisions and 100,000 expired pairs, checks inventory and removes its bulk fixtures.
- `cleanup-insights.php` checks orphan counts across cursor boundaries including 2,107 relationships for one object. It compares autoload totals with a separate database query.
- `cleanup-volume.php` writes 11,000 revisions on 100 pages. It deletes 10,000 and compares all restored rows and metadata, then deletes 100,000 expired pairs. This long-running CLI harness keeps plugin caches in memory between steps. For WooCommerce and Elementor define `SHIELDX_VOLUME_CHUNKS` and rerun the same entry point when it returns 75. Each new PHP process resumes the saved job.
- `cleanup-restart.php` is restricted to the disposable localhost site on port 18960. Use separate PHP requests with `SHIELDX_TEST_STAGE` set to setup, delete, recover, restore and finish in order. At the committed marker in each write phase, run the contender stage in a second PHP process and restart only the disposable WordPress container. Leave MariaDB and private storage running.
- `cleanup-ui.cjs` uses the project's Chromium runner on the isolated localhost site. Supply the existing test admin environment variables and a project-owned `CLEANUP_OUTPUT` directory.
