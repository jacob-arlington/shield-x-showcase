(function () {
    'use strict';
    const { __ } = wp.i18n;
    const tabs = {
        overview: __('Overview', 'xerotact-shield-x-security'), database: __('Database', 'xerotact-shield-x-security'), elementor: __('Elementor', 'xerotact-shield-x-security'),
        insights: __('Database Insights', 'xerotact-shield-x-security'), files: __('Files & Logs', 'xerotact-shield-x-security'), history: __('History & Recovery', 'xerotact-shield-x-security')
    };
    const labels = {
        quarantined: __('Isolated session', 'xerotact-shield-x-security'), checking: __('Checking recovery archive', 'xerotact-shield-x-security'), healthy: __('Archive verified', 'xerotact-shield-x-security'),
        wordpress: __('WordPress revisions', 'xerotact-shield-x-security'), elementor: __('Elementor revisions', 'xerotact-shield-x-security'), transients: __('Expired transients', 'xerotact-shield-x-security'),
        spam: __('Spam comments', 'xerotact-shield-x-security'), trash: __('Trashed comments', 'xerotact-shield-x-security'), scan: __('Scanning database', 'xerotact-shield-x-security'), ready: __('Report ready', 'xerotact-shield-x-security'),
        archive: __('Archiving selected records', 'xerotact-shield-x-security'), verify: __('Verifying archive', 'xerotact-shield-x-security'), delete: __('Cleaning selected records', 'xerotact-shield-x-security'),
        restore: __('Restoring records', 'xerotact-shield-x-security'), done: __('Finished', 'xerotact-shield-x-security'), cancelled: __('Cancelled', 'xerotact-shield-x-security'), retained: __('Retention policy', 'xerotact-shield-x-security'),
        autosave: __('Autosaves', 'xerotact-shield-x-security'), parent: __('Missing or protected parent', 'xerotact-shield-x-security'), relationships: __('Replies or linked records', 'xerotact-shield-x-security'),
        excluded: __('Excluded pages', 'xerotact-shield-x-security'), template: __('Templates and nonstandard revisions', 'xerotact-shield-x-security'), transition: __('Recent or unknown status date', 'xerotact-shield-x-security'),
        oversize: __('Skipped · record exceeds 8 MB', 'xerotact-shield-x-security'), completed: __('Completed', 'xerotact-shield-x-security'), changed: __('Changed since scan', 'xerotact-shield-x-security'), conflict: __('Identity already in use', 'xerotact-shield-x-security'),
        already: __('Already restored', 'xerotact-shield-x-security'), skipped: __('Skipped', 'xerotact-shield-x-security'), failed: __('Failed', 'xerotact-shield-x-security'), cache: __('External object cache', 'xerotact-shield-x-security'),
        postmeta: __('Post metadata', 'xerotact-shield-x-security'), commentmeta: __('Comment metadata', 'xerotact-shield-x-security'), usermeta: __('User metadata', 'xerotact-shield-x-security'),
        objects: __('Term links without posts', 'xerotact-shield-x-security'), taxonomies: __('Term links without taxonomies', 'xerotact-shield-x-security'),
        total: __('Total', 'xerotact-shield-x-security'), active: __('Active', 'xerotact-shield-x-security'), expired: __('Expired', 'xerotact-shield-x-security'), pending: __('Pending', 'xerotact-shield-x-security'),
        complete: __('Completed', 'xerotact-shield-x-security'), canceled: __('Cancelled', 'xerotact-shield-x-security'), 'in-progress': __('In progress', 'xerotact-shield-x-security')
    };
    const errors = {
        stale: __('This scan is over 24 hours old or the saved retention rules changed. Scan again before cleanup.', 'xerotact-shield-x-security'),
        rules: __('Enter valid retention limits and positive whole numbers for excluded IDs.', 'xerotact-shield-x-security'),
        key: __('The WordPress authentication keys have changed. Recover the original keys before using this archive.', 'xerotact-shield-x-security'),
        missing: __('An archive file is missing. Restore the private storage files before retrying.', 'xerotact-shield-x-security'),
        storage: __('Private storage is unavailable. Check disk space, location and permissions.', 'xerotact-shield-x-security'),
        database: __('A database operation failed. Check database access before resuming.', 'xerotact-shield-x-security'),
        busy: __('Another maintenance operation is running. Wait or resume the active job.', 'xerotact-shield-x-security'),
        archive: __('Archive verification failed. Check private storage before retrying.', 'xerotact-shield-x-security'),
        encryption: __('Authenticated encryption is unavailable. Check OpenSSL.', 'xerotact-shield-x-security'),
        session: __('This session or preview is no longer valid. Refresh and review again.', 'xerotact-shield-x-security'),
        permission: __('Permission or security check failed. Refresh the page and check access.', 'xerotact-shield-x-security'),
        expired: __('This session has expired. Run a new scan.', 'xerotact-shield-x-security'),
        empty: __('Select at least one eligible category or page.', 'xerotact-shield-x-security'),
        delete: __('WordPress declined the deletion. Review the affected record.', 'xerotact-shield-x-security'),
        verification: __('The database result could not be verified. Review the recovery archive.', 'xerotact-shield-x-security'),
        engine: __('Writing requires transactional InnoDB tables and a supported WordPress connection.', 'xerotact-shield-x-security'),
        failed: __('The operation stopped. Refresh to check the saved progress.', 'xerotact-shield-x-security')
    };
    const num = n => Number(n || 0).toLocaleString();
    function bytes(n) {
        n = Number(n || 0);
        let unit = 0;
        while (Math.abs(n) >= 1024 && unit < 4) { n /= 1024; unit++; }
        return n.toLocaleString(undefined, { maximumFractionDigits: 1 }) + ' ' + ['B','KB','MB','GB','TB'][unit];
    }
    // Every time on this page is in the time zone of the site, like the times that PHP prints.
    let zone = 'UTC';
    function siteDate(n) {
        const offset = zone.match(/^([+-])(\d\d):(\d\d)$/);
        const shift = offset ? (offset[1] === '-' ? -1 : 1) * (offset[2] * 60 + Number(offset[3])) * 60 : 0;
        const format = timeZone => Object.fromEntries(new Intl.DateTimeFormat('en-US', {
            timeZone, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit'
        }).formatToParts(new Date((n + shift) * 1000)).map(p => [p.type, p.value]));
        let p;
        try { p = format(offset ? 'UTC' : zone); } catch (e) { p = format('UTC'); }
        return p.year.padStart(4, '0') + '-' + p.month + '-' + p.day + ' ' + p.hour + ':' + p.minute + ':' + p.second;
    }
    const when = n => n ? siteDate(Number(n)) : '—';
    // Dates of database records arrive as UTC text.
    function whenRecord(text) {
        const stamp = Date.parse(String(text || '').replace(' ', 'T') + 'Z');
        return Number.isNaN(stamp) ? (text || '—') : siteDate(stamp / 1000);
    }
    const el = (tag, text, cls) => {
        const node = document.createElement(tag);
        if (text !== undefined) node.textContent = text;
        if (cls) node.className = cls;
        return node;
    };
    function add(parent, ...children) {
        parent.append(...children);
        return parent;
    }
    function button(text, fn, primary = false) {
        const b = el('button', text, primary ? 'button button-primary' : 'button');
        b.type = 'button';
        b.onclick = fn;
        return b;
    }
    function table(headings, rows) {
        const table = el('table');
        const head = table.createTHead().insertRow();
        headings.forEach(h => head.append(el('th', h)));
        const body = table.createTBody();
        rows.forEach(row => {
            const tr = body.insertRow();
            row.forEach((v, i) => {
                const cell = tr.insertCell();
                cell.dataset.heading = headings[i];
                if (v instanceof Element && v.classList.contains('sx-check')) cell.classList.add('sx-check-cell');
                cell.append(v instanceof Node ? v : String(v ?? '—'));
            });
        });
        return add(el('div', undefined, 'sx-scroll'), table);
    }
    const line = (...nodes) => add(el('div', undefined, 'sx-actions'), ...nodes);
    const panel = (name, ...nodes) => add(el('section', undefined, 'sx-panel'), el('h2', name), ...nodes);
    const note = text => el('p', text, 'sx-note');
    const summary = data => Object.entries(data || {}).map(([k,n]) => (labels[k] || k) + ' ' + num(n)).join(' · ');
    const active = s => s && !['ready','done','cancelled','quarantined'].includes(s.phase);
    const states = {
        clean: __('Clean', 'xerotact-shield-x-security'), review: __('Review needed', 'xerotact-shield-x-security'),
        partial: __('Partial', 'xerotact-shield-x-security'), unavailable: __('Unavailable', 'xerotact-shield-x-security')
    };
    const badge = (state, text = states[state]) => el('span', text, 'sx-badge sx-badge-' + state);
    const protectionReasons = {
        parent: __('The parent is missing or outside the supported post and page types.', 'xerotact-shield-x-security'),
        relationships: __('Deleting these records could affect replies or linked content.', 'xerotact-shield-x-security'),
        excluded: __('The parent is on your exclusion list.', 'xerotact-shield-x-security'),
        autosave: __('Autosaves are kept for editor recovery.', 'xerotact-shield-x-security'),
        template: __('Shared templates and nonstandard revisions are report only.', 'xerotact-shield-x-security'),
        retained: __('These revisions are within the retention limits or lack a reliable date.', 'xerotact-shield-x-security'),
        transition: __('Spam and trash require a verified status change more than 30 days ago.', 'xerotact-shield-x-security')
    };
    function incompleteFiles({logs, temp}) {
        return logs.status !== 'completed' || temp.status !== 'ready' || logs.truncated || temp.truncated;
    }

    function init(root) {
        if (root.dataset.loaded) return;
        root.dataset.loaded = '1';
        zone = root.dataset.timezone || 'UTC';
        const files = root.parentNode.querySelector('[data-sx-clean-files]');
        let filesEdited = false;
        if (files) {
            files.addEventListener('input',()=>{filesEdited=true;});
            files.addEventListener('change',()=>{filesEdited=true;});
        }
        const hash = location.hash.slice(1);
        let tab = Object.hasOwnProperty.call(tabs, hash) ? hash :
            (/shieldx_(log|temp|rotation|settings)/.test(location.search) ? 'files' : 'overview');
        let status, job, report, preview, running = false, error = '', message = '', recordPage = null;
        let search = '', historyFilter = '', detailPart = 0, previousParts = [];
        let draft = null, fromDate = '', toDate = '', recordsOpen = false, staleTimer;
        let groups = new Set(), pages = new Set(), page = 0, filter = '', sort = 'bytes';
        const expanded = new Set();
        function disclosure(key, title, ...nodes) {
            const box = add(el('details', undefined, 'sx-disclosure'), el('summary',title), ...nodes);
            box.open = expanded.has(key);
            box.ontoggle = () => {
                if (!box.isConnected) return;
                if (box.open) expanded.add(key); else expanded.delete(key);
            };
            return box;
        }
        const nav = el('nav', undefined, 'sx-tabs');
        nav.setAttribute('aria-label', __('Cleanup sections', 'xerotact-shield-x-security'));
        const header = el('div'), body = el('div', undefined, 'sx-body'), notices = el('div');
        notices.setAttribute('role', 'status');
        notices.setAttribute('aria-live', 'polite');
        const toolbar = el('div', undefined, 'sx-clean-toolbar');
        const controls = add(el('div', undefined, 'sx-clean-controls'), nav, toolbar);
        root.replaceChildren(header, controls, notices, body);

        async function api(action, data = {}) {
            const res = await fetch(root.dataset.ajax, {
                method: 'POST', credentials: 'same-origin',
                body: new URLSearchParams({ action: 'shieldx_cleanup_' + action, nonce: root.dataset.nonce, payload: JSON.stringify(data) })
            });
            const json = await res.json();
            if (!json.success) throw new Error(json.data?.reason || 'failed');
            return json.data;
        }
        function go(name) {
            if (running && preview) return;
            if (preview?.refined) {
                groups.clear();
                pages.clear();
            }
            tab = name;
            history.replaceState(null, '', '#' + name);
            page = 0;
            filter = '';
            preview = null;
            render();
        }
        async function load() {
            status = await api('status');
            const recent = status.history.slice().reverse();
            const current = recent.find(active) || recent.find(s => s.phase !== 'quarantined' && s.total !== undefined && s.expires > Date.now() / 1000);
            if (current) {
                try {
                    job = await api('view', { job: current.job_id });
                    job.stale = current.stale;
                } catch (e) {
                    if (!['key','session','archive','missing'].includes(e.message)) throw e;
                    job = active(current) ? {...current, unreadable:true} : null;
                    error = errors[e.message];
                    return;
                }
                if (job.info) report = job;
            }
        }
        async function run(fn) {
            if (running) return;
            error = message = '';
            running = true;
            try { await fn(); }
            catch (e) {
                if (e.message==='stale' && report) {
                    report.outdated=true;
                    preview=null;
                }
                error = errors[e.message] || errors.failed;
            }
            finally { running = false; render(); }
        }
        let control = '';
        async function advance(action, data = {}) {
            control = '';
            preview = recordPage = null;
            job = await api(action, { job: job?.job_id, ...data });
            if (action==='start') {
                if (tab==='database') draft=null;
                report=null;
                groups.clear();
                pages.clear();
            }
            do {
                render();
                if (!active(job) || job.paused || !root.isConnected) break;
                const command = control || 'step';
                control = '';
                job = await api(command, { job: job.job_id });
            } while (true);
            if (job.info) report = job;
            if (job.phase === 'ready' && job.info?.overview && files) {
                if (filesEdited) {
                    message = __('Your unsaved Files & Logs settings were kept. Reload after saving to refresh the file lists.', 'xerotact-shield-x-security');
                } else if (job.filesHtml) {
                    files.dispatchEvent(new CustomEvent('shieldx:cleanup-files',{bubbles:true, detail:{html:job.filesHtml}}));
                    delete job.filesHtml;
                } else if (job.info.overview.logs.status !== 'restricted') {
                    message = __('File details could not be refreshed. Reload Files & Logs to try again.', 'xerotact-shield-x-security');
                }
            }
            if (!active(job)) {
                status = await api('status');
                groups.clear();
                pages.clear();
                if (job.phase !== 'ready') {
                    report = null;
                    tab = 'history';
                    history.replaceState(null, '', '#history');
                    search = historyFilter = '';
                    fromDate = toDate = '';
                }
            }
        }
        function scan() {
            run(async () => {
                const rules = {...status.policy};
                if (tab==='database' && draft) {
                    rules.keep = Number(draft.keep);
                    rules.days = Number(draft.days);
                    rules.exclude = draft.exclude.split(/[,\s]+/).filter(Boolean).map(Number);
                    if (!Number.isInteger(rules.keep) || rules.keep < 1 || rules.keep > 1000 ||
                        !Number.isInteger(rules.days) || rules.days < 1 || rules.days > 3650 ||
                        !rules.exclude.every(n => Number.isSafeInteger(n) && n > 0)) throw new Error('rules');
                }
                await advance('start', {...rules,scope:tab==='overview'?'all':'database'});
            });
        }
        const focusable = 'button, a[href], input, select, textarea, summary';
        const focusName = node => [node.tagName, node.type || '', node.name || '', node.getAttribute('aria-label') || (node.closest('label') || node).textContent].join('|');
        // Drawing the page again removes the control that has the focus. Put the focus on its new copy.
        function render() {
            const focused = root.contains(document.activeElement) ? document.activeElement : null;
            const name = focused && focusName(focused);
            const same = () => [...root.querySelectorAll(focusable)].filter(node => focusName(node) === name);
            const position = focused ? same().indexOf(focused) : -1;
            draw();
            if (!focused || root.contains(document.activeElement)) return;
            const target = same()[position];
            (target && !target.disabled ? target : nav.querySelector('[aria-current]') || nav.querySelector('button'))?.focus({preventScroll: true});
        }
        function draw() {
            clearTimeout(staleTimer);
            header.replaceChildren();
            notices.replaceChildren();
            nav.replaceChildren();
            toolbar.replaceChildren();
            body.replaceChildren();
            if (files) files.hidden = tab !== 'files';
            Object.entries(tabs).forEach(([name,text]) => {
                const b = button(text, () => go(name));
                if (tab === name) b.setAttribute('aria-current','page');
                nav.append(b);
            });
            if (error) notices.append(el('p', error, 'sx-warning'));
            if (message) notices.append(note(message));
            if (!status) return;
            const last = Math.max(0, ...status.history.filter(s=>s.removed).map(s=>s.cleanupReport?.ended || s.started));
            const stats = report ? Object.values(report.stats) : [];
            const metric = (name, value) => add(el('div'), el('span',name), el('strong',value));
            header.append(add(el('div', undefined, 'sx-totals'),
                metric(__('Database size', 'xerotact-shield-x-security'), report ? bytes(report.info.total) : '—'),
                metric(__('Database reclaimable estimate', 'xerotact-shield-x-security'), report ? bytes(stats.reduce((a,b)=>a+b.bytes,0)) : '—'),
                metric(__('Eligible database items', 'xerotact-shield-x-security'), report ? num(stats.reduce((a,b)=>a+b.count,0)) : '—'),
                metric(__('Last cleanup', 'xerotact-shield-x-security'), when(last))));
            if (status.readonly) notices.append(note(__('Multisite is read-only. Cleanup and restoration are unavailable.', 'xerotact-shield-x-security')));
            if (active(job)) {
                const [title, detail] = job.phase === 'scan' ? scanProgress() : [labels[job.phase], __('Checked', 'xerotact-shield-x-security')+' '+num(job.checked)+' · '+__('Archived', 'xerotact-shield-x-security')+' '+num(job.archived)+' · '+__('Removed', 'xerotact-shield-x-security')+' '+num(job.removed)+' · '+__('Restored', 'xerotact-shield-x-security')+' '+num(job.restored)];
                const progress = line(el('strong',title), el('span',detail));
                if (!running && (job.unreadable || job.stale || job.paused)) {
                    progress.append(note(job.unreadable ? __('Unreadable job. Reset preserves the private files and isolates this session.', 'xerotact-shield-x-security') :
                        __('Paused or inactive for at least 15 minutes. Resume or reset to release the job.', 'xerotact-shield-x-security')),
                        button(__('Reset job', 'xerotact-shield-x-security'),()=> {
                            if (window.confirm(__('Stop this job and preserve its recovery files? Unreadable sessions will be isolated.', 'xerotact-shield-x-security'))) {
                                run(async()=> {
                                    await api('reset',{job:job.job_id,confirmation:job.job_id});
                                    job = report = null;
                                    await load();
                                    go('history');
                                });
                            }
                        }));
                }
                if (job.unreadable) {
                    notices.append(progress);
                    return;
                }
                const meter=el('progress',undefined,'sx-job-meter');
                meter.setAttribute('aria-label', title);
                const total=job.phase==='archive'?job.parts:job.packets;
                const done=job.phase==='checking'?job.healthPart:job.part;
                if (job.phase!=='scan' && total>0) {
                    meter.max=total;
                    meter.value=Math.min(done,total);
                    progress.append(note(__('Batches completed', 'xerotact-shield-x-security')+' '+num(done)+' / '+num(total)+' · '+__('Remaining', 'xerotact-shield-x-security')+' '+num(Math.max(0,total-done))));
                } else if (job.phase==='scan' && job.area==='history' && job.overview.history.archives) {
                    const h=job.overview.history;
                    meter.max=h.archives;
                    meter.value=h.healthy+h.failed;
                }
                progress.append(meter);
                if (running) {
                    progress.append(button(__('Pause', 'xerotact-shield-x-security'),()=>{control='pause';}));
                } else if (!job.scheduled) {
                    progress.append(button(__('Resume', 'xerotact-shield-x-security'),()=>run(()=>advance('resume')),true));
                }
                progress.append(button(__('Cancel job', 'xerotact-shield-x-security'),()=> {
                    if (window.confirm(__('Stop this job? Completed changes will remain in history.', 'xerotact-shield-x-security'))) {
                        if (running) control='cancel'; else run(()=>advance('cancel'));
                    }
                }));
                notices.append(panel(job.paused ? __('Paused', 'xerotact-shield-x-security') : __('Job progress', 'xerotact-shield-x-security'), progress));
                if (job.error) notices.append(note(errors[job.error] || errors.failed));
            }
            if (active(job)) return;
            if (tab === 'files') return;
            if (tab === 'history') return historyPanel();
            const scanLabel = report ? __('Scan again', 'xerotact-shield-x-security') : __('Scan for cleanup', 'xerotact-shield-x-security');
            const scanButton = button(tab === 'database' ? __('Save rules and scan', 'xerotact-shield-x-security') : scanLabel, scan, true);
            const scanInfo = el('div', undefined, 'sx-scan-info');
            if (report) {
                const overview = report.info.overview;
                const partial = overview && incompleteFiles(overview);
                const scope = overview ? __('All sections', 'xerotact-shield-x-security') : __('Database only', 'xerotact-shield-x-security');
                const stamp = report.scannedAt ? when(report.scannedAt) : __('Started', 'xerotact-shield-x-security')+' '+when(report.started);
                const stale=report.phase==='ready' && outdated();
                const stampLine = line(badge(stale || partial ? 'partial' : 'clean', stale ? __('Scan outdated', 'xerotact-shield-x-security') : partial ? __('Partial scan', 'xerotact-shield-x-security') : __('Scan complete', 'xerotact-shield-x-security')),
                    el('span',scope+' · '+stamp));
                stampLine.classList.add('sx-note');
                scanInfo.append(stampLine);
                if (report.phase !== 'ready' && (overview || tab !== 'overview')) scanInfo.append(note(__('Historical scan. Scan again for current totals.', 'xerotact-shield-x-security')));
            } else scanInfo.append(note(__('Scan to measure storage. Scanning does not delete data.', 'xerotact-shield-x-security')));
            toolbar.append(scanButton, scanInfo);
            if (tab === 'overview') {
                if (report?.info.overview) overviewResults();
                else scanInfo.append(note(report ? __('Scan again here for current results across all five sections.', 'xerotact-shield-x-security') :
                    __('One scan covers all five sections, including files, logs and recovery archives.', 'xerotact-shield-x-security')));
            }
            if (tab === 'database') policyPanel();
            else if (draft) notices.append(note(__('Unsaved Database rules are kept in this tab. Scans here use the saved rules.', 'xerotact-shield-x-security')));
            if (report) {
                if (report.phase==='ready') {
                    if (outdated()) {
                        preview=null;
                        if (error!==errors.stale) notices.append(el('p',errors.stale,'sx-warning'));
                    } else staleTimer=setTimeout(()=>{if(root.isConnected && !running)render();},Math.min(86400000,Math.max(1000,(report.started+86401)*1000-Date.now())));
                }
                if (tab==='database') storagePanel();
                if (tab === 'insights') insights();
                else {
                    if (tab !== 'elementor') categories();
                    if (tab === 'elementor' || tab === 'database') pagePanel();
                    if (preview) previewPanel();
                    else if (canClean()) selectionPanel();
                    if (tab === 'overview') recommendations();
                }
            }
            if (report && ['overview','database'].includes(tab) && !preview) trendPanel();
            if (tab === 'overview') scheduling();
        }
        function outdated() {
            return report.outdated || report.started+86400 < Date.now()/1000 ||
                ['keep','days','exclude'].some(key=>JSON.stringify(report.policy[key])!==JSON.stringify(status.policy[key]));
        }
        function canClean() {
            return report && !outdated() && !status.readonly && !report.scheduled && report.phase === 'ready' && !active(job) &&
                status.history.some(h=>h.job_id===report.job_id && h.owner===status.user);
        }
        function checkbox(text, value, fn, disabled) {
            const input = el('input');
            input.type = 'checkbox'; input.checked = value; input.disabled = !!disabled;
            input.onchange = () => fn(input.checked);
            return add(el('label', undefined, 'sx-check'), input, el('span', text));
        }
        function policyPanel() {
            const policy = draft || {...status.policy,exclude:status.policy.exclude.join(', ')};
            const unsaved=note(__('Unsaved changes. Save rules and scan to apply them.', 'xerotact-shield-x-security'));
            unsaved.hidden=!draft;
            const field = (title,name,max) => {
                const input = el('input');
                input.type = max ? 'number' : 'text';
                input.name = name;
                if (max) { input.min=1; input.max=max; }
                input.value = policy[name];
                input.disabled=!!preview;
                input.oninput=()=>{
                    draft={...policy,...draft,[name]:input.value};
                    unsaved.hidden=false;
                };
                return add(el('label'), title, input);
            };
            const fields=add(el('div',undefined,'sx-rules'),field(__('Keep newest per page', 'xerotact-shield-x-security'),'keep',1000),
                field(__('Also keep the last days', 'xerotact-shield-x-security'),'days',3650),field(__('Excluded post or page IDs', 'xerotact-shield-x-security'),'exclude'));
            body.append(panel(__('Revision retention', 'xerotact-shield-x-security'),fields,unsaved,
                note(__('Both limits must be exceeded. Separate excluded IDs with commas. Saved rules apply to the next scan. Autosaves and shared templates are protected.', 'xerotact-shield-x-security'))));
        }
        function storagePanel() {
            const {tables,total}=report.info;
            const groupsByOwner = new Map();
            for (const t of tables) {
                const owner = t.owner && t.owner !== '—' ? t.owner : __('Other tables', 'xerotact-shield-x-security');
                groupsByOwner.set(owner,(groupsByOwner.get(owner)||0)+Number(t.data_bytes)+Number(t.index_bytes));
            }
            const card=panel(__('Database storage', 'xerotact-shield-x-security'),
                note(__('Allocated table and index space by owner. Estimates may lag behind changes.', 'xerotact-shield-x-security')));
            const bar=(title,n,max)=>{
                const meter=el('meter');
                meter.max=Math.max(1,max,n);
                meter.value=n;
                meter.setAttribute('aria-label',title);
                return add(el('div',undefined,'sx-storage-row'),el('span',title),meter,el('strong',bytes(n)));
            };
            const owners=[...groupsByOwner].sort((a,b)=>b[1]-a[1]);
            for(const [owner,n] of owners.slice(0,5)) card.append(bar(owner,n,total));
            if(owners.length>5) card.append(bar(__('Remaining tables', 'xerotact-shield-x-security'),owners.slice(5).reduce((n,r)=>n+r[1],0),total));
            const savings=Object.entries(report.stats).filter(([,s])=>s.bytes);
            const sum=savings.reduce((n,[,s])=>n+s.bytes,0);
            card.append(el('strong',__('Estimated logical savings', 'xerotact-shield-x-security')+' · '+bytes(sum)));
            for(const [key,s] of savings) card.append(bar(labels[key],s.bytes,sum));
            body.append(card);
        }
        function categories() {
            const entries = Object.entries(report.stats);
            const eligible = entries.filter(([,s])=>s.count).sort((a,b)=>b[1].bytes-a[1].bytes);
            const empty = entries.filter(([,s])=>!s.count);
            const rows = eligible.map(([key, s]) => [
                checkbox(labels[key],groups.has(key), enabled => {
                    if (enabled) groups.add(key); else groups.delete(key);
                    report.pages.filter(p=>p.group===key).forEach(p=>pages.delete(p.id));
                    preview=null;render();
                }, !!preview || !canClean() || !s.count),
                num(s.count), bytes(s.bytes), button(__('Review', 'xerotact-shield-x-security'),()=>go(key === 'elementor' ? 'elementor':'database'))
            ]);
            const card = panel(__('Cleanup recommendations', 'xerotact-shield-x-security'), rows.length ?
                table([__('Category', 'xerotact-shield-x-security'),__('Eligible', 'xerotact-shield-x-security'),__('Estimated saving', 'xerotact-shield-x-security'),__('Details', 'xerotact-shield-x-security')], rows) :
                note(__('No eligible database items in this scan.', 'xerotact-shield-x-security')));
            if (eligible.length && canClean() && !preview) {
                const bulk=line(button(__('Select all eligible', 'xerotact-shield-x-security'),()=>{
                    groups=new Set(eligible.map(([key])=>key));
                    pages.clear();
                    render();
                }),button(__('Clear selection', 'xerotact-shield-x-security'),()=>{
                    groups.clear();
                    pages.clear();
                    render();
                }));
                card.children[0].after(bulk);
            }
            if (report.cache) card.append(note(__('External object cache detected. Transient cleanup is skipped.', 'xerotact-shield-x-security')));
            if (empty.length) card.append(disclosure('empty', __('No eligible items', 'xerotact-shield-x-security')+' · '+num(empty.length),
                ...empty.map(([key])=>line(el('span',labels[key]),note(key==='transients' && report.cache ? labels.skipped : __('0 eligible', 'xerotact-shield-x-security')),
                    button(__('Review', 'xerotact-shield-x-security'),()=>go(key==='elementor'?'elementor':'database'))))));
            const protectedItems = Object.entries(report.protected);
            if (protectedItems.length) card.append(disclosure('protected', __('Protected records', 'xerotact-shield-x-security')+' · '+num(protectedItems.reduce((n,[,v])=>n+v,0)),
                ...protectedItems.map(([key,n])=>add(el('div'),el('strong',(labels[key]||key)+' · '+num(n)),note(protectionReasons[key] || __('Excluded by scan rules.', 'xerotact-shield-x-security'))))));
            if (report.stats.spam.count || report.stats.trash.count) card.append(note(__('Only ordinary spam or trashed comments with a reliable status date older than 30 days and no replies qualify.', 'xerotact-shield-x-security')));
            body.append(card);
        }
        function pagePanel() {
            const builder = tab === 'elementor';
            const group = builder ? 'elementor':'wordpress';
            if (builder) {
                const layouts = report.info.layouts;
                const card = panel(__('Largest Elementor layouts', 'xerotact-shield-x-security'),
                    note(__('Current layout data is read-only. Cleaning revisions never reduces the size of a live layout.', 'xerotact-shield-x-security')));
                if (layouts?.length) {
                    const history = new Map(report.pages.filter(p=>p.group===group).map(p=>[p.id,p]));
                    const rows=layouts.map(doc=>{
                        const p=history.get(doc.id);
                        const title=(doc.title || __('Untitled', 'xerotact-shield-x-security'))+' #'+doc.id;
                        const inspect=button(__('Find history', 'xerotact-shield-x-security'),()=>{
                            filter='#'+doc.id;page=0;render();
                            body.querySelector('input[type="search"]').focus();
                        });
                        inspect.setAttribute('aria-label',__('Find history', 'xerotact-shield-x-security')+' · '+title);
                        const layout=el('div',bytes(doc.bytes));
                        if(doc.bytes>=1048576) layout.append(badge('review',__('Large layout', 'xerotact-shield-x-security')));
                        return [title,doc.type,layout,num(p?.count||0),bytes(p?.meta),bytes(p?.saving),p?inspect:'—'];
                    });
                    if(layouts.some(doc=>doc.bytes>=1048576)) card.append(note(__('For layouts of 1 MB or more, review duplicate sections and unused widgets in Elementor. Test edits on a copy first.', 'xerotact-shield-x-security')));
                    card.append(table([__('Document', 'xerotact-shield-x-security'),__('Type', 'xerotact-shield-x-security'),__('Current layout', 'xerotact-shield-x-security'),__('Revisions', 'xerotact-shield-x-security'),__('Revision metadata', 'xerotact-shield-x-security'),__('Eligible data', 'xerotact-shield-x-security'),__('History', 'xerotact-shield-x-security')],rows));
                } else card.append(note(layouts ? __('No saved layouts found.', 'xerotact-shield-x-security') : __('Scan again to measure current layouts.', 'xerotact-shield-x-security')));
                body.append(card);
            }
            const search = el('input'); search.type='search'; search.placeholder=__('Title or ID', 'xerotact-shield-x-security'); search.value=filter;
            search.setAttribute('aria-label', __('Filter pages', 'xerotact-shield-x-security'));
            search.onchange = () => { filter=search.value.toLowerCase();page=0;render(); };
            const rows = report.pages.filter(p=>p.group === group && (/^#\d+$/.test(filter) ? '#'+p.id===filter :
                p.title.toLowerCase().includes(filter)||String(p.id).includes(filter)))
                .sort((a,b)=>b[sort]-a[sort]);
            const order=el('select');
            order.setAttribute('aria-label',__('Sort history by', 'xerotact-shield-x-security'));
            const fields={bytes:__('Largest history', 'xerotact-shield-x-security'),saving:__('Largest savings', 'xerotact-shield-x-security'),meta:__('Most metadata', 'xerotact-shield-x-security'),count:__('Most revisions', 'xerotact-shield-x-security'),eligible:__('Most eligible revisions', 'xerotact-shield-x-security')};
            Object.entries(fields).forEach(([key,title])=>order.add(new Option(title,key,false,key===sort)));
            order.onchange=()=>{sort=order.value;page=0;render();};
            const controls = line(search,order);
            if (page) controls.append(button(__('Previous', 'xerotact-shield-x-security'),()=>{page--;render();}));
            if (rows.length>25*(page+1)) controls.append(button(__('Next', 'xerotact-shield-x-security'),()=>{page++;render();}));
            const data = rows.slice(page*25,page*25+25).map(p=>[
                checkbox((p.title||__('Untitled', 'xerotact-shield-x-security'))+' #'+p.id,!!p.eligible && (groups.has(group)||pages.has(p.id)), enabled=>{
                    if(enabled) pages.add(p.id); else pages.delete(p.id);
                    preview=null;render();
                },!!preview || !canClean() || !p.eligible || groups.has(group)),
                p.type, builder && p.count>=50 ? add(el('div'),num(p.count),badge('review',__('Long history', 'xerotact-shield-x-security'))) : num(p.count),num(p.count-p.eligible),num(p.eligible),bytes(p.bytes),bytes(p.meta),
                bytes(p.saving),whenRecord(p.modified),whenRecord(p.oldest)
            ]);
            body.append(panel(builder?__('Elementor history', 'xerotact-shield-x-security'):__('Post and page history', 'xerotact-shield-x-security'),controls,
                builder && rows.some(p=>p.count>=50) ? note(__('For pages with 50 or more revisions, sort by largest savings and review eligible versions. Protected history stays in place.', 'xerotact-shield-x-security')) : '',
                note(__('Select pages individually or uncheck the whole category in Overview. Dates are in the time zone of this site.', 'xerotact-shield-x-security')),
                data.length ? table([__('Page', 'xerotact-shield-x-security'),__('Type', 'xerotact-shield-x-security'),__('Revisions', 'xerotact-shield-x-security'),__('Protected', 'xerotact-shield-x-security'),__('Eligible', 'xerotact-shield-x-security'),__('Size', 'xerotact-shield-x-security'),__('Metadata', 'xerotact-shield-x-security'),__('Saving', 'xerotact-shield-x-security'),__('Modified', 'xerotact-shield-x-security'),__('Oldest eligible', 'xerotact-shield-x-security')],data) : note(__('No matching pages.', 'xerotact-shield-x-security'))));
        }
        function sizeWarning(count,saving) {
            if(count<1000 && saving<104857600) return '';
            const warning=add(el('div',undefined,'sx-large-selection'),
                el('strong',__('Large cleanup selection', 'xerotact-shield-x-security')+' · '+num(count)+' · '+bytes(saving)),
                note(__('This selection reaches 1,000 items or 100 MB. Consider smaller batches and check private storage before confirming.', 'xerotact-shield-x-security')));
            warning.setAttribute('role','alert');
            return warning;
        }
        function selectionPanel() {
            const selected = [...groups].map(k=>report.stats[k]);
            for (const p of report.pages) {
                if (pages.has(p.id) && !groups.has(p.group)) selected.push({count:p.eligible,bytes:p.saving});
            }
            const count = selected.reduce((n,s)=>n+s.count,0);
            const saving = selected.reduce((n,s)=>n+s.bytes,0);
            const cache = groups.has('transients') ? report.stats.transients.count : 0;
            const b = button(__('Preview cleanup', 'xerotact-shield-x-security'),()=>run(async()=>{
                previousParts=[];
                recordsOpen=false;
                preview=await api('preview',{job:report.job_id,groups:[...groups],pages:[...pages]});
                await details(preview.detailNext);
            }),true);
            b.disabled = !count;
            const totals = add(el('div'),line(el('strong',__('Selected items', 'xerotact-shield-x-security')+' · '+num(count)),
                el('strong',__('Estimated saving', 'xerotact-shield-x-security')+' · '+bytes(saving))));
            totals.setAttribute('aria-live','polite');
            totals.append(sizeWarning(count,saving));
            if (count>cache) totals.append(note(__('30-day recovery for revisions and comments', 'xerotact-shield-x-security')+' · '+num(count-cache)));
            if (cache) totals.append(note(__('Regenerable transients without recovery', 'xerotact-shield-x-security')+' · '+num(cache)));
            if (!count) totals.append(note(__('Select a category or individual page to preview cleanup.', 'xerotact-shield-x-security')));
            if (Object.values(report.stats).some(s=>s.count)) body.append(add(el('div',undefined,'sx-panel sx-selection'),totals,b));
        }
        async function details(part) {
            const data = await api('details', {job:preview.job_id, confirmation:preview.confirmation, part});
            if (preview.details && part > detailPart) previousParts.push(detailPart);
            else if (preview.details && part < detailPart) previousParts.pop();
            preview.detailNext = data.detailNext;
            detailPart = part;
            preview.details = data.details;
        }
        function refine(only) {
            if (running || !preview) return;
            recordsOpen=true;
            root.inert=true;
            run(async()=>{
                try {
                    preview=await api('refine',{job:preview.job_id,confirmation:preview.confirmation,only});
                    preview.refined=true;
                    await details(detailPart);
                } catch (e) {
                    preview=null;
                    groups.clear();
                    pages.clear();
                    throw e;
                } finally { root.inert=false; }
            });
        }
        function previewPanel() {
            const {estimate,free,low}=preview.capacity;
            const detailNav=line(note(__('Scan batch', 'xerotact-shield-x-security')+' '+num(detailPart+1)+' / '+num(preview.parts)));
            if(previousParts.length) detailNav.append(button(__('Previous', 'xerotact-shield-x-security'),()=>run(()=>details(previousParts[previousParts.length-1]))));
            if(preview.detailNext<preview.parts) detailNav.append(button(__('Next', 'xerotact-shield-x-security'),()=>run(()=>details(preview.detailNext))));
            const selectedPages = report.pages.filter(p=>p.eligible && (groups.has(p.group)||pages.has(p.id)));
            const list = el('details');
            list.append(el('summary',__('Pages in the original selection', 'xerotact-shield-x-security')+' · '+num(selectedPages.length)));
            if(selectedPages.length) list.append(table([__('Page', 'xerotact-shield-x-security'),__('Eligible', 'xerotact-shield-x-security'),__('Oldest eligible', 'xerotact-shield-x-security'),__('Saving', 'xerotact-shield-x-security')],
                selectedPages.map(p=>[p.title+' #'+p.id,num(p.eligible),whenRecord(p.oldest),bytes(p.saving)])));
            const records = el('details');
            records.append(el('summary', __('Inspect selected records', 'xerotact-shield-x-security')),
                note(__('Uncheck records to keep them, or clear all batches and check just the records to remove. Every change resets approval.', 'xerotact-shield-x-security')),
                line(button(__('Clear all records', 'xerotact-shield-x-security'),()=>refine('clear'))),detailNav,
                preview.details?.length ? table([__('Record', 'xerotact-shield-x-security'),__('Page', 'xerotact-shield-x-security'),__('Date', 'xerotact-shield-x-security'),__('Logical size', 'xerotact-shield-x-security')],
                    preview.details.map(r=>[checkbox(labels[r.group]+' #'+r.id,r.selected,()=>refine(r.key),running),r.parent ? r.title+' #'+r.parent : '—',whenRecord(r.date),bytes(r.bytes)])) :
                    note(__('No selection in this scan batch.', 'xerotact-shield-x-security')));
            records.open=recordsOpen || previousParts.length>0;
            const selected=Object.values(preview.selection);
            const rows = Object.entries(preview.selection).map(([g,s])=>[labels[g],num(s.count),bytes(s.bytes)]);
            const submit = button(__('Confirm cleanup', 'xerotact-shield-x-security'),()=>run(()=>advance('confirm',{job:preview.job_id,confirmation:preview.confirmation})),true);
            submit.disabled=true;
            const section=panel(__('Review selected records', 'xerotact-shield-x-security'),rows.length ? table([__('Category', 'xerotact-shield-x-security'),__('Items', 'xerotact-shield-x-security'),__('Logical size', 'xerotact-shield-x-security')],rows) :
                note(__('No records selected. Check individual records below.', 'xerotact-shield-x-security')),
                note(__('Revisions and comments will be encrypted and recoverable for 30 days. Expired cache entries cannot be restored. Actual disk space reclaimed may differ.', 'xerotact-shield-x-security')),
                note(__('Estimated private storage including reserve', 'xerotact-shield-x-security')+' · '+bytes(estimate)+' · '+__('Free space', 'xerotact-shield-x-security')+' · '+(free===null?__('Unavailable', 'xerotact-shield-x-security'):bytes(free))),
                sizeWarning(selected.reduce((sum,s)=>sum+s.count,0),selected.reduce((sum,s)=>sum+s.bytes,0)),
                low ? note(__('Insufficient private storage. Reduce the selection or free space.', 'xerotact-shield-x-security')) : '',
                note(__('Protected by scan rules', 'xerotact-shield-x-security')+' · '+(summary(preview.protected)||'—')),
                note(__('Excluded page IDs', 'xerotact-shield-x-security')+' · '+(preview.policy.exclude.join(', ')||'—')+' · '+__('Preview expires', 'xerotact-shield-x-security')+' '+when(preview.until)),
                list,records,
                checkbox(__('I reviewed the selection and approve deletion.', 'xerotact-shield-x-security'),false,checked=>{submit.disabled=low || !checked || !preview.details || running;},!rows.length || !preview.details || running),
                line(button(__('Change selection', 'xerotact-shield-x-security'),()=>go(tab)),submit));
            body.append(section);
            section.scrollIntoView({block:'nearest'});
        }
        function healthPanel() {
            const {overview, counts, actions, autoload} = report.info;
            const {history, logs, temp} = overview;
            const checks=[];
            const check=(title,ok,area,reason,missing)=>{
                checks.push({title,ok,area,reason:ok===null?missing:reason});
            };
            check(__('Recovery archive integrity', 'xerotact-shield-x-security'),history.archives || history.isolated ?
                !history.failed && !history.isolated && history.healthy===history.archives : null,
                'history',__('Review failed or isolated archives before relying on recovery.', 'xerotact-shield-x-security'),__('No recovery archives to check.', 'xerotact-shield-x-security'));
            const partial=incompleteFiles(overview);
            check(__('File scan coverage', 'xerotact-shield-x-security'),!partial,'files',__('File coverage is incomplete. Review the scan limits and access.', 'xerotact-shield-x-security'));
            check(__('Autoloaded options', 'xerotact-shield-x-security'),autoload.bytes<autoload.threshold,'insights',
                __('Autoloaded data reached the Site Health threshold. Inspect the largest options.', 'xerotact-shield-x-security'));
            check(__('Scheduled action failures', 'xerotact-shield-x-security'),actions.failed===undefined?null:!Number(actions.failed),'insights',
                __('Check failed scheduled actions for unfinished work.', 'xerotact-shield-x-security'),__('No Action Scheduler table found.', 'xerotact-shield-x-security'));
            check(__('Database relationships', 'xerotact-shield-x-security'),!Object.values(counts).some(Number),'insights',
                __('Check possible missing relationships with the owning plugin. Some links are intentional.', 'xerotact-shield-x-security'));
            const candidates=logs.marked_files || temp.candidate_files || temp.candidate_directories;
            check(__('Log and temporary file retention', 'xerotact-shield-x-security'),candidates?false:partial?null:true,'files',
                __('Review logs and temporary files against your retention policy.', 'xerotact-shield-x-security'),__('File scan coverage is incomplete.', 'xerotact-shield-x-security'));
            const issues=checks.filter(c=>c.ok===false);
            const applicable=checks.filter(c=>c.ok!==null).length;
            const passed=applicable-issues.length;
            const score = Math.round(100 * passed / applicable);
            const card = panel(__('Cleanup health', 'xerotact-shield-x-security'));
            const reading = el('strong',num(score) + ' / 100','sx-health-score');
            const text = add(el('div'), el('strong',num(passed)+' / '+num(applicable)+' '+__('checks passed at scan time', 'xerotact-shield-x-security')),
                note(__('Each applicable check counts equally. Keeping revision history does not reduce the score.', 'xerotact-shield-x-security')));
            card.append(add(el('div',undefined,'sx-health-line'), reading,text));
            if (outdated() || report.phase !== 'ready') card.append(note(__('Historical result. Scan again to check current conditions.', 'xerotact-shield-x-security')));
            if (history.expiring) card.append(line(note(__('Archives expiring within seven days', 'xerotact-shield-x-security')+' · '+num(history.expiring)),
                button(__('See expiring archives', 'xerotact-shield-x-security'),()=>{historyFilter='expiring'; search=fromDate=toDate='';go('history');})));
            for (const {area,reason} of issues) {
                card.append(add(el('div',undefined,'sx-health-line'),note(reason),
                    button(__('Review', 'xerotact-shield-x-security')+' · '+tabs[area],()=>go(area))));
            }
            if (!issues.length) card.append(note(__('No issues detected by these checks.', 'xerotact-shield-x-security')));
            card.append(disclosure('scoring',__('How the score works', 'xerotact-shield-x-security'),
                note(__('Unavailable checks are excluded. This score does not measure site security.', 'xerotact-shield-x-security')),
                table([__('Check', 'xerotact-shield-x-security'),__('Result', 'xerotact-shield-x-security'),__('Details', 'xerotact-shield-x-security')], checks.map(({title,ok,reason})=>[
                    title,ok===null?badge('unavailable'):ok?badge('clean',__('Passed', 'xerotact-shield-x-security')):badge('review',__('Failed', 'xerotact-shield-x-security')),
                    ok?__('No issues detected.', 'xerotact-shield-x-security'):reason
                ]))));
            body.append(card);
        }
        function trendPanel() {
            const index=status.history.findIndex(s=>s.job_id===report.job_id);
            const scans = status.history.slice(0,index+1).reverse().filter(s=>s.scannedAt && s.total != null &&
                s.phase!=='quarantined' && (!s.expires || s.expires*1000>Date.now())).slice(0,8);
            const card=panel(__('Storage trends', 'xerotact-shield-x-security'));
            if(scans.length<2){
                card.append(note(__('Run another scan to compare database allocation and estimated savings.', 'xerotact-shield-x-security')));
            } else {
                const change = v => (v>0?'+':'')+bytes(v);
                const delta = scans[0].total - scans[1].total;
                card.append(line(el('strong',__('Since the preceding scan', 'xerotact-shield-x-security')+' · '+change(delta)),
                    note(__('Elementor revision change', 'xerotact-shield-x-security')+' · '+num(scans[0].builders-scans[1].builders))));
                const peak=Math.max(1,...scans.map(s=>s.total));
                const savings=Math.max(1,...scans.map(s=>s.cleanupReport?.bytes||0));
                const bar=(value,max,label,kind)=>{
                    const measure=el('meter');
                    measure.max=max;
                    measure.value=value;
                    measure.setAttribute('aria-label',label+' · '+bytes(value));
                    return add(el('div',undefined,'sx-trend-value '+kind),bytes(value),measure);
                };
                const rows=scans.map((s,i)=>{
                    const data=s.cleanupReport;
                    return [when(s.scannedAt),bar(s.total,peak,__('Allocation', 'xerotact-shield-x-security'),'sx-allocated'),
                        scans[i+1]?change(s.total-scans[i+1].total):'—',
                        bytes(Object.values(s.stats).reduce((n,x)=>n+x.bytes,0)),num(s.builders),
                        data?.ended?bar(data.bytes,savings,__('Removed in session', 'xerotact-shield-x-security'),'sx-removed'):'—'];
                });
                card.append(disclosure('trend',__('Compare recent scans', 'xerotact-shield-x-security')+' · '+num(rows.length),
                    table([__('Scanned', 'xerotact-shield-x-security'),__('Allocated', 'xerotact-shield-x-security'),__('Change', 'xerotact-shield-x-security'),__('Eligible data', 'xerotact-shield-x-security'),__('Elementor revisions', 'xerotact-shield-x-security'),__('Removed in session', 'xerotact-shield-x-security')],rows),
                    note(__('Each bar column uses its own maximum across up to eight scans. Removed bytes are estimates before restores. Changes to rules can affect eligible data.', 'xerotact-shield-x-security'))));
            }
            body.append(card);
        }
        function overviewResults() {
            const {overview, counts, autoload, actions, sessions, tables} = report.info;
            const {logs, temp, history: recovery} = overview;
            const list = el('div', undefined, 'sx-scan-results');
            const group = (key, parts, state) => {
                const row = button('', () => go(key));
                row.className = 'sx-scan-row';
                const arrow = el('span', '›');
                arrow.setAttribute('aria-hidden', 'true');
                row.append(el('strong',tabs[key]), badge(state), el('span', parts.filter(Boolean).join(' · ')), arrow);
                list.append(row);
            };
            const count = (label, n) => label + ' ' + num(n);
            const stats = report.stats;
            const database = ['wordpress','transients','spam','trash'].map(k=>stats[k]);
            const docs = report.pages.filter(p=>p.group==='elementor');
            group('database', [
                count(__('Eligible', 'xerotact-shield-x-security'), database.reduce((n,r)=>n+r.count,0)),
                bytes(database.reduce((n,r)=>n+r.bytes,0)),
                count(__('Revisions', 'xerotact-shield-x-security'),stats.wordpress.count),
                report.cache ? __('External cache · transients skipped', 'xerotact-shield-x-security') : count(__('Expired transients', 'xerotact-shield-x-security'),stats.transients.count),
                count(__('Comments', 'xerotact-shield-x-security'),stats.spam.count+stats.trash.count)
            ],database.some(r=>r.count) ? 'review' : report.cache ? 'partial' : 'clean');
            group('elementor', [
                count(__('Documents', 'xerotact-shield-x-security'), docs.length), count(__('Revisions', 'xerotact-shield-x-security'),report.builders),
                count(__('Eligible', 'xerotact-shield-x-security'),stats.elementor.count),bytes(stats.elementor.bytes)
            ],stats.elementor.count ? 'review' : 'clean');
            const large = Number(autoload.bytes) >= autoload.threshold;
            group('insights', [
                count(__('Tables', 'xerotact-shield-x-security'), tables.length), __('Autoload', 'xerotact-shield-x-security')+' '+bytes(autoload.bytes),
                large && __('Above Site Health threshold', 'xerotact-shield-x-security'),
                count(__('Potential orphan links', 'xerotact-shield-x-security'),Object.values(counts).reduce((n,v)=>n+v,0)),
                sessions.total !== undefined && count(__('Expired sessions', 'xerotact-shield-x-security'), sessions.expired),
                actions.failed !== undefined && count(__('Failed actions', 'xerotact-shield-x-security'), actions.failed)
            ],large || actions.failed || sessions.expired || Object.values(counts).some(Boolean) ? 'review' : 'clean');
            const fileState = logs.status!=='completed' && temp.status!=='ready' ? 'unavailable' :
                incompleteFiles(overview) ? 'partial' : logs.marked_files || temp.candidate_files || temp.candidate_directories ? 'review' : 'clean';
            group('files', logs.status==='restricted' ? [__('Site-wide files require network administrator access.', 'xerotact-shield-x-security')] : [
                logs.status==='completed' ? count(__('Logs', 'xerotact-shield-x-security'),logs.total_files)+' ('+bytes(logs.total_bytes)+')' : __('Log check unavailable', 'xerotact-shield-x-security'),
                logs.status==='completed' && count(__('Excluded', 'xerotact-shield-x-security'),logs.excluded_files),
                temp.status==='ready' ? count(__('Temporary files', 'xerotact-shield-x-security'),temp.candidate_files)+' ('+bytes(temp.candidate_bytes)+')' : __('Temporary file check unavailable', 'xerotact-shield-x-security'),
                temp.status==='ready' && count(__('Empty folders', 'xerotact-shield-x-security'),temp.candidate_directories),
                (logs.truncated || temp.truncated) && __('Partial results', 'xerotact-shield-x-security')
            ],fileState);
            group('history', [
                count(__('Previous sessions', 'xerotact-shield-x-security'),recovery.sessions),
                recovery.archives ? __('Verified archives', 'xerotact-shield-x-security')+' '+num(recovery.healthy)+' / '+num(recovery.archives) : __('No available recovery archives', 'xerotact-shield-x-security'),
                recovery.failed && count(__('Failed checks', 'xerotact-shield-x-security'),recovery.failed),
                recovery.expiring && count(__('Expire in seven days', 'xerotact-shield-x-security'),recovery.expiring),
                recovery.isolated && count(__('Isolated sessions', 'xerotact-shield-x-security'),recovery.isolated)
            ],recovery.failed || recovery.isolated || recovery.expiring ? 'review' : 'clean');
            body.append(panel(__('Scan results', 'xerotact-shield-x-security'),list));
            if (!preview) healthPanel();
        }
        function scanProgress() {
            if (job.area === 'logs') return [__('Scanning log files', 'xerotact-shield-x-security'),num(job.overview.logs.scanned_entries)+' '+__('entries checked', 'xerotact-shield-x-security')];
            if (job.area === 'temp') return [__('Checking temporary files', 'xerotact-shield-x-security'),tabs.files];
            if (job.area === 'history') {
                const h=job.overview.history;
                return [__('Verifying recovery archives', 'xerotact-shield-x-security'),num(h.healthy+h.failed)+' / '+num(h.archives)];
            }
            return [job.stage===3 ? tabs.insights : job.stage===0 ? __('Scanning WordPress and Elementor revisions', 'xerotact-shield-x-security') : labels.scan,
                __('Checked', 'xerotact-shield-x-security')+' '+num(job.checked)];
        }
        function recommendations() {
            const {counts,actions,autoload} = report.info;
            if (!report.info.overview) body.append(panel(__('Requires review', 'xerotact-shield-x-security'),line(
                note(__('Autoloaded options', 'xerotact-shield-x-security')+' · '+bytes(autoload.bytes)),
                note(__('Potential orphan links', 'xerotact-shield-x-security')+' · '+num(Object.values(counts).reduce((a,b)=>a+b,0))),
                note(__('Failed actions', 'xerotact-shield-x-security')+' · '+num(actions.failed)),button(__('Inspect database', 'xerotact-shield-x-security'),()=>go('insights')))));
            if (!canClean()) body.append(note(__('Run your own manual scan to select records for cleanup.', 'xerotact-shield-x-security')));
        }
        function insights() {
            const {tables,autoload,largest,counts,drafts,sessions,actions} = report.info;
            const link = (text,url)=>{const a=el('a',text);a.href=url;return a;};
            const stats = data => num(data.items)+' · '+bytes(data.bytes)+' · '+__('Oldest', 'xerotact-shield-x-security')+' '+whenRecord(data.oldest);
            body.append(panel(__('Autoloaded options', 'xerotact-shield-x-security'),line(el('strong',bytes(autoload.bytes)),note(__('Site Health threshold', 'xerotact-shield-x-security')+' '+bytes(autoload.threshold)),link(__('Site Health', 'xerotact-shield-x-security'),status.health)),
                note(Number(autoload.bytes)>=autoload.threshold?__('Review large settings with the plugin owner.', 'xerotact-shield-x-security'):__('Within the Site Health threshold.', 'xerotact-shield-x-security')),
                table([__('Largest options', 'xerotact-shield-x-security'),__('Likely owner', 'xerotact-shield-x-security'),__('Size', 'xerotact-shield-x-security')],largest.map(o=>[o.name,o.owner,bytes(o.bytes)]))),
                panel(__('Potential orphaned data', 'xerotact-shield-x-security'),note(summary(counts)),note(__('A missing post may belong to a custom storage system. Verify ownership before taking action.', 'xerotact-shield-x-security'))),
                panel(__('Editorial history', 'xerotact-shield-x-security'),note(__('Drafts older than 30 days', 'xerotact-shield-x-security')+' · '+stats(drafts)),note(__('Autosaves', 'xerotact-shield-x-security')+' · '+stats(report.autosaves)),
                    button(__('Inspect Elementor templates', 'xerotact-shield-x-security'),()=>go('elementor'))),
                panel(__('WooCommerce and scheduled actions', 'xerotact-shield-x-security'),note(summary(sessions)||__('No session table detected.', 'xerotact-shield-x-security')),note(summary(actions)||__('No action table detected.', 'xerotact-shield-x-security')),
                    status.woo ? line(link(__('WooCommerce tools', 'xerotact-shield-x-security'),status.tools),link(__('Scheduled actions', 'xerotact-shield-x-security'),status.actions)) : note(__('WooCommerce is inactive.', 'xerotact-shield-x-security'))),
                panel(__('Database tables', 'xerotact-shield-x-security'),note(__('Sizes are database estimates. Index space and free space are not cleanup recommendations.', 'xerotact-shield-x-security')),
                    table([__('Table', 'xerotact-shield-x-security'),__('Likely owner', 'xerotact-shield-x-security'),__('Rows', 'xerotact-shield-x-security'),__('Data', 'xerotact-shield-x-security'),__('Index', 'xerotact-shield-x-security'),__('Overhead', 'xerotact-shield-x-security')],tables.map(r=>[r.name,r.owner,num(r.row_estimate),bytes(r.data_bytes),bytes(r.index_bytes),bytes(r.overhead)]))));
        }
        function scheduling() {
            const settings=status.reports;
            const select=el('select');
            select.setAttribute('aria-label', __('Report frequency', 'xerotact-shield-x-security'));
            const choices={off:__('Disabled', 'xerotact-shield-x-security'), weekly:__('Weekly', 'xerotact-shield-x-security'),monthly:__('Monthly', 'xerotact-shield-x-security')};
            Object.entries(choices).forEach(([k,v])=>select.add(new Option(v,k,false,settings.cadence===k)));
            let notify=!!settings.notify;
            const schedule=disclosure('schedule',__('Scheduled reports', 'xerotact-shield-x-security')+' · '+(choices[settings.cadence]||choices.off),note(__('Scheduled analysis never deletes content. Reports appear in History & Recovery.', 'xerotact-shield-x-security')),
                line(select,checkbox(__('Send summary through Notifications', 'xerotact-shield-x-security'),notify,v=>{notify=v;},!status.mail),
                    button(__('Save schedule', 'xerotact-shield-x-security'),()=>run(async()=>{status=await api('schedule',{cadence:select.value,notify});message=__('Report schedule saved.', 'xerotact-shield-x-security');}))),
                note(status.mail ? __('Delivery follows your notification event settings.', 'xerotact-shield-x-security') : __('Enable the Notifications add-on for email summaries.', 'xerotact-shield-x-security')),
                settings.due ? note(__('Next report due', 'xerotact-shield-x-security')+' '+when(settings.due)) : '');
            schedule.classList.add('sx-panel');
            body.append(schedule);
        }
        function restore(s, only) {
            if(window.confirm(__('Restore the selected history without replacing current content? Existing records will be skipped.', 'xerotact-shield-x-security'))) {
                run(()=>advance('restore',{job:s.job_id,only}));
            }
        }
        function checkArchive(s) {
            run(async()=>{
                let part=0;
                do {
                    const result=await api('health',{job:s.job_id,part});
                    s.health=result.health;
                    s.healthAt=result.healthAt;
                    part=result.healthPart;
                    s.healthPart=part;
                    // The final result already contains the verified state. Show restore controls
                    // only once run() has released its request guard.
                    if (s.health==='checking') render();
                } while (s.health==='checking' && root.isConnected);
            });
        }
        function resultsLine(title,data) {
            const skipped=Object.entries(data||{}).reduce((n,[k,v])=>['completed','failed'].includes(k)?n:n+v,0);
            return note(title+' · '+labels.completed+' '+num(data?.completed)+' · '+labels.skipped+' '+num(skipped)+' · '+labels.failed+' '+num(data?.failed));
        }
        function cleanupSummary(s) {
            const data = s.cleanupReport;
            const allocation = value=>value == null ? states.unavailable : bytes(value);
            const archived = s.removed - data.transients;
            const detail = add(el('div',undefined,'sx-completion'),
                el('strong',__('Cleanup report', 'xerotact-shield-x-security')+' · '+when(data.ended)),
                note(__('Selected items', 'xerotact-shield-x-security')+' '+num(data.selected)+' · '+__('Removed', 'xerotact-shield-x-security')+' '+num(s.removed)+' · '+__('Restored', 'xerotact-shield-x-security')+' '+num(s.restored)),
                resultsLine(__('Cleanup', 'xerotact-shield-x-security'),s.deletedResults||s.results),
                note(__('Estimated data removed', 'xerotact-shield-x-security')+' · '+bytes(data.bytes)),
                note(__('Database allocation before', 'xerotact-shield-x-security')+' '+allocation(data.before)+' · '+__('After', 'xerotact-shield-x-security')+' '+allocation(data.after)),
                note(__('Table statistics can lag. The database may reuse free space without shrinking.', 'xerotact-shield-x-security')));
            if (data.before != null && data.after != null) {
                const delta=data.after-data.before;
                detail.append(el('strong',__('Allocation change', 'xerotact-shield-x-security')+' · '+(delta>0?'+':'')+bytes(delta)));
            }
            if (data.groups) {
                const rows=Object.entries(data.groups).filter(([,g])=>g.selected).map(([key,g])=>[
                    labels[key],num(g.selected),num(g.removed),num(g.selected-g.removed),bytes(g.estimate),bytes(g.bytes)
                ]);
                detail.append(disclosure('compare-'+s.job_id,__('Compare selection and results', 'xerotact-shield-x-security'),
                    table([__('Category', 'xerotact-shield-x-security'),__('Selected', 'xerotact-shield-x-security'),__('Removed', 'xerotact-shield-x-security'),__('Not removed', 'xerotact-shield-x-security'),__('Estimated', 'xerotact-shield-x-security'),__('Data removed', 'xerotact-shield-x-security')],rows),
                    note(__('These are original cleanup results. Restoring records later does not change these figures.', 'xerotact-shield-x-security'))));
            }
            if (data.transients) detail.append(note(__('Regenerable transients without recovery', 'xerotact-shield-x-security')+' · '+num(data.transients)));
            if (archived && s.expires) detail.append(note(__('Archived records', 'xerotact-shield-x-security')+' '+num(archived)+' · '+
                (s.expires*1000<=Date.now() ? labels.expired : __('Recovery expires', 'xerotact-shield-x-security'))+' '+when(s.expires)));
            return detail;
        }
        function exportHistory(rows) {
            const headings=['Session','Started UTC','Status','Scheduled','Selected','Removed','Skipped','Failed','Restored','Estimated bytes removed','Before bytes','After bytes','Recovery expiry UTC'];
            const utc=stamp=>stamp?new Date(stamp*1000).toISOString():'';
            const values=rows.map(s=>{
                const data=s.cleanupReport, results=s.deletedResults||s.results||{};
                const skipped=Object.entries(results).reduce((n,[key,value])=>['completed','failed'].includes(key)?n:n+value,0);
                return [s.job_id,utc(s.started),s.phase,Number(s.scheduled||false),data?.selected,s.removed,skipped,results.failed||0,
                    s.restored,data?.bytes,data?.before,data?.after,s.archived && s.removed>(data?.transients||0)?utc(s.expires):''];
            });
            const cell=value=>'"'+String(value??'').replace(/^([\s]*[=+@-])/,"'$1").replace(/"/g,'""')+'"';
            const csv=[headings,...values].map(row=>row.map(cell).join(',')).join('\r\n');
            const link=el('a');
            link.href=URL.createObjectURL(new Blob([csv],{type:'text/csv;charset=utf-8'}));
            link.download='shield-x-cleanup-history.csv';
            link.click();
            setTimeout(()=>URL.revokeObjectURL(link.href),1000);
        }
        function archiveState(s,now) {
            const left=s.expires-now;
            const archive=!!s.archived && s.removed>(s.cleanupReport?.transients||0);
            const pending=s.pendingRecovery ?? Math.max(0,s.removed-(s.cleanupReport?.transients||0)-s.restored);
            const recoverable=archive && left>0 && pending>0 && ['done','cancelled'].includes(s.phase);
            const damaged=archive && (s.phase==='quarantined' || (left>0 && !!errors[s.health]));
            const available=recoverable && !damaged && s.health!=='checking' && !status.readonly && !active(job);
            const verified=available && s.health==='healthy' && s.healthAt>0 && now-s.healthAt<86400;
            return {s,left,archive,pending,recoverable,damaged,available,verified,
                expiring:archive && left>0 && left<=604800};
        }
        function recoveryDashboard(entries) {
            const card=panel(__('Recovery overview', 'xerotact-shield-x-security'));
            const totals=el('div',undefined,'sx-totals');
            const options={available:__('Available for review', 'xerotact-shield-x-security'),verified:__('Verified within 24 hours', 'xerotact-shield-x-security'),
                expiring:__('Expires in seven days', 'xerotact-shield-x-security'),damaged:__('Failed or isolated archives', 'xerotact-shield-x-security')};
            for(const [key,label] of Object.entries(options)) {
                const count=entries.filter(row=>row[key]).length;
                totals.append(add(el('div'),el('span',label),el('strong',num(count))));
            }
            card.append(totals,note(__('All sessions before filtering. Verified archives are a subset of those available for review. Expiry includes fully restored archives.', 'xerotact-shield-x-security')));
            body.append(card);
            return options;
        }
        function updateCountdowns() {
            if (!root.isConnected || tab!=='history') return;
            const clocks=body.querySelectorAll('.sx-expiry');
            let delay=60000;
            for (const clock of clocks) {
                const left=Number(clock.dataset.until)*1000-Date.now();
                const fresh=clock.dataset.verifiedUntil ? Number(clock.dataset.verifiedUntil)*1000-Date.now() : Infinity;
                if (left<=0 || fresh<=0) {
                    if (!running) render();
                    return;
                }
                const minutes=Math.ceil(left/60000);
                const duration=minutes>=1440 ? Math.floor(minutes/1440)+'d '+Math.floor(minutes%1440/60)+'h' :
                    Math.floor(minutes/60)+'h '+minutes%60+'m';
                clock.textContent=__('Time left', 'xerotact-shield-x-security')+' · '+duration;
                delay=Math.min(delay,left,fresh);
            }
            const transition=Number(body.dataset.transition)-Date.now();
            if(transition<=0){
                if(!running) render();
                return;
            }
            if(clocks.length || Number.isFinite(transition)) staleTimer=setTimeout(updateCountdowns,Math.max(1000,Math.min(delay,transition)));
        }
        function historyPanel() {
            const input=el('input'), filterBy=el('select');
            input.type='search';
            input.value=search;
            input.placeholder=__('Search date or session ID', 'xerotact-shield-x-security');
            input.setAttribute('aria-label',input.placeholder);
            filterBy.setAttribute('aria-label',__('Filter sessions', 'xerotact-shield-x-security'));
            const now=Date.now()/1000;
            const entries=status.history.slice().reverse().map(s=>archiveState(s,now));
            const archiveFilters=recoveryDashboard(entries);
            let transition=Infinity;
            for(const {archive,s,verified} of entries){
                if(!archive) continue;
                for(const t of [s.expires-604800,s.expires,verified?s.healthAt+86400:0]){
                    if(t>now) transition=Math.min(transition,t*1000);
                }
            }
            body.dataset.transition=transition;
            const options={'':__('All sessions', 'xerotact-shield-x-security'),archive:__('Recovery archives', 'xerotact-shield-x-security'),scheduled:__('Scheduled reports', 'xerotact-shield-x-security'),failed:__('Failures', 'xerotact-shield-x-security'),...archiveFilters,quarantined:labels.quarantined};
            Object.entries(options).forEach(([k,v])=>filterBy.add(new Option(v,k,false,historyFilter===k)));
            filterBy.onchange=()=>{historyFilter=filterBy.value;render();};
            const dates=(label,value,change)=>{
                const field=el('input');
                field.type='date';
                field.value=value;
                field.onchange=()=>{change(field.value);search=input.value.trim().toLowerCase();render();};
                return add(el('label'),label,field);
            };
            const rows=[];
            const download=button(__('Export CSV', 'xerotact-shield-x-security'),()=>exportHistory(rows));
            const find=()=>{search=input.value.trim().toLowerCase();render();};
            input.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();find();}};
            body.append(panel(__('Filter history', 'xerotact-shield-x-security'),
                line(input,button(__('Search', 'xerotact-shield-x-security'),find),filterBy),
                line(dates(__('From', 'xerotact-shield-x-security'),fromDate,v=>{fromDate=v;}),dates(__('Through', 'xerotact-shield-x-security'),toDate,v=>{toDate=v;}),
                    button(__('Reset filters', 'xerotact-shield-x-security'),()=>{fromDate=toDate=historyFilter=search='';render();}),download)));
            if(fromDate && toDate && fromDate>toDate){
                download.disabled=true;
                body.append(note(__('The end date must be on or after the start date.', 'xerotact-shield-x-security')));
                return;
            }
            let matches=0;
            body.append(note(__('Recovery archives expire 30 days after cleanup. Restoring history does not replace the current page.', 'xerotact-shield-x-security')));
            if (!status.history.length) body.append(note(__('No sessions yet.', 'xerotact-shield-x-security')));
            entries.forEach(entry=>{
                const {s,left,archive,pending,recoverable,available,verified}=entry;
                const filters={...entry,scheduled:s.scheduled,failed:s.results?.failed || s.deletedResults?.failed || errors[s.health],
                    quarantined:s.phase==='quarantined'};
                if ((historyFilter && !filters[historyFilter]) || ![s.job_id,when(s.started),labels[s.phase]].join(' ').toLowerCase().includes(search)) return;
                const local=when(s.started).slice(0,10);
                if ((fromDate && local<fromDate) || (toDate && local>toDate)) return;
                rows.push(s);
                matches++;
                const actions=line();
                const expired=s.expires && s.expires*1000<=Date.now();
                if (s.total !== undefined && !expired) actions.append(button(__('View report', 'xerotact-shield-x-security'),()=>run(async()=>{
                    report=await api('view',{job:s.job_id});groups.clear();pages.clear();go('overview');
                })));
                const records = part => run(async()=>{recordPage=await api('records',{job:s.job_id,part});recordPage.number=part;});
                if (recoverable) actions.append(button(__('Check archive', 'xerotact-shield-x-security'),()=>checkArchive(s)));
                if (available) {
                    actions.append(button(__('Review records', 'xerotact-shield-x-security'),()=>records(0)),button(__('Restore session', 'xerotact-shield-x-security'),()=>restore(s,'all')));
                }
                const title=when(s.started)+' · '+(s.scheduled?__('Scheduled report', 'xerotact-shield-x-security'):labels[s.phase]);
                const completed = s.cleanupReport?.ended;
                const card=panel(title,completed ? cleanupSummary(s) : note(__('Eligible', 'xerotact-shield-x-security')+' · '+num(Object.values(s.stats).reduce((n,v)=>n+v.count,0))+' · '+__('Removed', 'xerotact-shield-x-security')+' '+num(s.removed)+' · '+__('Restored', 'xerotact-shield-x-security')+' '+num(s.restored)),
                    note(__('Session', 'xerotact-shield-x-security')+' '+s.job_id),
                    !completed && Object.keys(s.deletedResults||s.results||{}).length ? resultsLine(__('Cleanup', 'xerotact-shield-x-security'),s.deletedResults||s.results) : '',
                    s.deletedResults ? resultsLine(__('Last restore', 'xerotact-shield-x-security'),s.results) : '',
                    s.reconciled ? note(__('Verified after interruption', 'xerotact-shield-x-security')+' '+num(s.reconciled)) : '',
                    note(summary(s.deletedResults)),note(summary(s.results)),note(__('Protected', 'xerotact-shield-x-security')+' · '+(summary(s.protected)||'—')),
                    completed && archive ? '' : note(__('Report expires', 'xerotact-shield-x-security')+' '+when(s.expires)),actions);
                if (archive) {
                    const blocked=expired || errors[s.health] || s.phase==='quarantined' || status.readonly || active(job);
                    const state=blocked ? __('Recovery unavailable', 'xerotact-shield-x-security') : !pending ? __('No records left to restore', 'xerotact-shield-x-security') :
                        s.health==='checking' ? labels.checking : verified ? __('Ready for restore review', 'xerotact-shield-x-security') : __('Verify archive before recovery', 'xerotact-shield-x-security');
                    const readiness=line(badge(blocked?'unavailable':verified || !pending?'clean':'review',state));
                    if (pending) readiness.append(note(__('Pending recovery', 'xerotact-shield-x-security')+' · '+num(pending)));
                    if (left>0 && pending) {
                        const clock=note('');
                        clock.classList.add('sx-expiry');
                        clock.dataset.until=s.expires;
                        if (verified) clock.dataset.verifiedUntil=s.healthAt+86400;
                        readiness.append(clock);
                    }
                    card.append(readiness);
                    if (recoverable && !blocked) card.append(note(__('Restore checks the archive again and skips conflicting records.', 'xerotact-shield-x-security')));
                } else if (s.expires) card.append(note(expired ? labels.expired : num(Math.ceil(left/86400))+' '+__('days remaining', 'xerotact-shield-x-security')));
                if (s.health) card.append(note((errors[s.health] || labels[s.health] || errors.failed)+' · '+
                    (s.health==='checking' ? num(s.healthPart)+' / '+num(s.packets) : when(s.healthAt))));
                if (recoverable && !errors[s.health] && recordPage?.job_id === s.job_id) {
                    const p=recordPage;
                    card.append(table([__('Record', 'xerotact-shield-x-security'),__('Parent', 'xerotact-shield-x-security'),__('Date', 'xerotact-shield-x-security'),__('Action', 'xerotact-shield-x-security')],p.records.map(r=>[
                        labels[r.group]+' #'+r.id, r.parent, whenRecord(r.date),button(__('Restore', 'xerotact-shield-x-security'),()=>restore(s,r.key))
                    ])));
                    if (!p.records.length) card.append(note(__('No recoverable records in this batch.', 'xerotact-shield-x-security')));
                    if (p.number) card.append(button(__('Previous', 'xerotact-shield-x-security'),()=>records(p.number-1)));
                    if (p.number+1<p.packets) card.append(button(__('Next', 'xerotact-shield-x-security'),()=>records(p.number+1)));
                }
                body.append(card);
            });
            download.disabled=!rows.length;
            updateCountdowns();
            if (!matches && status.history.length) body.append(note(__('No matching sessions.', 'xerotact-shield-x-security')));
        }
        run(load);
    }
    const boot = () => document.querySelectorAll('[data-sx-clean]').forEach(init);
    new MutationObserver(boot).observe(document.body, {childList:true,subtree:true});
    boot();
})();
