(function () {
    'use strict';
    function initialize(form) {
    if (form.dataset.v3CleanupReady === '1') { return; }
    form.dataset.v3CleanupReady = '1';
    var __ = window.wp && window.wp.i18n ? window.wp.i18n.__ : function (text) { return text; };
    var status = form.querySelector('[data-v3-status]');
    var resume = form.querySelector('[data-v3-resume]');
    var cancel = form.querySelector('[data-v3-cancel]');
    var remove = form.querySelector('[data-v3-delete]');
    var job = '';
    var candidate = '';
    var deleteNonce = '';
    var phase = '';
    var running = false;
    var storageKey = 'shieldx-v3-cleanup-job';
    try { job = sessionStorage.getItem(storageKey) || ''; } catch (error) { job = ''; }

    function request(action, fields) {
        var body = new URLSearchParams();
        body.set('action', 'shieldx_v3_cleanup_' + action);
        body.set('nonce', form.dataset.nonce);
        Object.keys(fields).forEach(function (key) { body.set(key, fields[key]); });
        return fetch(form.dataset.ajaxUrl, { method: 'POST', credentials: 'same-origin', body: body })
            .then(function (response) { return response.json(); })
            .then(function (response) {
                if (!response.success) { throw new Error(response.data && response.data.message ? response.data.message : __('The cleanup request failed.', 'xerotact-shield-x-security')); }
                return response.data;
            });
    }

    function pause(error) {
        running = false;
        resume.hidden = !job;
        status.textContent = error.message || __('The cleanup checks paused. You can resume them.', 'xerotact-shield-x-security');
    }

    function advance() {
        if (!job || running) { return; }
        running = true;
        resume.hidden = true;
        remove.hidden = true;
        function next() {
            request('advance', { job_id: job }).then(function (result) {
                phase = result.phase || '';
                if (phase === 'ready' || phase === 'reconcile') {
                    running = false;
                    candidate = result.candidate;
                    deleteNonce = result.delete_nonce;
                    remove.hidden = false;
                    remove.textContent = phase === 'ready' ? __('Delete selected backup', 'xerotact-shield-x-security') : __('Check interrupted deletion', 'xerotact-shield-x-security');
                    status.textContent = phase === 'ready' ? __('Checks passed. Confirm to delete the selected backup.', 'xerotact-shield-x-security') : __('A previous deletion was interrupted. Check its result before continuing.', 'xerotact-shield-x-security');
                    return;
                }
                if (phase === 'completed') {
                    running = false;
                    status.textContent = __('The selected backup was deleted.', 'xerotact-shield-x-security');
                    cancel.hidden = true;
                    try { sessionStorage.removeItem(storageKey); } catch (error) { /* No persistent state required. */ }
                    job = '';
                    return;
                }
                status.textContent = phase === 'verify' ? __('Verifying the backup to retain…', 'xerotact-shield-x-security') : __('Checking backup references…', 'xerotact-shield-x-security');
                window.setTimeout(next, 150);
            }).catch(pause);
        }
        next();
    }

    form.addEventListener('submit', function (event) {
        event.preventDefault();
        if (running) { return; }
        if (job) { status.textContent = __('Resume or cancel the existing cleanup check first.', 'xerotact-shield-x-security'); return; }
        var fields = new FormData(form);
        running = true;
        status.textContent = __('Starting backup checks…', 'xerotact-shield-x-security');
        request('start', { candidate: fields.get('candidate'), survivor: fields.get('survivor'), before_date: fields.get('before_date') })
            .then(function (result) {
                job = result.id;
                cancel.hidden = false;
                try { sessionStorage.setItem(storageKey, job); } catch (error) { /* The current page can still resume. */ }
                running = false;
                advance();
            }).catch(pause);
    });
    resume.addEventListener('click', advance);
    cancel.addEventListener('click', function () {
        if (running || !job) { return; }
        running = true;
        request('cancel', { job_id: job }).then(function () {
            running = false;
            job = '';
            resume.hidden = true;
            cancel.hidden = true;
            remove.hidden = true;
            try { sessionStorage.removeItem(storageKey); } catch (error) { /* No persistent state required. */ }
            status.textContent = __('The cleanup checks were cancelled.', 'xerotact-shield-x-security');
        }).catch(pause);
    });
    remove.addEventListener('click', function () {
        if (running || !candidate || !deleteNonce) { return; }
        if (phase === 'ready' && !window.confirm(__('Delete the selected backup? This cannot be undone.', 'xerotact-shield-x-security'))) { return; }
        running = true;
        remove.hidden = true;
        request(phase === 'reconcile' ? 'reconcile' : 'delete', { job_id: job, delete_nonce: deleteNonce, confirmation: candidate })
            .then(function () { running = false; advance(); }).catch(pause);
    });
    if (job) { resume.hidden = false; cancel.hidden = false; status.textContent = __('A previous cleanup check can be resumed.', 'xerotact-shield-x-security'); }
    }

    function attach(root) {
        if (root.matches && root.matches('[data-shieldx-v3-cleanup]')) { initialize(root); }
        if (root.querySelectorAll) { root.querySelectorAll('[data-shieldx-v3-cleanup]').forEach(initialize); }
    }
    attach(document);
    new MutationObserver(function (records) {
        records.forEach(function (record) {
            record.addedNodes.forEach(function (node) { if (node.nodeType === 1) { attach(node); } });
        });
    }).observe(document.documentElement, { childList: true, subtree: true });
}());
