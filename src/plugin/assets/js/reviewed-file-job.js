(function () {
    'use strict';
    document.querySelectorAll('[data-shieldx-reviewed-file-job]').forEach(function (form) {
        var status = form.querySelector('[data-shieldx-reviewed-status]');
        var restore = form.querySelector('[data-shieldx-reviewed-restore]');
        var submit = form.querySelector('[type="submit"]');
        var editor = form.querySelector('[name="replacement_content"]');
        var expected = form.querySelector('[name="expected_file_hash"]');
        var key = 'shieldx-reviewed-file:' + form.dataset.path + ':' + (form.dataset.aiThreat || 'editor');
        var activeId = '';
        if (!status || !restore || !submit || !editor || !expected || !window.crypto || !window.crypto.subtle) { return; }

        async function request(action, data) {
            var aiStart = action === 'start' && Boolean(form.dataset.aiThreat);
            var defaults = aiStart
                ? {action: 'shieldx_ai_start_reviewed_file', nonce: form.dataset.aiNonce, threat_id: form.dataset.aiThreat, confirm_cleanup_replacement: 'yes'}
                : {action: 'shieldx_reviewed_file_job', nonce: form.dataset.nonce, job_action: action};
            var params = new URLSearchParams(Object.assign(defaults, data || {}));
            var response = await fetch(form.dataset.ajax, {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8'}, body: params});
            var body = await response.json();
            if (!response.ok || !body.success) { throw new Error(body.data && body.data.message ? body.data.message : 'The reviewed file job could not continue.'); }
            return body.data;
        }
        function encode(bytes) {
            var value = '';
            for (var i = 0; i < bytes.length; i += 32768) { value += String.fromCharCode.apply(null, bytes.subarray(i, i + 32768)); }
            return btoa(value);
        }
        async function digest(bytes) {
            var result = new Uint8Array(await window.crypto.subtle.digest('SHA-256', bytes));
            return Array.from(result, function (byte) { return byte.toString(16).padStart(2, '0'); }).join('');
        }
        async function drive(action, id, terminal) {
            for (;;) {
                var result = await request(action, {job_id: id});
                if (result.status === terminal) { return result; }
                if (result.status === 'aborted' || result.status === 'failed') { throw new Error('The job stopped and requires review.'); }
                status.textContent = action === 'restore' ? 'Preparing and restoring the previous file…' : 'Verifying the backup and saving the file…';
            }
        }
        form.addEventListener('submit', async function (event) {
            event.preventDefault();
            submit.disabled = true;
            restore.hidden = true;
            try {
                var content = new TextEncoder().encode(editor.value);
                var hash = await digest(content);
                var prior = null;
                try { prior = JSON.parse(sessionStorage.getItem(key) || 'null'); } catch (ignored) { prior = null; }
                var job;
                if (prior && prior.hash === hash && prior.expected === expected.value && prior.id) {
                    activeId = prior.id;
                    job = await request('status', {job_id: activeId});
                } else {
                    status.textContent = 'Capturing the previous file…';
                    job = await request('start', {path: form.dataset.path, expected_hash: expected.value, desired_hash: hash, candidate_hash: hash, bytes: String(content.length)});
                    if (job.status === 'unchanged') { status.textContent = 'No edits were submitted.'; return; }
                    activeId = job.id;
                    sessionStorage.setItem(key, JSON.stringify({id: activeId, hash: hash, expected: expected.value}));
                    job = await request('status', {job_id: activeId});
                }
                while (job.status === 'capturing') {
                    status.textContent = 'Capturing and verifying the previous file…';
                    job = await request('capture', {job_id: activeId});
                }
                while (job.status === 'uploading') {
                    var offset = Number(job.offset);
                    status.textContent = 'Securing the reviewed content…';
                    job = await request('upload', {job_id: activeId, offset: String(offset), block: encode(content.subarray(offset, offset + 262144))});
                }
                if (job.status !== 'ready') { throw new Error('The reviewed content is not ready.'); }
                await drive('apply', activeId, 'committed');
                status.textContent = 'File saved. The targeted backup is available for restoration.';
                restore.hidden = false;
            } catch (error) {
                status.textContent = error && error.message ? error.message : 'The job could not continue.';
            } finally { submit.disabled = false; }
        });
        restore.addEventListener('click', async function () {
            if (!activeId || !window.confirm('Restore the previous file? A backup of the current file will be made first.')) { return; }
            submit.disabled = true;
            restore.disabled = true;
            try {
                await drive('restore', activeId, 'restored');
                status.textContent = 'The previous file was restored.';
                restore.hidden = true;
                sessionStorage.removeItem(key);
            } catch (error) {
                status.textContent = error && error.message ? error.message : 'The restore could not continue.';
            } finally { submit.disabled = false; restore.disabled = false; }
        });
    });
}());
