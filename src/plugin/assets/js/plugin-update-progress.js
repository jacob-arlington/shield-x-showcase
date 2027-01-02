/* global shieldxPluginProgress, ajaxurl */
(() => {
    'use strict';
    const config = shieldxPluginProgress;
    const updatesForm = document.querySelector('form[name="upgrade-plugins"]');
    const form = updatesForm || document.querySelector('#bulk-action-form');
    if (!form || !window.HTMLDialogElement || !window.crypto || !window.fetch) return;

    const dialog = document.createElement('dialog');
    dialog.id = 'shieldx-update-progress';
    dialog.setAttribute('aria-labelledby', 'shieldx-update-title');
    const panel = document.createElement('section');
    dialog.append(panel);
    const element = (parent, tag, content) => {
        const node = document.createElement(tag);
        node.textContent = content || '';
        parent.append(node);
        return node;
    };
    element(panel, 'h2', config.title).id = 'shieldx-update-title';
    const list = element(panel, 'div');
    const actions = element(panel, 'div');
    actions.className = 'shieldx-update-actions';
    const begin = element(actions, 'button');
    const close = element(actions, 'button', config.close);
    begin.className = 'button button-primary';
    close.className = 'button';
    document.body.append(dialog);
    dialog.addEventListener('cancel', event => event.preventDefault());
    let stopped = false;
    close.onclick = () => { stopped = true; window.location.reload(); };

    async function post(action, fields) {
        const url = new URL(ajaxurl, window.location.href);
        if (action === 'update-plugin') url.searchParams.set('shieldx_plugin_update', '1');
        const response = await fetch(url, {
            method: 'POST', credentials: 'same-origin',
            body: new URLSearchParams({ action, ...fields })
        });
        const contentType = response.headers.get('content-type') || '';
        if (!contentType.includes('json')) {
            throw new Error(config.failed + ' (HTTP ' + response.status + ')');
        }
        const result = await response.json().catch(() => null);
        if (!result || typeof result.success !== 'boolean') throw new Error(config.failed);
        return result;
    }

    function finish(job, message, failed) {
        job.finished = true;
        job.failed = failed;
        job.status.textContent = message;
        job.skip.hidden = job.bar.hidden = true;
    }

    async function postUpdate(fields) {
        const updates = window.wp && window.wp.updates;
        const modal = document.getElementById('request-filesystem-credentials-dialog');
        if (!updates || !modal) return post('update-plugin', fields);
        const credentials = updates.filesystemCredentials;
        while (true) {
            const auth = credentials.available ? {
                _fs_nonce: credentials.fsNonce, hostname: credentials.ftp.hostname,
                username: credentials.ftp.username, password: credentials.ftp.password,
                connection_type: credentials.ftp.connectionType,
                public_key: credentials.ssh.publicKey, private_key: credentials.ssh.privateKey
            } : {};
            const result = await post('update-plugin', { ...fields, ...auth });
            if (result.success || !result.data || result.data.errorCode !== 'unable_to_connect_to_filesystem') return result;

            // A modal <dialog> makes WordPress's credential form inert until it closes.
            dialog.close();
            if (credentials.available) updates.showErrorInCredentialsForm(config.credentialFailed);
            credentials.available = false;
            updates.requestFilesystemCredentials();
            await new Promise(resolve => {
                const observer = new MutationObserver(() => {
                    if (modal.style.display !== 'none') return;
                    observer.disconnect();
                    resolve();
                });
                observer.observe(modal, { attributes: true, attributeFilter: ['style'] });
            });
            dialog.showModal();
            if (!credentials.available) return result;
        }
    }

    async function install(job) {
        const offer = config.offers[job.plugin];
        const skipRequested = job.skipped;
        job.status.textContent = skipRequested || job.pending ? config.installing : config.starting;
        job.bar.hidden = false;
        const waiting = setTimeout(() => { job.status.textContent = config.waiting; }, 30000);
        let result;
        try {
            result = await postUpdate({
                plugin: job.plugin, slug: offer.slug, shieldx_request: job.id,
                progress_nonce: config.progressNonce, _ajax_nonce: config.nonce,
                shieldx_skip_backup: skipRequested ? offer.skip : ''
            });
        } finally {
            clearTimeout(waiting);
        }
        if (result.success) {
            finish(job, config.done, false);
            return;
        }
        const error = result.data || {};
        if (!skipRequested && error.errorCode === 'shieldx_update_backup_pending' && job.retries < 3) {
            job.pending = true;
            return;
        }
        const message = new DOMParser().parseFromString(error.errorMessage || '', 'text/html');
        finish(job, (message.body.textContent || '').trim() || config.failed, true);
        job.canContinue = result.success === false && !!(error.errorMessage || error.errorCode)
            && !['shieldx_update_native_rollback_pending', 'shieldx_update_backup_pending', 'unable_to_connect_to_filesystem'].includes(error.errorCode);
        if (!skipRequested && error.errorCode === 'shieldx_grouped_backup_unavailable') {
            job.canSkip = true;
            job.skip.hidden = job.skip.disabled = false;
        }
    }

    function start(event, plugins) {
        if (!plugins.length || plugins.some(plugin => !config.offers[plugin])) return;
        event.preventDefault();
        event.stopImmediatePropagation();
        if (dialog.open) return;
        const heading = element(list, 'h3');
        heading.setAttribute('aria-live', 'polite');
        const status = element(list, 'p');
        status.setAttribute('role', 'status');
        const bar = element(list, 'progress');
        bar.setAttribute('aria-labelledby', 'shieldx-update-title');
        bar.hidden = true;
        const skip = element(actions, 'button', config.skip);
        const next = element(actions, 'button', config.next);
        next.className = 'button button-primary';
        next.hidden = true;
        actions.insertBefore(next, close);
        const failures = element(list, 'ul');
        actions.insertBefore(skip, close);
        skip.className = 'button';
        let current;
        let index = 0;

        function selectPlugin() {
            const plugin = plugins[index];
            const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, '0')).join('');
            current = { plugin, id, status, bar, skip, retries: 0 };
            heading.textContent = (plugins.length > 1 ? (index + 1) + '/' + plugins.length + ' · ' : '') + config.offers[plugin].name;
            status.textContent = config.queued;
            skip.disabled = skip.hidden = !!config.offers[plugin].noPackage;
            next.hidden = true;
            bar.hidden = true;
        }

        async function run() {
            begin.hidden = true;
            try {
                while (!stopped) {
                    if (config.offers[current.plugin].noPackage) {
                        finish(current, config.missingPackage, true);
                        current.canContinue = true;
                    } else {
                        await install(current);
                    }
                    while (!stopped && !current.finished) {
                        if (!current.skipped) {
                            const progress = await post('shieldx_plugin_backup_progress', {
                                plugin: current.plugin, shieldx_request: current.id, progress_nonce: config.progressNonce
                            });
                            if (stopped) return;
                            if (!progress.success) throw new Error(config.failed);
                            const state = progress.data;
                            if (!current.skipped && state.status !== 'completed') {
                                if (['failed', 'cancelled', 'paused', 'missing', 'unavailable'].includes(state.status)) throw new Error(config.failed);
                                status.textContent = (config[state.phase] || config.starting) +
                                    (state.phase === 'remote' ? '' : ' ' + config.records + ': ' + state.records);
                                await new Promise(resolve => setTimeout(resolve, 250));
                                continue;
                            }
                        }
                        current.retries++;
                        await install(current);
                    }
                    if (stopped) return;
                    if (current.failed) {
                        next.hidden = !current.canContinue || index + 1 >= plugins.length;
                        if (!next.hidden) next.focus();
                        return;
                    }
                    if (++index === plugins.length) {
                        close.textContent = config.dismiss;
                        if (failures.childElementCount || !config.dashboardUrl || !config.dashboard) return;
                        let url;
                        try {
                            url = new URL(config.dashboardUrl, window.location.href);
                        } catch {
                            return;
                        }
                        if (url.origin !== window.location.origin || !/^https?:$/.test(url.protocol)) return;
                        const dashboard = element(actions, 'a', config.dashboard);
                        dashboard.className = 'button button-primary';
                        dashboard.href = url.href;
                        close.hidden = true;
                        dashboard.focus();
                        return;
                    }
                    selectPlugin();
                }
            } catch (error) {
                finish(current, config.uncertain || error.message || config.failed, true);
            }
        }

        selectPlugin();
        next.onclick = () => {
            if (next.hidden || !current.canContinue || index + 1 >= plugins.length) return;
            element(failures, 'li', config.offers[current.plugin].name + ' — ' + status.textContent);
            index++;
            selectPlugin();
            run();
        };
        skip.onclick = () => {
            next.hidden = true;
            current.skipped = true;
            skip.disabled = true;
            status.textContent = config.skipping;
            if (!begin.hidden || current.canSkip) {
                current.canSkip = current.failed = current.finished = false;
                run();
            }
        };
        begin.textContent = plugins.length === 1 ? config.begin : config.batch;
        begin.onclick = run;
        dialog.showModal();
        begin.focus();
    }
    document.addEventListener('click', event => {
        const link = event.target.closest('.plugin-update-tr .update-link');
        if (link && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey) {
            start(event, [link.closest('tr').dataset.plugin]);
        }
    }, true);
    function bulk(event, button) {
        if (!button || !form.contains(button)) return;
        const selector = button.id === 'doaction2' ? 'action2' : 'action';
        if (form.elements[selector].value !== 'update-selected') return;
        const plugins = Array.from(form.querySelectorAll('tr.update input[name="checked[]"]:checked'), node => node.value);
        start(event, plugins);
    }
    document.addEventListener('click', event => bulk(event, event.target.closest('#doaction, #doaction2')), true);
    form.addEventListener('submit', event => {
        if (updatesForm) {
            start(event, Array.from(form.querySelectorAll('input[name="checked[]"]:checked'), node => node.value));
        } else {
            bulk(event, event.submitter || form.querySelector('#doaction'));
        }
    }, true);
})();
