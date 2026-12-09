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
        const response = await fetch(ajaxurl, {
            method: 'POST', credentials: 'same-origin',
            body: new URLSearchParams({ action, ...fields })
        });
        const result = await response.json();
        if (!result || typeof result.success !== 'boolean') throw new Error(config.failed);
        return result;
    }

    function finish(job, message, failed) {
        job.finished = true;
        job.failed = failed;
        job.status.textContent = message;
        job.skip.hidden = job.bar.hidden = true;
    }

    async function install(job) {
        const offer = config.offers[job.plugin];
        const skipRequested = job.skipped;
        job.status.textContent = skipRequested || job.pending ? config.installing : config.starting;
        job.bar.hidden = false;
        const result = await post('update-plugin', {
            plugin: job.plugin, slug: offer.slug, shieldx_request: job.id,
            progress_nonce: config.progressNonce, _ajax_nonce: config.nonce,
            shieldx_skip_backup: skipRequested ? offer.skip : ''
        });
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
        finish(job, message.body.textContent || config.failed, true);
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
            skip.disabled = skip.hidden = false;
            bar.hidden = true;
        }

        async function run() {
            begin.hidden = true;
            try {
                while (!stopped) {
                    await install(current);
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
                    if (stopped || current.failed) return;
                    if (++index === plugins.length) {
                        window.location.reload();
                        return;
                    }
                    selectPlugin();
                }
            } catch (error) {
                finish(current, error.message || config.failed, true);
            }
        }

        selectPlugin();
        skip.onclick = () => {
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
