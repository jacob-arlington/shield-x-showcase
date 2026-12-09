(function () {
  'use strict';

  function setControlsDisabled(container, disabled) {
    container.querySelectorAll('input, select, textarea, button').forEach(function (control) {
      control.disabled = disabled;
    });
  }

  function syncSchedulerCustomCadence(select) {
    var form = select.closest('form') || document;
    var custom = form.querySelector('[data-shieldx-scheduler-custom-cadence]');

    if (!custom) {
      return;
    }

    var visible = select.value === 'custom';
    custom.hidden = !visible;
    setControlsDisabled(custom, !visible);
  }

  function initSchedulerCustomCadence() {
    document.querySelectorAll('[data-shieldx-scheduler-recurrence]').forEach(function (select) {
      syncSchedulerCustomCadence(select);
    });
  }

  // Delegate changes so cadence controls added by an admin fragment refresh are
  // initialized too. This also keeps the select and minute field in sync when
  // WordPress replaces the scheduler table without a full page reload.
  document.addEventListener('change', function (event) {
    var select = event.target;
    if (!select || typeof select.matches !== 'function' || !select.matches('[data-shieldx-scheduler-recurrence]')) {
      return;
    }

    syncSchedulerCustomCadence(select);
  });

  function sessionWarningIgnored() {
    try {
      return window.sessionStorage.getItem('shieldx:scheduler:wp-cron-warning-ignored') === '1';
    } catch (error) {
      return false;
    }
  }

  function ignoreSessionWarning() {
    try {
      window.sessionStorage.setItem('shieldx:scheduler:wp-cron-warning-ignored', '1');
    } catch (error) {
      // If sessionStorage is unavailable, still hide it for this page view.
    }
  }

  function showSchedulerCronModal(modal) {
    var focusTarget;

    modal.hidden = false;
    document.body.classList.add('shieldx-modal-open');
    focusTarget = modal.querySelector('[data-shieldx-scheduler-cron-modal-close]')
      || modal.querySelector('button:not([disabled]), textarea, input, select, a[href]');
    if (focusTarget && typeof focusTarget.focus === 'function') {
      focusTarget.focus();
    }
  }

  function hideSchedulerCronModal(modal) {
    modal.hidden = true;
    document.body.classList.remove('shieldx-modal-open');
  }

  function fallbackCopyText(text) {
    var input = document.createElement('textarea');

    input.value = text;
    input.setAttribute('readonly', 'readonly');
    input.style.position = 'fixed';
    input.style.left = '-9999px';
    input.style.top = '0';
    document.body.appendChild(input);
    input.select();

    try {
      document.execCommand('copy');
    } catch (error) {
      // Keep the UI non-blocking. The visible command remains selectable.
    }

    document.body.removeChild(input);
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(function () {
        fallbackCopyText(text);
      });
    }

    fallbackCopyText(text);
    return Promise.resolve();
  }

  function markSchedulerCopied(button) {
    var status = button.querySelector('[data-shieldx-scheduler-copy-status]');
    var copyLabel = button.getAttribute('data-shieldx-scheduler-copy-label') || 'Copy';
    var copiedLabel = button.getAttribute('data-shieldx-scheduler-copied-label') || 'Copied';

    button.setAttribute('data-copied', 'true');
    button.setAttribute('aria-label', copiedLabel);
    if (status) {
      status.textContent = copiedLabel;
    }

    window.clearTimeout(button._shieldxSchedulerCopyTimer);
    button._shieldxSchedulerCopyTimer = window.setTimeout(function () {
      button.removeAttribute('data-copied');
      button.setAttribute('aria-label', copyLabel);
      if (status) {
        status.textContent = copyLabel;
      }
    }, 1600);
  }

  function initSchedulerCopyButtons() {
    document.querySelectorAll('[data-shieldx-scheduler-copy]').forEach(function (button) {
      if (button.getAttribute('data-shieldx-scheduler-copy-ready') === '1') {
        return;
      }

      button.setAttribute('data-shieldx-scheduler-copy-ready', '1');
      button.addEventListener('click', function () {
        var text = button.getAttribute('data-shieldx-scheduler-copy') || '';
        if (!text) {
          return;
        }

        copyText(text).then(function () {
          markSchedulerCopied(button);
        });
      });
    });
  }

  function initSchedulerCronWarningDismiss() {
    var warning = document.querySelector('[data-shieldx-scheduler-cron-warning]');
    var ignoreButton;
    var closeButton;

    if (!warning) {
      return;
    }

    if (sessionWarningIgnored()) {
      hideSchedulerCronModal(warning);
      return;
    }

    showSchedulerCronModal(warning);

    closeButton = warning.querySelector('[data-shieldx-scheduler-cron-modal-close]');
    if (closeButton) {
      closeButton.addEventListener('click', function () {
        hideSchedulerCronModal(warning);
      });
    }

    ignoreButton = warning.querySelector('[data-shieldx-scheduler-ignore-cron-warning]');
    if (ignoreButton) {
      ignoreButton.addEventListener('click', function () {
        ignoreSessionWarning();
        hideSchedulerCronModal(warning);
      });
    }

    document.addEventListener('keydown', function (event) {
      if (event.key === 'Escape' && !warning.hidden) {
        hideSchedulerCronModal(warning);
      }
    });
  }

  function initSchedulerSetupWizard() {
    var wizard = document.querySelector('[data-shieldx-scheduler-setup-wizard]');
    var closeButton;

    if (!wizard) {
      return;
    }

    showSchedulerCronModal(wizard);

    closeButton = wizard.querySelector('[data-shieldx-scheduler-setup-close]');
    if (closeButton) {
      closeButton.addEventListener('click', function () {
        hideSchedulerCronModal(wizard);
      });
    }

    document.addEventListener('keydown', function (event) {
      if (event.key === 'Escape' && !wizard.hidden) {
        hideSchedulerCronModal(wizard);
      }
    });
  }

  function initSchedulerAdmin() {
    initSchedulerCustomCadence();
    initSchedulerCopyButtons();
    initSchedulerSetupWizard();
    initSchedulerCronWarningDismiss();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initSchedulerAdmin);
  } else {
    initSchedulerAdmin();
  }
}());
