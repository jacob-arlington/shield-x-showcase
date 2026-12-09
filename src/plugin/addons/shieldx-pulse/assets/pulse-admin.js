(function () {
  'use strict';

  function setControlsDisabled(container, disabled) {
    container.querySelectorAll('input, select, textarea, button').forEach(function (control) {
      control.disabled = disabled;
    });
  }

  function syncPulseCustomCadence(select) {
    var form = select.closest('form') || document;
    var custom = form.querySelector('[data-shieldx-pulse-custom-cadence]');

    if (!custom) {
      return;
    }

    var visible = select.value === 'every';
    custom.hidden = !visible;
    setControlsDisabled(custom, !visible);
  }

  function initPulseCustomCadence() {
    document.querySelectorAll('#shieldx_pulse_recurrence').forEach(function (select) {
      syncPulseCustomCadence(select);
      select.addEventListener('change', function () {
        syncPulseCustomCadence(select);
      });
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initPulseCustomCadence);
  } else {
    initPulseCustomCadence();
  }
}());
