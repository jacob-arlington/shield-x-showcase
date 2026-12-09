(function () {
  'use strict';

  function messageFromError(error) {
    if (error && typeof error.message === 'string' && error.message !== '') {
      return error.message;
    }

    return 'SHIELD-X could not prepare the Cloudflare review. No remote settings or rules were changed.';
  }

  function createCell(tag, value) {
    var cell = document.createElement(tag);
    cell.textContent = value;

    return cell;
  }

  function initOAuthPermissionModal() {
    var trigger = document.querySelector('[data-shieldx-cloudflare-connect-modal-open]');
    var modal = document.querySelector('[data-shieldx-cloudflare-connect-modal]');
    if (!trigger || !modal) {
      return;
    }

    function closeModal() {
      modal.hidden = true;
      document.body.classList.remove('shieldx-modal-open');
      if (typeof trigger.focus === 'function') {
        trigger.focus();
      }
    }

    trigger.addEventListener('click', function (event) {
      event.preventDefault();
      modal.hidden = false;
      document.body.classList.add('shieldx-modal-open');
      var close = modal.querySelector('[data-shieldx-cloudflare-connect-modal-close]');
      if (close && typeof close.focus === 'function') {
        close.focus();
      }
    });

    Array.prototype.forEach.call(modal.querySelectorAll('[data-shieldx-cloudflare-connect-modal-close]'), function (closeControl) {
      closeControl.addEventListener('click', function (event) {
        event.preventDefault();
        event.stopPropagation();
        closeModal();
      });
    });

    document.addEventListener('keydown', function (event) {
      if (event.key === 'Escape' && !modal.hidden) {
        closeModal();
      }
    });
  }

  function initDisconnectModal() {
    var trigger = document.querySelector('[data-shieldx-cloudflare-disconnect-modal-open]');
    var modal = document.querySelector('[data-shieldx-cloudflare-disconnect-modal]');
    if (!trigger || !modal) {
      return;
    }

    function closeModal() {
      modal.hidden = true;
      document.body.classList.remove('shieldx-modal-open');
      if (typeof trigger.focus === 'function') {
        trigger.focus();
      }
    }

    trigger.addEventListener('click', function (event) {
      event.preventDefault();
      modal.hidden = false;
      document.body.classList.add('shieldx-modal-open');
      var close = modal.querySelector('[data-shieldx-cloudflare-disconnect-modal-close]');
      if (close && typeof close.focus === 'function') {
        close.focus();
      }
    });

    Array.prototype.forEach.call(modal.querySelectorAll('[data-shieldx-cloudflare-disconnect-modal-close]'), function (closeControl) {
      closeControl.addEventListener('click', function (event) {
        event.preventDefault();
        event.stopPropagation();
        closeModal();
      });
    });

    document.addEventListener('keydown', function (event) {
      if (event.key === 'Escape' && !modal.hidden) {
        closeModal();
      }
    });
  }

  function initGuidedApply() {
    var root = document.querySelector('[data-shieldx-cloudflare-guided]');
    var controlsForm = document.getElementById('shieldx-cloudflare-controls-form');
    var start = document.querySelector('[data-shieldx-cloudflare-guided-start]');
    var modal = document.querySelector('[data-shieldx-cloudflare-guided-modal]');
    if (!root || !controlsForm || !start || !modal || !window.fetch || !window.FormData) {
      return;
    }

    var status = modal.querySelector('[data-shieldx-cloudflare-guided-status]');
    var recommendationBox = modal.querySelector('[data-shieldx-cloudflare-guided-recommendations]');
    var recommendationList = recommendationBox ? recommendationBox.querySelector('ul') : null;
    var applyForm = modal.querySelector('[data-shieldx-cloudflare-guided-apply-form]');
    var changeRows = modal.querySelector('[data-shieldx-cloudflare-guided-changes]');
    var zoneSelect = controlsForm.querySelector('[data-shieldx-cloudflare-zone]');
    var zoneSaveStatus = controlsForm.querySelector('[data-shieldx-cloudflare-zone-save-status]');
    var preparing = false;
    var savingZone = false;

    function setZoneSaveStatus(text) {
      if (zoneSaveStatus) {
        zoneSaveStatus.textContent = text;
      }
    }

    function saveSelectedZone() {
      if (!zoneSelect || savingZone || zoneSelect.value === '') {
        return;
      }

      savingZone = true;
      var previousZoneId = zoneSelect.getAttribute('data-saved-zone-id') || '';
      var startWasDisabled = start.disabled;
      zoneSelect.disabled = true;
      start.disabled = true;
      setZoneSaveStatus('Saving zone…');

      var body = new FormData();
      body.append('action', 'shieldx_cloudflare_save_zone');
      body.append('_ajax_nonce', root.getAttribute('data-zone-save-nonce') || '');
      body.append('zone_id', zoneSelect.value);
      window.fetch(root.getAttribute('data-prepare-url') || '', {
        method: 'POST',
        credentials: 'same-origin',
        body: body
      }).then(function (response) {
        return response.json().then(function (payload) {
          if (!response.ok || !payload || !payload.success) {
            var detail = payload && payload.data && payload.data.message ? payload.data.message : '';
            throw new Error(detail || 'Cloudflare could not save the selected zone.');
          }

          return payload.data || {};
        });
      }).then(function () {
        window.location.reload();
      }).catch(function (error) {
        zoneSelect.value = previousZoneId;
        setZoneSaveStatus(messageFromError(error));
      }).finally(function () {
        savingZone = false;
        zoneSelect.disabled = false;
        start.disabled = startWasDisabled;
      });
    }

    function openModal() {
      modal.hidden = false;
      document.body.classList.add('shieldx-modal-open');
      var close = modal.querySelector('[data-shieldx-form-modal-close]');
      if (close && typeof close.focus === 'function') {
        close.focus();
      }
    }

    function closeModal() {
      modal.hidden = true;
      document.body.classList.remove('shieldx-modal-open');
      if (typeof start.focus === 'function') {
        start.focus();
      }
    }

    function setStatus(text) {
      if (status) {
        status.textContent = text;
      }
    }

    function clearPreview() {
      if (changeRows) {
        changeRows.textContent = '';
      }
      if (recommendationList) {
        recommendationList.textContent = '';
      }
      if (recommendationBox) {
        recommendationBox.hidden = true;
      }
      if (applyForm) {
        applyForm.hidden = true;
      }
    }

    function renderRecommendations(recommendations) {
      if (!recommendationBox || !recommendationList || !Array.isArray(recommendations) || recommendations.length === 0) {
        return;
      }
      recommendations.forEach(function (item) {
        var row = document.createElement('li');
        row.textContent = String(item || '');
        recommendationList.appendChild(row);
      });
      recommendationBox.hidden = false;
    }

    function renderChanges(changes) {
      if (!changeRows || !applyForm) {
        return;
      }
      if (!Array.isArray(changes) || changes.length === 0) {
        setStatus('The audit completed. No Cloudflare changes are needed for the controls you selected.');

        return;
      }
      changes.forEach(function (change) {
        var row = document.createElement('tr');
        var selectCell = document.createElement('td');
        var checkbox = document.createElement('input');
        checkbox.type = 'checkbox';
        checkbox.name = 'changes[]';
        checkbox.value = String(change.id || '');
        checkbox.checked = Boolean(change.selected_by_default);
        selectCell.appendChild(checkbox);
        row.appendChild(selectCell);

        var labelCell = document.createElement('td');
        var label = document.createElement('strong');
        label.textContent = String(change.label || 'Cloudflare change');
        labelCell.appendChild(label);
        row.appendChild(labelCell);

        var beforeCell = document.createElement('td');
        var before = document.createElement('code');
        before.textContent = String(change.before || 'Not set');
        beforeCell.appendChild(before);
        row.appendChild(beforeCell);

        var afterCell = document.createElement('td');
        var after = document.createElement('code');
        after.textContent = String(change.after || 'Not set');
        afterCell.appendChild(after);
        row.appendChild(afterCell);
        changeRows.appendChild(row);
      });
      applyForm.hidden = false;
      setStatus('Audit and preview completed. Select the changes to apply, then confirm the rollback snapshot.');
    }

    function prepareReview() {
      if (preparing || savingZone) {
        return;
      }
      preparing = true;
      start.disabled = true;
      openModal();
      clearPreview();
      setStatus('Checking the selected zone and preparing a read-only Cloudflare audit…');

      var body = new FormData(controlsForm);
      body.append('action', 'shieldx_cloudflare_prepare');
      body.append('_ajax_nonce', root.getAttribute('data-prepare-nonce') || '');
      window.fetch(root.getAttribute('data-prepare-url') || '', {
        method: 'POST',
        credentials: 'same-origin',
        body: body
      }).then(function (response) {
        return response.json().then(function (payload) {
          if (!response.ok || !payload || !payload.success) {
            var detail = payload && payload.data && payload.data.message ? payload.data.message : '';
            throw new Error(detail || 'Cloudflare review could not be prepared.');
          }

          return payload.data || {};
        });
      }).then(function (payload) {
        renderRecommendations(payload.recommendations || []);
        renderChanges(payload.changes || []);
      }).catch(function (error) {
        setStatus(messageFromError(error));
      }).finally(function () {
        preparing = false;
        start.disabled = false;
      });
    }

    if (zoneSelect) {
      zoneSelect.addEventListener('change', saveSelectedZone);
    }
    start.addEventListener('click', prepareReview);
    Array.prototype.forEach.call(modal.querySelectorAll('[data-shieldx-form-modal-close]'), function (closeControl) {
      closeControl.addEventListener('click', function (event) {
        event.preventDefault();
        event.stopPropagation();
        closeModal();
      });
    });
    document.addEventListener('keydown', function (event) {
      if (event.key === 'Escape' && !modal.hidden) {
        closeModal();
      }
    });
    if (applyForm) {
      applyForm.addEventListener('submit', function () {
        setStatus('Applying the reviewed Cloudflare changes and saving an encrypted rollback snapshot…');
      });
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () {
      initOAuthPermissionModal();
      initDisconnectModal();
      initGuidedApply();
    });
  } else {
    initOAuthPermissionModal();
    initDisconnectModal();
    initGuidedApply();
  }
}());
