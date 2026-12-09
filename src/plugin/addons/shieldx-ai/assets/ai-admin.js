(function () {
  'use strict';

  function initModelPicker(select) {
    var options;
    var form;
    var fieldName;
    var picker;
    var valueField;
    var trigger;
    var triggerText;
    var menu;
    var search;
    var clear;
    var count;
    var list;
    var empty;
    var status;
    var activeIndex = -1;
    var pickerId;

    if (select.dataset.shieldxAiModelPickerReady === '1') {
      return;
    }

    options = Array.prototype.slice.call(select.options).filter(function (option) {
      return option.value !== '' && !option.disabled;
    });
    form = select.form;
    fieldName = select.name;
    pickerId = select.id + '-picker';

    if (!fieldName || !options.length) {
      return;
    }

    select.dataset.shieldxAiModelPickerReady = '1';
    select.name = '';
    select.disabled = true;
    select.classList.add('shieldx-ai-model-source--enhanced');

    picker = document.createElement('div');
    picker.className = 'shieldx-ai-model-picker';
    picker.id = pickerId;

    valueField = document.createElement('input');
    valueField.type = 'hidden';
    valueField.name = fieldName;
    valueField.value = select.value;

    trigger = document.createElement('button');
    trigger.type = 'button';
    trigger.className = 'shieldx-ai-model-picker__trigger';
    trigger.setAttribute('aria-controls', pickerId + '-menu');
    trigger.setAttribute('aria-expanded', 'false');
    trigger.setAttribute('aria-haspopup', 'listbox');
    trigger.setAttribute('aria-label', select.getAttribute('data-placeholder') || 'Select a compatible model');

    triggerText = document.createElement('span');
    triggerText.className = 'shieldx-ai-model-picker__selected';
    trigger.appendChild(triggerText);

    var chevron = document.createElement('span');
    chevron.className = 'dashicons dashicons-arrow-down-alt2 shieldx-ai-model-picker__chevron';
    chevron.setAttribute('aria-hidden', 'true');
    trigger.appendChild(chevron);

    menu = document.createElement('div');
    menu.className = 'shieldx-ai-model-picker__menu';
    menu.id = pickerId + '-menu';
    menu.hidden = true;

    var searchWrap = document.createElement('div');
    searchWrap.className = 'shieldx-ai-model-picker__search';
    var searchIcon = document.createElement('span');
    searchIcon.className = 'dashicons dashicons-search';
    searchIcon.setAttribute('aria-hidden', 'true');
    searchWrap.appendChild(searchIcon);

    search = document.createElement('input');
    search.type = 'search';
    search.autocomplete = 'off';
    search.placeholder = select.getAttribute('data-search-label') || 'Search models';
    search.setAttribute('role', 'combobox');
    search.setAttribute('aria-autocomplete', 'list');
    search.setAttribute('aria-controls', pickerId + '-results');
    search.setAttribute('aria-expanded', 'true');
    search.setAttribute('aria-label', select.getAttribute('data-search-label') || 'Search models');
    searchWrap.appendChild(search);

    clear = document.createElement('button');
    clear.type = 'button';
    clear.className = 'shieldx-ai-model-picker__clear';
    clear.setAttribute('aria-label', 'Clear search');
    clear.textContent = '\u00d7';
    clear.hidden = true;
    searchWrap.appendChild(clear);
    menu.appendChild(searchWrap);

    count = document.createElement('p');
    count.className = 'shieldx-ai-model-picker__count';
    count.setAttribute('aria-live', 'polite');
    menu.appendChild(count);

    list = document.createElement('div');
    list.className = 'shieldx-ai-model-picker__results';
    list.id = pickerId + '-results';
    list.setAttribute('role', 'listbox');
    list.setAttribute('aria-label', 'Compatible OpenRouter models');
    menu.appendChild(list);

    empty = document.createElement('p');
    empty.className = 'shieldx-ai-model-picker__empty';
    empty.textContent = 'No compatible models found.';
    empty.hidden = true;
    menu.appendChild(empty);

    status = document.createElement('span');
    status.className = 'shieldx-screen-reader-text';
    status.setAttribute('aria-live', 'polite');
    status.setAttribute('aria-atomic', 'true');

    picker.appendChild(valueField);
    picker.appendChild(trigger);
    picker.appendChild(menu);
    picker.appendChild(status);
    select.parentNode.insertBefore(picker, select.nextSibling);

    function selectedOption() {
      return options.filter(function (option) {
        return option.value === valueField.value;
      })[0] || null;
    }

    function updateTrigger() {
      var selected = selectedOption();
      var placeholder = select.getAttribute('data-placeholder') || 'Select a compatible model';

      triggerText.textContent = selected ? selected.textContent.trim() : placeholder;
      trigger.classList.toggle('is-placeholder', !selected);
    }

    function matchingOptions() {
      var query = search.value.trim().toLowerCase();

      return options.filter(function (option) {
        var haystack = [option.value, option.textContent || '', option.getAttribute('data-meta') || ''].join(' ').toLowerCase();

        return query === '' || haystack.indexOf(query) !== -1;
      });
    }

    function optionButtons() {
      return Array.prototype.slice.call(list.querySelectorAll('[role="option"]:not([hidden])'));
    }

    function setActive(index) {
      var buttons = optionButtons();

      if (!buttons.length || index < 0) {
        activeIndex = -1;
        search.removeAttribute('aria-activedescendant');
        buttons.forEach(function (button) {
          button.classList.remove('is-active');
          button.setAttribute('aria-selected', 'false');
        });

        return;
      }

      activeIndex = (index + buttons.length) % buttons.length;
      buttons.forEach(function (button, buttonIndex) {
        var active = buttonIndex === activeIndex;
        button.classList.toggle('is-active', active);
        button.setAttribute('aria-selected', active ? 'true' : 'false');

        if (active) {
          search.setAttribute('aria-activedescendant', button.id);
          if (button.scrollIntoView) {
            button.scrollIntoView({ block: 'nearest' });
          }
        }
      });
    }

    function render() {
      var matches = matchingOptions();

      clear.hidden = search.value === '';
      count.textContent = matches.length === 1 ? '1 result' : matches.length + ' results';
      empty.hidden = matches.length !== 0;
      activeIndex = -1;
      search.removeAttribute('aria-activedescendant');
      list.innerHTML = '';

      matches.forEach(function (option, index) {
        var button = document.createElement('button');
        var label = document.createElement('strong');
        var metadata = document.createElement('span');
        var selected = option.value === valueField.value;

        button.type = 'button';
        button.className = 'shieldx-ai-model-picker__option';
        button.id = pickerId + '-option-' + index;
        button.dataset.value = option.value;
        button.setAttribute('role', 'option');
        button.setAttribute('aria-selected', selected ? 'true' : 'false');
        label.textContent = option.textContent.trim();
        metadata.textContent = option.value + ' \u2014 ' + (option.getAttribute('data-meta') || '');
        button.appendChild(label);
        button.appendChild(metadata);
        button.addEventListener('mousedown', function (event) {
          event.preventDefault();
        });
        button.addEventListener('click', function () {
          choose(option.value, true);
        });
        list.appendChild(button);
      });
    }

    function closeMenu(restoreFocus) {
      menu.hidden = true;
      picker.classList.remove('is-open');
      trigger.setAttribute('aria-expanded', 'false');
      activeIndex = -1;
      search.removeAttribute('aria-activedescendant');

      if (restoreFocus) {
        trigger.focus();
      }
    }

    function openMenu() {
      menu.hidden = false;
      picker.classList.add('is-open');
      trigger.setAttribute('aria-expanded', 'true');
      render();
      window.setTimeout(function () {
        search.focus();
      }, 0);
    }

    function choose(value, restoreFocus) {
      var option = options.filter(function (candidate) {
        return candidate.value === value;
      })[0];

      if (!option) {
        return;
      }

      valueField.value = option.value;
      select.value = option.value;
      updateTrigger();
      status.textContent = option.textContent.trim() + ' selected.';
      closeMenu(restoreFocus);
    }

    trigger.addEventListener('click', function () {
      if (menu.hidden) {
        openMenu();
        return;
      }

      closeMenu(false);
    });

    trigger.addEventListener('keydown', function (event) {
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp' || event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        openMenu();
      }
    });

    search.addEventListener('input', render);
    search.addEventListener('keydown', function (event) {
      var buttons;

      if (event.key === 'ArrowDown') {
        event.preventDefault();
        setActive(activeIndex + 1);
        return;
      }
      if (event.key === 'ArrowUp') {
        event.preventDefault();
        setActive(activeIndex - 1);
        return;
      }
      if (event.key === 'Enter') {
        buttons = optionButtons();
        if (buttons.length) {
          event.preventDefault();
          choose(buttons[activeIndex >= 0 ? activeIndex : 0].dataset.value || '', true);
        }
        return;
      }
      if (event.key === 'Escape') {
        event.preventDefault();
        closeMenu(true);
      }
    });

    clear.addEventListener('click', function () {
      search.value = '';
      render();
      search.focus();
    });

    document.addEventListener('click', function (event) {
      if (!picker.contains(event.target)) {
        closeMenu(false);
      }
    });

    if (form) {
      form.addEventListener('submit', function () {
        valueField.value = select.value;
      });
    }

    updateTrigger();
  }

  function initUsage() {
    var root = document.querySelector('[data-shieldx-ai-usage-endpoint]');
    var endpoint;
    var nonce;
    var body;

    if (!root || !window.fetch || !window.URLSearchParams) {
      return;
    }

    endpoint = root.getAttribute('data-shieldx-ai-usage-endpoint') || '';
    nonce = root.getAttribute('data-shieldx-ai-usage-nonce') || '';
    if (!endpoint || !nonce) {
      return;
    }

    body = new URLSearchParams();
    body.append('action', 'shieldx_ai_refresh_usage');
    body.append('_ajax_nonce', nonce);

    window.fetch(endpoint, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' },
      body: body.toString()
    }).then(function (response) {
      return response.json().then(function (payload) {
        if (!response.ok || !payload.success || !payload.data || !payload.data.values) {
          throw new Error('Usage request failed.');
        }

        return payload.data;
      });
    }).then(function (data) {
      document.querySelectorAll('[data-shieldx-ai-usage-value]').forEach(function (value) {
        var field = value.getAttribute('data-shieldx-ai-usage-value') || '';

        if (typeof data.values[field] === 'string') {
          value.textContent = data.values[field];
        }
      });

      var description = document.querySelector('[data-shieldx-ai-usage-description]');
      if (description && typeof data.description === 'string') {
        description.textContent = data.description;
      }
    }).catch(function () {
      document.querySelectorAll('[data-shieldx-ai-usage-value]').forEach(function (value) {
        value.textContent = 'Unavailable';
      });

      var description = document.querySelector('[data-shieldx-ai-usage-description]');
      if (description) {
        description.textContent = 'OpenRouter usage could not be loaded. Reload this page to try again.';
      }
    });
  }

  function initialize() {
    document.querySelectorAll('[data-shieldx-ai-model-picker]').forEach(initModelPicker);
    initUsage();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initialize);
  } else {
    initialize();
  }
}());
