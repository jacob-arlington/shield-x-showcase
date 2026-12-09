(function () {
  'use strict';

  var config = window.shieldxAiScanModal || {};
  var strings = config.strings || {};
  var modal;
  var dialog;
  var body;
  var closeButton;
  var lastTrigger;

  if (!config.ajaxUrl || !config.nonce || !window.fetch || !window.URLSearchParams) {
    return;
  }

  function text(key, fallback) {
    return typeof strings[key] === 'string' && strings[key] ? strings[key] : fallback;
  }

  function create(tag, className, content) {
    var element = document.createElement(tag);
    if (className) {
      element.className = className;
    }
    if (typeof content === 'string') {
      element.textContent = content;
    }
    return element;
  }

  function clear(element) {
    while (element.firstChild) {
      element.removeChild(element.firstChild);
    }
  }

  function createModal() {
    if (modal) {
      return;
    }

    modal = create('div', 'shieldx-ai-modal');
    modal.hidden = true;
    modal.setAttribute('aria-hidden', 'true');
    dialog = create('section', 'shieldx-ai-modal__dialog');
    dialog.setAttribute('role', 'dialog');
    dialog.setAttribute('aria-modal', 'true');
    dialog.setAttribute('aria-labelledby', 'shieldx-ai-modal-title');
    var header = create('header', 'shieldx-ai-modal__header');
    var heading = create('h2', '', text('title', 'Review with AI'));
    heading.id = 'shieldx-ai-modal-title';
    closeButton = create('button', 'button button-secondary shieldx-ai-modal__close', text('close', 'Close'));
    closeButton.type = 'button';
    closeButton.addEventListener('click', closeModal);
    header.appendChild(heading);
    header.appendChild(closeButton);
    body = create('div', 'shieldx-ai-modal__body');
    body.setAttribute('aria-live', 'polite');
    dialog.appendChild(header);
    dialog.appendChild(body);
    modal.appendChild(dialog);
    document.body.appendChild(modal);

    modal.addEventListener('click', function (event) {
      if (event.target === modal) {
        closeModal();
      }
    });
    document.addEventListener('keydown', function (event) {
      if (!modal.hidden && event.key === 'Escape') {
        closeModal();
      }
    });
  }

  function openModal(trigger) {
    createModal();
    lastTrigger = trigger || null;
    modal.hidden = false;
    modal.setAttribute('aria-hidden', 'false');
    document.documentElement.classList.add('shieldx-ai-modal-open');
    closeButton.focus();
  }

  function closeModal() {
    if (!modal || modal.hidden) {
      return;
    }
    modal.hidden = true;
    modal.setAttribute('aria-hidden', 'true');
    document.documentElement.classList.remove('shieldx-ai-modal-open');
    if (lastTrigger && typeof lastTrigger.focus === 'function') {
      lastTrigger.focus();
    }
  }

  function loading(title, detail) {
    clear(body);
    var spinner = create('span', 'shieldx-ai-modal__spinner');
    spinner.setAttribute('aria-hidden', 'true');
    var heading = create('h3', '', title);
    var copy = create('p', '', detail);
    body.appendChild(spinner);
    body.appendChild(heading);
    body.appendChild(copy);
  }

  function error(message) {
    clear(body);
    var notice = create('p', 'shieldx-ai-modal__notice shieldx-ai-modal__notice--error', message);
    body.appendChild(notice);
    if (config.settingsUrl) {
      var actions = create('div', 'shieldx-ai-modal__actions');
      var settingsLink = create('a', 'button button-primary', text('openGateway', 'Open AI Gateway'));
      settingsLink.href = config.settingsUrl;
      actions.appendChild(settingsLink);
      body.appendChild(actions);
    }
  }

  function policyCategoryLabel(category) {
    var labels = {
      cybersecurity: text('policyCybersecurity', 'Cybersecurity content'),
      sensitive_data: text('policySensitiveData', 'Sensitive personal data'),
      secrets: text('policySecrets', 'Secrets or credentials'),
      copyright: text('policyCopyright', 'Copyrighted content'),
      sexual_content: text('policySexualContent', 'Sexual content'),
      violence_or_self_harm: text('policyViolenceOrSelfHarm', 'Violence or self-harm')
    };

    return labels[category] || text('policyGeneral', 'Provider policy restriction');
  }

  function analysisOnlyReview(prepared, modelOverride, allowNonPrivateRouting) {
    if (!prepared || prepared.kind !== 'file' || !prepared.threat_id || !prepared.sha256) {
      error(text('stale', 'This review is stale because the file or active finding changed. Reopen the review from the current scanner result.'));
      return;
    }
    modelOverride = String(modelOverride || '');
    var analysisPrepared = Object.assign({}, prepared, {
      analysis_only: true,
      model: modelOverride || prepared.model || '',
      non_private_routing: !!allowNonPrivateRouting
    });
    loading(text('analysisOnlyProcessing', 'Analysis-only review in progress…'), text('analysisOnlyProcessingDetail', 'SHIELD-X will send the same confirmed file for classification and advice only. It will not request cleanup code.'));
    window.setTimeout(function () {
      var values = {
        threat_id: analysisPrepared.threat_id,
        expected_file_hash: analysisPrepared.sha256,
        confirm_full_file_transmission: 'yes',
        analysis_only: 'yes',
        model_override: modelOverride
      };
      if (allowNonPrivateRouting) {
        Object.assign(values, {
          allow_non_private_routing: 'yes',
          confirm_non_private_routing: 'yes'
        });
      }
      post('shieldx_ai_analyze_file', values).then(function (data) {
        result(data, analysisPrepared);
      }).catch(function (reason) {
        handleFailure(reason, 'SHIELD-X could not complete the analysis-only review.', analysisPrepared);
      });
    }, 0);
  }

  function policyModelPicker(models) {
    var selected = '';
    var wrapper = create('div', 'shieldx-ai-policy-model');
    var label = create('label', 'shieldx-ai-policy-model__label', text('alternateModel', 'Compatible model for this retry'));
    var details = create('details', 'shieldx-ai-policy-model__picker');
    var summary = create('summary', 'shieldx-ai-policy-model__summary', text('chooseAnotherModel', 'Choose another model'));
    var panel = create('div', 'shieldx-ai-policy-model__panel');
    var search = create('input', 'shieldx-ai-policy-model__search');
    var results = create('div', 'shieldx-ai-policy-model__results');
    var count = create('p', 'shieldx-ai-policy-model__count');

    search.type = 'search';
    search.autocomplete = 'off';
    search.placeholder = text('searchModels', 'Search models');
    search.setAttribute('role', 'combobox');
    search.setAttribute('aria-autocomplete', 'list');
    search.setAttribute('aria-expanded', 'true');
    results.setAttribute('role', 'listbox');
    results.setAttribute('aria-label', text('alternateModel', 'Compatible model for this retry'));

    function render() {
      var query = search.value.trim().toLowerCase();
      var matches = models.filter(function (model) {
        return [model.id, model.name, model.context_length].join(' ').toLowerCase().indexOf(query) !== -1;
      });
      clear(results);
      count.textContent = matches.length + (matches.length === 1 ? ' result' : ' results');
      matches.forEach(function (model) {
        var option = create('button', 'shieldx-ai-policy-model__option');
        var name = create('strong', '', String(model.name || model.id));
        var meta = create('span', '', String(model.id || '') + (model.context_length ? ' · ' + Number(model.context_length).toLocaleString() + ' context' : ''));
        option.type = 'button';
        option.setAttribute('role', 'option');
        option.setAttribute('aria-selected', selected === model.id ? 'true' : 'false');
        option.appendChild(name);
        option.appendChild(meta);
        option.addEventListener('click', function () {
          selected = String(model.id || '');
          summary.textContent = String(model.name || model.id);
          details.open = false;
          render();
        });
        results.appendChild(option);
      });
    }

    search.addEventListener('input', render);
    label.htmlFor = 'shieldx-ai-policy-model-search';
    search.id = 'shieldx-ai-policy-model-search';
    panel.appendChild(search);
    panel.appendChild(count);
    panel.appendChild(results);
    details.appendChild(summary);
    details.appendChild(panel);
    wrapper.appendChild(label);
    wrapper.appendChild(details);
    render();

    return {
      element: wrapper,
      value: function () { return selected; }
    };
  }

  function policyError(failure, prepared) {
    clear(body);
    body.appendChild(create('h3', '', text('policyDeclined', 'AI review declined')));
    body.appendChild(create('p', 'shieldx-ai-modal__notice shieldx-ai-modal__notice--warn', String(failure.message || 'The selected provider declined this review.')));
    var details = [
      [text('policyCategory', 'Policy category'), policyCategoryLabel(String(failure.policy_category || ''))],
      [text('model', 'Selected model'), String(failure.model || 'Not reported')],
      [text('provider', 'Provider'), String(failure.provider || '').toLowerCase() === 'openrouter' ? 'OpenRouter' : String(failure.provider || 'OpenRouter')]
    ];
    body.appendChild(detailList(details));
    var analysisOnlyAttempt = !!(prepared && prepared.analysis_only);
    var nonPrivateAttempt = !!(prepared && prepared.non_private_routing);
    body.appendChild(create('p', '', analysisOnlyAttempt
      ? text('policyAnalysisOnlyDeclined', 'The selected provider also declined the analysis-only request. You can retry with another compatible model, or explicitly allow a one-time request without SHIELD-X private-routing requirements.')
      : text('policyNoOverride', 'The selected provider declined this review. SHIELD-X cannot override a provider policy decision. You can submit the same already-confirmed file for analysis only, without requesting cleanup code.')));

    var alternates = Array.isArray(failure.alternate_models) ? failure.alternate_models : [];
    var picker = alternates.length ? policyModelPicker(alternates) : null;
    if (picker) {
      body.appendChild(picker.element);
      var retryModel = create('button', 'button button-secondary', text('retrySelectedModel', 'Retry with selected model'));
      retryModel.type = 'button';
      retryModel.addEventListener('click', function () {
        var modelOverride = picker.value();
        if (!modelOverride) {
          picker.element.querySelector('summary').focus();
          return;
        }
        analysisOnlyReview(prepared, modelOverride, false);
      });
      body.appendChild(retryModel);
    }

    var actions = create('div', 'shieldx-ai-modal__actions');
    if (config.settingsUrl && !picker) {
      var chooseModel = create('a', 'button button-primary', text('chooseAnotherModel', 'Choose another model'));
      chooseModel.href = config.settingsUrl;
      actions.appendChild(chooseModel);
    }
    if (prepared && prepared.kind === 'file' && !analysisOnlyAttempt) {
      var analysisOnly = create('button', 'button button-secondary', text('continueAnalysisOnly', 'Proceed with analysis-only review'));
      analysisOnly.type = 'button';
      analysisOnly.addEventListener('click', function () {
        analysisOnlyReview(prepared, '', false);
      });
      actions.appendChild(analysisOnly);
    }
    var continueManual = create('button', 'button button-secondary', text('continueManualReview', 'Continue manual review'));
    continueManual.type = 'button';
    continueManual.addEventListener('click', closeModal);
    actions.appendChild(continueManual);
    body.appendChild(actions);

    if (prepared && prepared.kind === 'file' && !nonPrivateAttempt) {
      var override = create('section', 'shieldx-ai-privacy-override');
      override.appendChild(create('h4', '', text('privacyOverrideTitle', 'Proceed without private routing')));
      override.appendChild(create('p', 'shieldx-ai-modal__notice shieldx-ai-modal__notice--danger', text('privacyOverrideWarning', 'For this retry only, SHIELD-X will remove its zero-data-retention and data-collection-denied routing requirements. OpenRouter and the routed model provider may retain or process the complete file under their own policies. The provider can still refuse the request.')));
      var consentLabel = create('label', 'shieldx-ai-privacy-override__consent');
      var consent = create('input', '');
      var proceed = create('button', 'button button-primary', text('proceedAnyway', 'Proceed anyway'));
      consent.type = 'checkbox';
      proceed.type = 'button';
      proceed.disabled = true;
      consent.addEventListener('change', function () {
        proceed.disabled = !consent.checked;
      });
      proceed.addEventListener('click', function () {
        if (!consent.checked) {
          consent.focus();
          return;
        }
        analysisOnlyReview(prepared, '', true);
      });
      consentLabel.appendChild(consent);
      consentLabel.appendChild(document.createTextNode(' ' + text('privacyOverrideConsent', 'I understand and approve sending this complete file without SHIELD-X private-routing requirements for this request only.')));
      override.appendChild(consentLabel);
      override.appendChild(proceed);
      body.appendChild(override);
    }
  }

  function isPolicyFailure(failure) {
    if (!failure || typeof failure !== 'object') {
      return false;
    }
    if (failure.error_code === 'policy') {
      return true;
    }

    // Older add-on responses safely expose only the generic refusal text. Treat
    // that text as a policy refusal so the administrator still receives the
    // model-selection and manual-review options after a partial update/cache.
    return /declined (?:this )?request under (?:its|a) policy/i.test(String(failure.message || ''));
  }

  function handleFailure(reason, fallback, prepared) {
    var failure = reason && reason.shieldxAiData && typeof reason.shieldxAiData === 'object' ? reason.shieldxAiData : {};
    if (!failure.message && reason && reason.message) {
      failure.message = reason.message;
    }
    if (isPolicyFailure(failure)) {
      failure.policy_category = failure.policy_category || 'provider_policy';
      failure.model = failure.model || (prepared && prepared.model) || '';
      failure.provider = failure.provider || 'openrouter';
      policyError(failure, prepared);
      return;
    }
    error(reason && reason.message ? reason.message : fallback);
  }

  function post(action, values) {
    var form = new URLSearchParams();
    Object.keys(values || {}).forEach(function (key) {
      form.append(key, String(values[key] || ''));
    });
    form.append('action', action);
    form.append('_ajax_nonce', config.nonce);

    return window.fetch(config.ajaxUrl, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' },
      body: form.toString()
    }).then(function (response) {
      return response.json().catch(function () {
        return { success: false, data: { message: 'SHIELD-X could not read the AI review response.' } };
      });
    }).then(function (response) {
      if (!response || !response.success) {
        var failure = response && response.data && typeof response.data === 'object' ? response.data : {};
        var requestError = new Error(failure.message || 'SHIELD-X could not complete the AI review.');
        requestError.shieldxAiData = failure;
        throw requestError;
      }
      return response.data || {};
    });
  }

  function detailList(items) {
    var list = create('dl', 'shieldx-ai-modal__details');
    items.forEach(function (item) {
      var term = create('dt', '', item[0]);
      var definition = create('dd', '', item[1]);
      list.appendChild(term);
      list.appendChild(definition);
    });
    return list;
  }

  function textList(title, items) {
    if (!Array.isArray(items) || !items.length) {
      return null;
    }
    var section = create('section', 'shieldx-ai-modal__result-section');
    section.appendChild(create('h4', '', title));
    var list = create('ul', '');
    items.forEach(function (item) {
      if (typeof item === 'string' && item) {
        list.appendChild(create('li', '', item));
      }
    });
    section.appendChild(list);
    return section;
  }

  function priorityList(items) {
    if (!Array.isArray(items) || !items.length) {
      return null;
    }
    var section = create('section', 'shieldx-ai-modal__result-section');
    section.appendChild(create('h4', '', text('priorityOrder', 'Priority order')));
    var list = create('ol', 'shieldx-ai-modal__priority-list');
    items.forEach(function (item) {
      if (!item || typeof item !== 'object') {
        return;
      }
      var title = [String(item.priority || ''), String(item.title || item.threat_id || '')].filter(Boolean).join(': ');
      var row = create('li', 'shieldx-ai-modal__priority-item');
      row.appendChild(create('strong', '', title));
      if (item.rationale) {
        row.appendChild(create('p', '', String(item.rationale)));
      }
      var details = [
        ['Exploitability', item.exploitability],
        ['Exposure', item.exposure],
        ['Impact', item.impact],
        ['Next step', item.next_step]
      ].filter(function (entry) {
        return entry[1];
      }).map(function (entry) {
        return entry[0] + ': ' + String(entry[1]);
      });
      if (details.length) {
        row.appendChild(create('p', 'description', details.join(' ')));
      }
      list.appendChild(row);
    });
    section.appendChild(list);
    return section;
  }

  function replacementComparison(currentContent, proposedContent) {
    var section = create('section', 'shieldx-ai-modal__replacement');
    section.appendChild(create('h4', '', text('replacementComparison', 'Proposed complete replacement')));
    section.appendChild(create('p', 'description', text('replacementWarning', 'Review every change. This proposal is not applied automatically. If you confirm replacement, SHIELD-X creates a restore point first so you can restore the current file later.')));
    var grid = create('div', 'shieldx-ai-modal__comparison');
    [
      [text('currentFlaggedFile', 'Current flagged file'), currentContent],
      [text('proposedCleanFile', 'AI cleanup candidate'), proposedContent]
    ].forEach(function (item) {
      var pane = create('section', 'shieldx-ai-modal__comparison-pane');
      pane.appendChild(create('h5', '', item[0]));
      var code = create('pre', 'shieldx-ai-modal__content');
      code.tabIndex = 0;
      code.textContent = String(item[1] || '');
      pane.appendChild(code);
      grid.appendChild(pane);
    });
    section.appendChild(grid);
    return section;
  }

  function preview(prepared) {
    var isDatabase = prepared.kind === 'database';
    var isShadow = prepared.kind === 'shadow';
    var isWaf = prepared.kind === 'waf_incident';
    var isVulnerability = prepared.kind === 'vulnerability_priority';
    var isSecurityReport = prepared.kind === 'security_report';
    var isOperational = prepared.kind === 'operational' || isWaf || isVulnerability || isSecurityReport;
    clear(body);
    body.appendChild(create('p', '', isDatabase ? 'Review the exact redacted database preview below. No data is sent until you confirm.' : (isShadow ? text('shadowPreviewIntro', 'Review the exact bounded Shadow Copy comparison below. No data is sent until you confirm.') : (isOperational ? text('operationalPreviewIntro', 'Review the exact redacted Pulse or Recovery evidence below. No data is sent until you confirm.') : (isWaf ? text('wafPreviewIntro', 'Review the exact redacted WAF evidence below. No data is sent until you confirm.') : text('previewIntro', 'Review the exact payload below. No file is sent until you confirm.'))))));
    body.appendChild(detailList([
      [isDatabase ? 'Database target' : (isShadow ? text('shadowPath', 'Changed file') : (isOperational ? text('operationalCase', 'Evidence source') : text('relativePath', 'Relative path'))), String(isDatabase ? prepared.database_target || '' : (isOperational ? prepared.label || '' : prepared.relative_path || ''))],
      [isDatabase ? 'Preview digest' : (isShadow ? text('shadowDiffDigest', 'Comparison digest') : (isOperational ? text('operationalDigest', 'Evidence digest') : text('sha256', 'SHA-256'))), String(isDatabase ? prepared.review_hash || '' : (isShadow ? prepared.diff_hash || '' : (isOperational ? prepared.review_hash || '' : prepared.sha256 || '')))],
      [isDatabase ? 'Preview size' : (isShadow ? text('shadowDiffSize', 'Comparison size') : (isOperational ? text('operationalSize', 'Evidence size') : text('size', 'Size'))), String(prepared.size || 0) + ' bytes'],
      [text('model', 'Selected model'), String(prepared.model || '')]
    ]));
    if (isWaf) {
      body.firstChild.textContent = text('wafPreviewIntro', 'Review the exact redacted WAF evidence below. Request URLs, IPs, cookies, headers, matched values, and bodies are excluded. No data is sent until you confirm.');
      var wafDetails = body.querySelectorAll('.shieldx-ai-modal__details dt');
      if (wafDetails.length >= 3) {
        wafDetails[0].textContent = text('wafCase', 'WAF event');
        wafDetails[1].textContent = text('wafDigest', 'Evidence digest');
        wafDetails[2].textContent = text('wafSize', 'Evidence size');
      }
    }
    if (isVulnerability) {
      body.firstChild.textContent = text('vulnerabilityPreviewIntro', 'Review the exact active vulnerability advisory metadata below. Site files, URLs, credentials, and user data are excluded. No data is sent until you confirm.');
      var vulnerabilityDetails = body.querySelectorAll('.shieldx-ai-modal__details dt');
      if (vulnerabilityDetails.length >= 3) {
        vulnerabilityDetails[0].textContent = text('vulnerabilityCase', 'Review scope');
        vulnerabilityDetails[1].textContent = text('vulnerabilityDigest', 'Advisory digest');
        vulnerabilityDetails[2].textContent = text('vulnerabilitySize', 'Advisory size');
      }
    }
    if (isSecurityReport) {
      body.firstChild.textContent = text('securityReportPreviewIntro', 'Review the exact aggregate security report data below. It excludes files, paths, URLs, request data, IP addresses, cookies, usernames, and secrets. No data is sent until you confirm.');
      var reportDetails = body.querySelectorAll('.shieldx-ai-modal__details dt');
      if (reportDetails.length >= 3) {
        reportDetails[0].textContent = text('securityReportCase', 'Report audience');
        reportDetails[1].textContent = text('securityReportDigest', 'Report digest');
        reportDetails[2].textContent = text('securityReportSize', 'Report size');
      }
    }

    if (!isShadow && !isOperational && Array.isArray(prepared.findings) && prepared.findings.length) {
      var findings = create('section', 'shieldx-ai-modal__result-section');
      findings.appendChild(create('h4', '', text('findings', 'Active scanner findings')));
      var findingList = create('ul', '');
      prepared.findings.forEach(function (finding) {
        var parts = [finding.rule_id, finding.severity, finding.type, finding.evidence].filter(function (value) {
          return typeof value === 'string' && value;
        });
        if (parts.length) {
          findingList.appendChild(create('li', '', parts.join(' - ')));
        }
      });
      findings.appendChild(findingList);
      body.appendChild(findings);
    }

    var contentLabel = create('label', 'shieldx-ai-modal__content-label', isDatabase ? 'Exact redacted database preview that will be transmitted' : (isShadow ? text('shadowContent', 'Exact bounded Shadow Copy comparison that will be transmitted') : (isOperational ? text('operationalContent', 'Exact redacted health evidence that will be transmitted') : text('fileContent', 'Exact file content that will be transmitted'))));
    if (isWaf) {
      contentLabel.textContent = text('wafContent', 'Exact redacted WAF evidence that will be transmitted');
    }
    if (isVulnerability) {
      contentLabel.textContent = text('vulnerabilityContent', 'Exact active vulnerability advisory metadata that will be transmitted');
    }
    if (isSecurityReport) {
      contentLabel.textContent = text('securityReportContent', 'Exact aggregate security report data that will be transmitted');
    }
    var content = create('pre', 'shieldx-ai-modal__content');
    content.tabIndex = 0;
    content.textContent = String(prepared.content || '');
    body.appendChild(contentLabel);
    body.appendChild(content);

    var consentId = 'shieldx-ai-modal-consent';
    var consent = create('input', '');
    consent.type = 'checkbox';
    consent.id = consentId;
    var consentLabel = create('label', 'shieldx-ai-modal__consent');
    consentLabel.htmlFor = consentId;
    consentLabel.appendChild(consent);
    consentLabel.appendChild(document.createTextNode(' ' + (isDatabase ? text('databaseTransmissionConsent', 'Share preview with OpenRouter AI.') : (isShadow ? text('shadowTransmissionConsent', 'Share comparison with OpenRouter AI.') : (isOperational ? text('operationalTransmissionConsent', 'Share redacted health evidence with OpenRouter AI.') : text('transmissionConsent', 'Share file with OpenRouter AI.'))))));
    if (isWaf && consentLabel.lastChild) {
      consentLabel.lastChild.nodeValue = ' ' + text('wafTransmissionConsent', 'Share redacted WAF evidence with OpenRouter AI.');
    }
    if (isVulnerability && consentLabel.lastChild) {
      consentLabel.lastChild.nodeValue = ' ' + text('vulnerabilityTransmissionConsent', 'Share active vulnerability advisory metadata with OpenRouter AI.');
    }
    if (isSecurityReport && consentLabel.lastChild) {
      consentLabel.lastChild.nodeValue = ' ' + text('securityReportTransmissionConsent', 'Share this aggregate security report data with OpenRouter AI.');
    }
    body.appendChild(consentLabel);

    var button = create('button', 'button button-primary shieldx-ai-modal__request', text('requestReview', 'Request AI review'));
    button.type = 'button';
    button.disabled = true;
    consent.addEventListener('change', function () {
      button.disabled = !consent.checked;
    });
    button.addEventListener('click', function () {
      loading(text('processing', 'AI review in progress…'), text('processingDetail', 'SHIELD-X is waiting for the selected OpenRouter model. Keep this dialog open.'));
      window.setTimeout(function () {
        if (isWaf) {
          post('shieldx_ai_analyze_waf_incident_review', {
            event_id: prepared.event_id,
            expected_review_hash: prepared.review_hash,
            confirm_redacted_waf_evidence_transmission: 'yes'
          }).then(function (data) {
            result(data, prepared);
          }).catch(function (reason) {
            handleFailure(reason, 'SHIELD-X could not complete the AI review.', prepared);
          });
          return;
        }
        if (isVulnerability) {
          post('shieldx_ai_analyze_vulnerability_priority_review', {
            expected_review_hash: prepared.review_hash,
            confirm_vulnerability_priority_transmission: 'yes'
          }).then(function (data) {
            result(data, prepared);
          }).catch(function (reason) {
            handleFailure(reason, 'SHIELD-X could not complete the AI review.', prepared);
          });
          return;
        }
        if (isSecurityReport) {
          post('shieldx_ai_analyze_security_report', {
            audience: prepared.audience,
            expected_review_hash: prepared.review_hash,
            confirm_security_report_transmission: 'yes'
          }).then(function (data) {
            result(data, prepared);
          }).catch(function (reason) {
            handleFailure(reason, 'SHIELD-X could not complete the AI report.', prepared);
          });
          return;
        }
        post(isDatabase ? 'shieldx_ai_analyze_database_review' : (isShadow ? 'shieldx_ai_analyze_shadow_review' : (isOperational ? 'shieldx_ai_analyze_operational_review' : 'shieldx_ai_analyze_file')), isDatabase ? {
          threat_id: prepared.threat_id,
          expected_review_hash: prepared.review_hash,
          confirm_redacted_database_preview_transmission: 'yes'
        } : (isShadow ? {
          path: prepared.relative_path,
          expected_diff_hash: prepared.diff_hash,
          confirm_shadow_diff_transmission: 'yes'
        } : (isOperational ? {
          case_kind: prepared.case_kind,
          case_id: prepared.case_id,
          expected_review_hash: prepared.review_hash,
          confirm_operational_evidence_transmission: 'yes'
        } : {
          threat_id: prepared.threat_id,
          expected_file_hash: prepared.sha256,
          confirm_full_file_transmission: 'yes'
        }))).then(function (data) {
          result(data, prepared);
        }).catch(function (reason) {
          handleFailure(reason, 'SHIELD-X could not complete the AI review.', prepared);
        });
      }, 0);
    });
    body.appendChild(button);
  }

  function verdictLabel(verdict) {
    if (verdict === 'healthy') {
      return text('healthy', 'Healthy');
    }
    if (verdict === 'attention') {
      return text('attention', 'Attention needed');
    }
    if (verdict === 'critical') {
      return text('critical', 'Critical');
    }
    if (verdict === 'likely_false_positive') {
      return text('likelySafe', 'Likely safe (advisory)');
    }
    if (verdict === 'likely_benign') {
      return text('likelyBenign', 'Likely benign');
    }
    if (verdict === 'likely_malicious') {
      return text('likelyMalicious', 'Likely malicious');
    }
    if (verdict === 'suspicious') {
      return text('suspicious', 'Suspicious');
    }
    return text('inconclusive', 'Inconclusive');
  }

  function submitRemediation(remediation) {
    var form = document.createElement('form');
    form.method = 'post';
    form.action = config.adminPostUrl;
    form.hidden = true;
    Object.keys(remediation.fields || {}).forEach(function (key) {
      var input = document.createElement('input');
      input.type = 'hidden';
      input.name = key;
      input.value = String(remediation.fields[key] || '');
      form.appendChild(input);
    });
    var nonce = document.createElement('input');
    nonce.type = 'hidden';
    nonce.name = '_wpnonce';
    nonce.value = String(remediation.nonce || '');
    form.appendChild(nonce);
    document.body.appendChild(form);
    form.submit();
  }

  function remediationSection(remediation) {
    var section = create('section', 'shieldx-ai-modal__suggested-action');
    section.appendChild(create('h4', '', text('suggestedAction', 'Suggested administrator action')));
    if (!remediation || remediation.kind === 'manual') {
      section.appendChild(create('p', '', remediation && remediation.description ? String(remediation.description) : text('noSuggestedAction', 'No safe one-click action is recommended. Review the scanner finding and the advisory result before changing anything.')));
      return section;
    }
    if (remediation.description) {
      section.appendChild(create('p', '', remediation.description));
    }
    if (remediation.kind === 'link' && remediation.url) {
      var link = create('a', 'button button-secondary', remediation.label || 'Open repair guidance');
      link.href = remediation.url;
      section.appendChild(link);
      return section;
    }
    if (remediation.kind === 'form' && remediation.nonce) {
      var apply = create('button', 'button button-primary', text('applySuggestedAction', 'Apply suggested action') + ': ' + String(remediation.label || ''));
      apply.type = 'button';
      apply.addEventListener('click', function () {
        if (window.confirm(String(remediation.confirmation || 'Confirm this action?'))) {
          submitRemediation(remediation);
        }
      });
      section.appendChild(apply);
    }
    return section;
  }

  function taskLabel(task) {
    return String(task || '').replace(/_/g, ' ').replace(/\b\w/g, function (letter) {
      return letter.toUpperCase();
    });
  }

  function savedResultMetadata(data, review) {
    var section = create('section', 'shieldx-ai-modal__saved-result');
    section.appendChild(create('h3', '', text('savedResult', 'Saved local result')));
    var state = create('p', data.stale ? 'shieldx-ai-modal__notice shieldx-ai-modal__notice--warn' : 'shieldx-ai-modal__notice shieldx-ai-modal__notice--good', data.stale ? text('savedResultStale', 'Current local evidence changed after this saved result was created. Treat its advice as historical.') : text('savedResultCurrent', 'Current local evidence matches this saved result.'));
    section.appendChild(state);
    if (data.stale_message) {
      section.appendChild(create('p', 'description', String(data.stale_message)));
    }
    var usage = review.usage || {};
    var items = [
      [text('task', 'Task'), taskLabel(review.task)],
      [text('audience', 'Audience'), String(review.audience || 'Not applicable')],
      [text('model', 'Selected model'), String(review.model || '')],
      [text('provider', 'Provider'), String(review.provider || '')],
      [text('created', 'Created (UTC)'), String(review.created_at || '')],
      [text('tokens', 'Tokens'), String(usage.total_tokens || 0)]
    ];
    section.appendChild(detailList(items));
    return section;
  }

  function savedResultMarkdown(review, stale) {
    var reviewResult = review.result || {};
    var usage = review.usage || {};
    var lines = [
      '# SHIELD-X saved AI result',
      '',
      '- Task: ' + taskLabel(review.task),
      '- Task version: ' + String(review.task_version || ''),
      '- Audience: ' + String(review.audience || 'Not applicable'),
      '- Model: ' + String(review.model || ''),
      '- Provider: ' + String(review.provider || ''),
      '- Created (UTC): ' + String(review.created_at || ''),
      '- Total tokens: ' + String(usage.total_tokens || 0),
      '- Current evidence: ' + (stale ? 'Changed since this result was created (historical only)' : 'Matches the reviewed local evidence'),
      '',
      '## Verdict',
      '',
      String(reviewResult.verdict || 'inconclusive') + ' (' + String(reviewResult.confidence || 0) + '% confidence)',
      '',
      '## Summary',
      '',
      String(reviewResult.summary || ''),
      '',
      '## Risk if left',
      '',
      String(reviewResult.risk_if_left || ''),
      '',
      '## Limitations',
      '',
      String(reviewResult.limitations || '')
    ];
    [['Evidence', reviewResult.evidence], ['Recommended actions', reviewResult.recommended_actions]].forEach(function (group) {
      if (!Array.isArray(group[1]) || !group[1].length) {
        return;
      }
      lines.push('', '## ' + group[0], '');
      group[1].forEach(function (item) {
        if (typeof item === 'string' && item) {
          lines.push('- ' + item);
        }
      });
    });
    if (Array.isArray(reviewResult.priorities) && reviewResult.priorities.length) {
      lines.push('', '## Priority order', '');
      reviewResult.priorities.forEach(function (item) {
        if (!item || typeof item !== 'object') {
          return;
        }
        lines.push('- ' + [item.priority, item.title || item.threat_id, item.rationale, item.next_step].filter(Boolean).join(': '));
      });
    }
    return lines.join('\n');
  }

  function escapeHtml(value) {
    return String(value || '').replace(/[&<>"']/g, function (character) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' }[character];
    });
  }

  function savedResultHtml(review, stale) {
    var markdown = savedResultMarkdown(review, stale);
    return '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>SHIELD-X saved AI result</title><style>body{font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;color:#14213d;line-height:1.55;margin:40px;max-width:900px}h1{font-size:28px}pre{white-space:pre-wrap;overflow-wrap:anywhere;border:1px solid #dfe6f3;border-radius:8px;padding:24px;background:#f8fafc}</style></head><body><h1>SHIELD-X saved AI result</h1><pre>' + escapeHtml(markdown) + '</pre></body></html>';
  }

  function auditSavedExport(review, format) {
    post('shieldx_ai_record_saved_review_export', { threat_id: review.threat_id, format: format }).catch(function () {
      return null;
    });
  }

  function copyTextFallback(value) {
    var area = document.createElement('textarea');
    area.value = value;
    area.setAttribute('readonly', 'readonly');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    try {
      if (!document.execCommand('copy')) {
        return Promise.reject(new Error('Copy is unavailable.'));
      }
    } finally {
      document.body.removeChild(area);
    }
    return Promise.resolve();
  }

  function copyText(value) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      return navigator.clipboard.writeText(value).catch(function () {
        return copyTextFallback(value);
      });
    }
    return copyTextFallback(value);
  }

  function savedResultExportSection(review, stale) {
    var section = create('section', 'shieldx-ai-modal__export');
    section.appendChild(create('h4', '', text('exportSavedResult', 'Export saved result')));
    var actions = create('div', 'shieldx-ai-modal__export-actions');
    var markdown = savedResultMarkdown(review, stale);
    var copy = create('button', 'button button-secondary', text('copyMarkdown', 'Copy Markdown'));
    copy.type = 'button';
    copy.addEventListener('click', function () {
      copyText(markdown).then(function () {
        copy.textContent = text('copiedMarkdown', 'Copied');
        auditSavedExport(review, 'markdown');
      }).catch(function () {
        copy.textContent = text('copyFailed', 'Copy unavailable');
      });
    });
    actions.appendChild(copy);
    var download = create('button', 'button button-secondary', text('downloadHtml', 'Download HTML'));
    download.type = 'button';
    download.addEventListener('click', function () {
      var blob = new Blob([savedResultHtml(review, stale)], { type: 'text/html;charset=utf-8' });
      var url = window.URL.createObjectURL(blob);
      var link = document.createElement('a');
      link.href = url;
      link.download = 'shieldx-ai-saved-result.html';
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      window.setTimeout(function () {
        window.URL.revokeObjectURL(url);
      }, 0);
      auditSavedExport(review, 'html');
    });
    actions.appendChild(download);
    var print = create('button', 'button button-secondary', text('printPdf', 'Print / Save PDF'));
    print.type = 'button';
    print.addEventListener('click', function () {
      var printable = window.open('', '_blank');
      if (!printable) {
        return;
      }
      printable.document.open();
      printable.document.write(savedResultHtml(review, stale));
      printable.document.close();
      printable.focus();
      window.setTimeout(function () {
        printable.print();
      }, 100);
      auditSavedExport(review, 'pdf');
    });
    actions.appendChild(print);
    section.appendChild(actions);
    return section;
  }

  function result(data, prepared) {
    clear(body);
    var review = data.review || {};
    var reviewResult = review.result || {};
    var verdict = String(reviewResult.verdict || 'inconclusive');
    if (data.local) {
      body.appendChild(savedResultMetadata(data, review));
    }
    var summary = create('section', 'shieldx-ai-modal__verdict shieldx-ai-modal__verdict--' + verdict);
    summary.appendChild(create('h3', '', verdictLabel(verdict)));
    summary.appendChild(create('p', '', String(reviewResult.confidence || 0) + '% ' + text('confidence', 'confidence')));
    summary.appendChild(create('p', '', String(reviewResult.summary || '')));
    body.appendChild(summary);
    var resultDetails = detailList([
      [text('riskIfLeft', 'Risk if left'), String(reviewResult.risk_if_left || '')],
      [text('limitations', 'Limitations'), String(reviewResult.limitations || '')]
    ]);
    resultDetails.classList.add('shieldx-ai-modal__result-details');
    body.appendChild(resultDetails);
    var evidence = textList(text('evidence', 'Evidence'), reviewResult.evidence);
    var actions = textList(text('recommendedActions', 'Recommended actions'), reviewResult.recommended_actions);
    if (evidence) {
      body.appendChild(evidence);
    }
    if (actions) {
      body.appendChild(actions);
    }
    var priorities = priorityList(reviewResult.priorities);
    if (priorities) {
      body.appendChild(priorities);
    }
    var candidate = typeof reviewResult.cleaned_file_content === 'string' ? reviewResult.cleaned_file_content : '';
    if (candidate) {
      body.appendChild(replacementComparison(prepared && prepared.content ? prepared.content : '', candidate));
    } else if (String(reviewResult.recommended_remediation || '') === 'replace_file') {
      body.appendChild(create('p', 'shieldx-ai-modal__notice shieldx-ai-modal__notice--error', text('noReplacementCandidate', 'The model did not provide a complete replacement file. SHIELD-X will not use partial snippets or patches for cleanup.')));
    }
    body.appendChild(remediationSection(data.remediation || {}));
    if (data.local) {
      body.appendChild(savedResultExportSection(review, !!data.stale));
    }
  }

  function openSavedReview(identifier, trigger) {
    if (!identifier) {
      return;
    }
    openModal(trigger);
    loading(text('savedResultOpening', 'Opening saved local result...'), text('savedResultDetail', 'SHIELD-X is reading the private local review record. This does not contact OpenRouter.'));
    post('shieldx_ai_view_saved_review', { threat_id: identifier }).then(function (data) {
      data.local = true;
      result(data, null);
    }).catch(function (reason) {
      error(reason && reason.message ? reason.message : 'SHIELD-X could not open the saved AI result.');
    });
  }

  function openReview(identifier, trigger, reviewKind) {
    if (!identifier) {
      return;
    }
    openModal(trigger);
    var isDatabase = reviewKind === 'database';
    var isShadow = reviewKind === 'shadow';
    var isOperational = reviewKind === 'pulse' || reviewKind === 'recovery';
    if (reviewKind === 'security_report') {
      loading(text('securityReportPreparing', 'Preparing the aggregate security report...'), text('securityReportPreviewIntro', 'Review the exact aggregate security report data below. No data is sent until you confirm.'));
      post('shieldx_ai_prepare_security_report', { audience: identifier }).then(function (data) {
        preview(data.preview || {});
      }).catch(function (reason) {
        error(reason && reason.message ? reason.message : text('stale', 'The local security summary changed. Refresh the report preview before trying again.'));
      });
      return;
    }
    if (reviewKind === 'vulnerability_priority') {
      loading(text('vulnerabilityPreparing', 'Preparing the current active vulnerability advisories...'), text('vulnerabilityPreviewIntro', 'Review the exact active vulnerability advisory metadata below. No data is sent until you confirm.'));
      post('shieldx_ai_prepare_vulnerability_priority_review', {}).then(function (data) {
        preview(data.preview || {});
      }).catch(function (reason) {
        error(reason && reason.message ? reason.message : text('stale', 'The current vulnerability findings changed. Run the scanner again before trying this review.'));
      });
      return;
    }
    if (reviewKind === 'waf_incident') {
      loading(text('wafPreparing', 'Preparing the exact redacted WAF evidence...'), text('wafPreviewIntro', 'Review the exact redacted WAF evidence below. No data is sent until you confirm.'));
      post('shieldx_ai_prepare_waf_incident_review', { event_id: identifier }).then(function (data) {
        preview(data.preview || {});
      }).catch(function (reason) {
        error(reason && reason.message ? reason.message : text('stale', 'This WAF event changed. Refresh Incident/Activities before trying again.'));
      });
      return;
    }
    if (isOperational) {
      loading(text('operationalPreparing', 'Preparing the exact redacted health evidence...'), text('operationalPreviewIntro', 'Review the exact redacted Pulse or Recovery evidence below. No data is sent until you confirm.'));
      post('shieldx_ai_prepare_operational_review', { case_kind: reviewKind, case_id: identifier }).then(function (data) {
        preview(data.preview || {});
      }).catch(function (reason) {
        error(reason && reason.message ? reason.message : text('stale', 'This operational evidence changed. Refresh the current Pulse or Recovery screen before trying again.'));
      });
      return;
    }
    loading(isDatabase ? 'Preparing the exact redacted database preview…' : (isShadow ? text('shadowPreparing', 'Preparing the exact bounded Shadow Copy comparison…') : text('preparing', 'Preparing the exact file review…')), isDatabase ? 'Review the exact redacted database preview below. No data is sent until you confirm.' : (isShadow ? text('shadowPreviewIntro', 'Review the exact bounded Shadow Copy comparison below. No data is sent until you confirm.') : text('previewIntro', 'Review the exact payload below. No file is sent until you confirm.')));
    post(isDatabase ? 'shieldx_ai_prepare_database_review' : (isShadow ? 'shieldx_ai_prepare_shadow_review' : 'shieldx_ai_prepare_file_review'), isShadow ? { path: identifier } : { threat_id: identifier }).then(function (data) {
      preview(data.preview || {});
    }).catch(function (reason) {
      error(reason && reason.message ? reason.message : text('stale', 'This review is stale because the file or active finding changed. Reopen the review from the current scanner result.'));
    });
  }

  document.addEventListener('click', function (event) {
    var target = event.target;
    var link = target && target.closest ? target.closest('a[href]') : null;
    if (!link) {
      return;
    }
    var url;
    try {
      url = new URL(link.href, window.location.href);
    } catch (error) {
      return;
    }
    if (url.searchParams.get('page') !== 'shield-x-ai') {
      return;
    }
    var threatId = url.searchParams.get('shieldx_ai_review');
    var databaseThreatId = url.searchParams.get('shieldx_ai_database_review');
    var shadowPath = url.searchParams.get('shieldx_ai_shadow_review');
    var pulseSignal = url.searchParams.get('shieldx_ai_pulse_review');
    var recoveryCandidate = url.searchParams.get('shieldx_ai_recovery_review');
    var wafIncident = url.searchParams.get('shieldx_ai_waf_incident_review');
    var vulnerabilityPriorities = url.searchParams.get('shieldx_ai_vulnerability_priorities');
    var securityReport = url.searchParams.get('shieldx_ai_security_report');
    var savedReview = url.searchParams.get('shieldx_ai_saved_review');
    if (!threatId && !databaseThreatId && !shadowPath && !pulseSignal && !recoveryCandidate && !wafIncident && !vulnerabilityPriorities && !securityReport && !savedReview) {
      return;
    }
    event.preventDefault();
    if (savedReview) {
      openSavedReview(savedReview, link);
      return;
    }
    openReview(threatId || databaseThreatId || shadowPath || pulseSignal || recoveryCandidate || wafIncident || vulnerabilityPriorities || securityReport, link, databaseThreatId ? 'database' : (shadowPath ? 'shadow' : (pulseSignal ? 'pulse' : (recoveryCandidate ? 'recovery' : (wafIncident ? 'waf_incident' : (vulnerabilityPriorities ? 'vulnerability_priority' : (securityReport ? 'security_report' : 'file')))))));
  });

  function openSavedReviewFromUrl() {
    var url = new URL(window.location.href);
    var savedReview = url.searchParams.get('shieldx_ai_saved_review');
    if (!savedReview) {
      return;
    }
    url.searchParams.delete('shieldx_ai_saved_review');
    if (window.history && typeof window.history.replaceState === 'function') {
      window.history.replaceState({}, document.title, url.toString());
    }
    openSavedReview(savedReview, null);
  }

  openSavedReviewFromUrl();
}());
