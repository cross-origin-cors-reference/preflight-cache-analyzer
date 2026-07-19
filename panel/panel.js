/*
 * Panel controller. Collects HAR entries from the DevTools network API, hands
 * them to the pure engine in src/analyzer.js, and renders the result.
 *
 * Everything analytical lives in the engine; this file only does collection,
 * rendering and user interaction.
 */
'use strict';

(function () {
  var Analyzer = window.PreflightAnalyzer;

  /** Raw HAR entries, in arrival order. The engine is re-run over all of them. */
  var entries = [];
  var result = null;
  var selectedId = null;

  var state = {
    sortKey: 'startedAt',
    sortDir: 1,
    filter: '',
    clearOnNavigate: true,
    browser: 'chromium'
  };

  var el = {};
  ['clear', 'clear-on-navigate', 'filter', 'browser', 'export', 'rows', 'empty',
   'detail', 'findings', 'table', 'summary', 'status-line'].forEach(function (id) {
    el[id] = document.getElementById(id);
  });

  /* ---------------------------------------------------------------- *
   * Theme
   * ---------------------------------------------------------------- */

  function applyTheme() {
    var theme = 'default';
    try {
      if (chrome.devtools && chrome.devtools.panels && chrome.devtools.panels.themeName) {
        theme = chrome.devtools.panels.themeName;
      }
    } catch (err) {
      // themeName is unavailable in some embedding contexts; light is the safe default.
    }
    document.body.setAttribute('data-theme', theme === 'dark' ? 'dark' : 'default');
  }

  // Called from devtools.js when the panel becomes visible.
  window.onPanelShown = applyTheme;

  /* ---------------------------------------------------------------- *
   * Formatting helpers
   * ---------------------------------------------------------------- */

  function text(node, value) {
    node.textContent = value == null ? '' : String(value);
    return node;
  }

  function elem(tag, className, content) {
    var n = document.createElement(tag);
    if (className) n.className = className;
    if (content != null) n.textContent = String(content);
    return n;
  }

  function fmtTime(startedDateTime) {
    var t = Date.parse(startedDateTime);
    if (!isFinite(t)) return '—';
    var d = new Date(t);
    return String(d.getHours()).padStart(2, '0') + ':' +
      String(d.getMinutes()).padStart(2, '0') + ':' +
      String(d.getSeconds()).padStart(2, '0') + '.' +
      String(d.getMilliseconds()).padStart(3, '0');
  }

  function fmtMs(ms) {
    if (!isFinite(ms)) return '—';
    return ms >= 1000 ? (ms / 1000).toFixed(2) + ' s' : Math.round(ms) + ' ms';
  }

  function shortUrl(url) {
    try {
      var u = new URL(url);
      return u.pathname + u.search;
    } catch (err) {
      return url;
    }
  }

  function maxAgeCell(pf) {
    if (!pf.maxAge.present) return { label: 'absent', cls: 'bad' };
    if (!pf.maxAge.valid) return { label: 'invalid', cls: 'bad' };
    if (pf.maxAge.value <= 0) return { label: String(pf.maxAge.value), cls: 'bad' };
    if (pf.effectiveMaxAgeSeconds !== pf.maxAge.value) {
      return { label: pf.maxAge.value + 's → ' + pf.effectiveMaxAgeSeconds + 's', cls: 'warn' };
    }
    return { label: pf.maxAge.value + 's', cls: 'good' };
  }

  /* ---------------------------------------------------------------- *
   * Analysis + render
   * ---------------------------------------------------------------- */

  function reanalyze() {
    try {
      result = Analyzer.analyze(entries, { browser: state.browser });
    } catch (err) {
      result = null;
      text(el['status-line'], 'Analysis failed: ' + err.message);
      return;
    }
    render();
  }

  function visiblePreflights() {
    if (!result) return [];
    var q = state.filter.trim().toLowerCase();
    var list = result.preflights;
    if (q) {
      list = list.filter(function (p) {
        return (p.url + ' ' + p.origin + ' ' + p.requestedMethod + ' ' +
          p.requestedHeaders.join(' ') + ' ' + p.status).toLowerCase().indexOf(q) !== -1;
      });
    }
    var key = state.sortKey;
    return list.slice().sort(function (a, b) {
      var av = sortValue(a, key);
      var bv = sortValue(b, key);
      if (av < bv) return -1 * state.sortDir;
      if (av > bv) return 1 * state.sortDir;
      return (a.index - b.index) * state.sortDir;
    });
  }

  function sortValue(pf, key) {
    if (key === 'maxAgeValue') {
      return pf.maxAge.valid ? pf.maxAge.value : -1;
    }
    var v = pf[key];
    if (v == null || (typeof v === 'number' && !isFinite(v))) return typeof v === 'number' ? -1 : '';
    return typeof v === 'string' ? v.toLowerCase() : v;
  }

  function render() {
    renderSummary();
    renderTable();
    renderFindings();
    renderDetail();
    text(el['status-line'], entries.length + ' network entr' + (entries.length === 1 ? 'y' : 'ies') +
      ' observed, ' + (result ? result.metrics.preflightCount : 0) + ' preflight(s).');
  }

  function renderSummary() {
    var m = result ? result.metrics : null;
    document.getElementById('stat-preflights').textContent = m ? m.preflightCount : 0;
    document.getElementById('stat-requests').textContent = m ? m.corsRequestCount : 0;
    document.getElementById('stat-ratio').textContent = m ? m.preflightRatio : 0;
    document.getElementById('stat-median').textContent = m ? fmtMs(m.medianPreflightMs) : '0 ms';
    document.getElementById('stat-p95').textContent = m ? fmtMs(m.p95PreflightMs) : '0 ms';
    document.getElementById('stat-tax').textContent = m ? fmtMs(m.preflightTaxMs) : '0 ms';
    document.getElementById('stat-keys').textContent = m ? m.distinctCacheKeys : 0;
  }

  var EMPTY_DEFAULT = 'No preflights recorded yet. Reload the inspected page with DevTools open, or trigger a ' +
    'cross-origin request that uses a non-safelisted method, header or Content-Type.';

  function renderTable() {
    var list = visiblePreflights();
    el.rows.textContent = '';
    el.empty.hidden = list.length > 0;
    // The message has to be recomputed every time: a filter that matched nothing
    // must not leave its message behind once the filter is cleared again.
    text(el.empty, !list.length && entries.length && state.filter
      ? 'No preflight matches the current filter.'
      : EMPTY_DEFAULT);

    list.forEach(function (pf) {
      var tr = document.createElement('tr');
      tr.dataset.id = pf.id;
      if (pf.id === selectedId) tr.className = 'selected';

      tr.appendChild(elem('td', 'num muted', fmtTime(pf.startedDateTime)));
      tr.appendChild(elem('td', null, pf.requestedMethod));

      var urlCell = elem('td', 'url', shortUrl(pf.url));
      urlCell.title = pf.url;
      tr.appendChild(urlCell);

      tr.appendChild(elem('td', 'muted', pf.origin));

      var ok = pf.status >= 200 && pf.status < 300;
      tr.appendChild(elem('td', 'num ' + (ok ? 'good' : 'bad'), pf.status || '—'));

      var ma = maxAgeCell(pf);
      tr.appendChild(elem('td', 'num ' + ma.cls, ma.label));

      tr.appendChild(elem('td', 'num', fmtMs(pf.durationMs)));
      // A tilde marks a count that includes at least one request attributed on
      // timing alone, because no preflight here matched its header set.
      var servedCell = elem('td', 'num ' + (pf.servedCount ? '' : 'warn'),
        pf.servedCount + (pf.servedApproxCount ? '~' : ''));
      if (pf.servedApproxCount) {
        servedCell.title = pf.servedApproxCount + ' of ' + pf.servedCount +
          ' attributed approximately: no preflight for this endpoint matched the request’s header set.';
      }
      tr.appendChild(servedCell);

      tr.addEventListener('click', function () {
        selectedId = pf.id;
        renderTable();
        renderDetail();
      });
      el.rows.appendChild(tr);
    });
  }

  function kvTable(map) {
    var t = elem('table', 'kv');
    var keys = Object.keys(map).sort();
    if (!keys.length) {
      var row = document.createElement('tr');
      var td = elem('td', 'muted', 'none');
      td.colSpan = 2;
      row.appendChild(td);
      t.appendChild(row);
      return t;
    }
    keys.forEach(function (k) {
      var tr = document.createElement('tr');
      tr.appendChild(elem('td', null, k));
      tr.appendChild(elem('td', null, map[k]));
      t.appendChild(tr);
    });
    return t;
  }

  function renderDetail() {
    el.detail.textContent = '';
    var pf = result && result.preflights.filter(function (p) { return p.id === selectedId; })[0];
    if (!pf) {
      // Drop the `detail` modifier again, otherwise the placeholder keeps the
      // styling of a populated pane after Clear or after a navigation.
      el.detail.className = 'pane pane-detail';
      el.detail.appendChild(elem('p', 'placeholder',
        'Select a preflight to see its Access-Control headers and the requests it served.'));
      return;
    }
    el.detail.className = 'pane pane-detail detail';

    el.detail.appendChild(elem('p', 'detail-title', pf.requestedMethod + ' ' + pf.url));

    el.detail.appendChild(elem('h3', null, 'Modelled cache key'));
    el.detail.appendChild(elem('div', 'cache-key', pf.cacheKey));
    el.detail.appendChild(elem('p', 'finding-explanation',
      'Origin, URL, credentials mode, method and the sorted header set. Change any component and the ' +
      'browser preflights again. Credentials mode is inferred from the requests this preflight served, ' +
      'because a preflight never carries credentials of its own.'));

    var side = elem('div', 'sidebyside');
    var reqCol = document.createElement('div');
    reqCol.appendChild(elem('h3', null, 'Preflight request headers'));
    reqCol.appendChild(kvTable(pf.requestHeaders));
    var resCol = document.createElement('div');
    resCol.appendChild(elem('h3', null, 'Preflight response headers'));
    resCol.appendChild(kvTable(pf.responseHeaders));
    side.appendChild(reqCol);
    side.appendChild(resCol);
    el.detail.appendChild(side);

    el.detail.appendChild(elem('h3', null, 'Requests served (' + pf.servedCount + ')'));
    if (!pf.servedCount) {
      el.detail.appendChild(elem('p', 'muted',
        'No actual request followed this preflight. Either the preflight failed, or the request it was ' +
        'issued for was cancelled — either way the round trip bought nothing.'));
    } else {
      var ul = elem('ul', 'served-list');
      var byId = {};
      result.requests.forEach(function (r) { byId[r.id] = r; });
      pf.served.forEach(function (id) {
        var rq = byId[id];
        if (!rq) return;
        ul.appendChild(elem('li', null,
          rq.method + ' ' + shortUrl(rq.url) + '  — ' + rq.status + ', ' + fmtMs(rq.durationMs) +
          (rq.credentialed ? ', credentialed' : '') +
          (rq.servedMatchExact ? '' : ', attributed approximately')));
      });
      el.detail.appendChild(ul);
      if (pf.servedApproxCount) {
        el.detail.appendChild(elem('p', 'muted',
          pf.servedApproxCount + ' of these matched no preflight header set on this endpoint, so they are ' +
          'attached to the last preflight that could causally have served them. The count is right; the ' +
          'individual attribution is a best effort.'));
      }
    }

    var related = result.findings.filter(function (f) {
      return f.preflightIds.indexOf(pf.id) !== -1;
    });
    if (related.length) {
      el.detail.appendChild(elem('h3', null, 'Findings on this preflight'));
      var ul2 = elem('ul', 'served-list');
      related.forEach(function (f) {
        ul2.appendChild(elem('li', null, f.severity.toUpperCase() + ': ' + f.title));
      });
      el.detail.appendChild(ul2);
    }
  }

  function renderFindings() {
    el.findings.textContent = '';
    if (!result) return;
    if (!result.findings.length) {
      var msg = result.metrics.preflightCount
        ? 'No problems found. Every preflight on this page caches cleanly and returns a usable response.'
        : 'No preflights recorded yet.';
      el.findings.appendChild(elem('p', 'no-findings', msg));
      return;
    }

    result.findings.forEach(function (f) {
      var box = elem('div', 'finding');
      box.dataset.severity = f.severity;

      var head = elem('div', 'finding-head');
      head.appendChild(elem('span', 'badge', f.severity));
      head.appendChild(elem('span', 'finding-title', f.title));
      box.appendChild(head);

      box.appendChild(elem('p', 'finding-detail', f.detail));

      var expl = elem('p', 'finding-explanation', f.explanation + ' ');
      var a = document.createElement('a');
      a.href = f.learnMore.href;
      a.target = '_blank';
      a.rel = 'noreferrer';
      a.textContent = 'Learn more: ' + f.learnMore.text;
      expl.appendChild(a);
      box.appendChild(expl);

      el.findings.appendChild(box);
    });
  }

  /* ---------------------------------------------------------------- *
   * Data collection
   * ---------------------------------------------------------------- */

  function addEntry(entry) {
    if (!entry || !entry.request) return;
    entries.push(entry);
    reanalyze();
  }

  function backfillFromHAR() {
    if (!chrome.devtools.network.getHAR) return;
    chrome.devtools.network.getHAR(function (har) {
      if (chrome.runtime.lastError) {
        text(el['status-line'], 'Could not read the existing HAR: ' + chrome.runtime.lastError.message);
        return;
      }
      if (!har || !har.entries || !har.entries.length) {
        reanalyze();
        return;
      }
      // getHAR() only returns what DevTools already recorded, so this is a
      // one-shot backfill for requests that happened before the panel opened.
      har.entries.forEach(function (e) { entries.push(e); });
      reanalyze();
    });
  }

  function clearAll() {
    entries = [];
    result = null;
    selectedId = null;
    // renderTable() restores the default empty message on its own.
    reanalyze();
  }

  /* ---------------------------------------------------------------- *
   * Export
   * ---------------------------------------------------------------- */

  function exportJson() {
    if (!result) return;
    var payload = {
      tool: 'preflight-cache-analyzer',
      generatedAt: result.generatedAt,
      options: result.options,
      metrics: result.metrics,
      findings: result.findings,
      groups: result.groups.map(function (g) {
        return {
          cacheKey: g.key,
          origin: g.origin,
          url: g.url,
          method: g.method,
          credentialsMode: g.credentialsMode,
          headers: g.headers,
          preflightCount: g.preflights.length,
          requestsServed: g.servedCount
        };
      }),
      preflights: result.preflights.map(function (p) {
        return {
          startedDateTime: p.startedDateTime,
          url: p.url,
          origin: p.origin,
          requestedMethod: p.requestedMethod,
          requestedHeaders: p.requestedHeaders,
          status: p.status,
          durationMs: p.durationMs,
          maxAge: p.maxAge.valid ? p.maxAge.value : null,
          effectiveMaxAgeSeconds: p.effectiveMaxAgeSeconds,
          credentialsMode: p.credentialsMode,
          cacheKey: p.cacheKey,
          requestsServed: p.servedCount,
          requestsServedApproximately: p.servedApproxCount,
          requestHeaders: p.requestHeaders,
          responseHeaders: p.responseHeaders
        };
      })
    };

    var blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = 'preflight-analysis-' + new Date().toISOString().replace(/[:.]/g, '-') + '.json';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    // Revoke on the next turn so the download has certainly started.
    setTimeout(function () { URL.revokeObjectURL(url); }, 0);
  }

  /* ---------------------------------------------------------------- *
   * Wiring
   * ---------------------------------------------------------------- */

  el.clear.addEventListener('click', clearAll);
  el.export.addEventListener('click', exportJson);

  el['clear-on-navigate'].addEventListener('change', function (e) {
    state.clearOnNavigate = e.target.checked;
  });

  el.filter.addEventListener('input', function (e) {
    state.filter = e.target.value;
    renderTable();
  });

  el.browser.addEventListener('change', function (e) {
    state.browser = e.target.value;
    reanalyze();
  });

  el.table.querySelectorAll('th[data-sort]').forEach(function (th) {
    th.addEventListener('click', function () {
      var key = th.dataset.sort;
      if (state.sortKey === key) {
        state.sortDir = -state.sortDir;
      } else {
        state.sortKey = key;
        state.sortDir = 1;
      }
      el.table.querySelectorAll('th[data-sort]').forEach(function (other) {
        other.classList.remove('sort-asc', 'sort-desc');
      });
      th.classList.add(state.sortDir === 1 ? 'sort-asc' : 'sort-desc');
      renderTable();
    });
  });

  chrome.devtools.network.onRequestFinished.addListener(addEntry);

  chrome.devtools.network.onNavigated.addListener(function () {
    // The browser's own preflight cache is not reliably preserved across a
    // navigation either, so clearing by default keeps the two models in step.
    if (state.clearOnNavigate) clearAll();
  });

  applyTheme();
  backfillFromHAR();
  reanalyze();
})();
