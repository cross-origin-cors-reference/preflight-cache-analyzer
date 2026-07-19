/*
 * preflight-cache-analyzer — analysis engine.
 *
 * This module is deliberately free of every extension API. It takes HAR-shaped
 * entries (the exact shape the DevTools network API's onRequestFinished event and
 * its getHAR() call hand out) and returns a plain object
 * describing the CORS preflights on the page, how the browser's preflight cache
 * would have keyed them, and what is going wrong.
 *
 * It loads both as a classic browser script (defines `window.PreflightAnalyzer`)
 * and as a CommonJS module in Node (`require('./src/analyzer.js')`), so the same
 * code backs the DevTools panel and the test suite.
 */
(function (root, factory) {
  'use strict';
  var api = factory();
  if (typeof module === 'object' && module && typeof module.exports === 'object') {
    module.exports = api;
  } else {
    root.PreflightAnalyzer = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  /* ------------------------------------------------------------------ *
   * Constants
   * ------------------------------------------------------------------ */

  var SITE = 'https://www.cross-origin.com';

  /**
   * Per-browser ceilings on Access-Control-Max-Age, in seconds. Values above the
   * ceiling are clamped down to it, never treated as an error.
   */
  var MAX_AGE_CAPS = {
    chromium: 7200,
    firefox: 86400,
    safari: 600
  };

  /**
   * CORS-safelisted request header names. A request using only these (with a
   * safelisted Content-Type value) and a safelisted method never triggers a
   * preflight, so moving a header into this set removes the preflight entirely.
   */
  var SAFELISTED_REQUEST_HEADERS = [
    'accept',
    'accept-language',
    'content-language',
    'content-type',
    'range'
  ];

  /** Client hints are also safelisted; they share recognisable prefixes/names. */
  var SAFELISTED_CLIENT_HINTS = [
    'dpr',
    'downlink',
    'ect',
    'rtt',
    'save-data',
    'viewport-width',
    'width'
  ];

  var SAFELISTED_CONTENT_TYPES = [
    'application/x-www-form-urlencoded',
    'multipart/form-data',
    'text/plain'
  ];

  var SAFELISTED_METHODS = ['GET', 'HEAD', 'POST'];

  /**
   * Custom headers that are, in practice, almost always avoidable: they carry
   * telemetry or client metadata rather than anything the server needs before it
   * can authorise the call. Each entry says what to do instead.
   */
  var AVOIDABLE_HEADER_HINTS = [
    { match: /^x-requested-with$/, advice: 'Legacy jQuery/XHR marker. Servers almost never read it; drop it.' },
    { match: /^x-request-id$/, advice: 'Per-request identifier. The value changing does not itself split the cache — the key uses header names only — but its presence is what forces the preflight at all. Move it to a query parameter, or let the server mint the id.' },
    { match: /^x-correlation-id$/, advice: 'Per-request identifier — same situation as X-Request-Id: it buys a preflight it does not need. Move it to a query parameter.' },
    { match: /^x-trace-id$/, advice: 'Tracing identifier. Use a query parameter, or a server-side trace header on the response.' },
    { match: /^(traceparent|tracestate|b3|x-b3-.*)$/, advice: 'Distributed-tracing header. Consider propagating the trace server-side rather than from the browser.' },
    { match: /^x-client-(version|build|platform)$/, advice: 'Static client metadata. Fold it into the URL path or a query parameter so it never appears as a header.' },
    { match: /^x-csrf-token$/, advice: 'CSRF tokens can travel in a form field or request body for non-GET requests.' },
    { match: /^x-api-key$/, advice: 'If the value is constant per session the preflight caches fine, but a query parameter or cookie avoids the preflight altogether.' }
  ];

  /** Article links used by findings. Paths always keep their trailing slash. */
  var LINKS = {
    maxAge: {
      href: SITE + '/preflight-request-optimization-caching-strategies/cache-duration-tuning-max-age/how-to-set-access-control-max-age-effectively/',
      text: 'how to set Access-Control-Max-Age effectively'
    },
    caching: {
      href: SITE + '/preflight-request-optimization-caching-strategies/cache-duration-tuning-max-age/',
      text: 'tuning the preflight cache duration'
    },
    dedupe: {
      href: SITE + '/preflight-request-optimization-caching-strategies/header-deduplication-techniques/reducing-preflight-frequency-with-header-caching/',
      text: 'reducing preflight frequency with header caching'
    },
    headerDedupe: {
      href: SITE + '/preflight-request-optimization-caching-strategies/header-deduplication-techniques/',
      text: 'header deduplication techniques'
    },
    perf: {
      href: SITE + '/preflight-request-optimization-caching-strategies/preflight-performance-analysis/measuring-cors-preflight-latency-in-production/',
      text: 'measuring CORS preflight latency in production'
    },
    perfCost: {
      href: SITE + '/preflight-request-optimization-caching-strategies/preflight-performance-analysis/preflight-vs-simple-request-performance-cost/',
      text: 'the performance cost of a preflight versus a simple request'
    },
    optionsDesign: {
      href: SITE + '/preflight-request-optimization-caching-strategies/options-endpoint-design/designing-lightweight-options-endpoints/',
      text: 'designing lightweight OPTIONS endpoints'
    },
    readingPreflight: {
      href: SITE + '/cross-origin-debugging-error-diagnosis/devtools-network-preflight-inspection/reading-preflight-options-request-in-devtools/',
      text: 'reading a preflight OPTIONS request in DevTools'
    },
    whyOptions: {
      href: SITE + '/core-cors-mechanics-same-origin-policy-fundamentals/simple-vs-preflight-requests/why-preflight-requests-use-options-method/',
      text: 'why preflight requests use the OPTIONS method'
    },
    simpleVsPreflight: {
      href: SITE + '/core-cors-mechanics-same-origin-policy-fundamentals/simple-vs-preflight-requests/',
      text: 'simple versus preflighted requests'
    },
    credentials: {
      href: SITE + '/core-cors-mechanics-same-origin-policy-fundamentals/credential-sharing-security-boundaries/understanding-access-control-allow-credentials/',
      text: 'understanding Access-Control-Allow-Credentials'
    },
    errors: {
      href: SITE + '/core-cors-mechanics-same-origin-policy-fundamentals/cors-error-code-breakdown/',
      text: 'the CORS error code breakdown'
    }
  };

  var DEFAULTS = {
    /** Browser whose Max-Age cap we compare against. */
    browser: 'chromium',
    /** A single preflight slower than this (ms) is worth calling out. */
    slowPreflightMs: 300,
    /** Fallback assumption for how long a page session lasts, in seconds. */
    sessionWindowSeconds: 3600
  };

  /* ------------------------------------------------------------------ *
   * Small helpers
   * ------------------------------------------------------------------ */

  function isArray(v) {
    return Object.prototype.toString.call(v) === '[object Array]';
  }

  function headerMap(headers) {
    var out = {};
    if (!isArray(headers)) return out;
    for (var i = 0; i < headers.length; i++) {
      var h = headers[i];
      if (!h || typeof h.name !== 'string') continue;
      var name = h.name.toLowerCase();
      var value = h.value == null ? '' : String(h.value);
      // Repeated headers are joined the way a browser would present them.
      out[name] = Object.prototype.hasOwnProperty.call(out, name) ? out[name] + ', ' + value : value;
    }
    return out;
  }

  function pickAccessControl(map) {
    var out = {};
    for (var k in map) {
      if (!Object.prototype.hasOwnProperty.call(map, k)) continue;
      if (k.indexOf('access-control-') === 0 || k === 'origin' || k === 'vary') out[k] = map[k];
    }
    return out;
  }

  function parseHeaderList(value) {
    if (!value) return [];
    return String(value)
      .split(',')
      .map(function (s) { return s.trim().toLowerCase(); })
      .filter(function (s) { return s.length > 0; });
  }

  function unique(list) {
    var seen = {};
    var out = [];
    for (var i = 0; i < list.length; i++) {
      if (!Object.prototype.hasOwnProperty.call(seen, list[i])) {
        seen[list[i]] = true;
        out.push(list[i]);
      }
    }
    return out;
  }

  function toEpochMs(value) {
    if (typeof value === 'number' && isFinite(value)) return value;
    if (typeof value !== 'string' || value === '') return NaN;
    var t = Date.parse(value);
    return isFinite(t) ? t : NaN;
  }

  function originOf(url) {
    // Deliberately regex-based: no URL global assumptions, and HAR URLs are
    // already absolute. Returns null for anything unparseable.
    if (typeof url !== 'string') return null;
    var m = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]+)/i.exec(url);
    if (!m) return null;
    var scheme = m[1].toLowerCase();
    var authority = m[2];
    var at = authority.lastIndexOf('@');
    if (at !== -1) authority = authority.slice(at + 1);
    var host = authority.toLowerCase();
    // Strip the default port so https://api.example.com:443 keys as one origin.
    if (scheme === 'https' && /:443$/.test(host)) host = host.slice(0, -4);
    if (scheme === 'http' && /:80$/.test(host)) host = host.slice(0, -3);
    return scheme + '://' + host;
  }

  function stripFragment(url) {
    if (typeof url !== 'string') return '';
    var i = url.indexOf('#');
    return i === -1 ? url : url.slice(0, i);
  }

  function isSafelistedRequestHeader(name) {
    var n = String(name).toLowerCase();
    if (SAFELISTED_REQUEST_HEADERS.indexOf(n) !== -1) return true;
    if (SAFELISTED_CLIENT_HINTS.indexOf(n) !== -1) return true;
    if (n.indexOf('sec-ch-') === 0) return true;
    return false;
  }

  /**
   * Content-Type is safelisted by *name* but only for three media types. The
   * value is matched on its media type alone — parameters such as
   * "; charset=utf-8" are part of neither the safelist test nor the cache key.
   */
  function isSafelistedContentType(value) {
    if (value == null) return true;
    var base = String(value).split(';')[0].trim().toLowerCase();
    return SAFELISTED_CONTENT_TYPES.indexOf(base) !== -1;
  }

  function median(values) {
    if (!values.length) return 0;
    var s = values.slice().sort(function (a, b) { return a - b; });
    var mid = Math.floor(s.length / 2);
    return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
  }

  function percentile(values, p) {
    if (!values.length) return 0;
    var s = values.slice().sort(function (a, b) { return a - b; });
    var rank = Math.ceil((p / 100) * s.length);
    if (rank < 1) rank = 1;
    if (rank > s.length) rank = s.length;
    return s[rank - 1];
  }

  function round(n, dp) {
    var f = Math.pow(10, dp == null ? 1 : dp);
    return Math.round(n * f) / f;
  }

  /* ------------------------------------------------------------------ *
   * Entry classification
   * ------------------------------------------------------------------ */

  /** True when the entry is a CORS preflight: OPTIONS + Access-Control-Request-Method. */
  function isPreflightEntry(entry) {
    if (!entry || !entry.request) return false;
    if (String(entry.request.method || '').toUpperCase() !== 'OPTIONS') return false;
    var h = headerMap(entry.request.headers);
    return typeof h['access-control-request-method'] === 'string' &&
      h['access-control-request-method'].length > 0;
  }

  /**
   * A request counts as credentialed when it carries *ambient* credentials —
   * cookies attached by the browser because credentials mode was "include".
   * An Authorization header set explicitly by application code is deliberately
   * not counted: it is an ordinary custom header as far as the fetch credentials
   * mode (and therefore the preflight cache key) is concerned.
   *
   * Preflights themselves never carry credentials, so this is only meaningful on
   * the actual requests — the preflight inherits the mode from what it serves.
   */
  function requestIsCredentialed(reqHeaders, entry) {
    if (reqHeaders.cookie) return true;
    if (entry && entry.request && isArray(entry.request.cookies) && entry.request.cookies.length) return true;
    return false;
  }

  function parseMaxAge(raw) {
    if (raw == null || raw === '') return { present: false, value: null, valid: false };
    var first = String(raw).split(',')[0].trim();
    if (!/^-?\d+$/.test(first)) return { present: true, value: null, valid: false, raw: String(raw) };
    return { present: true, value: parseInt(first, 10), valid: true, raw: String(raw) };
  }

  function normalisePreflight(entry, index) {
    var reqHeaders = headerMap(entry.request.headers);
    var resHeaders = headerMap(entry.response && entry.response.headers);
    var requestedMethod = String(reqHeaders['access-control-request-method'] || '').trim().toUpperCase();
    var requestedHeaders = parseHeaderList(reqHeaders['access-control-request-headers']);
    var maxAge = parseMaxAge(resHeaders['access-control-max-age']);
    var status = entry.response ? Number(entry.response.status) : 0;
    var redirectURL = (entry.response && entry.response.redirectURL) || '';

    return {
      kind: 'preflight',
      index: index,
      id: 'pf-' + index,
      url: stripFragment(entry.request.url || ''),
      origin: reqHeaders.origin || originOf(entry.request.url) || 'null',
      targetOrigin: originOf(entry.request.url),
      startedDateTime: entry.startedDateTime || null,
      startedAt: toEpochMs(entry.startedDateTime),
      durationMs: typeof entry.time === 'number' && isFinite(entry.time) && entry.time >= 0 ? entry.time : 0,
      status: isFinite(status) ? status : 0,
      statusText: (entry.response && entry.response.statusText) || '',
      redirectURL: redirectURL,
      requestedMethod: requestedMethod,
      // Sorted, because the preflight cache keys on the header *set*, not order.
      requestedHeaders: unique(requestedHeaders).sort(),
      requestedHeadersAsSent: requestedHeaders,
      maxAge: maxAge,
      allowMethods: parseHeaderList(resHeaders['access-control-allow-methods']),
      allowHeaders: parseHeaderList(resHeaders['access-control-allow-headers']),
      allowOrigin: resHeaders['access-control-allow-origin'] || null,
      allowCredentials: String(resHeaders['access-control-allow-credentials'] || '').toLowerCase() === 'true',
      vary: resHeaders.vary || null,
      requestHeaders: pickAccessControl(reqHeaders),
      responseHeaders: pickAccessControl(resHeaders),
      allRequestHeaders: reqHeaders,
      allResponseHeaders: resHeaders,
      credentialsMode: 'omit',
      credentialsModeInferred: true,
      served: [],
      servedCount: 0,
      // How many of those were attributed by causal timing alone, because no
      // preflight in the bucket matched the request's header set.
      servedApproxCount: 0,
      cacheKey: null
    };
  }

  function normaliseActual(entry, index) {
    var reqHeaders = headerMap(entry.request.headers);
    var method = String(entry.request.method || 'GET').toUpperCase();
    var url = stripFragment(entry.request.url || '');
    var nonSafelisted = Object.keys(reqHeaders).filter(function (n) {
      return !isSafelistedRequestHeader(n) && !isForbiddenOrAmbient(n);
    }).sort();

    return {
      kind: 'request',
      index: index,
      id: 'rq-' + index,
      url: url,
      method: method,
      origin: reqHeaders.origin || null,
      targetOrigin: originOf(url),
      startedDateTime: entry.startedDateTime || null,
      startedAt: toEpochMs(entry.startedDateTime),
      durationMs: typeof entry.time === 'number' && isFinite(entry.time) ? entry.time : 0,
      status: entry.response ? Number(entry.response.status) || 0 : 0,
      credentialed: requestIsCredentialed(reqHeaders, entry),
      contentType: reqHeaders['content-type'] || null,
      nonSafelistedHeaders: nonSafelisted,
      triggerHeaders: triggerHeaderSet(reqHeaders),
      allRequestHeaders: reqHeaders,
      responseHeaders: pickAccessControl(headerMap(entry.response && entry.response.headers)),
      servedByPreflightId: null,
      servedMatchExact: false
    };
  }

  /**
   * The header set this request would have put in Access-Control-Request-Headers,
   * and therefore the set the browser keyed its preflight cache lookup on.
   *
   * This is deliberately *not* nonSafelistedHeaders. That list is name-only, so
   * it always drops Content-Type — yet a preflight does list content-type
   * whenever the media type is outside the simple three. Comparing the two
   * directly would fail to match every JSON POST ever recorded.
   */
  function triggerHeaderSet(reqHeaders) {
    var names = [];
    for (var n in reqHeaders) {
      if (!Object.prototype.hasOwnProperty.call(reqHeaders, n)) continue;
      if (isForbiddenOrAmbient(n)) continue;
      if (!isSafelistedRequestHeader(n)) names.push(n.toLowerCase());
    }
    if (Object.prototype.hasOwnProperty.call(reqHeaders, 'content-type') &&
      !isSafelistedContentType(reqHeaders['content-type'])) {
      names.push('content-type');
    }
    return unique(names).sort();
  }

  /**
   * Headers the browser sets itself and that never appear in
   * Access-Control-Request-Headers. Counting them as "custom" would produce
   * nonsense advice, so they are excluded from the triggering-header analysis.
   */
  function isForbiddenOrAmbient(name) {
    var n = String(name).toLowerCase();
    if (n.charAt(0) === ':') return true; // HTTP/2 pseudo-headers
    return [
      'accept-encoding', 'access-control-request-headers', 'access-control-request-method',
      'connection', 'content-length', 'cookie', 'cookie2', 'date', 'dnt', 'expect', 'host',
      'keep-alive', 'origin', 'referer', 'te', 'trailer', 'transfer-encoding', 'upgrade',
      'user-agent', 'via', 'pragma', 'cache-control', 'priority', 'sec-fetch-dest',
      'sec-fetch-mode', 'sec-fetch-site', 'sec-fetch-user', 'sec-gpc', 'proxy-authorization'
    ].indexOf(n) !== -1;
  }

  /**
   * The browser's preflight cache key, modelled as faithfully as observable
   * telemetry allows: request origin, request URL, credentials mode, method and
   * the *sorted* set of non-safelisted header names.
   */
  function buildCacheKey(parts) {
    return [
      parts.origin || 'null',
      parts.url,
      parts.credentialsMode,
      parts.method,
      parts.headers.slice().sort().join(',')
    ].join(' | ');
  }

  /* ------------------------------------------------------------------ *
   * Pairing
   * ------------------------------------------------------------------ */

  /**
   * Attach each actual request to the preflight whose cache entry the browser
   * would have read it out of: the latest-*ending* successful preflight for the
   * same (origin, URL, method) that the request could causally have used, and —
   * where the recording allows it to be told apart — the one whose header set
   * actually matches.
   *
   * Two things here are easy to get wrong and were both wrong before.
   *
   * Ordering is causal, not by start time. startedDateTime includes queueing,
   * stalled and connection time, so a request queued at T0 can be recorded as
   * starting *earlier* than the preflight it triggered at T0+e. Comparing starts
   * then drops the pairing entirely. What the browser guarantees is narrower and
   * exact: the actual request cannot finish before its preflight has finished.
   *
   * The header set is part of the key. (origin, URL, method) alone is not the
   * cache key, so under a header storm a request would otherwise attach to
   * whichever preflight happened to be most recent rather than to the one it
   * matches.
   */
  function pairPreflightsWithRequests(preflights, requests) {
    var buckets = {};
    preflights.forEach(function (pf) {
      // A preflight that did not succeed never populated the cache, so nothing
      // can be served out of it. The one actual request it blocked usually never
      // reaches the HAR at all, which is why this rarely costs a pairing.
      if (!preflightSucceeded(pf)) return;
      var k = (pf.origin || 'null') + ' | ' + pf.url + ' | ' + pf.requestedMethod;
      (buckets[k] || (buckets[k] = [])).push(pf);
    });
    Object.keys(buckets).forEach(function (k) {
      buckets[k].sort(compareByEnd);
    });

    requests.forEach(function (rq) {
      var k = (rq.origin || 'null') + ' | ' + rq.url + ' | ' + rq.method;
      var candidates = buckets[k];
      if (!candidates || !candidates.length) return;
      // Candidates are in ascending end order, so the last qualifying one is the
      // latest-ending — the entry the browser would have found warm.
      var exact = null;
      var fallback = null;
      for (var i = 0; i < candidates.length; i++) {
        var pf = candidates[i];
        if (!canServe(pf, rq)) continue;
        fallback = pf;
        if (sameHeaderSet(pf.requestedHeaders, rq.triggerHeaders)) exact = pf;
      }
      var chosen = exact || fallback;
      if (!chosen) return;
      chosen.served.push(rq.id);
      chosen.servedCount++;
      if (!exact) chosen.servedApproxCount++;
      rq.servedByPreflightId = chosen.id;
      rq.servedMatchExact = !!exact;
    });
  }

  function preflightSucceeded(pf) {
    if (!(pf.status >= 200 && pf.status < 300)) return false;
    // Redirects are not followed for preflights, so one never caches either.
    return !(pf.redirectURL && pf.redirectURL.length > 0);
  }

  /** Timestamps win when present; the HAR's own ordering is the tie-breaker. */
  function orderOf(item) {
    return isFinite(item.startedAt) ? item.startedAt : item.index;
  }

  /** When the entry stopped being in flight, or NaN when it cannot be known. */
  function endOf(item) {
    if (!isFinite(item.startedAt)) return NaN;
    var d = typeof item.durationMs === 'number' && isFinite(item.durationMs) && item.durationMs > 0
      ? item.durationMs : 0;
    return item.startedAt + d;
  }

  /**
   * The causal test. The browser cannot begin the actual request until the
   * preflight has come back, so the preflight must also have *ended* no later
   * than the request did. Without usable timings on both sides there is nothing
   * to compare and the HAR's own ordering stands in, exactly as orderOf does.
   */
  function canServe(pf, rq) {
    var a = endOf(pf);
    var b = endOf(rq);
    if (isFinite(a) && isFinite(b)) return a <= b;
    return orderOf(pf) <= orderOf(rq);
  }

  /** Ascending by end time, with the HAR index as a deterministic tie-breaker. */
  function compareByEnd(a, b) {
    var ea = endOf(a);
    var eb = endOf(b);
    if (isFinite(ea) && isFinite(eb) && ea !== eb) return ea - eb;
    return a.index - b.index;
  }

  /** Both lists are already sorted and de-duplicated by their normalisers. */
  function sameHeaderSet(a, b) {
    if (!isArray(a) || !isArray(b) || a.length !== b.length) return false;
    for (var i = 0; i < a.length; i++) {
      if (a[i] !== b[i]) return false;
    }
    return true;
  }

  /* ------------------------------------------------------------------ *
   * Findings
   * ------------------------------------------------------------------ */

  function finding(spec) {
    return {
      id: spec.id,
      severity: spec.severity,
      title: spec.title,
      detail: spec.detail,
      explanation: spec.explanation,
      preflightIds: spec.preflightIds || [],
      cacheKey: spec.cacheKey || null,
      learnMore: spec.learnMore
    };
  }

  function fmtSeconds(s) {
    if (s < 60) return s + 's';
    if (s < 3600) return round(s / 60, 1) + ' minutes';
    return round(s / 3600, 1) + ' hours';
  }

  function checkMaxAge(groups, options, out) {
    var cap = MAX_AGE_CAPS[options.browser] || MAX_AGE_CAPS.chromium;

    groups.forEach(function (group) {
      var missing = group.preflights.filter(function (p) { return !p.maxAge.present; });
      var invalid = group.preflights.filter(function (p) { return p.maxAge.present && !p.maxAge.valid; });
      var zero = group.preflights.filter(function (p) { return p.maxAge.valid && p.maxAge.value <= 0; });
      var overCap = group.preflights.filter(function (p) { return p.maxAge.valid && p.maxAge.value > cap; });

      if (missing.length) {
        out.push(finding({
          id: 'no-max-age',
          severity: 'high',
          title: 'No Access-Control-Max-Age on the preflight response',
          detail: missing.length + ' preflight response(s) for ' + group.method + ' ' + group.url +
            ' carry no Access-Control-Max-Age header.',
          explanation: 'Without Access-Control-Max-Age the browser applies its default cache lifetime, ' +
            'which is 5 seconds in Chromium. In practice that means almost every cross-origin call pays ' +
            'for its own round trip before the real request even leaves. Setting an explicit value on the ' +
            'OPTIONS response is the single highest-leverage fix available here.',
          preflightIds: missing.map(idOf),
          cacheKey: group.key,
          learnMore: LINKS.maxAge
        }));
      }

      if (invalid.length) {
        out.push(finding({
          id: 'max-age-unparseable',
          severity: 'high',
          title: 'Access-Control-Max-Age is not a valid integer',
          detail: 'Value seen: "' + (invalid[0].maxAge.raw || '') + '" on ' + group.method + ' ' + group.url + '.',
          explanation: 'Access-Control-Max-Age must be a bare integer number of seconds. Anything else — a ' +
            'duration string, a quoted number, a duplicated header — is discarded and the browser falls back ' +
            'to its short default, so the response behaves as if no Max-Age were set at all.',
          preflightIds: invalid.map(idOf),
          cacheKey: group.key,
          learnMore: LINKS.maxAge
        }));
      }

      if (zero.length) {
        out.push(finding({
          id: 'max-age-zero-or-negative',
          severity: 'high',
          title: 'Access-Control-Max-Age of ' + zero[0].maxAge.value + ' disables preflight caching',
          detail: group.method + ' ' + group.url + ' returns Access-Control-Max-Age: ' + zero[0].maxAge.value + '.',
          explanation: 'A value of 0 tells the browser not to cache the preflight result at all; a negative ' +
            'value is treated the same way. Every subsequent cross-origin call re-runs the OPTIONS round trip. ' +
            'This is occasionally deliberate during a rollout, but it is very often a framework default that ' +
            'nobody revisited.',
          preflightIds: zero.map(idOf),
          cacheKey: group.key,
          learnMore: LINKS.caching
        }));
      }

      if (overCap.length) {
        out.push(finding({
          id: 'max-age-above-cap',
          severity: 'low',
          title: 'Access-Control-Max-Age exceeds the ' + options.browser + ' cap',
          detail: group.method + ' ' + group.url + ' returns Access-Control-Max-Age: ' +
            overCap[0].maxAge.value + 's; ' + options.browser + ' clamps to ' + cap + 's.',
          explanation: 'The value is clamped down to the browser ceiling, not rejected — the preflight still ' +
            'succeeds and still caches. Chromium caps at 7200s, Firefox at 86400s and Safari at 600s, so a ' +
            'large number is harmless but misleading: your real worst-case cache lifetime is whatever the ' +
            'strictest browser in your traffic mix allows.',
          preflightIds: overCap.map(idOf),
          cacheKey: group.key,
          learnMore: LINKS.maxAge
        }));
      }
    });
  }

  function idOf(p) { return p.id; }

  function checkPreflightResponses(preflights, out) {
    var bad = preflights.filter(function (p) { return !(p.status >= 200 && p.status < 300); });
    var redirects = preflights.filter(function (p) {
      return (p.status >= 300 && p.status < 400) || (p.redirectURL && p.redirectURL.length > 0);
    });

    if (bad.length) {
      out.push(finding({
        id: 'preflight-not-2xx',
        severity: 'critical',
        title: 'Preflight response is not 2xx',
        detail: bad.length + ' preflight(s) returned a non-2xx status, e.g. ' + bad[0].status +
          ' on ' + bad[0].requestedMethod + ' ' + bad[0].url + '.',
        explanation: 'A preflight only succeeds on a 2xx status — 200 and 204 are the usual choices. Any 3xx, ' +
          '4xx or 5xx fails the preflight outright, regardless of how correct the Access-Control-* headers are, ' +
          'and the actual request is never sent. The failure surfaces in JavaScript as a bare TypeError with no ' +
          'status, which is why it is so often misread as a network problem. A common cause is authentication ' +
          'middleware running ahead of the CORS handler: preflights never carry credentials, so they get a 401.',
        preflightIds: bad.map(idOf),
        learnMore: LINKS.errors
      }));
    }

    if (redirects.length) {
      out.push(finding({
        id: 'preflight-redirect',
        severity: 'critical',
        title: 'Preflight response is a redirect',
        detail: redirects.length + ' preflight(s) redirected, e.g. ' + redirects[0].url +
          (redirects[0].redirectURL ? ' -> ' + redirects[0].redirectURL : ''),
        explanation: 'Redirects are not followed for preflights. The specification requires the preflight to be ' +
          'answered directly, so an HTTP-to-HTTPS upgrade, a trailing-slash normalisation or an SSO bounce placed ' +
          'in front of the API will break every preflighted call to it. Terminate OPTIONS at the first hop.',
        preflightIds: redirects.map(idOf),
        learnMore: LINKS.optionsDesign
      }));
    }
  }

  function checkRepeatWithinWindow(groups, options, out) {
    groups.forEach(function (group) {
      if (group.preflights.length < 2) return;
      var ordered = group.preflights.slice().sort(function (a, b) { return orderOf(a) - orderOf(b); });
      var offenders = [];
      for (var i = 1; i < ordered.length; i++) {
        var prev = ordered[i - 1];
        var cur = ordered[i];
        if (!prev.maxAge.valid || prev.maxAge.value <= 0) continue;
        var cap = MAX_AGE_CAPS[options.browser] || MAX_AGE_CAPS.chromium;
        var effective = Math.min(prev.maxAge.value, cap);
        if (!isFinite(prev.startedAt) || !isFinite(cur.startedAt)) continue;
        var gapSeconds = (cur.startedAt - prev.startedAt) / 1000;
        if (gapSeconds >= 0 && gapSeconds < effective) {
          offenders.push({ prev: prev, cur: cur, gapSeconds: gapSeconds, effective: effective });
        }
      }
      if (!offenders.length) return;
      var worst = offenders[0];
      out.push(finding({
        id: 'repeated-preflight-in-window',
        severity: 'high',
        title: 'Preflight repeated inside its own Max-Age window',
        detail: offenders.length + ' repeat(s) for ' + group.method + ' ' + group.url +
          '; the earliest came ' + round(worst.gapSeconds, 1) + 's after a preflight that claimed ' +
          fmtSeconds(worst.effective) + ' of cache.',
        explanation: 'The cache key matched and the stated lifetime had not expired, yet the browser preflighted ' +
          'again. That means the entry was never usable in the first place. The usual causes are a header set ' +
          'that differs between calls (the cache keys on the sorted header names), a credentials-mode mismatch ' +
          'between the call that populated the cache and the call that missed it, or requests issued from a ' +
          'different tab or partition, which does not share the cache.',
        preflightIds: offenders.map(function (o) { return o.cur.id; }),
        cacheKey: group.key,
        learnMore: LINKS.dedupe
      }));
    });
  }

  /**
   * Group preflights by the part of the key the developer controls least well —
   * (origin, url, method) — and look at how the header set and credentials mode
   * differ inside that group. Splits here are what turn one cached preflight
   * into a preflight storm.
   */
  function checkKeyFragmentation(preflights, out) {
    var byTarget = {};
    preflights.forEach(function (p) {
      var k = (p.origin || 'null') + ' | ' + p.url + ' | ' + p.requestedMethod;
      (byTarget[k] || (byTarget[k] = [])).push(p);
    });

    Object.keys(byTarget).forEach(function (k) {
      var group = byTarget[k];
      if (group.length < 2) return;
      var parts = k.split(' | ');
      var label = parts[2] + ' ' + parts[1];

      var setSignatures = unique(group.map(function (p) { return p.requestedHeaders.join(','); }));
      var orderSignatures = unique(group.map(function (p) { return p.requestedHeadersAsSent.join(','); }));

      if (setSignatures.length === 1 && orderSignatures.length > 1) {
        out.push(finding({
          id: 'header-order-only-variation',
          severity: 'info',
          title: 'Access-Control-Request-Headers varies only in ordering',
          detail: label + ' sent the same header set in ' + orderSignatures.length + ' different orders.',
          explanation: 'The preflight cache keys on the header *set*, so ordering alone does not split it — ' +
            'these calls do share one cache entry. It is still worth knowing about, because it usually means the ' +
            'header list is being assembled from an unordered structure, and the next header added to that ' +
            'structure conditionally will split the cache for real.',
          preflightIds: group.map(idOf),
          learnMore: LINKS.headerDedupe
        }));
      }

      if (setSignatures.length > 1) {
        var allNames = unique([].concat.apply([], group.map(function (p) { return p.requestedHeaders; })));
        var varying = allNames.filter(function (name) {
          return !group.every(function (p) { return p.requestedHeaders.indexOf(name) !== -1; });
        });
        out.push(finding({
          id: 'header-set-varies',
          severity: 'high',
          title: 'Access-Control-Request-Headers differs between requests to the same endpoint',
          detail: label + ' produced ' + setSignatures.length + ' distinct header sets' +
            (varying.length ? '; the inconsistent header(s): ' + varying.join(', ') : '') + '.',
          explanation: 'Every distinct header set is a separate preflight cache entry, so a header that is only ' +
            'sometimes present — a conditional auth header, a feature flag, a per-request identifier — doubles ' +
            'the number of preflights rather than reusing one. Send a stable header set on every call to this ' +
            'endpoint, even when a value is empty, or move the varying data out of the headers entirely.',
          preflightIds: group.map(idOf),
          learnMore: LINKS.dedupe
        }));
      }

      var modes = unique(group.map(function (p) { return p.credentialsMode; }));
      if (modes.length > 1) {
        out.push(finding({
          id: 'credentials-mode-split',
          severity: 'medium',
          title: 'Same endpoint requested with and without credentials',
          detail: label + ' was called in both ' + modes.join(' and ') + ' credentials modes.',
          explanation: 'Credentials mode is part of the preflight cache key, so a credentialed call cannot reuse ' +
            'the entry populated by an uncredentialed one and vice versa — you pay for two preflights where you ' +
            'expected one. It is also a correctness trap: a response that answers the uncredentialed preflight ' +
            'with Access-Control-Allow-Origin: * will be rejected outright for the credentialed one, because the ' +
            'wildcard is not accepted when credentials are involved.',
          preflightIds: group.map(idOf),
          learnMore: LINKS.credentials
        }));
      }
    });
  }

  function checkAvoidableHeaders(preflights, out) {
    var seen = {};
    preflights.forEach(function (p) {
      p.requestedHeaders.forEach(function (name) {
        for (var i = 0; i < AVOIDABLE_HEADER_HINTS.length; i++) {
          if (AVOIDABLE_HEADER_HINTS[i].match.test(name)) {
            (seen[name] || (seen[name] = { advice: AVOIDABLE_HEADER_HINTS[i].advice, ids: [] })).ids.push(p.id);
            return;
          }
        }
      });
    });

    Object.keys(seen).sort().forEach(function (name) {
      out.push(finding({
        id: 'avoidable-custom-header',
        severity: 'medium',
        title: 'Preflight triggered by the custom header ' + name,
        detail: name + ' appears in Access-Control-Request-Headers on ' + seen[name].ids.length + ' preflight(s). ' +
          seen[name].advice,
        explanation: 'A request preflights only because of its method, its Content-Type or a header outside the ' +
          'CORS safelist. Remove the last non-safelisted header from a GET or POST and the request becomes ' +
          'simple: no OPTIONS at all, rather than a cheaper one. That is a bigger win than any Max-Age tuning.',
        preflightIds: seen[name].ids,
        learnMore: LINKS.headerDedupe
      }));
    });
  }

  function checkNearlySimple(preflights, requests, out) {
    var candidates = preflights.filter(function (p) {
      if (SAFELISTED_METHODS.indexOf(p.requestedMethod) === -1) return false;
      return p.requestedHeaders.length > 0 &&
        p.requestedHeaders.every(function (n) { return !isSafelistedRequestHeader(n); });
    });
    if (!candidates.length) return;

    // A non-safelisted Content-Type is worth separating out: it is fixable by
    // changing the value rather than removing the header.
    var contentTypeOffenders = [];
    requests.forEach(function (rq) {
      if (SAFELISTED_METHODS.indexOf(rq.method) === -1) return;
      if (!rq.contentType) return;
      var base = rq.contentType.split(';')[0].trim().toLowerCase();
      if (SAFELISTED_CONTENT_TYPES.indexOf(base) === -1 && rq.servedByPreflightId) {
        contentTypeOffenders.push(rq.servedByPreflightId);
      }
    });

    out.push(finding({
      id: 'preflight-avoidable-entirely',
      severity: 'medium',
      title: 'Preflight could be removed rather than cached',
      detail: candidates.length + ' preflight(s) are for a GET, HEAD or POST whose only non-safelisted input is a ' +
        'custom header' + (contentTypeOffenders.length ? ', and ' + unique(contentTypeOffenders).length +
        ' of them also send a non-safelisted Content-Type' : '') + '.',
      explanation: 'These requests use a safelisted method, so the only thing forcing the OPTIONS round trip is a ' +
        'header. Move the value to a query parameter, a cookie or the request body, or — where the payload allows ' +
        'it — send Content-Type: text/plain, and the request stops preflighting altogether. Caching a preflight ' +
        'you never needed is the second-best outcome.',
      preflightIds: candidates.map(idOf),
      learnMore: LINKS.simpleVsPreflight
    }));
  }

  function checkLatency(preflights, options, out) {
    var durations = preflights.map(function (p) { return p.durationMs; }).filter(function (d) { return d > 0; });
    if (!durations.length) return;
    var p95 = percentile(durations, 95);
    if (p95 <= options.slowPreflightMs) return;

    var slow = preflights.filter(function (p) { return p.durationMs >= p95; });
    out.push(finding({
      id: 'slow-preflight',
      severity: 'medium',
      title: 'Preflights are slow (p95 ' + round(p95) + 'ms)',
      detail: 'The 95th-percentile preflight took ' + round(p95) + 'ms, above the ' + options.slowPreflightMs +
        'ms threshold. Slowest: ' + round(percentile(durations, 100)) + 'ms.',
      explanation: 'A preflight is pure latency: nothing renders and no data moves until it returns. When OPTIONS ' +
        'is slow it usually means the request is traversing the full application stack — routing, session lookup, ' +
        'database connection — before anything answers it. Answer OPTIONS at the edge with a static header block ' +
        'and the cost collapses to one round trip on the wire.',
      preflightIds: slow.map(idOf),
      learnMore: LINKS.perf
    }));
  }

  function checkWildcardWithCredentials(preflights, out) {
    var offenders = preflights.filter(function (p) {
      return p.credentialsMode === 'include' && (p.allowOrigin === '*' ||
        p.allowHeaders.indexOf('*') !== -1 || p.allowMethods.indexOf('*') !== -1);
    });
    if (!offenders.length) return;
    out.push(finding({
      id: 'wildcard-with-credentials',
      severity: 'critical',
      title: 'Wildcard Access-Control-* header on a credentialed preflight',
      detail: offenders.length + ' credentialed preflight(s) were answered with a wildcard, e.g. ' +
        offenders[0].requestedMethod + ' ' + offenders[0].url + '.',
      explanation: 'When the request carries credentials the browser rejects Access-Control-Allow-Origin: * ' +
        'outright — it must echo the exact origin, alongside Access-Control-Allow-Credentials: true and a ' +
        'Vary: Origin response header. Wildcards in Access-Control-Allow-Headers and Allow-Methods are likewise ' +
        'read literally in credentialed mode: they match a header actually named "*", which nothing sends.',
      preflightIds: offenders.map(idOf),
      learnMore: LINKS.credentials
    }));
  }

  function checkVaryOrigin(preflights, out) {
    var offenders = preflights.filter(function (p) {
      if (!p.allowOrigin || p.allowOrigin === '*') return false;
      var vary = (p.vary || '').toLowerCase();
      return vary.split(',').map(function (s) { return s.trim(); }).indexOf('origin') === -1;
    });
    if (!offenders.length) return;
    out.push(finding({
      id: 'missing-vary-origin',
      severity: 'medium',
      title: 'Reflected origin without Vary: Origin',
      detail: offenders.length + ' preflight response(s) echo a specific Access-Control-Allow-Origin but omit ' +
        'Vary: Origin, e.g. ' + offenders[0].url + '.',
      explanation: 'Any response whose Access-Control-Allow-Origin depends on the request Origin must say so with ' +
        'Vary: Origin. Without it a shared cache — a CDN, a reverse proxy, even a corporate middlebox — can store ' +
        'the response for one origin and hand it to another, which either breaks the second origin or hands it ' +
        'access it was never granted.',
      preflightIds: offenders.map(idOf),
      learnMore: {
        href: SITE + '/server-side-cors-configuration-header-management/access-control-header-directives/handling-vary-origin-header-correctly/',
        text: 'handling the Vary: Origin header correctly'
      }
    }));
  }

  var SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

  function sortFindings(findings) {
    return findings.slice().sort(function (a, b) {
      var d = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
      return d !== 0 ? d : a.id.localeCompare(b.id);
    });
  }

  /* ------------------------------------------------------------------ *
   * Metrics
   * ------------------------------------------------------------------ */

  function computeMetrics(preflights, requests, options) {
    var durations = preflights.map(function (p) { return p.durationMs; });
    var med = median(durations);
    var actualCount = requests.length;
    var preflightCount = preflights.length;
    var served = preflights.reduce(function (n, p) { return n + p.servedCount; }, 0);
    var approx = preflights.reduce(function (n, p) { return n + p.servedApproxCount; }, 0);

    return {
      preflightCount: preflightCount,
      corsRequestCount: actualCount,
      pairedRequestCount: served,
      /**
       * Of the paired requests, how many were attached on causal timing alone
       * because no candidate preflight's header set matched. Zero means every
       * attribution below is exact; anything higher is the panel's cue to say so
       * rather than present the Served column as certain.
       */
      approxPairedRequestCount: approx,
      unpairedRequestCount: actualCount - served,
      medianPreflightMs: round(med),
      p95PreflightMs: round(percentile(durations, 95)),
      maxPreflightMs: round(durations.length ? percentile(durations, 100) : 0),
      /**
       * Preflight tax: the wall-clock latency spent on OPTIONS round trips.
       * Deliberately simple — count multiplied by the median duration — because
       * the number is meant to be reasoned about, not trusted to the millisecond.
       */
      preflightTaxMs: round(preflightCount * med),
      /**
       * Preflights per actual cross-origin request. 0 is perfect (everything
       * simple or fully cached); 1 means every request pays for its own preflight.
       */
      preflightRatio: actualCount > 0 ? round(preflightCount / actualCount, 3) : 0,
      requestsServedPerPreflight: preflightCount > 0 ? round(served / preflightCount, 2) : 0,
      distinctCacheKeys: unique(preflights.map(function (p) { return p.cacheKey; })).length,
      browser: options.browser,
      maxAgeCapSeconds: MAX_AGE_CAPS[options.browser] || MAX_AGE_CAPS.chromium
    };
  }

  /* ------------------------------------------------------------------ *
   * Entry point
   * ------------------------------------------------------------------ */

  /**
   * Accepts either a HAR document ({log:{entries:[...]}}), a bare array of HAR
   * entries, or a single entry. Anything else throws a TypeError.
   */
  function toEntries(input) {
    if (input == null) throw new TypeError('analyze() requires a HAR object, an array of entries, or an entry');
    if (isArray(input)) return input;
    if (input.log && isArray(input.log.entries)) return input.log.entries;
    if (input.request) return [input];
    if (isArray(input.entries)) return input.entries;
    throw new TypeError('Unrecognised input: expected {log:{entries:[]}}, an array of entries, or a single entry');
  }

  function analyze(input, userOptions) {
    var options = {};
    var key;
    for (key in DEFAULTS) {
      if (Object.prototype.hasOwnProperty.call(DEFAULTS, key)) options[key] = DEFAULTS[key];
    }
    if (userOptions) {
      for (key in userOptions) {
        if (Object.prototype.hasOwnProperty.call(userOptions, key) && userOptions[key] != null) {
          options[key] = userOptions[key];
        }
      }
    }
    if (!Object.prototype.hasOwnProperty.call(MAX_AGE_CAPS, options.browser)) {
      throw new RangeError('Unknown browser "' + options.browser + '"; expected one of ' +
        Object.keys(MAX_AGE_CAPS).join(', '));
    }

    var entries = toEntries(input);
    var preflights = [];
    var requests = [];

    entries.forEach(function (entry, i) {
      if (!entry || !entry.request || typeof entry.request.url !== 'string') return;
      if (isPreflightEntry(entry)) {
        preflights.push(normalisePreflight(entry, i));
        return;
      }
      var reqHeaders = headerMap(entry.request.headers);
      // Only cross-origin requests can be served by a preflight cache entry.
      if (!reqHeaders.origin) return;
      var target = originOf(entry.request.url);
      if (target && target === reqHeaders.origin.toLowerCase()) return;
      requests.push(normaliseActual(entry, i));
    });

    pairPreflightsWithRequests(preflights, requests);

    // Credentials mode is not visible on the preflight itself — preflights never
    // carry credentials — so it is inferred from the requests the preflight served,
    // falling back to the response's Allow-Credentials signal.
    var byId = {};
    requests.forEach(function (r) { byId[r.id] = r; });
    preflights.forEach(function (p) {
      var servedCredentialed = p.served.some(function (id) { return byId[id] && byId[id].credentialed; });
      if (p.served.length) {
        p.credentialsMode = servedCredentialed ? 'include' : 'omit';
        p.credentialsModeInferred = true;
      } else {
        p.credentialsMode = p.allowCredentials ? 'include' : 'omit';
        p.credentialsModeInferred = true;
      }
      p.cacheKey = buildCacheKey({
        origin: p.origin,
        url: p.url,
        credentialsMode: p.credentialsMode,
        method: p.requestedMethod,
        headers: p.requestedHeaders
      });
      var cap = MAX_AGE_CAPS[options.browser];
      p.effectiveMaxAgeSeconds = p.maxAge.valid ? Math.max(0, Math.min(p.maxAge.value, cap)) : null;
    });

    // Group by the full modelled cache key.
    var groupIndex = {};
    var groups = [];
    preflights.forEach(function (p) {
      var g = groupIndex[p.cacheKey];
      if (!g) {
        g = groupIndex[p.cacheKey] = {
          key: p.cacheKey,
          origin: p.origin,
          url: p.url,
          method: p.requestedMethod,
          credentialsMode: p.credentialsMode,
          headers: p.requestedHeaders,
          preflights: [],
          servedCount: 0
        };
        groups.push(g);
      }
      g.preflights.push(p);
      g.servedCount += p.servedCount;
    });

    var findings = [];
    checkPreflightResponses(preflights, findings);
    checkMaxAge(groups, options, findings);
    checkRepeatWithinWindow(groups, options, findings);
    checkKeyFragmentation(preflights, findings);
    checkAvoidableHeaders(preflights, findings);
    checkNearlySimple(preflights, requests, findings);
    checkLatency(preflights, options, findings);
    checkWildcardWithCredentials(preflights, findings);
    checkVaryOrigin(preflights, findings);

    return {
      generatedAt: new Date().toISOString(),
      options: options,
      metrics: computeMetrics(preflights, requests, options),
      preflights: preflights,
      requests: requests,
      groups: groups,
      findings: sortFindings(findings)
    };
  }

  return {
    analyze: analyze,
    isPreflightEntry: isPreflightEntry,
    buildCacheKey: buildCacheKey,
    isSafelistedRequestHeader: isSafelistedRequestHeader,
    isSafelistedContentType: isSafelistedContentType,
    triggerHeaderSet: triggerHeaderSet,
    originOf: originOf,
    median: median,
    percentile: percentile,
    MAX_AGE_CAPS: MAX_AGE_CAPS,
    SAFELISTED_REQUEST_HEADERS: SAFELISTED_REQUEST_HEADERS,
    SAFELISTED_CONTENT_TYPES: SAFELISTED_CONTENT_TYPES,
    LINKS: LINKS,
    DEFAULTS: DEFAULTS,
    SEVERITY_ORDER: SEVERITY_ORDER
  };
});
