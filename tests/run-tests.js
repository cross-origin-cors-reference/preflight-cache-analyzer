#!/usr/bin/env node
/*
 * Test suite for the preflight-cache-analyzer engine.
 *
 * Node built-ins only — no test framework, no dependencies:
 *
 *     node tests/run-tests.js
 *
 * Exit code 0 = all assertions passed, 1 = at least one failure.
 */
'use strict';

const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const Analyzer = require('../src/analyzer.js');

const FIXTURES = path.join(__dirname, 'fixtures');

/* ------------------------------------------------------------------ *
 * Tiny runner
 * ------------------------------------------------------------------ */

const tests = [];
function test(name, fn) { tests.push({ name, fn }); }

function loadFixture(name) {
  const file = path.join(FIXTURES, name);
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (err) {
    throw new Error(`Could not load fixture ${name}: ${err.message}`);
  }
}

/** Sorted, de-duplicated list of finding ids — the main assertion surface. */
function findingIds(result) {
  return [...new Set(result.findings.map((f) => f.id))].sort();
}

function countFindings(result, id) {
  return result.findings.filter((f) => f.id === id).length;
}

/* ------------------------------------------------------------------ *
 * Helper-level tests
 * ------------------------------------------------------------------ */

test('originOf normalises scheme, case and default ports', () => {
  assert.strictEqual(Analyzer.originOf('https://API.Example.com:443/v1/x?y=1'), 'https://api.example.com');
  assert.strictEqual(Analyzer.originOf('http://example.com:80/'), 'http://example.com');
  assert.strictEqual(Analyzer.originOf('https://example.com:8443/'), 'https://example.com:8443');
  assert.strictEqual(Analyzer.originOf('not-a-url'), null);
});

test('localhost and 127.0.0.1 are distinct origins', () => {
  assert.notStrictEqual(
    Analyzer.originOf('http://localhost:3000/api'),
    Analyzer.originOf('http://127.0.0.1:3000/api')
  );
});

test('the cache key ignores header ordering but not header membership', () => {
  const base = {
    origin: 'https://app.example.com',
    url: 'https://api.example.com/v1/x',
    credentialsMode: 'omit',
    method: 'POST'
  };
  const a = Analyzer.buildCacheKey({ ...base, headers: ['x-b', 'x-a'] });
  const b = Analyzer.buildCacheKey({ ...base, headers: ['x-a', 'x-b'] });
  const c = Analyzer.buildCacheKey({ ...base, headers: ['x-a', 'x-b', 'x-c'] });
  assert.strictEqual(a, b, 'ordering must not split the cache');
  assert.notStrictEqual(a, c, 'an extra header must split the cache');
});

test('credentials mode splits the cache key', () => {
  const base = {
    origin: 'https://app.example.com',
    url: 'https://api.example.com/v1/x',
    method: 'POST',
    headers: ['authorization']
  };
  assert.notStrictEqual(
    Analyzer.buildCacheKey({ ...base, credentialsMode: 'omit' }),
    Analyzer.buildCacheKey({ ...base, credentialsMode: 'include' })
  );
});

test('the CORS-safelisted header set is recognised, including client hints', () => {
  ['Accept', 'accept-language', 'Content-Type', 'range', 'sec-ch-ua-platform', 'dpr']
    .forEach((h) => assert.ok(Analyzer.isSafelistedRequestHeader(h), `${h} should be safelisted`));
  ['authorization', 'x-request-id', 'x-api-key']
    .forEach((h) => assert.ok(!Analyzer.isSafelistedRequestHeader(h), `${h} should not be safelisted`));
});

test('a preflight is OPTIONS plus Access-Control-Request-Method, nothing less', () => {
  const withHeader = {
    request: { method: 'OPTIONS', url: 'https://api.example.com/x', headers: [{ name: 'Access-Control-Request-Method', value: 'PUT' }] }
  };
  const bareOptions = { request: { method: 'OPTIONS', url: 'https://api.example.com/x', headers: [] } };
  const get = { request: { method: 'GET', url: 'https://api.example.com/x', headers: [] } };
  assert.strictEqual(Analyzer.isPreflightEntry(withHeader), true);
  assert.strictEqual(Analyzer.isPreflightEntry(bareOptions), false, 'a bare OPTIONS probe is not a preflight');
  assert.strictEqual(Analyzer.isPreflightEntry(get), false);
});

test('median and percentile behave on odd, even and single-element sets', () => {
  assert.strictEqual(Analyzer.median([3, 1, 2]), 2);
  assert.strictEqual(Analyzer.median([4, 1, 3, 2]), 2.5);
  assert.strictEqual(Analyzer.median([7]), 7);
  assert.strictEqual(Analyzer.median([]), 0);
  assert.strictEqual(Analyzer.percentile([10, 20, 30, 40], 95), 40);
  assert.strictEqual(Analyzer.percentile([10, 20, 30, 40], 50), 20);
});

/* ------------------------------------------------------------------ *
 * Input handling
 * ------------------------------------------------------------------ */

test('analyze accepts a HAR document, a bare entry array and a single entry', () => {
  const har = loadFixture('healthy-cached.har');
  const fromHar = Analyzer.analyze(har);
  const fromArray = Analyzer.analyze(har.log.entries);
  assert.strictEqual(fromHar.metrics.preflightCount, fromArray.metrics.preflightCount);
  const single = Analyzer.analyze(har.log.entries[0]);
  assert.strictEqual(single.metrics.preflightCount, 1);
});

test('analyze rejects unusable input and unknown browsers', () => {
  assert.throws(() => Analyzer.analyze(null), TypeError);
  assert.throws(() => Analyzer.analyze({ nonsense: true }), TypeError);
  assert.throws(() => Analyzer.analyze([], { browser: 'netscape' }), RangeError);
});

test('malformed entries are skipped rather than throwing', () => {
  const result = Analyzer.analyze([
    null,
    {},
    { request: {} },
    { request: { method: 'OPTIONS', url: 'https://api.example.com/x', headers: 'not-an-array' } }
  ]);
  assert.strictEqual(result.metrics.preflightCount, 0);
  assert.strictEqual(result.findings.length, 0);
});

/* ------------------------------------------------------------------ *
 * Fixture: a healthy, fully cached endpoint
 * ------------------------------------------------------------------ */

test('healthy-cached: one preflight serves every request and raises nothing', () => {
  const result = Analyzer.analyze(loadFixture('healthy-cached.har'));

  assert.strictEqual(result.metrics.preflightCount, 1);
  assert.strictEqual(result.metrics.corsRequestCount, 5, 'the same-origin asset must not be counted');
  assert.strictEqual(result.metrics.pairedRequestCount, 5);
  assert.strictEqual(result.metrics.unpairedRequestCount, 0);
  assert.strictEqual(result.metrics.preflightRatio, 0.2);
  assert.strictEqual(result.metrics.requestsServedPerPreflight, 5);
  assert.strictEqual(result.metrics.distinctCacheKeys, 1);
  assert.strictEqual(result.metrics.preflightTaxMs, 41.6);

  assert.deepStrictEqual(findingIds(result), [], 'a correct configuration must produce no findings');

  const pf = result.preflights[0];
  assert.strictEqual(pf.credentialsMode, 'include', 'the served requests carry cookies');
  assert.strictEqual(pf.effectiveMaxAgeSeconds, 7200);
  assert.ok(pf.cacheKey.includes('include'));
  assert.deepStrictEqual(pf.requestedHeaders, ['authorization', 'content-type']);
});

/* ------------------------------------------------------------------ *
 * Fixture: no Access-Control-Max-Age
 * ------------------------------------------------------------------ */

test('no-max-age: every request re-preflights and the omission is reported once', () => {
  const result = Analyzer.analyze(loadFixture('no-max-age.har'));

  assert.strictEqual(result.metrics.preflightCount, 3);
  assert.strictEqual(result.metrics.corsRequestCount, 3);
  assert.strictEqual(result.metrics.preflightRatio, 1, 'one preflight per request is the worst case');
  assert.strictEqual(result.metrics.requestsServedPerPreflight, 1);
  assert.strictEqual(result.metrics.distinctCacheKeys, 1, 'all three share one modelled cache key');

  assert.deepStrictEqual(findingIds(result), ['no-max-age']);
  assert.strictEqual(countFindings(result, 'no-max-age'), 1, 'one finding per cache key, not per preflight');

  const finding = result.findings[0];
  assert.strictEqual(finding.severity, 'high');
  assert.strictEqual(finding.preflightIds.length, 3);
  assert.ok(/Access-Control-Max-Age/.test(finding.detail));
});

/* ------------------------------------------------------------------ *
 * Fixture: header-driven preflight storm
 * ------------------------------------------------------------------ */

test('header-storm: a conditional header splits the cache and is reported', () => {
  const result = Analyzer.analyze(loadFixture('header-storm.har'));

  assert.deepStrictEqual(findingIds(result), [
    'avoidable-custom-header',
    'header-set-varies',
    'preflight-avoidable-entirely',
    'repeated-preflight-in-window',
    'slow-preflight'
  ]);

  assert.strictEqual(result.metrics.preflightCount, 3);
  assert.strictEqual(result.metrics.corsRequestCount, 3);
  assert.strictEqual(result.metrics.distinctCacheKeys, 2, 'the conditional header creates a second entry');

  const varies = result.findings.find((f) => f.id === 'header-set-varies');
  assert.ok(varies.detail.includes('x-feature-flags'), 'the inconsistent header must be named');

  const repeat = result.findings.find((f) => f.id === 'repeated-preflight-in-window');
  assert.ok(/\b52s\b/.test(repeat.detail), `unexpected gap in: ${repeat.detail}`);

  const avoidable = result.findings.find((f) => f.id === 'avoidable-custom-header');
  assert.ok(avoidable.title.includes('x-request-id'));

  const slow = result.findings.find((f) => f.id === 'slow-preflight');
  assert.strictEqual(result.metrics.p95PreflightMs, 412);
  assert.ok(slow.detail.includes('412'));
});

test('header-storm: ordering alone does not split the cache', () => {
  const har = loadFixture('header-storm.har');
  // Re-send the third preflight's header set in the opposite order. The set is
  // unchanged, so the modelled cache key must not change.
  const third = har.log.entries[4];
  const acrh = third.request.headers.find((h) => h.name === 'access-control-request-headers');
  acrh.value = 'x-request-id,authorization';

  const result = Analyzer.analyze(har);
  assert.strictEqual(result.metrics.distinctCacheKeys, 2, 'reordering must not add a cache key');
  assert.ok(findingIds(result).includes('header-set-varies'));
});

test('header-order-only-variation fires when the set is stable but the order is not', () => {
  const har = loadFixture('header-storm.har');
  // Make all three preflights use the same header set, differing only in order.
  const orders = ['authorization,x-request-id', 'x-request-id,authorization', 'authorization,x-request-id'];
  [0, 2, 4].forEach((entryIndex, i) => {
    const h = har.log.entries[entryIndex].request.headers
      .find((x) => x.name === 'access-control-request-headers');
    h.value = orders[i];
  });
  // Drop the conditional header from the actual request too.
  har.log.entries[3].request.headers = har.log.entries[3].request.headers
    .filter((h) => h.name !== 'x-feature-flags');

  const result = Analyzer.analyze(har);
  const ids = findingIds(result);
  assert.ok(ids.includes('header-order-only-variation'));
  assert.ok(!ids.includes('header-set-varies'), 'the set is identical, so this must not fire');
  assert.strictEqual(result.metrics.distinctCacheKeys, 1);
});

/* ------------------------------------------------------------------ *
 * Fixture: failing preflights
 * ------------------------------------------------------------------ */

test('broken-preflight: non-2xx and redirect responses are both critical', () => {
  const result = Analyzer.analyze(loadFixture('broken-preflight.har'));
  const ids = findingIds(result);

  assert.ok(ids.includes('preflight-not-2xx'));
  assert.ok(ids.includes('preflight-redirect'));

  const notOk = result.findings.find((f) => f.id === 'preflight-not-2xx');
  assert.strictEqual(notOk.severity, 'critical');
  assert.strictEqual(notOk.preflightIds.length, 2, '401 and 301 are both non-2xx');
  assert.ok(/401/.test(notOk.detail));

  const redirect = result.findings.find((f) => f.id === 'preflight-redirect');
  assert.strictEqual(redirect.severity, 'critical');
  assert.ok(redirect.detail.includes('/api/reports/'));

  // Critical findings must sort ahead of everything else.
  assert.strictEqual(result.findings[0].severity, 'critical');
  assert.strictEqual(result.metrics.pairedRequestCount, 0, 'a failed preflight serves nothing');
});

/* ------------------------------------------------------------------ *
 * Fixture: Max-Age extremes
 * ------------------------------------------------------------------ */

test('max-age-extremes: over-cap, zero and unparseable values are distinguished', () => {
  const result = Analyzer.analyze(loadFixture('max-age-extremes.har'));
  const ids = findingIds(result);

  assert.ok(ids.includes('max-age-above-cap'));
  assert.ok(ids.includes('max-age-zero-or-negative'));
  assert.ok(ids.includes('max-age-unparseable'));
  assert.ok(ids.includes('missing-vary-origin'), 'the third endpoint reflects the origin without Vary');

  const overCap = result.findings.find((f) => f.id === 'max-age-above-cap');
  assert.strictEqual(overCap.severity, 'low', 'clamping is harmless, so this is informational');
  assert.ok(/clamp/i.test(overCap.explanation), 'the explanation must say the value is clamped, not rejected');

  const day = result.preflights.find((p) => p.url.endsWith('/v1/day'));
  assert.strictEqual(day.maxAge.value, 86400);
  assert.strictEqual(day.effectiveMaxAgeSeconds, 7200, 'Chromium clamps to 7200s');
});

test('max-age-extremes: the cap is browser-dependent', () => {
  const har = loadFixture('max-age-extremes.har');

  const firefox = Analyzer.analyze(har, { browser: 'firefox' });
  assert.ok(!findingIds(firefox).includes('max-age-above-cap'), '86400 is exactly the Firefox cap');
  assert.strictEqual(firefox.metrics.maxAgeCapSeconds, 86400);

  const safari = Analyzer.analyze(har, { browser: 'safari' });
  assert.ok(findingIds(safari).includes('max-age-above-cap'));
  assert.strictEqual(
    safari.preflights.find((p) => p.url.endsWith('/v1/day')).effectiveMaxAgeSeconds,
    600
  );
});

/* ------------------------------------------------------------------ *
 * Pairing: causal ordering and header-set matching
 *
 * These pin the behaviour that made the Served column vary run to run against
 * a live browser. Every one of them fails against start-time pairing on an
 * (origin, url, method) bucket.
 * ------------------------------------------------------------------ */

/** Minimal HAR entry builders, so the timing under test is the only thing on screen. */
const H = (obj) => Object.entries(obj).map(([name, value]) => ({ name, value }));

function preflightEntry({ startedDateTime, time = 100, url = 'https://api.example.com/v1/x',
  method = 'POST', headers = 'x-token', status = 204, maxAge = '600',
  origin = 'https://app.example.com', redirectURL = '' }) {
  const req = { origin, 'access-control-request-method': method };
  if (headers !== null) req['access-control-request-headers'] = headers;
  const res = { 'access-control-allow-origin': origin, vary: 'Origin' };
  if (maxAge !== null) res['access-control-max-age'] = maxAge;
  return {
    startedDateTime,
    time,
    request: { method: 'OPTIONS', url, headers: H(req), cookies: [] },
    response: { status, statusText: '', headers: H(res), redirectURL, cookies: [] }
  };
}

function requestEntry({ startedDateTime, time = 100, url = 'https://api.example.com/v1/x',
  method = 'POST', headers = {}, status = 200, origin = 'https://app.example.com' }) {
  return {
    startedDateTime,
    time,
    request: { method, url, headers: H({ origin, ...headers }), cookies: [] },
    response: { status, statusText: '', headers: [], redirectURL: '', cookies: [] }
  };
}

test('a request whose recorded start precedes its preflight still pairs when it ends later', () => {
  // The live-timing regression exactly: startedDateTime carries the queueing
  // time, so the actual request looks like it began 20ms before the OPTIONS
  // that caused it. What is never violated is that it *finished* afterwards.
  const result = Analyzer.analyze([
    preflightEntry({ startedDateTime: '2026-03-04T12:00:00.000Z', time: 120 }),
    requestEntry({ startedDateTime: '2026-03-04T11:59:59.980Z', time: 200, headers: { 'x-token': 'a' } })
  ]);

  assert.strictEqual(result.metrics.pairedRequestCount, 1,
    'pairing on start time drops this request entirely');
  assert.strictEqual(result.requests[0].servedByPreflightId, 'pf-0');
  assert.strictEqual(result.requests[0].servedMatchExact, true);
});

test('a preflight that ends after the request it might have served cannot have served it', () => {
  // The same comparison in the other direction: the OPTIONS was still in flight
  // when the request completed, so it cannot be the entry that released it.
  const result = Analyzer.analyze([
    preflightEntry({ startedDateTime: '2026-03-04T12:00:00.000Z', time: 5000 }),
    requestEntry({ startedDateTime: '2026-03-04T12:00:00.100Z', time: 50, headers: { 'x-token': 'a' } })
  ]);
  assert.strictEqual(result.metrics.pairedRequestCount, 0);
  assert.strictEqual(result.preflights[0].servedCount, 0);
});

test('concurrent-burst: three identical requests behind one preflight all pair', () => {
  const result = Analyzer.analyze(loadFixture('concurrent-burst.har'));

  assert.strictEqual(result.metrics.preflightCount, 1);
  assert.strictEqual(result.metrics.corsRequestCount, 3);
  assert.strictEqual(result.metrics.pairedRequestCount, 3,
    'the whole point: 3 requests, 3 attributions, never 2');
  assert.strictEqual(result.metrics.unpairedRequestCount, 0);
  assert.strictEqual(result.metrics.approxPairedRequestCount, 0, 'all three match the header set exactly');
  assert.strictEqual(result.preflights[0].servedCount, 3);
  assert.strictEqual(result.preflights[0].servedApproxCount, 0);
  assert.ok(result.requests.every((r) => r.servedMatchExact));
  assert.deepStrictEqual(findingIds(result), []);
});

test('concurrent-burst: the served count does not depend on HAR entry order', () => {
  const base = loadFixture('concurrent-burst.har').log.entries;
  // Every permutation of the four entries must produce the same attribution.
  const permutations = [];
  (function permute(rest, acc) {
    if (!rest.length) return permutations.push(acc);
    rest.forEach((e, i) => permute(rest.filter((_, j) => j !== i), acc.concat([e])));
  })(base, []);
  assert.strictEqual(permutations.length, 24);

  for (const entries of permutations) {
    const result = Analyzer.analyze(entries);
    assert.strictEqual(result.metrics.pairedRequestCount, 3,
      'shuffling the recording must not change the answer');
    assert.strictEqual(result.preflights[0].servedCount, 3);
    assert.strictEqual(result.metrics.approxPairedRequestCount, 0);
  }
});

test('a JSON POST pairs via the content-type trigger rule', () => {
  // content-type is safelisted by *name*, so it is absent from
  // nonSafelistedHeaders — but application/json is not a simple media type, so
  // the preflight does list it. The two must still be matched to each other.
  const result = Analyzer.analyze([
    preflightEntry({ startedDateTime: '2026-03-04T12:00:00.000Z', headers: 'content-type' }),
    requestEntry({
      startedDateTime: '2026-03-04T12:00:00.200Z',
      headers: { 'content-type': 'application/json' }
    })
  ]);
  const rq = result.requests[0];
  assert.deepStrictEqual(rq.nonSafelistedHeaders, [], 'content-type is safelisted by name');
  assert.deepStrictEqual(rq.triggerHeaders, ['content-type'], 'but it does trigger the preflight');
  assert.strictEqual(rq.servedByPreflightId, 'pf-0');
  assert.strictEqual(rq.servedMatchExact, true, 'this must be an exact match, not a fallback');
});

test('a simple content-type is not a trigger header, parameters and case ignored', () => {
  assert.deepStrictEqual(Analyzer.triggerHeaderSet({ 'content-type': 'text/plain; charset=utf-8' }), []);
  assert.deepStrictEqual(Analyzer.triggerHeaderSet({ 'content-type': 'TEXT/PLAIN' }), []);
  assert.deepStrictEqual(Analyzer.triggerHeaderSet({ 'content-type': ' multipart/form-data; boundary=xy ' }), []);
  assert.deepStrictEqual(Analyzer.triggerHeaderSet({ 'content-type': 'application/x-www-form-urlencoded' }), []);
  assert.deepStrictEqual(Analyzer.triggerHeaderSet({ 'content-type': 'application/json' }), ['content-type']);
  assert.deepStrictEqual(Analyzer.triggerHeaderSet({ 'content-type': 'text/plain+json' }), ['content-type'],
    'the media type must match exactly, not by prefix');
  // Ambient and forbidden headers stay out; custom ones sort in.
  assert.deepStrictEqual(
    Analyzer.triggerHeaderSet({
      origin: 'https://app.example.com', cookie: 'a=1', 'user-agent': 'x',
      accept: '*/*', 'x-zulu': '1', authorization: 'Bearer x', 'content-type': 'application/json'
    }),
    ['authorization', 'content-type', 'x-zulu']
  );
});

test('a text/plain POST that does pair is marked exact against an empty header set', () => {
  const result = Analyzer.analyze([
    preflightEntry({ startedDateTime: '2026-03-04T12:00:00.000Z', method: 'PATCH', headers: null }),
    requestEntry({
      startedDateTime: '2026-03-04T12:00:00.200Z',
      method: 'PATCH',
      headers: { 'content-type': 'text/plain; charset=utf-8' }
    })
  ]);
  // PATCH preflights on its method alone, so the header set on both sides is empty.
  assert.deepStrictEqual(result.preflights[0].requestedHeaders, []);
  assert.deepStrictEqual(result.requests[0].triggerHeaders, []);
  assert.strictEqual(result.requests[0].servedMatchExact, true);
});

test('a header storm attaches each request to the preflight it actually matches', () => {
  // Three preflights, three header sets, requests arriving in the opposite
  // order. Picking "the most recent preceding preflight" gets all three wrong.
  const entries = [
    preflightEntry({ startedDateTime: '2026-03-04T12:00:00.000Z', time: 10, headers: 'x-a' }),
    preflightEntry({ startedDateTime: '2026-03-04T12:00:01.000Z', time: 10, headers: 'x-b' }),
    preflightEntry({ startedDateTime: '2026-03-04T12:00:02.000Z', time: 10, headers: 'x-c' }),
    requestEntry({ startedDateTime: '2026-03-04T12:00:03.000Z', time: 10, headers: { 'x-c': '1' } }),
    requestEntry({ startedDateTime: '2026-03-04T12:00:04.000Z', time: 10, headers: { 'x-b': '1' } }),
    requestEntry({ startedDateTime: '2026-03-04T12:00:05.000Z', time: 10, headers: { 'x-a': '1' } })
  ];
  const result = Analyzer.analyze(entries);

  const by = (h) => result.requests.find((r) => r.triggerHeaders[0] === h).servedByPreflightId;
  assert.strictEqual(by('x-a'), 'pf-0', 'the x-a request belongs to the x-a preflight');
  assert.strictEqual(by('x-b'), 'pf-1');
  assert.strictEqual(by('x-c'), 'pf-2');
  assert.strictEqual(result.metrics.approxPairedRequestCount, 0);
  assert.ok(result.preflights.every((p) => p.servedCount === 1));
});

test('an unmatched header set falls back rather than dropping the request', () => {
  // Nothing in the bucket carries x-ghost. Attributing it approximately keeps
  // the preflight tax honest; dropping it would understate the cost.
  const result = Analyzer.analyze([
    preflightEntry({ startedDateTime: '2026-03-04T12:00:00.000Z', time: 10, headers: 'x-a' }),
    preflightEntry({ startedDateTime: '2026-03-04T12:00:01.000Z', time: 10, headers: 'x-b' }),
    requestEntry({ startedDateTime: '2026-03-04T12:00:02.000Z', time: 10, headers: { 'x-ghost': '1' } })
  ]);

  const rq = result.requests[0];
  assert.strictEqual(rq.servedByPreflightId, 'pf-1', 'the latest-ending causally valid preflight');
  assert.strictEqual(rq.servedMatchExact, false, 'and it must admit the attribution is approximate');
  assert.strictEqual(result.metrics.pairedRequestCount, 1, 'still counted — pairing stays total');
  assert.strictEqual(result.metrics.approxPairedRequestCount, 1);
  assert.strictEqual(result.preflights[1].servedApproxCount, 1);
});

test('a non-2xx preflight populates no cache entry and serves nothing', () => {
  const result = Analyzer.analyze([
    preflightEntry({ startedDateTime: '2026-03-04T12:00:00.000Z', time: 10, status: 401 }),
    requestEntry({ startedDateTime: '2026-03-04T12:00:01.000Z', time: 10, headers: { 'x-token': 'a' } })
  ]);
  assert.strictEqual(result.preflights[0].servedCount, 0, 'a 401 preflight never populates the cache');
  assert.strictEqual(result.metrics.pairedRequestCount, 0);
  assert.strictEqual(result.metrics.unpairedRequestCount, 1);
  assert.strictEqual(result.requests[0].servedByPreflightId, null);
  assert.ok(findingIds(result).includes('preflight-not-2xx'));
});

test('a redirected preflight serves nothing either, and a later good one takes over', () => {
  const result = Analyzer.analyze([
    preflightEntry({
      startedDateTime: '2026-03-04T12:00:00.000Z', time: 10,
      status: 301, redirectURL: 'https://api.example.com/v1/x/'
    }),
    preflightEntry({ startedDateTime: '2026-03-04T12:00:01.000Z', time: 10 }),
    requestEntry({ startedDateTime: '2026-03-04T12:00:02.000Z', time: 10, headers: { 'x-token': 'a' } })
  ]);
  assert.strictEqual(result.preflights[0].servedCount, 0, 'redirects are not followed for preflights');
  assert.strictEqual(result.preflights[1].servedCount, 1);
  assert.strictEqual(result.requests[0].servedMatchExact, true);
});

test('entries without usable timings fall back to HAR order', () => {
  // Fixtures and hand-written recordings often carry no startedDateTime at all.
  // The causal test has nothing to compare, so index order must still pair them.
  const strip = (e) => { const c = JSON.parse(JSON.stringify(e)); delete c.startedDateTime; delete c.time; return c; };
  const result = Analyzer.analyze([
    strip(preflightEntry({ startedDateTime: '2026-03-04T12:00:00.000Z' })),
    strip(requestEntry({ startedDateTime: '2026-03-04T12:00:01.000Z', headers: { 'x-token': 'a' } }))
  ]);
  assert.strictEqual(result.metrics.pairedRequestCount, 1);
  assert.strictEqual(result.requests[0].servedByPreflightId, 'pf-0');
});

/* ------------------------------------------------------------------ *
 * Cross-cutting guarantees
 * ------------------------------------------------------------------ */

const ALL_FIXTURES = [
  'healthy-cached.har',
  'no-max-age.har',
  'header-storm.har',
  'broken-preflight.har',
  'max-age-extremes.har',
  'concurrent-burst.har'
];

test('every finding is well formed and carries a usable Learn more link', () => {
  const seen = new Set();
  for (const name of ALL_FIXTURES) {
    const result = Analyzer.analyze(loadFixture(name));
    for (const f of result.findings) {
      seen.add(f.id);
      assert.ok(f.id && typeof f.id === 'string', `${name}: finding without an id`);
      assert.ok(Object.prototype.hasOwnProperty.call(Analyzer.SEVERITY_ORDER, f.severity),
        `${name}/${f.id}: unknown severity ${f.severity}`);
      assert.ok(f.title && f.detail && f.explanation, `${name}/${f.id}: missing prose`);
      assert.ok(f.explanation.length > 80, `${name}/${f.id}: explanation is too thin to be useful`);
      assert.ok(f.learnMore && f.learnMore.href && f.learnMore.text,
        `${name}/${f.id}: missing Learn more link`);
      assert.ok(f.learnMore.href.startsWith('https://www.cross-origin.com/'),
        `${name}/${f.id}: unexpected link host`);
      assert.ok(f.learnMore.href.endsWith('/'), `${name}/${f.id}: link must keep its trailing slash`);
      assert.ok(!/^https?:/.test(f.learnMore.text), `${name}/${f.id}: link text must not be a raw URL`);
      assert.ok(Array.isArray(f.preflightIds) && f.preflightIds.length > 0,
        `${name}/${f.id}: finding cites no preflight`);
    }
  }
  assert.ok(seen.size >= 9, `expected the fixtures to exercise at least 9 distinct findings, got ${seen.size}`);
});

test('findings are ordered by severity', () => {
  for (const name of ALL_FIXTURES) {
    const result = Analyzer.analyze(loadFixture(name));
    const ranks = result.findings.map((f) => Analyzer.SEVERITY_ORDER[f.severity]);
    for (let i = 1; i < ranks.length; i++) {
      assert.ok(ranks[i] >= ranks[i - 1], `${name}: findings are out of severity order`);
    }
  }
});

test('the result is JSON-serialisable, as the panel export requires', () => {
  for (const name of ALL_FIXTURES) {
    const result = Analyzer.analyze(loadFixture(name));
    const round = JSON.parse(JSON.stringify(result));
    assert.strictEqual(round.metrics.preflightCount, result.metrics.preflightCount);
    assert.strictEqual(round.findings.length, result.findings.length);
  }
});

test('the engine touches no chrome APIs', () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'src', 'analyzer.js'), 'utf8');
  assert.ok(!/\bchrome\s*\./.test(source), 'src/analyzer.js must stay free of chrome.* so it runs in node');
});

/* ------------------------------------------------------------------ *
 * Execute
 * ------------------------------------------------------------------ */

let passed = 0;
const failures = [];

for (const { name, fn } of tests) {
  try {
    fn();
    passed++;
    process.stdout.write(`  ok   ${name}\n`);
  } catch (err) {
    failures.push({ name, err });
    process.stdout.write(`  FAIL ${name}\n`);
  }
}

process.stdout.write(`\n${passed}/${tests.length} passed\n`);

if (failures.length) {
  process.stdout.write('\nFailures:\n');
  for (const { name, err } of failures) {
    process.stdout.write(`\n  ${name}\n    ${err.message.split('\n').join('\n    ')}\n`);
  }
  process.exit(1);
}

process.exit(0);
