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
 * Cross-cutting guarantees
 * ------------------------------------------------------------------ */

const ALL_FIXTURES = [
  'healthy-cached.har',
  'no-max-age.har',
  'header-storm.har',
  'broken-preflight.har',
  'max-age-extremes.har'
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
