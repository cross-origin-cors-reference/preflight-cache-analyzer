# Contributing

Bug reports and patches are welcome.

## Ground rules

- **No dependencies.** Not for the extension, not for the tests, not for tooling. The repo runs
  straight from a clone: the browser loads it unpacked, and `node tests/run-tests.js` uses Node
  built-ins only. A pull request that adds a `package.json` dependency will not be merged.
- **Keep `src/analyzer.js` free of extension APIs.** It is the only file with real logic, and it
  must keep running under plain Node. There is a test that enforces this.
- **Every change to the engine needs a test.** Preferably a HAR fixture, since fixtures double as
  documentation of the behaviour being described.
- Vanilla JavaScript in `src/` and `panel/`, using only syntax the target Chromium supports
  natively — there is no build step and no transpiler. Modern syntax is fine in `tests/`, which
  only ever runs under Node.

## Adding a finding

1. Write a fixture in `tests/fixtures/` that provokes it. Make it realistic — plausible hosts,
   plausible headers, plausible timings.
2. Add a `check*` function in `src/analyzer.js` and call it from `analyze()`.
3. The finding must carry a `title`, a one-line `detail` quoting the evidence, a paragraph-length
   `explanation` of the underlying mechanism, and a `learnMore` link with descriptive text.
   Cross-cutting tests enforce all four.
4. Assert the finding in `tests/run-tests.js`, and check that it does *not* fire on
   `healthy-cached.har`, which must stay at zero findings.
5. Document it in the README's "Every finding, explained" section.

## Correctness

CORS is full of near-misses. If a change touches the cache-key model, the safelist, or the
per-browser `Access-Control-Max-Age` caps, please cite the specification or the browser source
in the pull request. Plausible-sounding but wrong CORS advice is worse than no advice.

## Before opening a pull request

```sh
node tests/run-tests.js
```

Then reload the extension in `chrome://extensions` and confirm the panel still renders, sorts,
filters and exports.
