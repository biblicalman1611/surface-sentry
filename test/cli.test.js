import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { main, parseCliArgs, exitCodeFor, shouldUseColor, UsageError, EXIT_OK, EXIT_FINDINGS, EXIT_ERROR, HELP } from '../src/cli.js';
import { makeFinding } from '../src/rules.js';
import { scoreFindings, summarizeCategories } from '../src/score.js';
import { VERSION } from '../src/version.js';
import { sink } from '../testkit/servers.js';

function fakeResult(target, severities = [], error = null) {
  const findings = severities.map((severity) =>
    makeFinding('SS-HDR-007', { severity, remediation: 'Fix it.', location: { target: 'example.com', component: 'header:x' } }),
  );
  const scored = scoreFindings(findings);
  return {
    target,
    url: `https://${target}/`,
    host: target,
    error,
    tls: { status: 'skipped', reason: 'test' },
    http: error ? null : { finalUrl: `https://${target}/`, statusCode: 200, hops: [{ url: `https://${target}/`, statusCode: 200 }], plainHttp: null },
    cookies: [],
    securityTxt: null,
    cors: null,
    findings,
    summary: scored.counts,
    score: error ? null : scored.score,
    grade: error ? null : scored.grade,
    categories: summarizeCategories(findings, {}),
  };
}

async function run(argv, severities = [], extra = {}) {
  const stdout = sink(extra.stdout);
  const stderr = sink();
  const calls = [];
  const code = await main(argv, {
    stdout,
    stderr,
    env: extra.env || {},
    audit:
      extra.audit ||
      (async (target, options) => {
        calls.push({ target, options });
        return fakeResult(target, severities);
      }),
  });
  return { code, out: stdout.text(), err: stderr.text(), calls };
}

describe('parseCliArgs', () => {
  test('defaults', () => {
    const config = parseCliArgs(['example.com']);
    assert.deepEqual(config.targets, ['example.com']);
    assert.equal(config.format, 'text');
    assert.equal(config.failOn, 'high');
    assert.equal(config.timeoutMs, 10000);
    assert.equal(config.warnDays, 21);
    assert.equal(config.corsProbe, true);
    assert.equal(config.legacyTlsProbe, true);
    assert.equal(config.color, true);
    assert.equal(config.sarifArtifact, null);
  });

  test('long and short options', () => {
    const config = parseCliArgs([
      '-f', 'SARIF', '-o', 'out.sarif', '--fail-on', 'medium', '--timeout', '2500', '--warn-days', '45',
      '--sarif-artifact', 'infra/site.tf', '--no-cors-probe', '--no-legacy-tls-probe', '--no-color', '--quiet',
      'https://example.com/app', 'example.org',
    ]);
    assert.equal(config.format, 'sarif');
    assert.equal(config.output, 'out.sarif');
    assert.equal(config.failOn, 'medium');
    assert.equal(config.timeoutMs, 2500);
    assert.equal(config.warnDays, 45);
    assert.equal(config.sarifArtifact, 'infra/site.tf');
    assert.equal(config.corsProbe, false);
    assert.equal(config.legacyTlsProbe, false);
    assert.equal(config.color, false);
    assert.equal(config.quiet, true);
    assert.deepEqual(config.targets, ['https://example.com/app', 'example.org']);
  });

  test('usage errors', () => {
    const bad = [
      [[], /no target/],
      [['--format', 'xml', 'example.com'], /unknown format/],
      [['--fail-on', 'severe', 'example.com'], /unknown --fail-on/],
      [['--timeout', 'soon', 'example.com'], /--timeout expects a whole number/],
      [['--timeout', '0', 'example.com'], /greater than zero/],
      [['--warn-days', '-3', 'example.com'], /--warn-days/],
      [['--nope', 'example.com'], /Unknown option/],
      [['ftp://example.com'], /unsupported scheme/],
      [['https://user:pw@example.com'], /must not contain credentials/],
    ];
    for (const [argv, pattern] of bad) {
      assert.throws(() => parseCliArgs(argv), (err) => err instanceof UsageError && pattern.test(err.message), argv.join(' '));
    }
  });

  test('--warn-days 0 is allowed', () => {
    assert.equal(parseCliArgs(['--warn-days', '0', 'example.com']).warnDays, 0);
  });
});

describe('exit codes', () => {
  const results = (severities) => [fakeResult('example.com', severities)];

  test('default threshold is high', () => {
    assert.equal(exitCodeFor(results([]), 'high'), EXIT_OK);
    assert.equal(exitCodeFor(results(['medium', 'low']), 'high'), EXIT_OK);
    assert.equal(exitCodeFor(results(['high']), 'high'), EXIT_FINDINGS);
    assert.equal(exitCodeFor(results(['critical']), 'high'), EXIT_FINDINGS);
  });

  test('other thresholds', () => {
    assert.equal(exitCodeFor(results(['high']), 'critical'), EXIT_OK);
    assert.equal(exitCodeFor(results(['low']), 'low'), EXIT_FINDINGS);
    assert.equal(exitCodeFor(results(['info']), 'low'), EXIT_OK);
    assert.equal(exitCodeFor(results(['medium']), 'medium'), EXIT_FINDINGS);
    assert.equal(exitCodeFor(results(['critical', 'high']), 'never'), EXIT_OK);
  });

  test('an incomplete audit is an operational error even with --fail-on never', () => {
    assert.equal(exitCodeFor([fakeResult('example.com', [], 'could not fetch')], 'never'), EXIT_ERROR);
  });
});

describe('main', () => {
  test('--help and --version exit 0 without auditing', async () => {
    const help = await run(['--help']);
    assert.equal(help.code, 0);
    assert.equal(help.out, HELP);
    assert.match(help.out, /authorized/);
    assert.equal(help.calls.length, 0);
    const version = await run(['-V']);
    assert.equal(version.out, `${VERSION}\n`);
  });

  test('usage errors exit 2 and explain themselves on stderr', async () => {
    const result = await run(['--format', 'xml', 'example.com']);
    assert.equal(result.code, 2);
    assert.equal(result.out, '');
    assert.match(result.err, /unknown format "xml"/);
    assert.match(result.err, /--help/);
  });

  test('exit 0 with no findings, 1 with a high finding', async () => {
    assert.equal((await run(['example.com'])).code, 0);
    assert.equal((await run(['example.com'], ['high'])).code, 1);
    assert.equal((await run(['--fail-on', 'never', 'example.com'], ['critical'])).code, 0);
    assert.equal((await run(['--fail-on', 'low', 'example.com'], ['low'])).code, 1);
  });

  test('passes options through to the audit and audits every target in order', async () => {
    const result = await run(['--timeout', '1234', '--warn-days', '10', '--no-cors-probe', '--no-legacy-tls-probe', 'a.example.com', 'b.example.com']);
    assert.deepEqual(result.calls.map((c) => c.target), ['a.example.com', 'b.example.com']);
    assert.deepEqual(result.calls[0].options, { timeoutMs: 1234, warnDays: 10, corsProbe: false, legacyTlsProbe: false });
    assert.match(result.err, /auditing a\.example\.com/);
  });

  test('--quiet silences progress', async () => {
    assert.equal((await run(['--quiet', 'example.com'])).err, '');
  });

  test('every format renders', async () => {
    assert.match((await run(['-f', 'text', 'example.com'], ['high'])).out, /\[HIGH\] SS-HDR-007/);
    assert.equal(JSON.parse((await run(['-f', 'json', 'example.com'], ['high'])).out).results.length, 1);
    assert.match((await run(['-f', 'markdown', 'example.com'], ['high'])).out, /^# surface-sentry report/);
    const sarif = JSON.parse((await run(['-f', 'sarif', '--sarif-artifact', 'README.md', 'example.com'], ['high'])).out);
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, 'README.md');
  });

  test('--output writes the report to a file and keeps stdout empty', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'surface-sentry-cli-'));
    try {
      const file = path.join(dir, 'report.json');
      const result = await run(['-f', 'json', '-o', file, 'example.com'], ['medium']);
      assert.equal(result.code, 0);
      assert.equal(result.out, '');
      assert.equal(JSON.parse(readFileSync(file, 'utf8')).results[0].target, 'example.com');
      assert.match(result.err, /wrote json report/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('an unwritable --output path exits 2', async () => {
    const result = await run(['-o', path.join(tmpdir(), 'surface-sentry-no-such-dir', 'x', 'report.txt'), 'example.com']);
    assert.equal(result.code, 2);
    assert.match(result.err, /cannot write/);
  });

  test('an audit that could not fetch the page exits 2 but still prints the report', async () => {
    const result = await run(['example.com'], [], { audit: async (target) => fakeResult(target, [], 'could not fetch https://example.com/: ECONNREFUSED') });
    assert.equal(result.code, 2);
    assert.match(result.out, /not graded/);
    assert.match(result.err, /could not fetch/);
  });

  test('an audit that throws exits 2', async () => {
    const result = await run(['example.com'], [], {
      audit: async () => {
        throw new Error('boom');
      },
    });
    assert.equal(result.code, 2);
    assert.match(result.err, /unexpected failure: boom/);
  });
});

describe('color decisions', () => {
  const config = (extra = {}) => ({ color: true, output: null, ...extra });
  test('color only on a TTY', () => {
    assert.equal(shouldUseColor(config(), { isTTY: true }, {}), true);
    assert.equal(shouldUseColor(config(), { isTTY: false }, {}), false);
  });
  test('NO_COLOR, --no-color, and --output disable color', () => {
    assert.equal(shouldUseColor(config(), { isTTY: true }, { NO_COLOR: '1' }), false);
    assert.equal(shouldUseColor(config({ color: false }), { isTTY: true }, {}), false);
    assert.equal(shouldUseColor(config({ output: 'x.txt' }), { isTTY: true }, {}), false);
  });
  test('an empty NO_COLOR does not disable color', () => {
    assert.equal(shouldUseColor(config(), { isTTY: true }, { NO_COLOR: '' }), true);
  });
  test('main emits escape codes only for a TTY stdout', async () => {
    const tty = await run(['example.com'], ['high'], { stdout: { isTTY: true } });
    assert.equal(tty.out.includes('\u001b['), true);
    const piped = await run(['example.com'], ['high']);
    assert.equal(piped.out.includes('\u001b['), false);
    const noColor = await run(['--no-color', 'example.com'], ['high'], { stdout: { isTTY: true } });
    assert.equal(noColor.out.includes('\u001b['), false);
  });
});
