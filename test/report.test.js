import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { RULES, SEVERITIES, makeFinding, getRule, severityRank } from '../src/rules.js';
import { scoreFindings, countBySeverity, summarizeCategories, sortFindings, DEDUCTIONS } from '../src/score.js';
import { buildSarif, renderSarif, sarifLevel, SARIF_SCHEMA } from '../src/report/sarif.js';
import { renderText } from '../src/report/text.js';
import { renderMarkdown } from '../src/report/markdown.js';
import { renderJson, buildJsonReport } from '../src/report/json.js';
import { VERSION } from '../src/version.js';

const f = (ruleId, severity, extra = {}) =>
  makeFinding(ruleId, { severity, remediation: 'Do the thing.', location: { target: 'www.example.com', component: 'header:test' }, ...extra });

function sampleResult(findings) {
  const sorted = sortFindings(findings);
  const scored = scoreFindings(sorted);
  return {
    tool: { name: 'surface-sentry', version: VERSION },
    target: 'www.example.com',
    url: 'https://www.example.com/',
    host: 'www.example.com',
    port: 443,
    scannedAt: '2026-06-01T00:00:00.000Z',
    error: null,
    tls: {
      status: 'inspected',
      protocol: 'TLSv1.3',
      cipher: { name: 'TLS_AES_256_GCM_SHA384', version: 'TLSv1.3' },
      authorized: true,
      authorizationError: null,
      certificate: {
        subjectCN: 'www.example.com',
        issuerCN: 'Example Issuing CA',
        issuerOrganization: 'Example Trust',
        subjectAltNames: { dns: ['www.example.com'], ip: [] },
        validFrom: '2026-05-01T00:00:00.000Z',
        validTo: '2026-07-30T00:00:00.000Z',
      },
      daysRemaining: 59,
      hostnameMatch: true,
      legacyProtocols: { status: 'rejected', reason: 'alert' },
    },
    http: {
      finalUrl: 'https://www.example.com/',
      statusCode: 200,
      hops: [{ url: 'https://www.example.com/', statusCode: 200, location: null }],
      tooManyRedirects: false,
      plainHttp: { status: 'redirects-to-https', detail: null },
    },
    headers: {},
    cookies: [{ name: 'sessionid', secure: false }],
    securityTxt: { status: 'missing', url: null, expires: null, signed: false },
    cors: { status: 'probed', probes: [] },
    findings: sorted,
    summary: scored.counts,
    score: scored.score,
    grade: scored.grade,
    categories: summarizeCategories(sorted, {}),
  };
}

describe('rule catalogue', () => {
  test('ids are unique and well formed', () => {
    const seen = new Set();
    for (const rule of RULES) {
      assert.match(rule.id, /^SS-(TLS|HTTP|HDR|CSP|COOKIE|SECTXT|CORS)-\d{3}$/);
      assert.equal(seen.has(rule.id), false, `duplicate ${rule.id}`);
      seen.add(rule.id);
    }
  });

  test('every rule has complete metadata', () => {
    for (const rule of RULES) {
      assert.match(rule.name, /^[A-Z][A-Za-z0-9]+$/, rule.id);
      assert.ok(rule.shortDescription.length > 10, rule.id);
      assert.ok(rule.fullDescription.length > 20, rule.id);
      assert.match(rule.helpUri, /^https:\/\//, rule.id);
      assert.ok(SEVERITIES.includes(rule.defaultSeverity), rule.id);
    }
  });

  test('makeFinding applies defaults and rejects unknown rules', () => {
    const finding = makeFinding('SS-HDR-001');
    assert.equal(finding.severity, 'high');
    assert.equal(finding.title, 'Strict-Transport-Security header is missing');
    assert.equal('evidence' in finding, false);
    assert.throws(() => makeFinding('SS-NOPE-999'), /unknown rule id/);
    assert.equal(getRule('SS-NOPE-999'), undefined);
  });

  test('severity ranking', () => {
    assert.ok(severityRank('critical') > severityRank('high'));
    assert.ok(severityRank('low') > severityRank('info'));
    assert.equal(severityRank('bogus'), -1);
  });
});

describe('scoring', () => {
  test('no findings is a perfect A', () => {
    assert.deepEqual(scoreFindings([]), { score: 100, grade: 'A', counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } });
  });

  test('deductions follow the documented table', () => {
    assert.deepEqual(DEDUCTIONS, { critical: 40, high: 20, medium: 10, low: 3, info: 0 });
    const { score } = scoreFindings([f('SS-HDR-001', 'high'), f('SS-CSP-001', 'medium'), f('SS-HDR-007', 'low'), f('SS-SECTXT-007', 'info')]);
    assert.equal(score, 100 - 20 - 10 - 3);
  });

  test('grade bands', () => {
    const lows = (n) => Array.from({ length: n }, () => f('SS-HDR-007', 'low'));
    assert.equal(scoreFindings(lows(3)).grade, 'A'); // 91
    assert.equal(scoreFindings(lows(4)).grade, 'B'); // 88
    assert.equal(scoreFindings([f('SS-HDR-001', 'high')]).grade, 'B'); // 80
    assert.equal(scoreFindings([f('SS-HDR-001', 'high'), f('SS-HDR-007', 'low')]).grade, 'C'); // 77
    assert.equal(scoreFindings([f('SS-HDR-001', 'high'), f('SS-CSP-001', 'medium'), f('SS-HDR-005', 'medium')]).grade, 'D'); // 60
    assert.equal(scoreFindings([f('SS-HDR-001', 'high'), f('SS-HDR-001', 'high'), f('SS-HDR-001', 'high')]).grade, 'F'); // 40
  });

  test('any critical finding caps the grade at F', () => {
    const scored = scoreFindings([f('SS-TLS-001', 'critical')]);
    assert.equal(scored.score, 60);
    assert.equal(scored.grade, 'F');
  });

  test('the score never goes below zero', () => {
    assert.equal(scoreFindings(Array.from({ length: 10 }, () => f('SS-HDR-001', 'high'))).score, 0);
  });

  test('info findings cost nothing', () => {
    assert.equal(scoreFindings([f('SS-CSP-003', 'info'), f('SS-SECTXT-007', 'info')]).score, 100);
  });

  test('sortFindings orders by severity and is stable', () => {
    const sorted = sortFindings([f('SS-HDR-007', 'low'), f('SS-HDR-001', 'high'), f('SS-HDR-010', 'low'), f('SS-TLS-001', 'critical')]);
    assert.deepEqual(sorted.map((x) => x.ruleId), ['SS-TLS-001', 'SS-HDR-001', 'SS-HDR-007', 'SS-HDR-010']);
  });

  test('category summary reports counts, worst severity, and status', () => {
    const categories = summarizeCategories([f('SS-HDR-001', 'high'), f('SS-HDR-007', 'low'), f('SS-CSP-001', 'medium')], { tls: 'skipped' });
    const byId = (id) => categories.find((c) => c.id === id);
    assert.deepEqual(byId('headers'), { id: 'headers', label: 'Security headers', status: 'checked', findings: 2, worst: 'high' });
    assert.equal(byId('csp').worst, 'medium');
    assert.equal(byId('tls').status, 'skipped');
    assert.equal(byId('cors').worst, null);
    assert.deepEqual(countBySeverity([f('SS-HDR-001', 'high')]), { critical: 0, high: 1, medium: 0, low: 0, info: 0 });
  });
});

describe('SARIF output', () => {
  const result = sampleResult([
    f('SS-TLS-001', 'critical', { evidence: 'notAfter=2026-01-01' }),
    f('SS-HDR-001', 'high'),
    f('SS-CSP-001', 'medium'),
    f('SS-HDR-007', 'low'),
    f('SS-SECTXT-007', 'info'),
  ]);

  test('top-level structure', () => {
    const sarif = buildSarif([result]);
    assert.equal(sarif.$schema, SARIF_SCHEMA);
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs.length, 1);
    const driver = sarif.runs[0].tool.driver;
    assert.equal(driver.name, 'surface-sentry');
    assert.equal(driver.version, VERSION);
    assert.equal(driver.informationUri, 'https://github.com/biblicalman1611/surface-sentry');
    assert.equal(driver.rules.length, RULES.length);
  });

  test('every rule carries the fields GitHub code scanning reads', () => {
    for (const rule of buildSarif([result]).runs[0].tool.driver.rules) {
      assert.ok(rule.id && rule.name && rule.shortDescription.text && rule.fullDescription.text && rule.helpUri);
      assert.ok(['error', 'warning', 'note'].includes(rule.defaultConfiguration.level));
      assert.ok(rule.properties.tags.includes('security'));
      assert.match(rule.properties['security-severity'], /^\d\.\d$/);
    }
  });

  test('levels map from severities', () => {
    assert.equal(sarifLevel('critical'), 'error');
    assert.equal(sarifLevel('high'), 'error');
    assert.equal(sarifLevel('medium'), 'warning');
    assert.equal(sarifLevel('low'), 'note');
    assert.equal(sarifLevel('info'), 'note');
    const levels = buildSarif([result]).runs[0].results.map((r) => r.level);
    assert.deepEqual(levels, ['error', 'error', 'warning', 'note', 'note']);
  });

  test('ruleIndex points at the matching rule', () => {
    const sarif = buildSarif([result]);
    const rules = sarif.runs[0].tool.driver.rules;
    for (const r of sarif.runs[0].results) {
      assert.equal(rules[r.ruleIndex].id, r.ruleId);
    }
  });

  test('without an artifact, results carry logical locations only', () => {
    const r = buildSarif([result]).runs[0].results[0];
    assert.equal(r.locations.length, 1);
    assert.equal('physicalLocation' in r.locations[0], false);
    assert.deepEqual(r.locations[0].logicalLocations[0], {
      name: 'header:test',
      fullyQualifiedName: 'www.example.com/header:test',
      kind: 'resource',
    });
  });

  test('--sarif-artifact adds a physical location', () => {
    const r = buildSarif([result], { artifact: './infra/site.tf' }).runs[0].results[0];
    assert.deepEqual(r.locations[0].physicalLocation, { artifactLocation: { uri: 'infra/site.tf' }, region: { startLine: 1 } });
  });

  test('fingerprints are stable per rule and location, and differ between rules', () => {
    const a = buildSarif([result]).runs[0].results;
    const b = buildSarif([result]).runs[0].results;
    assert.deepEqual(a.map((r) => r.partialFingerprints), b.map((r) => r.partialFingerprints));
    const prints = a.map((r) => r.partialFingerprints['surfaceSentry/v1']);
    assert.equal(new Set(prints).size, prints.length);
    assert.match(prints[0], /^[0-9a-f]{32}$/);
  });

  test('message text includes evidence and remediation', () => {
    const r = buildSarif([result]).runs[0].results[0];
    assert.match(r.message.text, /Evidence: notAfter=2026-01-01/);
    assert.match(r.message.text, /Remediation: Do the thing\./);
  });

  test('an empty run is still valid SARIF', () => {
    const sarif = JSON.parse(renderSarif([sampleResult([])]));
    assert.deepEqual(sarif.runs[0].results, []);
  });

  test('several targets are merged into one run', () => {
    const other = sampleResult([f('SS-HDR-001', 'high')]);
    other.host = 'other.example.com';
    assert.equal(buildSarif([result, other]).runs[0].results.length, 6);
  });
});

describe('text, markdown, and JSON reports', () => {
  const result = sampleResult([f('SS-HDR-001', 'high', { evidence: 'a | b' }), f('SS-HDR-007', 'low')]);

  test('text report without color contains no escape codes', () => {
    const text = renderText([result], { color: false });
    assert.equal(text.includes('\u001b['), false);
    assert.match(text, /Grade: {3}C \(score 77\/100\)/);
    assert.match(text, /\[HIGH\] SS-HDR-001/);
    assert.match(text, /Fix: Do the thing\./);
    assert.match(text, /TLS 1\.0\/1\.1: rejected by server/);
    assert.ok(text.endsWith('\n'));
  });

  test('text report with color uses escape codes', () => {
    assert.equal(renderText([result], { color: true }).includes('\u001b[31m'), true);
  });

  test('text report says "not tested" rather than passing an untested probe', () => {
    const untested = sampleResult([]);
    untested.tls.legacyProtocols = { status: 'not-tested', reason: 'local TLS library cannot offer TLS 1.0/1.1' };
    assert.match(renderText([untested]), /TLS 1\.0\/1\.1: not tested \(local TLS library/);
  });

  test('text report for an incomplete audit shows no grade', () => {
    const broken = sampleResult([]);
    broken.error = 'could not fetch https://www.example.com/: ECONNREFUSED';
    broken.grade = null;
    broken.score = null;
    broken.http = null;
    assert.match(renderText([broken]), /not graded \(audit incomplete\)/);
  });

  test('markdown report has a findings table and escapes pipes', () => {
    const md = renderMarkdown([result], { now: new Date('2026-06-01T00:00:00Z') });
    assert.match(md, /^# surface-sentry report/);
    assert.match(md, /\*\*Grade C\*\* \(score 77\/100\)/);
    assert.match(md, /\| HIGH \| SS-HDR-001 \|/);
    assert.match(md, /a \\\| b/);
    assert.match(md, /Generated 2026-06-01T00:00:00\.000Z/);
  });

  test('markdown report with no findings says so', () => {
    assert.match(renderMarkdown([sampleResult([])]), /No findings\./);
  });

  test('JSON report is a stable envelope', () => {
    const report = JSON.parse(renderJson([result], { now: new Date('2026-06-01T00:00:00Z') }));
    assert.deepEqual(Object.keys(report), ['tool', 'generatedAt', 'results']);
    assert.equal(report.generatedAt, '2026-06-01T00:00:00.000Z');
    assert.equal(report.results[0].grade, 'C');
    assert.equal(report.results[0].findings[0].ruleId, 'SS-HDR-001');
    assert.equal(buildJsonReport([result]).tool.version, VERSION);
  });

  test('no report output contains non-ASCII characters', () => {
    for (const out of [renderText([result]), renderMarkdown([result]), renderJson([result]), renderSarif([result])]) {
      // eslint-disable-next-line no-control-regex
      assert.equal(/[^\x00-\x7F]/.test(out), false);
    }
  });
});
