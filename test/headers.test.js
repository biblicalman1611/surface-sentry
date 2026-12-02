import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import {
  parseHsts,
  evaluateHsts,
  evaluateClickjacking,
  evaluateContentTypeOptions,
  evaluateReferrerPolicy,
  evaluatePermissionsPolicy,
  evaluateDisclosure,
  evaluateHeaders,
} from '../src/headers.js';
import { parseCsp } from '../src/csp.js';

const ids = (findings) => findings.map((f) => f.ruleId);
const one = (findings, ruleId) => findings.find((f) => f.ruleId === ruleId);

describe('parseHsts', () => {
  test('parses a standard header', () => {
    assert.deepEqual(parseHsts('max-age=31536000; includeSubDomains; preload'), {
      maxAge: 31536000,
      includeSubDomains: true,
      preload: true,
      valid: true,
    });
  });

  test('accepts a quoted max-age (RFC 6797 section 6.1)', () => {
    assert.equal(parseHsts('max-age="15552000"').maxAge, 15552000);
  });

  test('directive names are case-insensitive and whitespace tolerant', () => {
    const hsts = parseHsts('  MAX-AGE = 600 ;INCLUDESUBDOMAINS ');
    assert.equal(hsts.maxAge, 600);
    assert.equal(hsts.includeSubDomains, true);
  });

  test('missing or non-numeric max-age is invalid', () => {
    assert.equal(parseHsts('includeSubDomains').valid, false);
    assert.equal(parseHsts('max-age=abc').valid, false);
    assert.equal(parseHsts('max-age=-1').valid, false);
    assert.equal(parseHsts(undefined).valid, false);
  });

  test('a repeated directive keeps the first occurrence', () => {
    assert.equal(parseHsts('max-age=100; max-age=31536000').maxAge, 100);
  });

  test('unknown directives are ignored', () => {
    const hsts = parseHsts('max-age=31536000; future-directive=1');
    assert.equal(hsts.valid, true);
    assert.equal(hsts.maxAge, 31536000);
  });
});

describe('evaluateHsts', () => {
  const run = (value, ctx = { isHttps: true }) =>
    evaluateHsts(value === null ? {} : { 'strict-transport-security': Array.isArray(value) ? value : [value] }, ctx).findings;

  test('missing header on HTTPS is high', () => {
    const findings = run(null);
    assert.deepEqual(ids(findings), ['SS-HDR-001']);
    assert.equal(findings[0].severity, 'high');
  });

  test('header is not evaluated over plain HTTP', () => {
    const result = evaluateHsts({}, { isHttps: false });
    assert.deepEqual(result.findings, []);
    assert.match(result.skipped, /HTTPS/);
  });

  test('max-age=0 is high', () => {
    const f = one(run('max-age=0'), 'SS-HDR-002');
    assert.equal(f.severity, 'high');
    assert.match(f.title, /disables/);
  });

  test('max-age=0 does not also complain about includeSubDomains', () => {
    assert.deepEqual(ids(run('max-age=0')), ['SS-HDR-002']);
  });

  test('invalid header is high and stops further checks', () => {
    const findings = run('includeSubDomains; preload');
    assert.deepEqual(ids(findings), ['SS-HDR-002']);
    assert.equal(findings[0].severity, 'high');
  });

  test('under 180 days is medium, boundary at 15552000', () => {
    assert.equal(one(run('max-age=15551999; includeSubDomains'), 'SS-HDR-002').severity, 'medium');
    assert.equal(one(run('max-age=15552000; includeSubDomains'), 'SS-HDR-002').severity, 'low');
  });

  test('under one year is low, boundary at 31536000', () => {
    assert.equal(one(run('max-age=31535999; includeSubDomains'), 'SS-HDR-002').severity, 'low');
    assert.deepEqual(run('max-age=31536000; includeSubDomains'), []);
  });

  test('missing includeSubDomains is low', () => {
    const findings = run('max-age=63072000');
    assert.deepEqual(ids(findings), ['SS-HDR-003']);
    assert.equal(findings[0].severity, 'low');
  });

  test('preload without the preload requirements is flagged', () => {
    assert.ok(one(run('max-age=31536000; preload'), 'SS-HDR-004'));
    assert.ok(one(run('max-age=86400; includeSubDomains; preload'), 'SS-HDR-004'));
    assert.equal(one(run('max-age=31536000; includeSubDomains; preload'), 'SS-HDR-004'), undefined);
  });

  test('only the first of several header lines is processed', () => {
    const findings = run(['max-age=0', 'max-age=31536000; includeSubDomains']);
    const f = one(findings, 'SS-HDR-002');
    assert.equal(f.severity, 'high');
    assert.match(f.evidence, /duplicate header line/);
  });
});

describe('evaluateClickjacking', () => {
  const run = (xfo, csp) =>
    evaluateClickjacking(xfo === null ? {} : { 'x-frame-options': Array.isArray(xfo) ? xfo : [xfo] }, csp ? [parseCsp(csp)] : []);

  test('neither header present is medium', () => {
    const { findings, protectedBy } = run(null);
    assert.deepEqual(ids(findings), ['SS-HDR-005']);
    assert.equal(findings[0].severity, 'medium');
    assert.equal(protectedBy, null);
  });

  test('DENY and SAMEORIGIN protect, case-insensitively', () => {
    assert.deepEqual(run('DENY').findings, []);
    assert.deepEqual(run('sameorigin').findings, []);
    assert.equal(run('DENY').protectedBy, 'x-frame-options');
  });

  test('frame-ancestors alone protects', () => {
    const result = run(null, "frame-ancestors 'self'");
    assert.deepEqual(result.findings, []);
    assert.equal(result.protectedBy, 'frame-ancestors');
  });

  test('ALLOW-FROM is deprecated and does not count as protection', () => {
    const { findings } = run('ALLOW-FROM https://partner.example');
    assert.deepEqual(ids(findings).sort(), ['SS-HDR-005', 'SS-HDR-006']);
    assert.equal(one(findings, 'SS-HDR-006').severity, 'low');
    assert.match(one(findings, 'SS-HDR-006').title, /ALLOW-FROM/);
  });

  test('ALLOW-FROM with frame-ancestors only reports the deprecation', () => {
    assert.deepEqual(ids(run('ALLOW-FROM https://partner.example', "frame-ancestors https://partner.example").findings), ['SS-HDR-006']);
  });

  test('conflicting duplicate values are invalid', () => {
    const { findings } = run(['DENY', 'SAMEORIGIN']);
    assert.ok(one(findings, 'SS-HDR-006'));
    assert.match(one(findings, 'SS-HDR-006').title, /invalid or conflicting/);
  });

  test('identical duplicate values are accepted', () => {
    assert.deepEqual(run(['DENY', 'DENY']).findings, []);
  });

  test('wildcard frame-ancestors is left to the CSP rule, not double reported', () => {
    assert.deepEqual(run(null, 'frame-ancestors *').findings, []);
  });
});

describe('simple headers', () => {
  test('nosniff present, missing, and wrong', () => {
    assert.deepEqual(evaluateContentTypeOptions({ 'x-content-type-options': ['NoSniff'] }).findings, []);
    assert.deepEqual(ids(evaluateContentTypeOptions({}).findings), ['SS-HDR-007']);
    const wrong = evaluateContentTypeOptions({ 'x-content-type-options': ['sniff'] }).findings;
    assert.match(wrong[0].title, /invalid value/);
  });

  test('referrer policy: missing is low', () => {
    const { findings, effective } = evaluateReferrerPolicy({});
    assert.deepEqual(ids(findings), ['SS-HDR-008']);
    assert.equal(effective, null);
  });

  test('referrer policy: unsafe values are flagged', () => {
    assert.deepEqual(ids(evaluateReferrerPolicy({ 'referrer-policy': ['unsafe-url'] }).findings), ['SS-HDR-009']);
    assert.deepEqual(ids(evaluateReferrerPolicy({ 'referrer-policy': ['no-referrer-when-downgrade'] }).findings), ['SS-HDR-009']);
  });

  test('referrer policy: the last valid token wins', () => {
    const good = evaluateReferrerPolicy({ 'referrer-policy': ['unsafe-url, strict-origin-when-cross-origin'] });
    assert.equal(good.effective, 'strict-origin-when-cross-origin');
    assert.deepEqual(good.findings, []);
    const bad = evaluateReferrerPolicy({ 'referrer-policy': ['no-referrer', 'unsafe-url'] });
    assert.equal(bad.effective, 'unsafe-url');
    assert.deepEqual(ids(bad.findings), ['SS-HDR-009']);
  });

  test('referrer policy: unknown tokens are skipped', () => {
    const result = evaluateReferrerPolicy({ 'referrer-policy': ['same-origin, some-future-policy'] });
    assert.equal(result.effective, 'same-origin');
    const none = evaluateReferrerPolicy({ 'referrer-policy': ['bogus'] });
    assert.match(none.findings[0].title, /no valid value/);
  });

  test('permissions policy missing is low', () => {
    assert.deepEqual(ids(evaluatePermissionsPolicy({}).findings), ['SS-HDR-010']);
    assert.deepEqual(evaluatePermissionsPolicy({ 'permissions-policy': ['camera=()'] }).findings, []);
  });

  test('version disclosure', () => {
    assert.deepEqual(evaluateDisclosure({ server: ['nginx'] }).findings, []);
    assert.deepEqual(ids(evaluateDisclosure({ server: ['nginx/1.25.3'] }).findings), ['SS-HDR-011']);
    const many = evaluateDisclosure({
      server: ['Apache/2.4.58 (Ubuntu)'],
      'x-powered-by': ['PHP/8.2.1'],
      'x-aspnet-version': ['4.0.30319'],
    }).findings;
    assert.equal(many.length, 3);
    assert.ok(many.every((f) => f.severity === 'low'));
  });
});

describe('evaluateHeaders', () => {
  test('a hardened response has no findings', () => {
    const result = evaluateHeaders(
      {
        'strict-transport-security': ['max-age=63072000; includeSubDomains; preload'],
        'content-security-policy': ["default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"],
        'x-frame-options': ['DENY'],
        'x-content-type-options': ['nosniff'],
        'referrer-policy': ['strict-origin-when-cross-origin'],
        'permissions-policy': ['camera=(), microphone=()'],
        server: ['cloudfront'],
      },
      { host: 'www.example.com', isHttps: true },
    );
    assert.deepEqual(result.findings, []);
    assert.equal(result.framingProtection, 'x-frame-options');
    assert.equal(result.hsts.preload, true);
  });

  test('an empty response reports each missing control exactly once', () => {
    const result = evaluateHeaders({}, { host: 'www.example.com', isHttps: true });
    assert.deepEqual(ids(result.findings).sort(), ['SS-CSP-001', 'SS-HDR-001', 'SS-HDR-005', 'SS-HDR-007', 'SS-HDR-008', 'SS-HDR-010']);
    for (const finding of result.findings) {
      assert.equal(finding.location.target, 'www.example.com');
      assert.ok(finding.remediation.length > 0, `${finding.ruleId} has remediation`);
    }
  });
});

describe('evaluateHeaders on a redirect response', () => {
  test('only transport-level checks run when the response is not a document', async () => {
    const { evaluateHeaders } = await import('../src/headers.js');
    const result = evaluateHeaders({ server: ['nginx/1.25.3'] }, { host: 'example.com', isHttps: true, isDocument: false });
    assert.deepEqual(result.findings.map((f) => f.ruleId).sort(), ['SS-HDR-001', 'SS-HDR-011']);
    assert.equal(result.documentChecksSkipped, true);
  });

  test('a redirect with HSTS and no version disclosure is clean', async () => {
    const { evaluateHeaders } = await import('../src/headers.js');
    const result = evaluateHeaders(
      { 'strict-transport-security': ['max-age=31536000; includeSubDomains'], location: ['https://www.example.com/'] },
      { host: 'example.com', isHttps: true, isDocument: false },
    );
    assert.deepEqual(result.findings, []);
  });
});
