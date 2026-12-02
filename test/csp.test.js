import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { parseCsp, splitPolicies, analyzePolicy, evaluateCsp, effectiveScriptSources } from '../src/csp.js';

const ids = (findings) => findings.map((f) => f.ruleId).sort();
const one = (findings, ruleId) => findings.find((f) => f.ruleId === ruleId);
const analyze = (value) => analyzePolicy(parseCsp(value), 'example.com');

describe('parseCsp', () => {
  test('splits directives and sources', () => {
    const policy = parseCsp("default-src 'self'; script-src 'self' https://cdn.example.com;  img-src *");
    assert.deepEqual([...policy.keys()], ['default-src', 'script-src', 'img-src']);
    assert.deepEqual(policy.get('script-src'), ["'self'", 'https://cdn.example.com']);
  });

  test('directive names are lower-cased and the first duplicate wins', () => {
    const policy = parseCsp("Script-Src 'none'; script-src *");
    assert.deepEqual(policy.get('script-src'), ["'none'"]);
  });

  test('tolerates empty segments and a directive with no sources', () => {
    const policy = parseCsp(';; upgrade-insecure-requests ;');
    assert.deepEqual(policy.get('upgrade-insecure-requests'), []);
    assert.equal(parseCsp(undefined).size, 0);
  });

  test('splitPolicies separates header lines and comma-joined policies', () => {
    assert.deepEqual(splitPolicies(["default-src 'self', script-src 'none'", "img-src 'self'"]), [
      "default-src 'self'",
      "script-src 'none'",
      "img-src 'self'",
    ]);
    assert.deepEqual(splitPolicies(undefined), []);
  });
});

describe('effective script sources', () => {
  test('script-src wins over default-src', () => {
    assert.equal(effectiveScriptSources(parseCsp("default-src *; script-src 'self'")).directive, 'script-src');
  });
  test('falls back to default-src', () => {
    const eff = effectiveScriptSources(parseCsp("default-src 'self'"));
    assert.equal(eff.directive, 'default-src');
    assert.deepEqual(eff.sources, ["'self'"]);
  });
  test('null when neither is set', () => {
    assert.equal(effectiveScriptSources(parseCsp("img-src 'self'")), null);
  });
});

describe('analyzePolicy', () => {
  test('a strict policy is clean', () => {
    assert.deepEqual(analyze("default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'"), []);
  });

  test("'unsafe-inline' in script-src is high", () => {
    const f = one(analyze("script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'"), 'SS-CSP-003');
    assert.equal(f.severity, 'high');
  });

  test("'unsafe-inline' inherited from default-src is high", () => {
    const f = one(analyze("default-src 'self' 'unsafe-inline'; base-uri 'self'"), 'SS-CSP-003');
    assert.equal(f.severity, 'high');
    assert.match(f.evidence, /^default-src/);
  });

  test("script-src without 'unsafe-inline' shields a loose default-src", () => {
    assert.equal(one(analyze("default-src 'unsafe-inline'; script-src 'self'; base-uri 'self'"), 'SS-CSP-003'), undefined);
  });

  test('a nonce neutralizes unsafe-inline (info)', () => {
    const f = one(analyze("script-src 'nonce-r4nd0m' 'unsafe-inline'; object-src 'none'; base-uri 'none'"), 'SS-CSP-003');
    assert.equal(f.severity, 'info');
  });

  test('a hash neutralizes unsafe-inline (info)', () => {
    const f = one(analyze("script-src 'sha256-AbCd=' 'unsafe-inline'; object-src 'none'; base-uri 'none'"), 'SS-CSP-003');
    assert.equal(f.severity, 'info');
  });

  test("'strict-dynamic' downgrades broad sources and unsafe-inline to info", () => {
    const findings = analyze("script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none'");
    assert.equal(one(findings, 'SS-CSP-003').severity, 'info');
    assert.equal(one(findings, 'SS-CSP-005').severity, 'info');
  });

  test("'unsafe-eval' is medium", () => {
    assert.equal(one(analyze("script-src 'self' 'unsafe-eval'; object-src 'none'; base-uri 'none'"), 'SS-CSP-004').severity, 'medium');
  });

  test('wildcard and scheme sources in script-src are high', () => {
    for (const source of ['*', 'https:', 'http:', 'data:']) {
      const f = one(analyze(`script-src 'self' ${source}; object-src 'none'; base-uri 'none'`), 'SS-CSP-005');
      assert.ok(f, `expected a finding for ${source}`);
      assert.equal(f.severity, 'high');
    }
  });

  test('a host wildcard such as https://*.example.com is not treated as a full wildcard', () => {
    assert.equal(one(analyze("script-src https://*.example.com; object-src 'none'; base-uri 'none'"), 'SS-CSP-005'), undefined);
  });

  test('object-src: missing with no default-src is low', () => {
    const f = one(analyze("script-src 'self'; base-uri 'none'"), 'SS-CSP-006');
    assert.equal(f.severity, 'low');
  });

  test('object-src: a restrictive default-src is enough', () => {
    assert.equal(one(analyze("default-src 'self'; base-uri 'none'"), 'SS-CSP-006'), undefined);
  });

  test('object-src: a wildcard default-src is not enough', () => {
    assert.ok(one(analyze('default-src *; base-uri self'), 'SS-CSP-006'));
  });

  test('base-uri does not inherit from default-src', () => {
    assert.ok(one(analyze("default-src 'none'"), 'SS-CSP-007'));
  });

  test('no script restriction at all is medium', () => {
    const findings = analyze("img-src 'self'; frame-ancestors 'none'");
    assert.equal(one(findings, 'SS-CSP-008').severity, 'medium');
  });

  test('frame-ancestors wildcard is medium', () => {
    assert.equal(one(analyze("default-src 'self'; base-uri 'none'; frame-ancestors *"), 'SS-CSP-009').severity, 'medium');
    assert.equal(one(analyze("default-src 'self'; base-uri 'none'; frame-ancestors 'self'"), 'SS-CSP-009'), undefined);
  });
});

describe('evaluateCsp', () => {
  test('no CSP at all is medium', () => {
    const result = evaluateCsp({});
    assert.deepEqual(ids(result.findings), ['SS-CSP-001']);
    assert.equal(result.findings[0].severity, 'medium');
  });

  test('report-only without an enforcing policy is low and replaces the missing finding', () => {
    const result = evaluateCsp({ 'content-security-policy-report-only': ["default-src 'self'"] });
    assert.deepEqual(ids(result.findings), ['SS-CSP-002']);
    assert.equal(result.findings[0].severity, 'low');
  });

  test('report-only alongside an enforcing policy is not flagged', () => {
    const result = evaluateCsp({
      'content-security-policy': ["default-src 'none'; script-src 'self'; base-uri 'none'"],
      'content-security-policy-report-only': ["default-src 'none'"],
    });
    assert.deepEqual(result.findings, []);
  });

  test('two policies: a weakness present in only one is not effective', () => {
    const result = evaluateCsp({
      'content-security-policy': [
        "script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'",
        "script-src 'self'; object-src 'none'; base-uri 'none'",
      ],
    });
    assert.deepEqual(result.findings, []);
    assert.equal(result.policies.length, 2);
  });

  test('two policies: a weakness present in both is reported once', () => {
    const result = evaluateCsp({
      'content-security-policy': [
        "script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'",
        "script-src 'unsafe-inline' https://cdn.example.com; object-src 'none'; base-uri 'none'",
      ],
    });
    assert.deepEqual(ids(result.findings), ['SS-CSP-003']);
  });

  test('two policies: the less severe variant decides the severity', () => {
    const result = evaluateCsp({
      'content-security-policy': [
        "script-src 'unsafe-inline'; object-src 'none'; base-uri 'none'",
        "script-src 'nonce-abc' 'unsafe-inline'; object-src 'none'; base-uri 'none'",
      ],
    });
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].severity, 'info');
  });
});
