import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateCors, corsProbeFromResponse, PROBE_ORIGIN, NULL_ORIGIN } from '../src/cors.js';

const ids = (findings) => findings.map((f) => f.ruleId).sort();
const probe = (origin, allowOrigin, allowCredentials = null) => ({ origin, allowOrigin, allowCredentials });

describe('evaluateCors', () => {
  test('the probe origin uses the reserved .example TLD', () => {
    assert.match(PROBE_ORIGIN, /^https:\/\/[a-z-]+\.example$/);
  });

  test('no CORS headers means no findings', () => {
    assert.deepEqual(evaluateCors([probe(PROBE_ORIGIN, null), probe(NULL_ORIGIN, null)]).findings, []);
  });

  test('arbitrary origin reflected with credentials is high', () => {
    const { findings } = evaluateCors([probe(PROBE_ORIGIN, PROBE_ORIGIN, 'true')]);
    assert.deepEqual(ids(findings), ['SS-CORS-001']);
    assert.equal(findings[0].severity, 'high');
    assert.match(findings[0].evidence, /sent Origin: https:\/\/surface-sentry-probe\.example/);
  });

  test('credentials flag is matched case-insensitively', () => {
    assert.deepEqual(ids(evaluateCors([probe(PROBE_ORIGIN, PROBE_ORIGIN, 'TRUE')]).findings), ['SS-CORS-001']);
  });

  test('arbitrary origin reflected without credentials is low', () => {
    const { findings } = evaluateCors([probe(PROBE_ORIGIN, PROBE_ORIGIN), probe(NULL_ORIGIN, 'null')]);
    assert.deepEqual(ids(findings), ['SS-CORS-002']);
    assert.equal(findings[0].severity, 'low');
  });

  test('credentials "false" does not count as credentials', () => {
    assert.deepEqual(ids(evaluateCors([probe(PROBE_ORIGIN, PROBE_ORIGIN, 'false')]).findings), ['SS-CORS-002']);
  });

  test('wildcard alone is not a finding', () => {
    assert.deepEqual(evaluateCors([probe(PROBE_ORIGIN, '*'), probe(NULL_ORIGIN, '*')]).findings, []);
  });

  test('wildcard with credentials is medium and reported once', () => {
    const { findings } = evaluateCors([probe(PROBE_ORIGIN, '*', 'true'), probe(NULL_ORIGIN, '*', 'true')]);
    assert.deepEqual(ids(findings), ['SS-CORS-003']);
    assert.equal(findings[0].severity, 'medium');
  });

  test('null origin with credentials is high', () => {
    const { findings } = evaluateCors([probe(PROBE_ORIGIN, null), probe(NULL_ORIGIN, 'null', 'true')]);
    assert.deepEqual(ids(findings), ['SS-CORS-004']);
    assert.equal(findings[0].severity, 'high');
  });

  test('a fixed allow-listed origin is not a finding', () => {
    const fixed = 'https://app.example.com';
    assert.deepEqual(evaluateCors([probe(PROBE_ORIGIN, fixed, 'true'), probe(NULL_ORIGIN, fixed, 'true')]).findings, []);
  });

  test('a full reflector triggers both the arbitrary and the null rule', () => {
    const { findings } = evaluateCors([probe(PROBE_ORIGIN, PROBE_ORIGIN, 'true'), probe(NULL_ORIGIN, 'null', 'true')]);
    assert.deepEqual(ids(findings), ['SS-CORS-001', 'SS-CORS-004']);
  });

  test('handles an empty probe list', () => {
    assert.deepEqual(evaluateCors([]).findings, []);
    assert.deepEqual(evaluateCors(undefined).findings, []);
  });
});

describe('corsProbeFromResponse', () => {
  test('extracts the relevant headers', () => {
    const result = corsProbeFromResponse(PROBE_ORIGIN, {
      headers: { 'access-control-allow-origin': [PROBE_ORIGIN], 'access-control-allow-credentials': ['true'], vary: ['Origin'] },
    });
    assert.deepEqual(result, { origin: PROBE_ORIGIN, allowOrigin: PROBE_ORIGIN, allowCredentials: 'true', vary: 'Origin' });
  });
  test('absent headers become null', () => {
    assert.deepEqual(corsProbeFromResponse('null', { headers: {} }), { origin: 'null', allowOrigin: null, allowCredentials: null, vary: null });
  });
});
