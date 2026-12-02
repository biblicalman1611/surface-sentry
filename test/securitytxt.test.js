import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { parseSecurityTxt, stripPgpArmor, evaluateSecurityTxt, fetchSecurityTxt, looksLikeHtml } from '../src/securitytxt.js';

const fixtures = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures');
const fixture = (name) => readFileSync(path.join(fixtures, name), 'utf8');
const ids = (findings) => findings.map((f) => f.ruleId).sort();
const one = (findings, ruleId) => findings.find((f) => f.ruleId === ruleId);

const NOW = new Date('2026-06-01T00:00:00Z');
const URL_OK = 'https://example.com/.well-known/security.txt';
const doc = (body, extra = {}) => ({ found: true, url: URL_OK, legacy: false, contentType: 'text/plain; charset=utf-8', body, ...extra });

describe('parseSecurityTxt', () => {
  test('parses every RFC 9116 field and keeps repeats', () => {
    const parsed = parseSecurityTxt(fixture('security-valid.txt'));
    assert.equal(parsed.signed, false);
    assert.deepEqual(parsed.fields.contact, ['mailto:security@example.com', 'https://example.com/security/report']);
    assert.deepEqual(parsed.fields.expires, ['2026-12-31T23:59:59Z']);
    assert.deepEqual(parsed.fields['preferred-languages'], ['en, sv']);
    assert.deepEqual(parsed.fields.canonical, ['https://example.com/.well-known/security.txt']);
    assert.equal(parsed.fieldCount, 8);
  });

  test('field names are case-insensitive, comments and blanks are skipped', () => {
    const parsed = parseSecurityTxt('# comment\r\n\r\nCONTACT: mailto:a@example.com\r\nexpires: 2027-01-01T00:00:00Z\r\nX-Custom: 1\r\n');
    assert.deepEqual(parsed.fields.contact, ['mailto:a@example.com']);
    assert.deepEqual(parsed.fields.expires, ['2027-01-01T00:00:00Z']);
    assert.deepEqual(parsed.unknown, ['x-custom']);
  });

  test('strips a PGP cleartext signature and ignores the signature block', () => {
    const parsed = parseSecurityTxt(fixture('security-signed.txt'));
    assert.equal(parsed.signed, true);
    assert.deepEqual(parsed.fields.contact, ['mailto:security@example.org']);
    assert.deepEqual(parsed.fields.expires, ['2026-09-30T00:00:00Z']);
    assert.deepEqual(parsed.fields.canonical, ['https://example.org/.well-known/security.txt']);
  });

  test('stripPgpArmor undoes dash escaping and leaves unsigned text alone', () => {
    const stripped = stripPgpArmor(fixture('security-signed.txt'));
    assert.equal(stripped.signed, true);
    assert.match(stripped.text, /^-----dash-escaped line/m);
    assert.equal(stripped.text.includes('BEGIN PGP'), false);
    assert.deepEqual(stripPgpArmor('Contact: x'), { signed: false, text: 'Contact: x' });
  });

  test('empty input yields no fields', () => {
    assert.equal(parseSecurityTxt('').fieldCount, 0);
    assert.equal(parseSecurityTxt(undefined).fieldCount, 0);
  });
});

describe('looksLikeHtml', () => {
  test('detects HTML by content type or by body', () => {
    assert.equal(looksLikeHtml('Contact: x', 'text/html; charset=utf-8'), true);
    assert.equal(looksLikeHtml(fixture('soft-404.html'), 'text/plain'), true);
    assert.equal(looksLikeHtml('Contact: mailto:a@example.com', 'text/plain'), false);
  });
});

describe('evaluateSecurityTxt', () => {
  test('a valid file has no findings', () => {
    const result = evaluateSecurityTxt(doc(fixture('security-valid.txt')), NOW, { host: 'example.com' });
    assert.equal(result.status, 'found');
    assert.deepEqual(result.findings, []);
    assert.equal(result.expires, '2026-12-31T23:59:59.000Z');
  });

  test('not found is low, with a usable remediation', () => {
    const result = evaluateSecurityTxt({ found: false }, NOW, { host: 'example.com' });
    assert.equal(result.status, 'missing');
    assert.deepEqual(ids(result.findings), ['SS-SECTXT-001']);
    assert.equal(result.findings[0].severity, 'low');
    assert.match(result.findings[0].remediation, /Contact: mailto:security@example\.com/);
  });

  test('an HTML soft-404 is treated as missing', () => {
    const result = evaluateSecurityTxt(doc(fixture('soft-404.html'), { contentType: 'text/html' }), NOW);
    assert.deepEqual(ids(result.findings), ['SS-SECTXT-001']);
  });

  test('a text body with no recognized fields is treated as missing', () => {
    assert.deepEqual(ids(evaluateSecurityTxt(doc('hello world\n'), NOW).findings), ['SS-SECTXT-001']);
  });

  test('wrong content type is low', () => {
    const result = evaluateSecurityTxt(doc(fixture('security-valid.txt'), { contentType: 'application/octet-stream' }), NOW);
    assert.deepEqual(ids(result.findings), ['SS-SECTXT-002']);
  });

  test('missing Contact is medium', () => {
    const f = one(evaluateSecurityTxt(doc('Expires: 2026-12-01T00:00:00Z\n'), NOW).findings, 'SS-SECTXT-003');
    assert.equal(f.severity, 'medium');
  });

  test('missing Expires is low', () => {
    const findings = evaluateSecurityTxt(doc('Contact: mailto:a@example.com\n'), NOW).findings;
    assert.deepEqual(ids(findings), ['SS-SECTXT-004']);
    assert.match(findings[0].title, /no Expires/);
  });

  test('multiple Expires fields are flagged', () => {
    const body = 'Contact: mailto:a@example.com\nExpires: 2026-12-01T00:00:00Z\nExpires: 2027-01-01T00:00:00Z\n';
    const findings = evaluateSecurityTxt(doc(body), NOW).findings;
    assert.deepEqual(ids(findings), ['SS-SECTXT-004']);
    assert.match(findings[0].title, /more than one/);
  });

  test('unparseable Expires is flagged', () => {
    const findings = evaluateSecurityTxt(doc('Contact: mailto:a@example.com\nExpires: next tuesday\n'), NOW).findings;
    assert.match(one(findings, 'SS-SECTXT-004').title, /not a valid timestamp/);
  });

  test('expired is medium', () => {
    const findings = evaluateSecurityTxt(doc('Contact: mailto:a@example.com\nExpires: 2026-05-31T23:59:59Z\n'), NOW).findings;
    assert.deepEqual(ids(findings), ['SS-SECTXT-005']);
    assert.equal(findings[0].severity, 'medium');
  });

  test('expiring within 30 days is low; 30 days out is fine', () => {
    const soon = evaluateSecurityTxt(doc('Contact: mailto:a@example.com\nExpires: 2026-06-30T23:00:00Z\n'), NOW).findings;
    assert.deepEqual(ids(soon), ['SS-SECTXT-006']);
    assert.match(soon[0].title, /29 day/);
    const fine = evaluateSecurityTxt(doc('Contact: mailto:a@example.com\nExpires: 2026-07-01T00:00:00Z\n'), NOW).findings;
    assert.deepEqual(fine, []);
  });

  test('more than a year out is informational', () => {
    const findings = evaluateSecurityTxt(doc('Contact: mailto:a@example.com\nExpires: 2028-01-01T00:00:00Z\n'), NOW).findings;
    assert.deepEqual(ids(findings), ['SS-SECTXT-007']);
    assert.equal(findings[0].severity, 'info');
  });

  test('legacy path only is low', () => {
    const result = evaluateSecurityTxt(
      doc('Contact: mailto:a@example.com\nExpires: 2026-12-01T00:00:00Z\n', { legacy: true, url: 'https://example.com/security.txt' }),
      NOW,
    );
    assert.deepEqual(ids(result.findings), ['SS-SECTXT-008']);
    assert.equal(result.legacy, true);
  });

  test('Canonical mismatch is low; a matching entry among several is fine', () => {
    const mismatch = 'Contact: mailto:a@example.com\nExpires: 2026-12-01T00:00:00Z\nCanonical: https://www.example.net/.well-known/security.txt\n';
    assert.deepEqual(ids(evaluateSecurityTxt(doc(mismatch), NOW).findings), ['SS-SECTXT-009']);
    const match = `${mismatch}Canonical: https://EXAMPLE.com/.well-known/security.txt\n`;
    assert.deepEqual(evaluateSecurityTxt(doc(match), NOW).findings, []);
  });

  test('a signed file is reported as signed', () => {
    const result = evaluateSecurityTxt(doc(fixture('security-signed.txt'), { url: 'https://example.org/.well-known/security.txt' }), NOW);
    assert.equal(result.signed, true);
    assert.deepEqual(result.findings, []);
  });
});

describe('fetchSecurityTxt', () => {
  const response = (url, statusCode, body, contentType = 'text/plain') => ({
    url,
    statusCode,
    headers: { 'content-type': [contentType] },
    body,
  });

  test('prefers the well-known path', async () => {
    const calls = [];
    const requestFn = async (url) => {
      calls.push(url);
      return response(url, 200, 'Contact: mailto:a@example.com\n');
    };
    const result = await fetchSecurityTxt('https://example.com', {}, requestFn);
    assert.deepEqual(calls, ['https://example.com/.well-known/security.txt']);
    assert.equal(result.found, true);
    assert.equal(result.legacy, false);
  });

  test('falls back to the legacy path', async () => {
    const requestFn = async (url) =>
      url.endsWith('/.well-known/security.txt') ? response(url, 404, 'nope') : response(url, 200, 'Contact: mailto:a@example.com\n');
    const result = await fetchSecurityTxt('https://example.com', {}, requestFn);
    assert.equal(result.found, true);
    assert.equal(result.legacy, true);
    assert.equal(result.url, 'https://example.com/security.txt');
  });

  test('a 200 HTML page at both paths is not a security.txt', async () => {
    const requestFn = async (url) => response(url, 200, '<!doctype html><title>Home</title>', 'text/html');
    assert.equal((await fetchSecurityTxt('https://example.com', {}, requestFn)).found, false);
  });

  test('network errors are collected, not thrown', async () => {
    const requestFn = async () => {
      throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' });
    };
    const result = await fetchSecurityTxt('https://example.com', {}, requestFn);
    assert.equal(result.found, false);
    assert.equal(result.errors.length, 2);
  });
});
