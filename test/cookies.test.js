import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { parseSetCookie, evaluateCookies, looksLikeSessionCookie } from '../src/cookies.js';

const ids = (findings) => findings.map((f) => f.ruleId).sort();
const one = (findings, ruleId) => findings.find((f) => f.ruleId === ruleId);

describe('parseSetCookie', () => {
  test('parses name and attributes, case-insensitively', () => {
    const cookie = parseSetCookie('SID=abc123; path=/; SECURE; httponly; samesite=LAX; Max-Age=3600; Domain=example.com');
    assert.equal(cookie.name, 'SID');
    assert.equal(cookie.secure, true);
    assert.equal(cookie.httpOnly, true);
    assert.equal(cookie.sameSite, 'Lax');
    assert.equal(cookie.path, '/');
    assert.equal(cookie.domain, 'example.com');
    assert.equal(cookie.persistent, true);
  });

  test('never keeps the cookie value', () => {
    const cookie = parseSetCookie('session=super-secret-value; Secure');
    assert.equal(cookie.valueLength, 'super-secret-value'.length);
    assert.equal(JSON.stringify(cookie).includes('super-secret-value'), false);
  });

  test('values containing "=" do not confuse the parser', () => {
    const cookie = parseSetCookie('data=a=b=c; HttpOnly');
    assert.equal(cookie.name, 'data');
    assert.equal(cookie.httpOnly, true);
  });

  test('invalid SameSite and malformed lines', () => {
    assert.equal(parseSetCookie('a=1; SameSite=Sometimes').sameSite, 'invalid');
    assert.equal(parseSetCookie('no-pair-here'), null);
    assert.equal(parseSetCookie('=value'), null);
    assert.equal(parseSetCookie(undefined), null);
  });
});

describe('looksLikeSessionCookie', () => {
  test('recognizes common session and auth names', () => {
    for (const name of ['sessionid', 'PHPSESSID', 'JSESSIONID', 'connect.sid', 'sid', 'auth_token', 'jwt', 'remember_me', '__Host-session']) {
      assert.equal(looksLikeSessionCookie(name), true, name);
    }
  });
  test('does not flag preference cookies or CSRF tokens', () => {
    for (const name of ['theme', 'lang', '_ga', 'consent', 'csrftoken', 'XSRF-TOKEN', 'considered']) {
      assert.equal(looksLikeSessionCookie(name), false, name);
    }
  });
});

describe('evaluateCookies', () => {
  test('a fully flagged cookie is clean', () => {
    const { cookies, findings } = evaluateCookies(['__Host-session=x; Path=/; Secure; HttpOnly; SameSite=Strict']);
    assert.equal(cookies.length, 1);
    assert.deepEqual(findings, []);
  });

  test('session cookie without any flags', () => {
    const { findings } = evaluateCookies(['sessionid=x; Path=/']);
    assert.deepEqual(ids(findings), ['SS-COOKIE-001', 'SS-COOKIE-002', 'SS-COOKIE-003']);
    assert.equal(one(findings, 'SS-COOKIE-001').severity, 'high');
    assert.equal(one(findings, 'SS-COOKIE-002').severity, 'medium');
    assert.equal(one(findings, 'SS-COOKIE-003').severity, 'low');
  });

  test('non-session cookie gets the lower severities', () => {
    const { findings } = evaluateCookies(['theme=dark']);
    assert.equal(one(findings, 'SS-COOKIE-001').severity, 'medium');
    assert.equal(one(findings, 'SS-COOKIE-002').severity, 'low');
  });

  test('SameSite=None without Secure is medium', () => {
    const { findings } = evaluateCookies(['embed=1; SameSite=None; HttpOnly']);
    assert.equal(one(findings, 'SS-COOKIE-004').severity, 'medium');
    assert.equal(one(evaluateCookies(['embed=1; SameSite=None; Secure; HttpOnly']).findings, 'SS-COOKIE-004'), undefined);
  });

  test('__Secure- prefix requires Secure', () => {
    const { findings } = evaluateCookies(['__Secure-id=1; HttpOnly; SameSite=Lax']);
    assert.ok(one(findings, 'SS-COOKIE-005'));
    assert.deepEqual(evaluateCookies(['__Secure-id=1; Secure; HttpOnly; SameSite=Lax']).findings, []);
  });

  test('__Host- prefix requires Secure, Path=/, and no Domain', () => {
    const noPath = evaluateCookies(['__Host-id=1; Secure; HttpOnly; SameSite=Lax']).findings;
    assert.match(one(noPath, 'SS-COOKIE-005').detail, /Path is not \//);
    const withDomain = evaluateCookies(['__Host-id=1; Secure; Path=/; Domain=example.com; HttpOnly; SameSite=Lax']).findings;
    assert.match(one(withDomain, 'SS-COOKIE-005').detail, /Domain attribute is present/);
    const wrongPath = evaluateCookies(['__Host-id=1; Secure; Path=/app; HttpOnly; SameSite=Lax']).findings;
    assert.ok(one(wrongPath, 'SS-COOKIE-005'));
  });

  test('prefix matching is case-insensitive', () => {
    assert.ok(one(evaluateCookies(['__HOST-id=1; HttpOnly; SameSite=Lax; Path=/']).findings, 'SS-COOKIE-005'));
  });

  test('every Set-Cookie line is evaluated on its own', () => {
    const { cookies, findings } = evaluateCookies(['a=1; Secure; HttpOnly; SameSite=Lax', 'b=2; Secure; HttpOnly', 'c=3; Secure; SameSite=Lax']);
    assert.deepEqual(cookies.map((c) => c.name), ['a', 'b', 'c']);
    assert.deepEqual(
      findings.map((f) => `${f.ruleId}:${f.location.component}`),
      ['SS-COOKIE-003:cookie:b', 'SS-COOKIE-002:cookie:c'],
    );
  });

  test('findings and evidence never include the value', () => {
    const secret = 'eyJhbGciOiJIUzI1NiJ9-not-a-real-token';
    const { findings } = evaluateCookies([`auth=${secret}; Path=/`]);
    assert.ok(findings.length > 0);
    assert.equal(JSON.stringify(findings).includes(secret), false);
  });

  test('handles an empty or missing list', () => {
    assert.deepEqual(evaluateCookies(undefined), { cookies: [], findings: [] });
    assert.deepEqual(evaluateCookies([]), { cookies: [], findings: [] });
  });
});
