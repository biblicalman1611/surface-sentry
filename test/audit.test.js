import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { audit, normalizeTarget, isLoopbackHost, TargetError } from '../src/audit.js';
import { PROBE_ORIGIN } from '../src/cors.js';
import { createDemoServer } from '../examples/demo-server.js';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const ids = (findings) => findings.map((f) => f.ruleId);
const NOW = new Date('2026-06-01T12:00:00Z');
const DAY = 24 * 60 * 60 * 1000;

describe('normalizeTarget', () => {
  test('bare hostnames default to https', () => {
    const t = normalizeTarget('Example.COM');
    assert.equal(t.url, 'https://example.com/');
    assert.equal(t.host, 'example.com');
    assert.equal(t.port, 443);
    assert.equal(t.isHttps, true);
    assert.equal(t.defaultPort, true);
  });
  test('keeps path, port, and scheme of a full URL and drops the fragment', () => {
    const t = normalizeTarget('http://example.com:8080/app?x=1#frag');
    assert.equal(t.url, 'http://example.com:8080/app?x=1');
    assert.equal(t.port, 8080);
    assert.equal(t.isHttps, false);
    assert.equal(t.defaultPort, false);
  });
  test('host:port without a scheme', () => {
    assert.equal(normalizeTarget('example.com:8443').port, 8443);
  });
  test('rejects unusable targets', () => {
    for (const bad of ['', '   ', 'ftp://example.com', 'https://user:pass@example.com/', 'https://']) {
      assert.throws(() => normalizeTarget(bad), TargetError, JSON.stringify(bad));
    }
  });
  test('loopback detection', () => {
    for (const host of ['localhost', 'app.localhost', '127.0.0.1', '127.8.9.10', '[::1]', '::1']) assert.equal(isLoopbackHost(host), true, host);
    for (const host of ['example.com', '192.0.2.1', '10.0.0.1', 'localhost.example.com']) assert.equal(isLoopbackHost(host), false, host);
  });
});

// A fake origin served entirely from memory: no sockets involved.
function fakeSite(routes) {
  const calls = [];
  const requestFn = async (url, options = {}) => {
    calls.push({ url, headers: options.headers || {} });
    const handler = routes[url] || routes['*'];
    if (!handler) throw Object.assign(new Error(`connect ECONNREFUSED ${url}`), { code: 'ECONNREFUSED' });
    const spec = typeof handler === 'function' ? handler(options) : handler;
    const headers = {};
    for (const [name, value] of Object.entries(spec.headers || {})) headers[name.toLowerCase()] = Array.isArray(value) ? value : [value];
    return { url, statusCode: spec.status || 200, headers, body: spec.body || '' };
  };
  return { requestFn, calls };
}

const goodTls = async ({ host }) => ({
  host,
  port: 443,
  authorized: true,
  authorizationError: null,
  protocol: 'TLSv1.3',
  cipher: { name: 'TLS_AES_256_GCM_SHA384', version: 'TLSv1.3' },
  certificate: {
    subjectCN: host,
    subject: `CN=${host}`,
    issuerCN: 'Example Issuing CA',
    issuer: 'CN=Example Issuing CA',
    subjectAltNames: { dns: [host, 'www.example.com'], ip: [] },
    validFrom: new Date(NOW.getTime() - 10 * DAY).toISOString(),
    validTo: new Date(NOW.getTime() + 80 * DAY).toISOString(),
  },
});

const HARDENED = {
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=()',
};
const SECTXT = {
  headers: { 'Content-Type': 'text/plain' },
  body: 'Contact: mailto:security@example.com\nExpires: 2026-12-01T00:00:00Z\n',
};

describe('audit with injected network functions', () => {
  test('a hardened HTTPS site gets an A with no findings', async () => {
    const site = fakeSite({
      'https://example.com/': { status: 301, headers: { Location: 'https://www.example.com/' } },
      'https://www.example.com/': { headers: HARDENED },
      'http://example.com/': { status: 301, headers: { Location: 'https://example.com/' } },
      'https://www.example.com/.well-known/security.txt': SECTXT,
    });
    const result = await audit('example.com', {
      now: NOW,
      request: site.requestFn,
      inspectTls: goodTls,
      probeLegacyTls: async () => ({ status: 'rejected', reason: 'alert' }),
    });
    assert.deepEqual(result.findings, []);
    assert.equal(result.grade, 'A');
    assert.equal(result.score, 100);
    assert.equal(result.error, null);
    assert.equal(result.http.finalUrl, 'https://www.example.com/');
    assert.equal(result.http.hops.length, 2);
    assert.equal(result.http.plainHttp.status, 'redirects-to-https');
    assert.equal(result.tls.daysRemaining, 80);
    assert.equal(result.tls.legacyProtocols.status, 'rejected');
    assert.equal(result.securityTxt.status, 'found');
    assert.equal(result.cors.status, 'probed');
  });

  test('requests are limited to the expected read-only set', async () => {
    const site = fakeSite({
      'https://example.com/': { headers: HARDENED },
      'http://example.com/': { status: 301, headers: { Location: 'https://example.com/' } },
      'https://example.com/.well-known/security.txt': SECTXT,
    });
    await audit('example.com', { now: NOW, request: site.requestFn, inspectTls: goodTls, probeLegacyTls: async () => ({ status: 'rejected', reason: 'x' }) });
    assert.deepEqual(
      site.calls.map((c) => `${c.url}${c.headers.Origin ? ` [Origin: ${c.headers.Origin}]` : ''}`),
      [
        'https://example.com/',
        'http://example.com/',
        'https://example.com/.well-known/security.txt',
        `https://example.com/ [Origin: ${PROBE_ORIGIN}]`,
        'https://example.com/ [Origin: null]',
      ],
    );
  });

  test('probes can be switched off', async () => {
    const site = fakeSite({ 'https://example.com/': { headers: HARDENED }, 'https://example.com/.well-known/security.txt': SECTXT });
    let legacyCalled = false;
    const result = await audit('example.com', {
      now: NOW,
      request: site.requestFn,
      inspectTls: goodTls,
      probeLegacyTls: async () => {
        legacyCalled = true;
        return { status: 'accepted', protocol: 'TLSv1' };
      },
      corsProbe: false,
      legacyTlsProbe: false,
    });
    assert.equal(legacyCalled, false);
    assert.equal(result.tls.legacyProtocols.status, 'not-tested');
    assert.equal(result.cors.status, 'skipped');
    assert.equal(site.calls.some((c) => c.headers.Origin), false);
    assert.equal(result.categories.find((c) => c.id === 'cors').status, 'skipped');
  });

  test('port 80 closed is not a finding', async () => {
    const site = fakeSite({ 'https://example.com/': { headers: HARDENED }, 'https://example.com/.well-known/security.txt': SECTXT });
    const result = await audit('example.com', { now: NOW, request: site.requestFn, inspectTls: goodTls, probeLegacyTls: async () => ({ status: 'rejected', reason: 'x' }) });
    assert.equal(result.http.plainHttp.status, 'unreachable');
    assert.deepEqual(result.findings, []);
  });

  test('content served over plain HTTP without a redirect is medium', async () => {
    const site = fakeSite({
      'https://example.com/': { headers: HARDENED },
      'http://example.com/': { headers: { 'Content-Type': 'text/html' }, body: '<html></html>' },
      'https://example.com/.well-known/security.txt': SECTXT,
    });
    const result = await audit('example.com', { now: NOW, request: site.requestFn, inspectTls: goodTls, probeLegacyTls: async () => ({ status: 'rejected', reason: 'x' }) });
    assert.deepEqual(ids(result.findings), ['SS-HTTP-001']);
    assert.equal(result.findings[0].severity, 'medium');
    assert.equal(result.http.plainHttp.status, 'served-over-http');
  });

  test('an HTTPS URL that redirects to HTTP is high', async () => {
    const site = fakeSite({
      'https://example.com/': { status: 302, headers: { Location: 'http://example.com/home' } },
      'http://example.com/home': { headers: {} },
      'http://example.com/': { headers: {} },
    });
    const result = await audit('example.com', { now: NOW, request: site.requestFn, inspectTls: goodTls, probeLegacyTls: async () => ({ status: 'rejected', reason: 'x' }) });
    assert.ok(ids(result.findings).includes('SS-HTTP-002'));
    assert.equal(result.findings.find((f) => f.ruleId === 'SS-HTTP-002').severity, 'high');
    // HSTS is not demanded of a plain HTTP final response.
    assert.equal(ids(result.findings).includes('SS-HDR-001'), false);
  });

  test('TLS problems, a legacy protocol, weak headers, cookies, and CORS all surface together', async () => {
    const page = (options) => ({
      headers: {
        'Set-Cookie': ['sessionid=abc; Path=/', 'theme=dark; Secure; SameSite=Lax'],
        Server: 'nginx/1.18.0',
        ...(options.headers && options.headers.Origin
          ? { 'Access-Control-Allow-Origin': options.headers.Origin, 'Access-Control-Allow-Credentials': 'true' }
          : {}),
      },
    });
    const site = fakeSite({ 'https://example.com/': page, 'http://example.com/': { status: 301, headers: { Location: 'https://example.com/' } } });
    const result = await audit('example.com', {
      now: NOW,
      request: site.requestFn,
      inspectTls: async (args) => {
        const info = await goodTls(args);
        info.certificate.validTo = new Date(NOW.getTime() - DAY).toISOString();
        info.authorized = false;
        info.authorizationError = 'CERT_HAS_EXPIRED';
        return info;
      },
      probeLegacyTls: async () => ({ status: 'accepted', protocol: 'TLSv1.1' }),
    });
    const found = ids(result.findings);
    for (const expected of ['SS-TLS-001', 'SS-TLS-007', 'SS-HDR-001', 'SS-CSP-001', 'SS-HDR-011', 'SS-COOKIE-001', 'SS-SECTXT-001', 'SS-CORS-001', 'SS-CORS-004']) {
      assert.ok(found.includes(expected), `expected ${expected}`);
    }
    assert.equal(result.grade, 'F');
    assert.equal(result.findings[0].severity, 'critical');
    assert.deepEqual(result.cookies.map((c) => c.name), ['sessionid', 'theme']);
    assert.equal(JSON.stringify(result).includes('abc;'), false);
    assert.equal(result.summary.critical, 1);
  });

  test('a failed TLS handshake is a finding and the HTTP checks still run', async () => {
    const site = fakeSite({ 'https://example.com/': { headers: HARDENED }, 'https://example.com/.well-known/security.txt': SECTXT });
    const result = await audit('example.com', {
      now: NOW,
      request: site.requestFn,
      inspectTls: async () => {
        throw Object.assign(new Error('handshake failure'), { code: 'ERR_SSL_HANDSHAKE_FAILURE' });
      },
    });
    assert.deepEqual(ids(result.findings), ['SS-TLS-008']);
    assert.equal(result.tls.status, 'error');
    assert.equal(result.categories.find((c) => c.id === 'tls').status, 'error');
    assert.equal(result.error, null);
  });

  test('an unreachable page marks the audit incomplete and ungraded', async () => {
    const site = fakeSite({});
    const result = await audit('example.com', { now: NOW, request: site.requestFn, inspectTls: goodTls, probeLegacyTls: async () => ({ status: 'rejected', reason: 'x' }) });
    assert.match(result.error, /could not fetch https:\/\/example\.com\/: ECONNREFUSED/);
    assert.equal(result.grade, null);
    assert.equal(result.score, null);
    assert.equal(result.http, null);
    assert.equal(result.categories.find((c) => c.id === 'headers').status, 'error');
  });

  test('cookies set on a redirect hop are audited, later hops override by name', async () => {
    const site = fakeSite({
      'https://example.com/': { status: 302, headers: { Location: 'https://example.com/home', 'Set-Cookie': ['track=1', 'sid=old'] } },
      'https://example.com/home': { headers: { ...HARDENED, 'Set-Cookie': 'sid=new; Secure; HttpOnly; SameSite=Lax' } },
      'https://example.com/.well-known/security.txt': SECTXT,
    });
    const result = await audit('example.com', { now: NOW, request: site.requestFn, inspectTls: goodTls, legacyTlsProbe: false, corsProbe: false });
    assert.deepEqual(result.cookies.map((c) => c.name).sort(), ['sid', 'track']);
    assert.equal(result.cookies.find((c) => c.name === 'sid').secure, true);
    assert.ok(result.findings.every((f) => f.location.component === 'cookie:track'));
  });

  test('invalid targets throw TargetError before any network use', async () => {
    await assert.rejects(audit('ftp://example.com', { request: async () => assert.fail('must not be called') }), TargetError);
  });
});

describe('audit against the local demo server', () => {
  let weak;
  let hardened;
  let weakUrl;
  let hardenedUrl;

  before(async () => {
    weak = createDemoServer({ profile: 'weak' });
    hardened = createDemoServer({ profile: 'hardened' });
    await new Promise((resolve) => weak.listen(0, '127.0.0.1', resolve));
    await new Promise((resolve) => hardened.listen(0, '127.0.0.1', resolve));
    weakUrl = `http://127.0.0.1:${weak.address().port}/`;
    hardenedUrl = `http://127.0.0.1:${hardened.address().port}/`;
  });

  after(async () => {
    await new Promise((resolve) => weak.close(resolve));
    await new Promise((resolve) => hardened.close(resolve));
  });

  test('the weak profile fails with the expected rules', async () => {
    const result = await audit(weakUrl, { timeoutMs: 5000 });
    assert.equal(result.grade, 'F');
    assert.equal(result.tls.status, 'skipped');
    assert.equal(result.http.plainHttp.status, 'skipped');
    const found = new Set(ids(result.findings));
    for (const expected of [
      'SS-CSP-003', 'SS-CSP-004', 'SS-CSP-005', 'SS-CSP-006', 'SS-CSP-007',
      'SS-HDR-005', 'SS-HDR-006', 'SS-HDR-007', 'SS-HDR-009', 'SS-HDR-010', 'SS-HDR-011',
      'SS-COOKIE-001', 'SS-COOKIE-002', 'SS-COOKIE-003', 'SS-COOKIE-004',
      'SS-SECTXT-001', 'SS-CORS-001', 'SS-CORS-004',
    ]) {
      assert.ok(found.has(expected), `expected ${expected}`);
    }
    // HSTS is not demanded over plain HTTP, and TLS rules cannot fire.
    assert.equal(found.has('SS-HDR-001'), false);
    assert.equal([...found].some((id) => id.startsWith('SS-TLS-')), false);
    assert.equal(JSON.stringify(result).includes('demo-value-not-a-secret'), false);
  });

  test('the hardened profile is clean', async () => {
    const result = await audit(hardenedUrl, { timeoutMs: 5000 });
    assert.deepEqual(result.findings, []);
    assert.equal(result.grade, 'A');
    assert.equal(result.securityTxt.status, 'found');
    assert.deepEqual(result.cookies.map((c) => c.name), ['__Host-session']);
  });

  test('the demo server refuses state-changing methods', async () => {
    const res = await fetch(weakUrl, { method: 'POST' });
    assert.equal(res.status, 405);
  });

  test('the CLI binary exits 1 for the weak profile and 0 for the hardened one', async () => {
    const runCli = (args) =>
      new Promise((resolve) => {
        execFile(process.execPath, [path.join(root, 'bin', 'surface-sentry.js'), ...args], { env: { ...process.env, NO_COLOR: '1' } }, (err, stdout, stderr) => {
          resolve({ code: err ? err.code : 0, stdout, stderr });
        });
      });
    const bad = await runCli(['--quiet', weakUrl]);
    assert.equal(bad.code, 1);
    assert.match(bad.stdout, /Grade: {3}F/);
    const good = await runCli(['--quiet', '--format', 'sarif', hardenedUrl]);
    assert.equal(good.code, 0);
    assert.deepEqual(JSON.parse(good.stdout).runs[0].results, []);
    const usage = await runCli(['--format', 'nope', weakUrl]);
    assert.equal(usage.code, 2);
  });
});

describe('redirects that leave the audited site', () => {
  test('an off-site redirect is reported and never requested', async () => {
    const site = fakeSite({
      'https://example.com/': { status: 302, headers: { Location: 'https://login.example.net/sso?next=/', 'Strict-Transport-Security': 'max-age=31536000; includeSubDomains' } },
      'http://example.com/': { status: 301, headers: { Location: 'https://example.com/' } },
      'https://example.com/.well-known/security.txt': SECTXT,
    });
    const result = await audit('example.com', {
      now: NOW,
      request: site.requestFn,
      inspectTls: goodTls,
      probeLegacyTls: async () => ({ status: 'rejected', reason: 'alert' }),
    });
    assert.ok(site.calls.every((call) => !call.url.includes('example.net')), 'no request was sent to the other site');
    assert.equal(result.http.offsiteRedirect, 'https://login.example.net/sso?next=/');
    assert.equal(result.http.finalUrl, 'https://example.com/');
    assert.deepEqual(result.findings.map((f) => [f.ruleId, f.severity]), [['SS-HTTP-003', 'info']]);
    assert.equal(result.headers.documentChecksSkipped, true);
    assert.equal(result.grade, 'A');
  });

  test('a plain HTTP redirect chain is not followed to another site', async () => {
    const site = fakeSite({
      'https://example.com/': { headers: HARDENED },
      'http://example.com/': { status: 301, headers: { Location: 'http://parked.example.org/' } },
      'https://example.com/.well-known/security.txt': SECTXT,
    });
    const result = await audit('example.com', {
      now: NOW,
      request: site.requestFn,
      inspectTls: goodTls,
      probeLegacyTls: async () => ({ status: 'rejected', reason: 'alert' }),
    });
    assert.ok(site.calls.every((call) => !call.url.includes('example.org')));
    assert.deepEqual(result.findings.map((f) => f.ruleId), ['SS-HTTP-001']);
  });

  test('security.txt redirects are not followed off-site either', async () => {
    const site = fakeSite({
      'https://example.com/': { headers: HARDENED },
      'http://example.com/': { status: 301, headers: { Location: 'https://example.com/' } },
      'https://example.com/.well-known/security.txt': { status: 302, headers: { Location: 'https://cdn.example.net/security.txt' } },
      'https://example.com/security.txt': { status: 404 },
    });
    const result = await audit('example.com', {
      now: NOW,
      request: site.requestFn,
      inspectTls: goodTls,
      probeLegacyTls: async () => ({ status: 'rejected', reason: 'alert' }),
    });
    assert.ok(site.calls.every((call) => !call.url.includes('example.net')));
    assert.deepEqual(result.findings.map((f) => f.ruleId), ['SS-SECTXT-001']);
  });
});
