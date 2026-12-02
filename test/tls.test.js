import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import {
  evaluateCertificate,
  evaluateLegacyProbe,
  hostnameMatchesCertificate,
  parseSubjectAltName,
  summarizeCertificate,
  classifyLegacyProbeError,
  daysUntil,
  inspectTls,
  probeLegacyTls,
} from '../src/tls.js';
import { generateSelfSignedCert } from '../testkit/servers.js';

const ids = (findings) => findings.map((f) => f.ruleId).sort();
const one = (findings, ruleId) => findings.find((f) => f.ruleId === ruleId);

const NOW = new Date('2026-06-01T12:00:00Z');
const DAY = 24 * 60 * 60 * 1000;
const iso = (offsetDays) => new Date(NOW.getTime() + offsetDays * DAY).toISOString();

function info(overrides = {}, certOverrides = {}) {
  return {
    host: 'www.example.com',
    port: 443,
    authorized: true,
    authorizationError: null,
    protocol: 'TLSv1.3',
    cipher: { name: 'TLS_AES_256_GCM_SHA384', version: 'TLSv1.3' },
    certificate: {
      subjectCN: 'www.example.com',
      subject: 'CN=www.example.com',
      issuerCN: 'Example Issuing CA',
      issuerOrganization: 'Example Trust',
      issuer: 'CN=Example Issuing CA, O=Example Trust',
      subjectAltNames: { dns: ['www.example.com', 'example.com'], ip: [] },
      validFrom: iso(-30),
      validTo: iso(60),
      chainLength: 3,
      ...certOverrides,
    },
    ...overrides,
  };
}

describe('parseSubjectAltName', () => {
  test('splits DNS and IP entries', () => {
    assert.deepEqual(parseSubjectAltName('DNS:Example.com, DNS:*.example.com, IP Address:192.0.2.10'), {
      dns: ['example.com', '*.example.com'],
      ip: ['192.0.2.10'],
    });
  });
  test('handles missing values', () => {
    assert.deepEqual(parseSubjectAltName(undefined), { dns: [], ip: [] });
    assert.deepEqual(parseSubjectAltName(''), { dns: [], ip: [] });
  });
});

describe('hostnameMatchesCertificate', () => {
  const cert = (dns, ip = [], subjectCN = null) => ({ subjectAltNames: { dns, ip }, subjectCN });

  test('exact match is case-insensitive and ignores a trailing dot', () => {
    assert.equal(hostnameMatchesCertificate('WWW.Example.com.', cert(['www.example.com'])), true);
  });
  test('wildcard covers exactly one label', () => {
    assert.equal(hostnameMatchesCertificate('api.example.com', cert(['*.example.com'])), true);
    assert.equal(hostnameMatchesCertificate('a.b.example.com', cert(['*.example.com'])), false);
    assert.equal(hostnameMatchesCertificate('example.com', cert(['*.example.com'])), false);
  });
  test('wildcards are only honored as the whole left-most label', () => {
    assert.equal(hostnameMatchesCertificate('www.example.com', cert(['w*.example.com'])), false);
    assert.equal(hostnameMatchesCertificate('www.example.com', cert(['www.*.com'])), false);
    assert.equal(hostnameMatchesCertificate('example.com', cert(['*.com'])), false);
  });
  test('the CN is ignored when a DNS SAN exists', () => {
    assert.equal(hostnameMatchesCertificate('www.example.com', cert(['other.example.com'], [], 'www.example.com')), false);
  });
  test('the CN is used only when there is no DNS SAN', () => {
    assert.equal(hostnameMatchesCertificate('www.example.com', cert([], [], 'www.example.com')), true);
  });
  test('IP targets match IP SANs only', () => {
    assert.equal(hostnameMatchesCertificate('192.0.2.10', cert(['192.0.2.10'], ['192.0.2.10'])), true);
    assert.equal(hostnameMatchesCertificate('192.0.2.10', cert(['192.0.2.10'], [])), false);
    assert.equal(hostnameMatchesCertificate('[2001:db8::1]', cert([], ['2001:db8::1'])), true);
  });
});

describe('summarizeCertificate', () => {
  test('converts a Node peer certificate object', () => {
    const root = { subject: { CN: 'Root' }, issuer: { CN: 'Root' }, fingerprint256: 'CC' };
    root.issuerCertificate = root; // Node links a self-signed root to itself
    const summary = summarizeCertificate({
      subject: { CN: 'www.example.com' },
      issuer: { CN: 'Example Issuing CA', O: 'Example Trust' },
      subjectaltname: 'DNS:www.example.com',
      valid_from: 'May  2 12:00:00 2026 GMT',
      valid_to: 'Jul 31 12:00:00 2026 GMT',
      bits: 2048,
      fingerprint256: 'AA',
      serialNumber: '01',
      issuerCertificate: { subject: { CN: 'Example Issuing CA' }, issuer: { CN: 'Root' }, fingerprint256: 'BB', issuerCertificate: root },
    });
    assert.equal(summary.subjectCN, 'www.example.com');
    assert.equal(summary.issuerOrganization, 'Example Trust');
    assert.equal(summary.validTo, '2026-07-31T12:00:00.000Z');
    assert.equal(summary.chainLength, 3);
    assert.equal(summary.selfIssued, false);
    assert.equal(summary.keyBits, 2048);
  });
  test('returns null for an empty certificate', () => {
    assert.equal(summarizeCertificate({}), null);
    assert.equal(summarizeCertificate(null), null);
  });
});

describe('evaluateCertificate', () => {
  test('a healthy certificate has no findings', () => {
    const result = evaluateCertificate(info(), NOW);
    assert.deepEqual(result.findings, []);
    assert.equal(result.daysRemaining, 60);
    assert.equal(result.hostnameMatch, true);
  });

  test('expired is critical', () => {
    const findings = evaluateCertificate(info({ authorized: false, authorizationError: 'CERT_HAS_EXPIRED' }, { validTo: iso(-3) }), NOW).findings;
    assert.deepEqual(ids(findings), ['SS-TLS-001']);
    assert.equal(findings[0].severity, 'critical');
    assert.match(findings[0].title, /expired 3 day/);
  });

  test('not yet valid is high', () => {
    const findings = evaluateCertificate(info({ authorized: false, authorizationError: 'CERT_NOT_YET_VALID' }, { validFrom: iso(2), validTo: iso(92) }), NOW).findings;
    assert.deepEqual(ids(findings), ['SS-TLS-002']);
    assert.equal(findings[0].severity, 'high');
  });

  test('expiry boundaries: 7 days is high, 8 days is medium', () => {
    assert.equal(evaluateCertificate(info({}, { validTo: iso(7) }), NOW).findings[0].severity, 'high');
    assert.equal(evaluateCertificate(info({}, { validTo: iso(8) }), NOW).findings[0].severity, 'medium');
    assert.equal(evaluateCertificate(info({}, { validTo: iso(0.5) }), NOW).findings[0].severity, 'high');
  });

  test('expiry boundaries: warnDays is inclusive and configurable', () => {
    assert.deepEqual(ids(evaluateCertificate(info({}, { validTo: iso(21) }), NOW).findings), ['SS-TLS-003']);
    assert.deepEqual(evaluateCertificate(info({}, { validTo: iso(22) }), NOW).findings, []);
    assert.deepEqual(ids(evaluateCertificate(info({}, { validTo: iso(40) }), NOW, { warnDays: 45 }).findings), ['SS-TLS-003']);
    assert.deepEqual(evaluateCertificate(info({}, { validTo: iso(10) }), NOW, { warnDays: 0 }).findings, []);
  });

  test('hostname mismatch is high and lists the names on the certificate', () => {
    const findings = evaluateCertificate(info({ host: 'shop.example.com', authorized: false, authorizationError: 'ERR_TLS_CERT_ALTNAME_INVALID' }), NOW).findings;
    assert.deepEqual(ids(findings), ['SS-TLS-004']);
    assert.equal(findings[0].severity, 'high');
    assert.match(findings[0].evidence, /SAN=www\.example\.com,example\.com/);
  });

  test('hostname mismatch is detected from names even without an error code', () => {
    const result = evaluateCertificate(info({ host: 'shop.example.com' }), NOW);
    assert.deepEqual(ids(result.findings), ['SS-TLS-004']);
    assert.equal(result.hostnameMatch, false);
  });

  test('self-signed is high', () => {
    const f = one(evaluateCertificate(info({ authorized: false, authorizationError: 'DEPTH_ZERO_SELF_SIGNED_CERT' }), NOW).findings, 'SS-TLS-005');
    assert.equal(f.severity, 'high');
    assert.match(f.title, /self-signed/);
  });

  test('incomplete chain is high', () => {
    const f = one(evaluateCertificate(info({ authorized: false, authorizationError: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' }), NOW).findings, 'SS-TLS-005');
    assert.match(f.title, /not trusted/);
    assert.match(f.evidence, /UNABLE_TO_VERIFY_LEAF_SIGNATURE/);
  });

  test('an expiry error code is not double reported as an untrusted chain', () => {
    const findings = evaluateCertificate(info({ authorized: false, authorizationError: 'CERT_HAS_EXPIRED' }, { validTo: iso(-1) }), NOW).findings;
    assert.equal(one(findings, 'SS-TLS-005'), undefined);
  });

  test('negotiated TLS 1.0 or 1.1 is high', () => {
    for (const protocol of ['TLSv1', 'TLSv1.1']) {
      const f = one(evaluateCertificate(info({ protocol }), NOW).findings, 'SS-TLS-006');
      assert.equal(f.severity, 'high');
    }
    assert.equal(one(evaluateCertificate(info({ protocol: 'TLSv1.2' }), NOW).findings, 'SS-TLS-006'), undefined);
  });

  test('no readable certificate is reported, not ignored', () => {
    assert.deepEqual(ids(evaluateCertificate({ host: 'x.example.com', certificate: null }, NOW).findings), ['SS-TLS-008']);
  });

  test('daysUntil floors partial days and tolerates bad input', () => {
    assert.equal(daysUntil(iso(1.9), NOW), 1);
    assert.equal(daysUntil(iso(-0.1), NOW), -1);
    assert.equal(daysUntil('not a date', NOW), null);
  });
});

describe('legacy protocol probe evaluation', () => {
  test('accepted produces a medium finding', () => {
    const findings = evaluateLegacyProbe({ status: 'accepted', protocol: 'TLSv1.1' }, 'www.example.com');
    assert.deepEqual(ids(findings), ['SS-TLS-007']);
    assert.equal(findings[0].severity, 'medium');
  });
  test('rejected and not-tested produce no finding', () => {
    assert.deepEqual(evaluateLegacyProbe({ status: 'rejected', reason: 'alert' }), []);
    assert.deepEqual(evaluateLegacyProbe({ status: 'not-tested', reason: 'client' }), []);
    assert.deepEqual(evaluateLegacyProbe(null), []);
  });
  test('a server alert is classified as rejected', () => {
    const err = Object.assign(new Error('tlsv1 alert protocol version'), { code: 'ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION' });
    assert.equal(classifyLegacyProbeError(err).status, 'rejected');
    assert.equal(classifyLegacyProbeError(Object.assign(new Error('read ECONNRESET'), { code: 'ECONNRESET' })).status, 'rejected');
  });
  test('a client-side limitation is not-tested, never rejected', () => {
    const err = Object.assign(new Error('no protocols available'), { code: 'ERR_SSL_NO_PROTOCOLS_AVAILABLE' });
    assert.equal(classifyLegacyProbeError(err).status, 'not-tested');
  });
  test('an unknown error is not-tested', () => {
    assert.equal(classifyLegacyProbeError(new Error('something odd')).status, 'not-tested');
  });
  test('a connect function that throws is not-tested', async () => {
    const result = await probeLegacyTls({
      host: 'www.example.com',
      connect: () => {
        throw Object.assign(new Error('bad version'), { code: 'ERR_TLS_INVALID_PROTOCOL_VERSION' });
      },
    });
    assert.equal(result.status, 'not-tested');
  });
});

// Generated once at load time. When the openssl CLI is missing the whole
// suite is skipped; no private key is ever stored in the repository.
const material = generateSelfSignedCert({ commonName: 'localhost', days: 5 });

describe('live handshake against a local TLS server', { skip: material ? false : 'openssl CLI not available' }, () => {
  let server;
  let port;

  before(async () => {
    server = tls.createServer({ key: material.key, cert: material.cert, minVersion: 'TLSv1.2' }, (socket) => socket.end());
    server.on('tlsClientError', () => {});
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    port = server.address().port;
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
    material.cleanup();
  });

  test('inspectTls reads a self-signed certificate without trusting it', async () => {
    const result = await inspectTls({ host: 'localhost', port, timeoutMs: 5000 });
    assert.equal(result.authorized, false);
    assert.equal(result.authorizationError, 'DEPTH_ZERO_SELF_SIGNED_CERT');
    assert.match(result.protocol, /^TLSv1\.[23]$/);
    assert.equal(result.certificate.subjectCN, 'localhost');
    assert.deepEqual(result.certificate.subjectAltNames.dns, ['localhost']);
    assert.equal(result.certificate.selfIssued, true);
    assert.ok(result.cipher.name);
  });

  test('the evaluator flags the self-signed, soon-to-expire certificate', async () => {
    const result = await inspectTls({ host: 'localhost', port, timeoutMs: 5000 });
    const evaluated = evaluateCertificate(result, new Date(), { host: 'localhost' });
    assert.deepEqual(ids(evaluated.findings), ['SS-TLS-003', 'SS-TLS-005']);
    assert.equal(one(evaluated.findings, 'SS-TLS-003').severity, 'high');
    assert.ok(evaluated.daysRemaining >= 4 && evaluated.daysRemaining <= 5);
  });

  test('a hostname the certificate does not cover is flagged', async () => {
    const result = await inspectTls({ host: '127.0.0.1', port, servername: 'unrelated.example.com', timeoutMs: 5000 });
    const evaluated = evaluateCertificate(result, new Date(), { host: 'unrelated.example.com' });
    assert.ok(one(evaluated.findings, 'SS-TLS-004'));
  });

  test('the legacy probe never reports "accepted" for a TLS 1.2+ only server', async () => {
    const result = await probeLegacyTls({ host: 'localhost', port, timeoutMs: 5000 });
    assert.ok(['rejected', 'not-tested'].includes(result.status), `unexpected status ${result.status}`);
    assert.ok(result.reason);
  });

  test('the legacy probe detects a server that still accepts TLS 1.1', async () => {
    let legacy;
    try {
      legacy = tls.createServer({ key: material.key, cert: material.cert, minVersion: 'TLSv1', ciphers: 'DEFAULT@SECLEVEL=0' }, (socket) => socket.end());
    } catch {
      return; // this Node build cannot serve TLS 1.0/1.1 at all
    }
    legacy.on('tlsClientError', () => {});
    await new Promise((resolve) => legacy.listen(0, '127.0.0.1', resolve));
    try {
      const result = await probeLegacyTls({ host: 'localhost', port: legacy.address().port, timeoutMs: 5000 });
      // "accepted" when the local library can offer TLS 1.1, "not-tested"
      // when it cannot. A legacy-capable server must never read as rejected.
      assert.ok(['accepted', 'not-tested'].includes(result.status), `unexpected status ${result.status}`);
      if (result.status === 'accepted') {
        assert.match(result.protocol, /^TLSv1(\.1)?$/);
        assert.deepEqual(ids(evaluateLegacyProbe(result, 'localhost')), ['SS-TLS-007']);
      }
    } finally {
      await new Promise((resolve) => legacy.close(resolve));
    }
  });

  test('inspectTls rejects when nothing is listening', async () => {
    const closed = await new Promise((resolve) => {
      const s = tls.createServer({ key: material.key, cert: material.cert });
      s.listen(0, '127.0.0.1', () => {
        const p = s.address().port;
        s.close(() => resolve(p));
      });
    });
    await assert.rejects(inspectTls({ host: '127.0.0.1', port: closed, timeoutMs: 3000 }));
  });
});
