// TLS inspection. The network functions are thin; all judgement lives in
// pure evaluators that take plain objects so they can be unit tested.

import tls from 'node:tls';
import net from 'node:net';
import { makeFinding } from './rules.js';
import { visibleControls } from './sanitize.js';

export const DEFAULT_WARN_DAYS = 21;
const DAY_MS = 24 * 60 * 60 * 1000;

const DEPRECATED_PROTOCOLS = new Set(['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1']);

const EXPIRY_CODES = new Set(['CERT_HAS_EXPIRED', 'CERT_NOT_YET_VALID']);
const HOSTNAME_CODES = new Set(['ERR_TLS_CERT_ALTNAME_INVALID', 'HOSTNAME_MISMATCH']);
const SELF_SIGNED_CODES = new Set(['DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN']);

// Certificate fields are chosen by whoever issued the certificate, which for
// a self-signed one is the server operator. They are escaped on the way in.
function flattenName(name) {
  if (!name || typeof name !== 'object') return '';
  return visibleControls(
    Object.keys(name)
      .map((key) => `${key}=${Array.isArray(name[key]) ? name[key].join('+') : name[key]}`)
      .join(', '),
  );
}

/** Parse Node's "DNS:a.example, IP Address:192.0.2.1" subjectaltname string. */
export function parseSubjectAltName(value) {
  const dns = [];
  const ip = [];
  if (typeof value !== 'string' || value.trim() === '') return { dns, ip };
  for (const part of value.split(/,\s*/)) {
    const idx = part.indexOf(':');
    if (idx === -1) continue;
    const kind = part.slice(0, idx).trim();
    const data = part.slice(idx + 1).trim();
    if (kind === 'DNS') dns.push(visibleControls(data.toLowerCase()));
    else if (kind === 'IP Address') ip.push(visibleControls(data.toLowerCase()));
  }
  return { dns, ip };
}

function matchDnsName(host, pattern) {
  const h = host.toLowerCase().replace(/\.$/, '');
  const p = pattern.toLowerCase().replace(/\.$/, '');
  if (!p.includes('*')) return h === p;
  // Only a single wildcard as the complete left-most label is honored.
  if (!p.startsWith('*.') || p.indexOf('*', 1) !== -1) return false;
  const suffix = p.slice(1);
  if (!h.endsWith(suffix)) return false;
  const left = h.slice(0, h.length - suffix.length);
  if (left === '' || left.includes('.')) return false;
  // A wildcard must not cover a public-suffix-like name such as "*.com".
  return suffix.split('.').filter(Boolean).length >= 2;
}

/**
 * Pure hostname check against certificate names. DNS SANs win; the subject
 * CN is consulted only when the certificate has no DNS SAN at all.
 */
export function hostnameMatchesCertificate(host, certificate) {
  if (!host || !certificate) return false;
  const bare = host.replace(/^\[|\]$/g, '');
  const sans = certificate.subjectAltNames || { dns: [], ip: [] };
  if (net.isIP(bare)) {
    return (sans.ip || []).some((entry) => entry.toLowerCase() === bare.toLowerCase());
  }
  const dns = sans.dns || [];
  if (dns.length > 0) return dns.some((pattern) => matchDnsName(bare, pattern));
  if (certificate.subjectCN) return matchDnsName(bare, certificate.subjectCN);
  return false;
}

/** Convert a Node peer certificate object into a plain, serializable summary. */
export function summarizeCertificate(cert) {
  if (!cert || Object.keys(cert).length === 0) return null;
  const subject = cert.subject || {};
  const issuer = cert.issuer || {};
  const validFrom = cert.valid_from ? new Date(cert.valid_from) : null;
  const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
  let chainLength = 0;
  const seen = new Set();
  let cursor = cert;
  while (cursor && Object.keys(cursor).length > 0 && !seen.has(cursor.fingerprint256 || cursor)) {
    seen.add(cursor.fingerprint256 || cursor);
    chainLength += 1;
    cursor = cursor.issuerCertificate;
  }
  const first = (value) => {
    const picked = Array.isArray(value) ? value[0] : value;
    return typeof picked === 'string' ? visibleControls(picked) : picked;
  };
  return {
    subjectCN: first(subject.CN) || null,
    subject: flattenName(subject),
    issuerCN: first(issuer.CN) || null,
    issuerOrganization: first(issuer.O) || null,
    issuer: flattenName(issuer),
    subjectAltNames: parseSubjectAltName(cert.subjectaltname),
    validFrom: validFrom && !Number.isNaN(validFrom.getTime()) ? validFrom.toISOString() : null,
    validTo: validTo && !Number.isNaN(validTo.getTime()) ? validTo.toISOString() : null,
    serialNumber: cert.serialNumber || null,
    fingerprint256: cert.fingerprint256 || null,
    keyBits: cert.bits || null,
    selfIssued: flattenName(subject) !== '' && flattenName(subject) === flattenName(issuer),
    chainLength,
  };
}

function normalizeAuthError(err) {
  if (!err) return null;
  if (typeof err === 'string') return err;
  return String(err.code || err.message || err);
}

/**
 * Open one TLS connection and describe what the server presented.
 * rejectUnauthorized is false so that an invalid certificate can still be
 * read and reported; nothing is sent over the connection.
 */
export function inspectTls({ host, port = 443, servername, timeoutMs = 10000, connect = tls.connect } = {}) {
  return new Promise((resolve, reject) => {
    const bare = String(host).replace(/^\[|\]$/g, '');
    const sni = servername || (net.isIP(bare) ? undefined : bare);
    let settled = false;
    let socket;
    const done = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (socket) socket.destroy();
      fn(value);
    };
    const timer = setTimeout(() => {
      done(reject, Object.assign(new Error(`TLS handshake timed out after ${timeoutMs} ms`), { code: 'ETIMEDOUT' }));
    }, timeoutMs);
    try {
      socket = connect({ host: bare, port, servername: sni, rejectUnauthorized: false }, () => {
        try {
          const cipher = socket.getCipher() || {};
          const peer = socket.getPeerCertificate(true);
          done(resolve, {
            host: bare,
            port,
            authorized: socket.authorized === true,
            authorizationError: normalizeAuthError(socket.authorizationError),
            protocol: socket.getProtocol(),
            cipher: { name: cipher.name || null, version: cipher.version || null },
            certificate: summarizeCertificate(peer),
          });
        } catch (err) {
          done(reject, err);
        }
      });
      socket.on('error', (err) => done(reject, err));
    } catch (err) {
      done(reject, err);
    }
  });
}

// Error codes that mean this Node/OpenSSL build could not even offer
// TLS 1.0/1.1. They say nothing about the server.
const CLIENT_SIDE_PROBE_ERRORS = /NO_PROTOCOLS_AVAILABLE|NO_CIPHERS_AVAILABLE|INVALID_PROTOCOL_VERSION|INVALID_PROTOCOL_METHOD|NO_SUITABLE_SIGNATURE_ALGORITHM|ERR_OSSL|INVALID_ARG|LIBRARY_HAS_NO_CIPHERS|UNSUPPORTED$/;
// Signals that the server (or a middlebox in front of it) refused.
const SERVER_REFUSAL_ERRORS = /ALERT|ECONNRESET|EPIPE|WRONG_VERSION_NUMBER|UNSUPPORTED_PROTOCOL|VERSION_TOO_LOW|HANDSHAKE_FAILURE|socket hang up|disconnected/i;

export function classifyLegacyProbeError(err) {
  const text = `${(err && err.code) || ''} ${(err && err.message) || err || ''}`;
  // Prefer the short error code in reports; OpenSSL messages are long.
  const short = String((err && err.code) || (err && err.message) || err || 'unknown error');
  if (SERVER_REFUSAL_ERRORS.test(text) && !/NO_PROTOCOLS_AVAILABLE/.test(text)) {
    return { status: 'rejected', reason: short };
  }
  if (CLIENT_SIDE_PROBE_ERRORS.test(text)) {
    return { status: 'not-tested', reason: `local TLS library cannot offer TLS 1.0/1.1 (${short})` };
  }
  return { status: 'not-tested', reason: `inconclusive probe (${short})` };
}

/**
 * Try one handshake capped at TLS 1.1. This is the same ClientHello an old
 * client would send; no application data is exchanged.
 *
 * Resolves to one of:
 *   { status: 'accepted', protocol }  server completed a TLS 1.0/1.1 handshake
 *   { status: 'rejected', reason }    server refused
 *   { status: 'not-tested', reason }  the local build could not offer the
 *                                     legacy versions, or the result was
 *                                     inconclusive. Never treated as a pass.
 */
export function probeLegacyTls({ host, port = 443, servername, timeoutMs = 10000, connect = tls.connect } = {}) {
  return new Promise((resolve) => {
    const bare = String(host).replace(/^\[|\]$/g, '');
    const sni = servername || (net.isIP(bare) ? undefined : bare);
    let settled = false;
    let socket;
    const done = (value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (socket) socket.destroy();
      resolve(value);
    };
    const timer = setTimeout(() => done({ status: 'not-tested', reason: `probe timed out after ${timeoutMs} ms` }), timeoutMs);
    try {
      socket = connect(
        {
          host: bare,
          port,
          servername: sni,
          rejectUnauthorized: false,
          minVersion: 'TLSv1',
          maxVersion: 'TLSv1.1',
          ciphers: 'DEFAULT@SECLEVEL=0',
        },
        () => {
          const protocol = socket.getProtocol();
          if (protocol === 'TLSv1' || protocol === 'TLSv1.1') done({ status: 'accepted', protocol });
          else done({ status: 'not-tested', reason: `unexpected protocol negotiated: ${protocol}` });
        },
      );
      socket.on('error', (err) => done(classifyLegacyProbeError(err)));
      socket.on('close', () => done({ status: 'rejected', reason: 'connection closed during handshake' }));
    } catch (err) {
      const text = `${(err && err.code) || ''} ${(err && err.message) || err}`.trim();
      done({ status: 'not-tested', reason: `local TLS library cannot offer TLS 1.0/1.1 (${text})` });
    }
  });
}

export function daysUntil(isoDate, now = new Date()) {
  const target = new Date(isoDate).getTime();
  if (Number.isNaN(target)) return null;
  return Math.floor((target - now.getTime()) / DAY_MS);
}

/**
 * Pure evaluation of a TLS inspection result.
 * Returns { findings, daysRemaining, hostnameMatch }.
 */
export function evaluateCertificate(info, now = new Date(), options = {}) {
  const warnDays = Number.isFinite(options.warnDays) ? options.warnDays : DEFAULT_WARN_DAYS;
  const host = options.host || (info && info.host) || '';
  const findings = [];
  const location = { target: host, component: 'tls:certificate' };
  if (!info || !info.certificate) {
    findings.push(
      makeFinding('SS-TLS-008', {
        detail: 'The server completed a handshake but presented no certificate that could be read.',
        remediation: 'Confirm that the listener on this port is configured with a certificate and full chain.',
        location,
      }),
    );
    return { findings, daysRemaining: null, hostnameMatch: null };
  }

  const cert = info.certificate;
  const nowMs = now.getTime();
  const notBefore = cert.validFrom ? new Date(cert.validFrom).getTime() : NaN;
  const notAfter = cert.validTo ? new Date(cert.validTo).getTime() : NaN;
  const daysRemaining = cert.validTo ? daysUntil(cert.validTo, now) : null;
  const window = `notBefore=${cert.validFrom} notAfter=${cert.validTo}`;

  if (!Number.isNaN(notAfter) && nowMs > notAfter) {
    const ago = Math.floor((nowMs - notAfter) / DAY_MS);
    findings.push(
      makeFinding('SS-TLS-001', {
        title: `TLS certificate expired ${ago} day(s) ago`,
        detail: `The certificate for ${host} expired on ${cert.validTo}. Clients that validate certificates refuse to connect.`,
        remediation: 'Renew and deploy the certificate now, then automate renewal (for example ACME) and alert on days-to-expiry.',
        evidence: window,
        location,
      }),
    );
  } else if (!Number.isNaN(notBefore) && nowMs < notBefore) {
    findings.push(
      makeFinding('SS-TLS-002', {
        detail: `The certificate for ${host} is not valid until ${cert.validFrom}.`,
        remediation: 'Check the server clock and the issuance time, or redeploy the previous certificate until the new one becomes valid.',
        evidence: window,
        location,
      }),
    );
  } else if (daysRemaining !== null && daysRemaining <= 7) {
    findings.push(
      makeFinding('SS-TLS-003', {
        severity: 'high',
        title: `TLS certificate expires in ${daysRemaining} day(s)`,
        detail: `The certificate for ${host} expires on ${cert.validTo}, which is ${daysRemaining} day(s) away.`,
        remediation: 'Renew and deploy the certificate immediately and check why automated renewal has not run.',
        evidence: window,
        location,
      }),
    );
  } else if (daysRemaining !== null && daysRemaining <= warnDays) {
    findings.push(
      makeFinding('SS-TLS-003', {
        severity: 'medium',
        title: `TLS certificate expires in ${daysRemaining} day(s)`,
        detail: `The certificate for ${host} expires on ${cert.validTo}, inside the ${warnDays} day warning window.`,
        remediation: 'Confirm that automated renewal is scheduled and working before the certificate lapses.',
        evidence: window,
        location,
      }),
    );
  }

  const authError = info.authorizationError || null;
  const computedMatch = hostnameMatchesCertificate(host, cert);
  const hostnameMismatch = (authError && HOSTNAME_CODES.has(authError)) || info.hostnameError || !computedMatch;
  if (hostnameMismatch) {
    const names = [...(cert.subjectAltNames.dns || []), ...(cert.subjectAltNames.ip || [])];
    findings.push(
      makeFinding('SS-TLS-004', {
        detail: `The certificate does not list ${host} in its subjectAltName entries.`,
        remediation: `Reissue the certificate with ${host} in subjectAltName, or serve the correct certificate for this hostname (check SNI and virtual host configuration).`,
        evidence: `subjectCN=${cert.subjectCN || '(none)'} SAN=${names.length > 0 ? names.join(',') : '(none)'}`,
        location,
      }),
    );
  }

  if (info.authorized === false && authError && !EXPIRY_CODES.has(authError) && !HOSTNAME_CODES.has(authError)) {
    const selfSigned = SELF_SIGNED_CODES.has(authError);
    findings.push(
      makeFinding('SS-TLS-005', {
        title: selfSigned ? 'TLS certificate is self-signed' : 'TLS certificate chain is not trusted',
        detail: selfSigned
          ? 'The server presented a self-signed certificate that does not chain to a trusted root.'
          : 'The certificate chain could not be validated against the local trust store. A missing intermediate certificate is the most common cause.',
        remediation: selfSigned
          ? 'Replace the certificate with one issued by a publicly trusted CA.'
          : 'Serve the full chain (leaf plus intermediates) and confirm that the issuing CA is publicly trusted.',
        evidence: `validation error: ${authError}; issuer: ${cert.issuer || '(unknown)'}`,
        location,
      }),
    );
  }

  if (info.protocol && DEPRECATED_PROTOCOLS.has(info.protocol)) {
    findings.push(
      makeFinding('SS-TLS-006', {
        detail: `The default handshake negotiated ${info.protocol}, which RFC 8996 deprecates.`,
        remediation: 'Enable TLS 1.2 and TLS 1.3 and disable TLS 1.0 and TLS 1.1 on the server or load balancer.',
        evidence: `protocol=${info.protocol} cipher=${(info.cipher && info.cipher.name) || '(unknown)'}`,
        location: { target: host, component: 'tls:protocol' },
      }),
    );
  }

  return { findings, daysRemaining, hostnameMatch: !hostnameMismatch };
}

/** Pure evaluation of a legacy protocol probe result. */
export function evaluateLegacyProbe(probe, host = '') {
  if (!probe || probe.status !== 'accepted') return [];
  return [
    makeFinding('SS-TLS-007', {
      detail: `A handshake capped at TLS 1.1 succeeded with ${probe.protocol}. RFC 8996 deprecates TLS 1.0 and TLS 1.1.`,
      remediation: 'Set the minimum protocol version to TLS 1.2 on the server or load balancer.',
      evidence: `legacy handshake negotiated ${probe.protocol}`,
      location: { target: host, component: 'tls:protocol' },
    }),
  ];
}
