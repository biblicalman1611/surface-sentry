// RFC 9116 security.txt parsing and validation.

import { makeFinding } from './rules.js';
import net from 'node:net';
import { firstHeader, requestWithRedirects } from './http.js';
import { visibleControlsKeepNewlines } from './sanitize.js';

const DAY_MS = 24 * 60 * 60 * 1000;
const KNOWN_FIELDS = [
  'contact',
  'expires',
  'encryption',
  'acknowledgments',
  'preferred-languages',
  'canonical',
  'policy',
  'hiring',
  'csaf',
];

/** Remove an OpenPGP cleartext signature wrapper (RFC 4880 section 7). */
export function stripPgpArmor(text) {
  const begin = '-----BEGIN PGP SIGNED MESSAGE-----';
  const start = text.indexOf(begin);
  if (start === -1) return { signed: false, text };
  const lines = text.slice(start + begin.length).split(/\r?\n/);
  // Skip the armor headers (Hash: ...) up to the first blank line.
  let i = 0;
  if (lines[0] === '') i = 1;
  while (i < lines.length && lines[i].trim() !== '') i += 1;
  i += 1;
  const body = [];
  for (; i < lines.length; i += 1) {
    if (lines[i].startsWith('-----BEGIN PGP SIGNATURE-----')) break;
    // Dash-escaped lines start with "- ".
    body.push(lines[i].startsWith('- ') ? lines[i].slice(2) : lines[i]);
  }
  return { signed: true, text: body.join('\n') };
}

/** Parse the body of a security.txt file into a field multimap. */
export function parseSecurityTxt(raw) {
  // The file body is server-controlled; escape control characters before any
  // field value can reach a report.
  const { signed, text } = stripPgpArmor(visibleControlsKeepNewlines(String(raw || '')));
  const fields = {};
  for (const name of KNOWN_FIELDS) fields[name] = [];
  const unknown = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed === '' || trimmed.startsWith('#')) continue;
    const idx = trimmed.indexOf(':');
    if (idx <= 0) continue;
    const name = trimmed.slice(0, idx).trim().toLowerCase();
    const value = trimmed.slice(idx + 1).trim();
    if (Object.prototype.hasOwnProperty.call(fields, name)) fields[name].push(value);
    else unknown.push(name);
  }
  const fieldCount = KNOWN_FIELDS.reduce((sum, name) => sum + fields[name].length, 0);
  return { signed, fields, unknown, fieldCount };
}

export function looksLikeHtml(body, contentType) {
  if (typeof contentType === 'string' && /^\s*(text\/html|application\/xhtml)/i.test(contentType)) return true;
  return /^\s*<(!doctype|html|head|body|\?xml)/i.test(String(body || ''));
}

function normalizeUrl(value) {
  try {
    const url = new URL(value);
    return `${url.protocol}//${url.host.toLowerCase()}${url.pathname}`;
  } catch {
    return String(value).trim();
  }
}

/**
 * Pure evaluation.
 * doc: { found, url, legacy, contentType, body }
 */
export function evaluateSecurityTxt(doc, now = new Date(), context = {}) {
  const host = context.host || '';
  // Remediation examples need a mail domain; an IP literal is not one.
  const mailDomain = host && !net.isIP(host.replace(/^\[|\]$/g, '')) ? host : 'example.com';
  const location = { target: host, component: 'file:/.well-known/security.txt' };
  const missing = () => ({
    status: 'missing',
    findings: [
      makeFinding('SS-SECTXT-001', {
        remediation:
          'Publish /.well-known/security.txt with at least:\nContact: mailto:security@' +
          mailDomain +
          '\nExpires: <RFC 3339 timestamp less than a year away>',
        location,
      }),
    ],
  });

  if (!doc || !doc.found) return missing();
  if (looksLikeHtml(doc.body, doc.contentType)) return missing();
  const parsed = parseSecurityTxt(doc.body);
  if (parsed.fieldCount === 0) return missing();

  const findings = [];
  const fields = parsed.fields;

  if (doc.legacy) {
    findings.push(
      makeFinding('SS-SECTXT-008', {
        remediation: 'Serve the file at /.well-known/security.txt. The top-level path may redirect to it.',
        evidence: `found at ${doc.url}`,
        location,
      }),
    );
  }
  if (typeof doc.contentType !== 'string' || !/^\s*text\/plain/i.test(doc.contentType)) {
    findings.push(
      makeFinding('SS-SECTXT-002', {
        remediation: 'Serve the file with Content-Type: text/plain; charset=utf-8',
        evidence: `content-type: ${doc.contentType || '(none)'}`,
        location,
      }),
    );
  }
  if (fields.contact.length === 0) {
    findings.push(
      makeFinding('SS-SECTXT-003', {
        remediation: 'Add at least one Contact field, for example: Contact: mailto:security@' + mailDomain,
        location,
      }),
    );
  }

  let expires = null;
  if (fields.expires.length === 0) {
    findings.push(
      makeFinding('SS-SECTXT-004', {
        title: 'security.txt has no Expires field',
        remediation: 'Add exactly one Expires field with an RFC 3339 timestamp less than a year in the future.',
        location,
      }),
    );
  } else {
    if (fields.expires.length > 1) {
      findings.push(
        makeFinding('SS-SECTXT-004', {
          title: 'security.txt has more than one Expires field',
          remediation: 'Keep exactly one Expires field.',
          evidence: `Expires appears ${fields.expires.length} times`,
          location,
        }),
      );
    }
    const parsedDate = new Date(fields.expires[0]);
    if (Number.isNaN(parsedDate.getTime())) {
      findings.push(
        makeFinding('SS-SECTXT-004', {
          title: 'security.txt Expires field is not a valid timestamp',
          remediation: 'Use an RFC 3339 timestamp, for example: Expires: 2027-01-31T00:00:00Z',
          evidence: `Expires: ${fields.expires[0]}`,
          location,
        }),
      );
    } else {
      expires = parsedDate.toISOString();
      const remaining = Math.floor((parsedDate.getTime() - now.getTime()) / DAY_MS);
      if (parsedDate.getTime() <= now.getTime()) {
        findings.push(
          makeFinding('SS-SECTXT-005', {
            remediation: 'Review the contact details and publish a new Expires date less than a year away.',
            evidence: `Expires: ${fields.expires[0]}`,
            location,
          }),
        );
      } else if (remaining < 30) {
        findings.push(
          makeFinding('SS-SECTXT-006', {
            title: `security.txt expires in ${remaining} day(s)`,
            remediation: 'Review the contact details and extend the Expires date.',
            evidence: `Expires: ${fields.expires[0]}`,
            location,
          }),
        );
      } else if (remaining > 366) {
        findings.push(
          makeFinding('SS-SECTXT-007', {
            remediation: 'Set Expires to less than a year away and refresh the file on a schedule.',
            evidence: `Expires: ${fields.expires[0]}`,
            location,
          }),
        );
      }
    }
  }

  if (fields.canonical.length > 0 && doc.url) {
    const fetched = normalizeUrl(doc.url);
    if (!fields.canonical.some((value) => normalizeUrl(value) === fetched)) {
      findings.push(
        makeFinding('SS-SECTXT-009', {
          remediation: `Add a Canonical field for ${doc.url}, or serve the file from the listed canonical URL.`,
          evidence: `Canonical: ${fields.canonical.join(', ')}; fetched from ${doc.url}`,
          location,
        }),
      );
    }
  }

  return {
    status: 'found',
    url: doc.url,
    legacy: Boolean(doc.legacy),
    signed: parsed.signed,
    contentType: doc.contentType || null,
    expires,
    fields,
    findings,
  };
}

/**
 * Fetch security.txt from the well-known path, then the legacy path.
 * Returns the document descriptor consumed by evaluateSecurityTxt.
 */
export async function fetchSecurityTxt(origin, options = {}, requestFn) {
  const candidates = [
    { path: '/.well-known/security.txt', legacy: false },
    { path: '/security.txt', legacy: true },
  ];
  const errors = [];
  for (const candidate of candidates) {
    const url = new URL(candidate.path, origin).href;
    try {
      const { final } = await requestWithRedirects(url, options, requestFn);
      const contentType = firstHeader(final.headers, 'content-type') || null;
      if (final.statusCode === 200 && !looksLikeHtml(final.body, contentType) && parseSecurityTxt(final.body).fieldCount > 0) {
        return { found: true, url: final.url, legacy: candidate.legacy, contentType, body: final.body };
      }
    } catch (err) {
      errors.push(`${url}: ${err.code || err.message}`);
    }
  }
  return { found: false, errors };
}
