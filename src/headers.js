// Security header grading. Every function is pure: it takes a lower-cased
// header multimap ({ name: [values...] }) and returns findings.

import { makeFinding } from './rules.js';
import { evaluateCsp, hasFrameAncestorsProtection, declaresFrameAncestors } from './csp.js';

export const HSTS_SIX_MONTHS = 15552000; // 180 days
export const HSTS_ONE_YEAR = 31536000; // 365 days

const REFERRER_TOKENS = new Set([
  'no-referrer',
  'no-referrer-when-downgrade',
  'origin',
  'origin-when-cross-origin',
  'same-origin',
  'strict-origin',
  'strict-origin-when-cross-origin',
  'unsafe-url',
]);
const REFERRER_UNSAFE = new Set(['unsafe-url', 'no-referrer-when-downgrade']);

/**
 * Parse a Strict-Transport-Security value per RFC 6797 section 6.1.
 * Directive names are case-insensitive, max-age may be a quoted-string,
 * and unknown directives are ignored.
 */
export function parseHsts(value) {
  const result = { maxAge: null, includeSubDomains: false, preload: false, valid: false };
  if (typeof value !== 'string') return result;
  const seen = new Set();
  for (const part of value.split(';')) {
    const trimmed = part.trim();
    if (trimmed === '') continue;
    const eq = trimmed.indexOf('=');
    const name = (eq === -1 ? trimmed : trimmed.slice(0, eq)).trim().toLowerCase();
    let arg = eq === -1 ? null : trimmed.slice(eq + 1).trim();
    if (seen.has(name)) continue; // a repeated directive is ignored
    seen.add(name);
    if (arg !== null && arg.length >= 2 && arg.startsWith('"') && arg.endsWith('"')) arg = arg.slice(1, -1);
    if (name === 'max-age') {
      if (arg !== null && /^\d+$/.test(arg)) result.maxAge = Number(arg);
    } else if (name === 'includesubdomains') {
      result.includeSubDomains = true;
    } else if (name === 'preload') {
      result.preload = true;
    }
  }
  result.valid = result.maxAge !== null;
  return result;
}

function days(seconds) {
  return Math.floor(seconds / 86400);
}

export function evaluateHsts(headers, context = {}) {
  const host = context.host || '';
  const location = { target: host, component: 'header:strict-transport-security' };
  const values = headers['strict-transport-security'] || [];
  if (context.isHttps === false) {
    // RFC 6797 section 7.2: the header must be ignored over plain HTTP.
    return { hsts: null, skipped: 'HSTS is only meaningful over HTTPS', findings: [] };
  }
  if (values.length === 0) {
    return {
      hsts: null,
      findings: [
        makeFinding('SS-HDR-001', {
          remediation: 'Send: Strict-Transport-Security: max-age=31536000; includeSubDomains (start with a short max-age if you are unsure every subdomain supports HTTPS).',
          location,
        }),
      ],
    };
  }
  // RFC 6797 section 8.1: only the first header field is processed.
  const raw = values[0];
  const hsts = parseHsts(raw);
  const findings = [];
  const evidence = values.length > 1 ? `${raw} (plus ${values.length - 1} duplicate header line(s), ignored by browsers)` : raw;

  if (!hsts.valid) {
    findings.push(
      makeFinding('SS-HDR-002', {
        severity: 'high',
        title: 'Strict-Transport-Security has no valid max-age',
        detail: 'max-age is required. Without it browsers discard the whole header, so HSTS is not in effect.',
        remediation: 'Send: Strict-Transport-Security: max-age=31536000; includeSubDomains',
        evidence,
        location,
      }),
    );
    return { hsts, findings };
  }
  if (hsts.maxAge === 0) {
    findings.push(
      makeFinding('SS-HDR-002', {
        severity: 'high',
        title: 'Strict-Transport-Security max-age=0 disables HSTS',
        detail: 'max-age=0 tells browsers to delete their HSTS entry for this host.',
        remediation: 'Send: Strict-Transport-Security: max-age=31536000; includeSubDomains',
        evidence,
        location,
      }),
    );
  } else if (hsts.maxAge < HSTS_SIX_MONTHS) {
    findings.push(
      makeFinding('SS-HDR-002', {
        severity: 'medium',
        title: `Strict-Transport-Security max-age is short (${days(hsts.maxAge)} days)`,
        detail: `max-age=${hsts.maxAge} is under 180 days. A visitor who does not return within that window loses HSTS protection.`,
        remediation: 'Raise max-age to at least 31536000 (one year) once HTTPS is stable.',
        evidence,
        location,
      }),
    );
  } else if (hsts.maxAge < HSTS_ONE_YEAR) {
    findings.push(
      makeFinding('SS-HDR-002', {
        severity: 'low',
        title: `Strict-Transport-Security max-age is under one year (${days(hsts.maxAge)} days)`,
        detail: `max-age=${hsts.maxAge} is under the one year commonly recommended and required for preloading.`,
        remediation: 'Raise max-age to 31536000 (one year).',
        evidence,
        location,
      }),
    );
  }
  if (!hsts.includeSubDomains && hsts.maxAge > 0) {
    findings.push(
      makeFinding('SS-HDR-003', {
        remediation: 'Add includeSubDomains after confirming every subdomain is served over HTTPS.',
        evidence,
        location,
      }),
    );
  }
  if (hsts.preload && (hsts.maxAge < HSTS_ONE_YEAR || !hsts.includeSubDomains)) {
    findings.push(
      makeFinding('SS-HDR-004', {
        remediation: 'Either meet the requirements (max-age=31536000; includeSubDomains; preload) or remove the preload directive.',
        evidence,
        location,
      }),
    );
  }
  return { hsts, findings };
}

export function evaluateClickjacking(headers, cspPolicies = [], context = {}) {
  const host = context.host || '';
  const location = { target: host, component: 'header:x-frame-options' };
  const findings = [];
  const raw = headers['x-frame-options'] || [];
  // Several header lines are combined with commas by HTTP semantics.
  const tokens = raw
    .join(',')
    .split(',')
    .map((t) => t.trim().toUpperCase())
    .filter(Boolean);
  const unique = [...new Set(tokens)];
  let xfoProtects = false;

  if (unique.length === 1 && (unique[0] === 'DENY' || unique[0] === 'SAMEORIGIN')) {
    xfoProtects = true;
  } else if (unique.length > 0) {
    const allowFrom = unique.some((t) => t.startsWith('ALLOW-FROM'));
    findings.push(
      makeFinding('SS-HDR-006', {
        title: allowFrom ? 'X-Frame-Options uses the deprecated ALLOW-FROM value' : 'X-Frame-Options value is invalid or conflicting',
        detail: allowFrom
          ? 'ALLOW-FROM is not supported by current browsers, which ignore the header entirely when they see it.'
          : 'Browsers ignore X-Frame-Options when it carries unknown or conflicting values.',
        remediation: "Send X-Frame-Options: DENY (or SAMEORIGIN) and use Content-Security-Policy frame-ancestors to allow specific origins.",
        evidence: `x-frame-options: ${raw.join(', ')}`,
        location,
      }),
    );
  }

  const cspProtects = hasFrameAncestorsProtection(cspPolicies);
  const cspDeclares = declaresFrameAncestors(cspPolicies);
  // A wildcard frame-ancestors is reported by SS-CSP-009; avoid a second
  // finding for the same root cause.
  if (!xfoProtects && !cspProtects && !cspDeclares) {
    findings.push(
      makeFinding('SS-HDR-005', {
        remediation: "Send Content-Security-Policy: frame-ancestors 'none' (or 'self'), and X-Frame-Options: DENY for older browsers.",
        location,
      }),
    );
  }
  return { protectedBy: xfoProtects ? 'x-frame-options' : cspProtects ? 'frame-ancestors' : null, findings };
}

export function evaluateContentTypeOptions(headers, context = {}) {
  const values = headers['x-content-type-options'] || [];
  const ok = values.length > 0 && values[0].trim().toLowerCase() === 'nosniff';
  if (ok) return { findings: [] };
  return {
    findings: [
      makeFinding('SS-HDR-007', {
        title: values.length > 0 ? 'X-Content-Type-Options has an invalid value' : undefined,
        remediation: 'Send: X-Content-Type-Options: nosniff',
        evidence: values.length > 0 ? `x-content-type-options: ${values.join(', ')}` : undefined,
        location: { target: context.host || '', component: 'header:x-content-type-options' },
      }),
    ],
  };
}

export function evaluateReferrerPolicy(headers, context = {}) {
  const location = { target: context.host || '', component: 'header:referrer-policy' };
  const values = headers['referrer-policy'] || [];
  const tokens = values
    .join(',')
    .split(',')
    .map((t) => t.trim().toLowerCase())
    .filter(Boolean);
  // The last token the browser recognizes wins, which lets sites list a
  // fallback first and a newer value after it.
  let effective = null;
  for (const token of tokens) if (REFERRER_TOKENS.has(token)) effective = token;

  if (effective === null) {
    return {
      effective,
      findings: [
        makeFinding('SS-HDR-008', {
          title: tokens.length > 0 ? 'Referrer-Policy has no valid value' : undefined,
          remediation: 'Send: Referrer-Policy: strict-origin-when-cross-origin (or no-referrer for sensitive applications).',
          evidence: tokens.length > 0 ? `referrer-policy: ${values.join(', ')}` : undefined,
          location,
        }),
      ],
    };
  }
  if (REFERRER_UNSAFE.has(effective)) {
    return {
      effective,
      findings: [
        makeFinding('SS-HDR-009', {
          detail: `The effective policy is ${effective}, which sends the full URL (path and query string) to other origins.`,
          remediation: 'Send: Referrer-Policy: strict-origin-when-cross-origin',
          evidence: `referrer-policy: ${values.join(', ')}`,
          location,
        }),
      ],
    };
  }
  return { effective, findings: [] };
}

export function evaluatePermissionsPolicy(headers, context = {}) {
  const values = headers['permissions-policy'] || [];
  if (values.length > 0 && values.join('').trim() !== '') return { findings: [] };
  return {
    findings: [
      makeFinding('SS-HDR-010', {
        remediation: 'Send a Permissions-Policy that turns off features the site does not use, for example: Permissions-Policy: camera=(), microphone=(), geolocation=()',
        location: { target: context.host || '', component: 'header:permissions-policy' },
      }),
    ],
  };
}

export function evaluateDisclosure(headers, context = {}) {
  const findings = [];
  const host = context.host || '';
  const server = (headers.server || [])[0];
  if (server && /\d+\.\d+/.test(server)) {
    findings.push(
      makeFinding('SS-HDR-011', {
        title: 'Server header discloses a version number',
        remediation: 'Configure the server to send a generic Server value without a version (for example server_tokens off in nginx, ServerTokens Prod in Apache).',
        evidence: `server: ${server}`,
        location: { target: host, component: 'header:server' },
      }),
    );
  }
  for (const name of ['x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version']) {
    const value = (headers[name] || [])[0];
    if (value === undefined) continue;
    findings.push(
      makeFinding('SS-HDR-011', {
        title: `${name} header discloses the application stack`,
        remediation: `Remove the ${name} response header at the application or proxy layer.`,
        evidence: `${name}: ${value}`,
        location: { target: host, component: `header:${name}` },
      }),
    );
  }
  return { findings };
}

/**
 * Run every header check and return the combined result.
 *
 * context.isDocument === false marks a response that a browser never renders
 * as a page (a redirect). Only transport-level checks apply to it: HSTS and
 * version disclosure. Demanding a CSP on a 301 would be noise.
 */
export function evaluateHeaders(headers, context = {}) {
  const host = context.host || '';
  if (context.isDocument === false) {
    const hstsOnly = evaluateHsts(headers, context);
    const disclosureOnly = evaluateDisclosure(headers, context);
    return {
      hsts: hstsOnly.hsts,
      hstsSkipped: hstsOnly.skipped || null,
      csp: { enforced: [], reportOnly: [] },
      framingProtection: null,
      referrerPolicy: null,
      documentChecksSkipped: true,
      findings: [...hstsOnly.findings, ...disclosureOnly.findings],
    };
  }
  const csp = evaluateCsp(headers, host);
  const hsts = evaluateHsts(headers, context);
  const clickjacking = evaluateClickjacking(headers, csp.policies, context);
  const contentType = evaluateContentTypeOptions(headers, context);
  const referrer = evaluateReferrerPolicy(headers, context);
  const permissions = evaluatePermissionsPolicy(headers, context);
  const disclosure = evaluateDisclosure(headers, context);
  return {
    hsts: hsts.hsts,
    hstsSkipped: hsts.skipped || null,
    csp: { enforced: csp.enforced, reportOnly: csp.reportOnly },
    framingProtection: clickjacking.protectedBy,
    referrerPolicy: referrer.effective,
    findings: [
      ...hsts.findings,
      ...csp.findings,
      ...clickjacking.findings,
      ...contentType.findings,
      ...referrer.findings,
      ...permissions.findings,
      ...disclosure.findings,
    ],
  };
}
