// Orchestrates one audit. Requests are sequential and read-only: a handful
// of GETs and at most two TLS handshakes per target.

import net from 'node:net';
import { request as defaultRequest, requestWithRedirects, summarizeHops, firstHeader, isSameSite, DEFAULT_TIMEOUT_MS, MAX_REDIRECTS } from './http.js';
import {
  inspectTls as defaultInspectTls,
  probeLegacyTls as defaultProbeLegacyTls,
  evaluateCertificate,
  evaluateLegacyProbe,
  DEFAULT_WARN_DAYS,
} from './tls.js';
import { evaluateHeaders } from './headers.js';
import { evaluateCookies } from './cookies.js';
import { fetchSecurityTxt, evaluateSecurityTxt } from './securitytxt.js';
import { evaluateCors, corsProbeFromResponse, PROBE_ORIGIN, NULL_ORIGIN } from './cors.js';
import { makeFinding } from './rules.js';
import { scoreFindings, summarizeCategories, sortFindings } from './score.js';
import { NAME, VERSION } from './version.js';

export class TargetError extends Error {
  constructor(message) {
    super(message);
    this.name = 'TargetError';
    this.code = 'ERR_INVALID_TARGET';
  }
}

export function isLoopbackHost(hostname) {
  const bare = String(hostname || '').replace(/^\[|\]$/g, '').toLowerCase();
  if (bare === 'localhost' || bare.endsWith('.localhost')) return true;
  if (net.isIPv4(bare)) return bare.startsWith('127.');
  return bare === '::1';
}

/** Accept a URL or a bare hostname and return a normalized description. */
export function normalizeTarget(input) {
  const raw = String(input || '').trim();
  if (raw === '') throw new TargetError('empty target');
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`;
  let url;
  try {
    url = new URL(withScheme);
  } catch {
    throw new TargetError(`not a valid URL or hostname: ${raw}`);
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new TargetError(`unsupported scheme ${url.protocol} (only http and https are audited)`);
  }
  if (url.username || url.password) {
    throw new TargetError('targets must not contain credentials');
  }
  if (!url.hostname) throw new TargetError(`no hostname in target: ${raw}`);
  const isHttps = url.protocol === 'https:';
  url.hash = '';
  return {
    input: raw,
    url: url.href,
    origin: url.origin,
    host: url.hostname,
    port: url.port ? Number(url.port) : isHttps ? 443 : 80,
    defaultPort: url.port === '',
    isHttps,
    loopback: isLoopbackHost(url.hostname),
  };
}

function describeError(err) {
  if (!err) return 'unknown error';
  return err.code ? `${err.code}: ${err.message}` : String(err.message || err);
}

async function checkPlainHttp(target, requestOptions, requestFn) {
  const start = `http://${target.host}/`;
  // Follow redirects only while they stay on plain HTTP. The first hop that
  // points at https:// answers the question, so it is not fetched again.
  const hops = [];
  let current = start;
  let upgraded = false;
  try {
    for (let i = 0; i <= MAX_REDIRECTS; i += 1) {
      const response = await requestFn(current, requestOptions);
      hops.push(response);
      const location = firstHeader(response.headers, 'location');
      if (response.statusCode < 300 || response.statusCode > 399 || !location) break;
      let next;
      try {
        next = new URL(location, current).href;
      } catch {
        break;
      }
      if (next.startsWith('https://')) {
        upgraded = true;
        break;
      }
      // Never follow a plain HTTP redirect to a host the operator did not name.
      if (!isSameSite(new URL(next).hostname, target.host)) break;
      current = next;
    }
  } catch (err) {
    if (hops.length === 0) {
      return { status: 'unreachable', detail: `port 80 did not answer (${describeError(err)})`, findings: [] };
    }
  }
  const summary = summarizeHops(hops);
  if (upgraded) return { status: 'redirects-to-https', hops: summary, findings: [] };
  const last = hops[hops.length - 1];
  return {
    status: 'served-over-http',
    hops: summary,
    findings: [
      makeFinding('SS-HTTP-001', {
        detail: `A request to ${start} ended on ${last.url} with status ${last.statusCode} instead of redirecting to HTTPS.`,
        remediation: 'Answer every plain HTTP request with a 301 redirect to the https:// URL, then add HSTS.',
        evidence: summary.map((hop) => `${hop.statusCode} ${hop.url}`).join(' -> '),
        location: { target: target.host, component: 'http:port-80' },
      }),
    ],
  };
}

/**
 * Audit one target.
 *
 * options:
 *   timeoutMs, warnDays, corsProbe (default true), legacyTlsProbe (default true),
 *   now (Date), request, inspectTls, probeLegacyTls (injectable for tests)
 */
export async function audit(targetInput, options = {}) {
  const target = normalizeTarget(targetInput);
  const now = options.now instanceof Date ? options.now : new Date();
  const timeoutMs = Number.isFinite(options.timeoutMs) ? options.timeoutMs : DEFAULT_TIMEOUT_MS;
  const warnDays = Number.isFinite(options.warnDays) ? options.warnDays : DEFAULT_WARN_DAYS;
  const requestFn = options.request || defaultRequest;
  const inspectTls = options.inspectTls || defaultInspectTls;
  const probeLegacyTls = options.probeLegacyTls || defaultProbeLegacyTls;
  const requestOptions = { timeoutMs };
  if (options.userAgent) requestOptions.userAgent = options.userAgent;
  const started = Date.now();

  const findings = [];
  const statuses = {};
  const result = {
    tool: { name: NAME, version: VERSION },
    target: target.input,
    url: target.url,
    host: target.host,
    port: target.port,
    scannedAt: now.toISOString(),
    error: null,
    tls: null,
    http: null,
    headers: null,
    cookies: [],
    securityTxt: null,
    cors: null,
  };

  // 1. TLS
  if (!target.isHttps) {
    result.tls = { status: 'skipped', reason: 'target uses plain HTTP, so there is no TLS session to inspect' };
    statuses.tls = 'skipped';
  } else {
    try {
      const info = await inspectTls({ host: target.host, port: target.port, timeoutMs });
      const evaluated = evaluateCertificate(info, now, { warnDays, host: target.host });
      findings.push(...evaluated.findings);
      result.tls = {
        status: 'inspected',
        protocol: info.protocol,
        cipher: info.cipher,
        authorized: info.authorized,
        authorizationError: info.authorizationError,
        certificate: info.certificate,
        daysRemaining: evaluated.daysRemaining,
        hostnameMatch: evaluated.hostnameMatch,
        legacyProtocols: { status: 'not-tested', reason: 'probe disabled' },
      };
      if (options.legacyTlsProbe !== false) {
        const probe = await probeLegacyTls({ host: target.host, port: target.port, timeoutMs });
        result.tls.legacyProtocols = probe;
        findings.push(...evaluateLegacyProbe(probe, target.host));
      }
    } catch (err) {
      result.tls = { status: 'error', reason: describeError(err) };
      statuses.tls = 'error';
      findings.push(
        makeFinding('SS-TLS-008', {
          detail: `The TLS handshake with ${target.host}:${target.port} failed: ${describeError(err)}.`,
          remediation: 'Confirm that the host answers on this port and that the TLS listener is configured correctly.',
          location: { target: target.host, component: 'tls:handshake' },
        }),
      );
    }
  }

  // 2. Main page, following redirects by hand.
  let chain = null;
  try {
    chain = await requestWithRedirects(target.url, { ...requestOptions, stayOnSite: target.host }, requestFn);
  } catch (err) {
    result.error = `could not fetch ${target.url}: ${describeError(err)}`;
  }

  if (chain) {
    const final = chain.final;
    const finalIsHttps = final.url.startsWith('https://');
    const finalHost = new URL(final.url).hostname;
    result.http = {
      finalUrl: final.url,
      statusCode: final.statusCode,
      hops: summarizeHops(chain.hops),
      tooManyRedirects: chain.tooManyRedirects,
      offsiteRedirect: chain.offsite || null,
      plainHttp: null,
    };

    if (chain.offsite) {
      const offsiteHost = new URL(chain.offsite).hostname;
      findings.push(
        makeFinding('SS-HTTP-003', {
          detail: `${final.url} redirects to ${chain.offsite}. ${offsiteHost} is a different site, so the redirect was not followed and page-level header checks were skipped.`,
          remediation: `If you are authorized to assess ${offsiteHost}, audit it as its own target.`,
          evidence: `${result.http.hops.map((hop) => `${hop.statusCode} ${hop.url}`).join(' -> ')} -> (not followed) ${chain.offsite}`,
          location: { target: target.host, component: 'http:redirect' },
        }),
      );
    }

    if (target.isHttps && !finalIsHttps) {
      findings.push(
        makeFinding('SS-HTTP-002', {
          detail: `${target.url} redirects to ${final.url}, which is not encrypted.`,
          remediation: 'Fix the redirect target so that every hop stays on https://.',
          evidence: result.http.hops.map((hop) => `${hop.statusCode} ${hop.url}`).join(' -> '),
          location: { target: target.host, component: 'http:redirect' },
        }),
      );
    }

    // 3. Plain HTTP behavior.
    if (target.loopback) {
      result.http.plainHttp = { status: 'skipped', detail: 'loopback target' };
    } else if (!target.isHttps) {
      if (finalIsHttps) {
        result.http.plainHttp = { status: 'redirects-to-https' };
      } else {
        result.http.plainHttp = { status: 'served-over-http' };
        findings.push(
          makeFinding('SS-HTTP-001', {
            detail: `${target.url} ended on ${final.url} with status ${final.statusCode} instead of redirecting to HTTPS.`,
            remediation: 'Answer every plain HTTP request with a 301 redirect to the https:// URL, then add HSTS.',
            evidence: result.http.hops.map((hop) => `${hop.statusCode} ${hop.url}`).join(' -> '),
            location: { target: target.host, component: 'http:port-80' },
          }),
        );
      }
    } else if (!target.defaultPort) {
      result.http.plainHttp = { status: 'skipped', detail: 'non-default HTTPS port, no matching HTTP port is assumed' };
    } else {
      const plain = await checkPlainHttp(target, requestOptions, requestFn);
      findings.push(...plain.findings);
      result.http.plainHttp = { status: plain.status, detail: plain.detail || null, hops: plain.hops || null };
    }

    // 4. Security headers on the final response.
    const isDocument = !(final.statusCode >= 300 && final.statusCode <= 399);
    const headerResult = evaluateHeaders(final.headers, { host: finalHost, isHttps: finalIsHttps, isDocument });
    findings.push(...headerResult.findings);
    const pick = (name) => (final.headers[name] ? final.headers[name].slice() : null);
    result.headers = {
      evaluatedUrl: final.url,
      hsts: headerResult.hsts,
      hstsSkipped: headerResult.hstsSkipped,
      documentChecksSkipped: headerResult.documentChecksSkipped === true,
      framingProtection: headerResult.framingProtection,
      referrerPolicy: headerResult.referrerPolicy,
      present: {
        'strict-transport-security': pick('strict-transport-security'),
        'content-security-policy': pick('content-security-policy'),
        'content-security-policy-report-only': pick('content-security-policy-report-only'),
        'x-frame-options': pick('x-frame-options'),
        'x-content-type-options': pick('x-content-type-options'),
        'referrer-policy': pick('referrer-policy'),
        'permissions-policy': pick('permissions-policy'),
        server: pick('server'),
        'x-powered-by': pick('x-powered-by'),
      },
    };

    // 5. Cookies from every hop. A later hop overrides an earlier cookie of
    // the same name, as it would in a browser.
    const cookieLines = new Map();
    for (const hop of chain.hops) {
      for (const line of hop.headers['set-cookie'] || []) {
        const name = line.split('=')[0].trim();
        cookieLines.set(name, line);
      }
    }
    const cookieResult = evaluateCookies([...cookieLines.values()], { host: finalHost, isHttps: finalIsHttps });
    findings.push(...cookieResult.findings);
    result.cookies = cookieResult.cookies;

    // 6. security.txt
    const origin = new URL(final.url).origin;
    const doc = await fetchSecurityTxt(origin, { ...requestOptions, stayOnSite: finalHost }, requestFn);
    const sec = evaluateSecurityTxt(doc, now, { host: finalHost });
    findings.push(...sec.findings);
    result.securityTxt = {
      status: sec.status,
      url: sec.url || null,
      legacy: sec.legacy || false,
      signed: sec.signed || false,
      expires: sec.expires || null,
      contact: sec.fields ? sec.fields.contact : [],
    };

    // 7. CORS
    if (options.corsProbe === false) {
      result.cors = { status: 'skipped', reason: 'probe disabled', probes: [] };
      statuses.cors = 'skipped';
    } else {
      const probes = [];
      const probeErrors = [];
      for (const probeOrigin of [PROBE_ORIGIN, NULL_ORIGIN]) {
        try {
          const response = await requestFn(final.url, { ...requestOptions, headers: { Origin: probeOrigin } });
          probes.push(corsProbeFromResponse(probeOrigin, response));
        } catch (err) {
          probeErrors.push(`${probeOrigin}: ${describeError(err)}`);
        }
      }
      findings.push(...evaluateCors(probes, { host: finalHost }).findings);
      result.cors = { status: probes.length > 0 ? 'probed' : 'error', probes, errors: probeErrors };
      if (probes.length === 0) statuses.cors = 'error';
    }
  } else {
    for (const id of ['http', 'headers', 'csp', 'cookies', 'securitytxt', 'cors']) statuses[id] = 'error';
  }

  const sorted = sortFindings(findings);
  const scored = scoreFindings(sorted);
  result.findings = sorted;
  result.summary = scored.counts;
  // An audit that could not fetch the page is incomplete, so it gets no grade.
  result.score = result.error ? null : scored.score;
  result.grade = result.error ? null : scored.grade;
  result.categories = summarizeCategories(sorted, statuses);
  result.durationMs = Date.now() - started;
  return result;
}
