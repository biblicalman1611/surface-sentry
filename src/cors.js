// Passive CORS check. Two ordinary GET requests are sent, each with an
// Origin header, and the Access-Control-* response headers are compared with
// what was sent. No preflight, no credentials, no state-changing methods.

import { makeFinding } from './rules.js';
import { firstHeader } from './http.js';

// The .example TLD is reserved by RFC 2606 and can never be registered, so
// this origin cannot belong to anyone.
export const PROBE_ORIGIN = 'https://surface-sentry-probe.example';
export const NULL_ORIGIN = 'null';

function isTrue(value) {
  return typeof value === 'string' && value.trim().toLowerCase() === 'true';
}

/** Reduce a response to the three headers the evaluation needs. */
export function corsProbeFromResponse(sentOrigin, response) {
  return {
    origin: sentOrigin,
    allowOrigin: firstHeader(response.headers, 'access-control-allow-origin') ?? null,
    allowCredentials: firstHeader(response.headers, 'access-control-allow-credentials') ?? null,
    vary: firstHeader(response.headers, 'vary') ?? null,
  };
}

/**
 * Pure evaluation of probe results.
 * probes: [{ origin, allowOrigin, allowCredentials }]
 */
export function evaluateCors(probes, context = {}) {
  const host = context.host || '';
  const location = { target: host, component: 'header:access-control-allow-origin' };
  const findings = [];
  let wildcardWithCredentials = false;

  for (const probe of probes || []) {
    const allowOrigin = typeof probe.allowOrigin === 'string' ? probe.allowOrigin.trim() : null;
    if (allowOrigin === null) continue;
    const credentials = isTrue(probe.allowCredentials);
    const evidence = `sent Origin: ${probe.origin}; received Access-Control-Allow-Origin: ${allowOrigin}; Access-Control-Allow-Credentials: ${probe.allowCredentials ?? '(absent)'}`;

    if (allowOrigin === '*') {
      if (credentials && !wildcardWithCredentials) {
        wildcardWithCredentials = true;
        findings.push(
          makeFinding('SS-CORS-003', {
            remediation: 'Decide which is intended: public data (keep * and remove Allow-Credentials) or authenticated data (replace * with an exact allow-list of trusted origins).',
            evidence,
            location,
          }),
        );
      }
      continue;
    }

    if (probe.origin === NULL_ORIGIN) {
      if (allowOrigin.toLowerCase() === 'null' && credentials) {
        findings.push(
          makeFinding('SS-CORS-004', {
            remediation: 'Never allow the null origin. Compare the Origin header against an exact allow-list of trusted origins.',
            evidence,
            location,
          }),
        );
      }
      continue;
    }

    if (allowOrigin === probe.origin) {
      findings.push(
        makeFinding(credentials ? 'SS-CORS-001' : 'SS-CORS-002', {
          remediation: 'Compare the Origin header against an exact allow-list of trusted origins instead of echoing it back, and send Vary: Origin.',
          evidence,
          location,
        }),
      );
    }
  }
  return { findings };
}
