// Content-Security-Policy parsing and weakness analysis. Pure functions.

import { makeFinding } from './rules.js';

const SCHEME_SOURCES = new Set(['https:', 'http:', 'data:']);

/**
 * Parse one serialized policy into a Map of directive name to source list.
 * Per the CSP specification the first occurrence of a directive wins and
 * directive names are case-insensitive.
 */
export function parseCsp(value) {
  const directives = new Map();
  if (typeof value !== 'string') return directives;
  for (const chunk of value.split(';')) {
    const tokens = chunk.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const name = tokens[0].toLowerCase();
    if (directives.has(name)) continue;
    directives.set(name, tokens.slice(1));
  }
  return directives;
}

/**
 * Split header values into individual policies. Several header lines, or a
 * comma-separated list inside one line, are separate policies that the
 * browser enforces together.
 */
export function splitPolicies(values) {
  const out = [];
  for (const value of values || []) {
    for (const part of String(value).split(',')) {
      if (part.trim() !== '') out.push(part.trim());
    }
  }
  return out;
}

function lower(sources) {
  return (sources || []).map((s) => s.toLowerCase());
}

function hasNonceOrHash(sources) {
  return sources.some((s) => /^'(nonce-|sha256-|sha384-|sha512-)/.test(s));
}

/** The source list that governs script execution: script-src, else default-src. */
export function effectiveScriptSources(policy) {
  if (policy.has('script-src')) return { directive: 'script-src', sources: policy.get('script-src') };
  if (policy.has('default-src')) return { directive: 'default-src', sources: policy.get('default-src') };
  return null;
}

/** Analyze one parsed policy. Returns findings for that policy alone. */
export function analyzePolicy(policy, host = '') {
  const findings = [];
  const location = { target: host, component: 'header:content-security-policy' };
  const script = effectiveScriptSources(policy);

  if (!script) {
    findings.push(
      makeFinding('SS-CSP-008', {
        remediation: "Add script-src (or default-src) with an allow-list, for example: script-src 'self'.",
        evidence: `directives: ${[...policy.keys()].join(', ') || '(none)'}`,
        location,
      }),
    );
  } else {
    const sources = lower(script.sources);
    const strictDynamic = sources.includes("'strict-dynamic'");
    const neutralized = strictDynamic || hasNonceOrHash(sources);
    const shown = `${script.directive} ${script.sources.join(' ')}`.trim();

    if (sources.includes("'unsafe-inline'")) {
      findings.push(
        makeFinding('SS-CSP-003', {
          severity: neutralized ? 'info' : 'high',
          title: neutralized
            ? "CSP lists 'unsafe-inline' but a nonce, hash, or 'strict-dynamic' overrides it"
            : "CSP allows 'unsafe-inline' scripts",
          detail: neutralized
            ? "Browsers that support CSP Level 2 or later ignore 'unsafe-inline' when a nonce or hash is present. It only remains effective as a fallback in very old browsers."
            : "'unsafe-inline' in the effective script source list lets any injected inline script or event handler run, which removes most of the XSS protection a CSP provides.",
          remediation: "Move inline scripts to files, or allow them individually with a per-response nonce or a hash, then remove 'unsafe-inline'.",
          evidence: shown,
          location,
        }),
      );
    }
    if (sources.includes("'unsafe-eval'")) {
      findings.push(
        makeFinding('SS-CSP-004', {
          remediation: "Remove 'unsafe-eval' and replace eval(), new Function(), and string-argument timers in application code.",
          evidence: shown,
          location,
        }),
      );
    }
    const broad = sources.filter((s) => s === '*' || SCHEME_SOURCES.has(s));
    if (broad.length > 0) {
      findings.push(
        makeFinding('SS-CSP-005', {
          severity: strictDynamic ? 'info' : 'high',
          title: strictDynamic
            ? "CSP script sources include broad entries that 'strict-dynamic' overrides"
            : `CSP script sources allow ${broad.join(' ')}`,
          detail: strictDynamic
            ? "With 'strict-dynamic', supporting browsers ignore host and scheme sources. They remain only as a fallback for older browsers."
            : `The effective script source list contains ${broad.join(', ')}, which allows script from effectively any host the attacker controls.`,
          remediation: "List the specific script origins the site needs, or adopt a nonce-based policy with 'strict-dynamic'.",
          evidence: shown,
          location,
        }),
      );
    }
  }

  const objectSources = policy.has('object-src') ? policy.get('object-src') : policy.get('default-src');
  const objectLower = lower(objectSources);
  const objectRestricted =
    objectSources !== undefined && !objectLower.some((s) => s === '*' || SCHEME_SOURCES.has(s));
  if (!objectRestricted) {
    findings.push(
      makeFinding('SS-CSP-006', {
        remediation: "Add object-src 'none'.",
        evidence: objectSources === undefined ? 'no object-src and no default-src' : `effective object sources: ${objectSources.join(' ')}`,
        location,
      }),
    );
  }

  if (!policy.has('base-uri')) {
    findings.push(
      makeFinding('SS-CSP-007', {
        remediation: "Add base-uri 'none' (or base-uri 'self' if the site uses a <base> element).",
        location,
      }),
    );
  }

  if (policy.has('frame-ancestors')) {
    const ancestors = lower(policy.get('frame-ancestors'));
    if (ancestors.some((s) => s === '*' || s === 'https:' || s === 'http:')) {
      findings.push(
        makeFinding('SS-CSP-009', {
          remediation: "Use frame-ancestors 'none' or 'self', or list the exact origins that may embed the page.",
          evidence: `frame-ancestors ${policy.get('frame-ancestors').join(' ')}`,
          location,
        }),
      );
    }
  }

  return findings;
}

/**
 * Evaluate the CSP headers of a response.
 *
 * When several enforcing policies are present the browser applies all of
 * them, so a weakness only matters if every policy has it. Findings are
 * therefore intersected by rule id across policies.
 */
export function evaluateCsp(headers, host = '') {
  const enforcedRaw = splitPolicies(headers['content-security-policy']);
  const reportOnlyRaw = splitPolicies(headers['content-security-policy-report-only']);
  const policies = enforcedRaw.map(parseCsp);
  const location = { target: host, component: 'header:content-security-policy' };
  const result = { enforced: enforcedRaw, reportOnly: reportOnlyRaw, policies, findings: [] };

  if (policies.length === 0) {
    if (reportOnlyRaw.length > 0) {
      result.findings.push(
        makeFinding('SS-CSP-002', {
          remediation: 'Review the collected violation reports, fix legitimate breakage, then serve the same policy as Content-Security-Policy.',
          evidence: `content-security-policy-report-only: ${reportOnlyRaw[0]}`,
          location: { target: host, component: 'header:content-security-policy-report-only' },
        }),
      );
    } else {
      result.findings.push(
        makeFinding('SS-CSP-001', {
          remediation:
            "Start with a report-only policy and tighten it, for example: Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
          location,
        }),
      );
    }
    return result;
  }

  const perPolicy = policies.map((policy) => analyzePolicy(policy, host));
  const order = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  for (const finding of perPolicy[0]) {
    const matches = perPolicy.map((list) => list.find((f) => f.ruleId === finding.ruleId));
    if (matches.some((m) => !m)) continue;
    // The combined effect is as weak as the strictest policy allows.
    let weakest = matches[0];
    for (const m of matches) if (order[m.severity] < order[weakest.severity]) weakest = m;
    result.findings.push(weakest);
  }
  return result;
}

/** True when any enforcing policy sets a non-wildcard frame-ancestors. */
export function hasFrameAncestorsProtection(policies) {
  return (policies || []).some((policy) => {
    if (!policy.has('frame-ancestors')) return false;
    const ancestors = lower(policy.get('frame-ancestors'));
    return !ancestors.some((s) => s === '*' || s === 'https:' || s === 'http:');
  });
}

export function declaresFrameAncestors(policies) {
  return (policies || []).some((policy) => policy.has('frame-ancestors'));
}
