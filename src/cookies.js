// Set-Cookie attribute audit. Cookie VALUES are never stored or reported:
// only the name, the attribute flags, and the length of the value.

import { makeFinding } from './rules.js';

const SESSION_NAME = /(sess|^sid$|[._-]sid$|^sid[._-]|auth|token|jwt|login|remember)/i;
const CSRF_NAME = /(csrf|xsrf)/i;

/** Heuristic: does the cookie name look like a session or auth cookie? */
export function looksLikeSessionCookie(name) {
  if (typeof name !== 'string') return false;
  // Anti-CSRF tokens are often meant to be read by script, so they are not
  // treated as session cookies even though their names contain "token".
  if (CSRF_NAME.test(name)) return false;
  return SESSION_NAME.test(name);
}

/** Parse one Set-Cookie header line. Returns null when there is no name=value pair. */
export function parseSetCookie(line) {
  if (typeof line !== 'string') return null;
  const parts = line.split(';');
  const pair = parts.shift();
  const eq = pair.indexOf('=');
  if (eq === -1) return null;
  const name = pair.slice(0, eq).trim();
  if (name === '') return null;
  const cookie = {
    name,
    valueLength: pair.slice(eq + 1).trim().length,
    secure: false,
    httpOnly: false,
    sameSite: null,
    path: null,
    domain: null,
    persistent: false,
  };
  for (const part of parts) {
    const idx = part.indexOf('=');
    const key = (idx === -1 ? part : part.slice(0, idx)).trim().toLowerCase();
    const value = idx === -1 ? '' : part.slice(idx + 1).trim();
    if (key === 'secure') cookie.secure = true;
    else if (key === 'httponly') cookie.httpOnly = true;
    else if (key === 'samesite') {
      const v = value.toLowerCase();
      cookie.sameSite = v === 'strict' ? 'Strict' : v === 'lax' ? 'Lax' : v === 'none' ? 'None' : 'invalid';
    } else if (key === 'path') cookie.path = value;
    else if (key === 'domain') cookie.domain = value;
    else if (key === 'expires' || key === 'max-age') cookie.persistent = true;
  }
  cookie.sessionLike = looksLikeSessionCookie(name);
  return cookie;
}

function flags(cookie) {
  const out = [];
  out.push(cookie.secure ? 'Secure' : 'no Secure');
  out.push(cookie.httpOnly ? 'HttpOnly' : 'no HttpOnly');
  out.push(cookie.sameSite ? `SameSite=${cookie.sameSite}` : 'no SameSite');
  if (cookie.path !== null) out.push(`Path=${cookie.path}`);
  if (cookie.domain !== null) out.push(`Domain=${cookie.domain}`);
  return `${cookie.name}: ${out.join('; ')}`;
}

/**
 * Evaluate every Set-Cookie line of a response.
 * Returns { cookies, findings }.
 */
export function evaluateCookies(setCookieLines, context = {}) {
  const host = context.host || '';
  const cookies = [];
  const findings = [];
  for (const line of setCookieLines || []) {
    const cookie = parseSetCookie(line);
    if (!cookie) continue;
    cookies.push(cookie);
    const location = { target: host, component: `cookie:${cookie.name}` };
    const evidence = flags(cookie);
    const lowerName = cookie.name.toLowerCase();

    if (!cookie.secure) {
      findings.push(
        makeFinding('SS-COOKIE-001', {
          severity: cookie.sessionLike ? 'high' : 'medium',
          title: `Cookie "${cookie.name}" is missing the Secure attribute`,
          detail: cookie.sessionLike
            ? 'The name suggests a session or authentication cookie. Without Secure it is sent over plain HTTP, where it can be captured on the network.'
            : 'Without Secure the cookie is also sent over plain HTTP connections.',
          remediation: `Add the Secure attribute to the "${cookie.name}" cookie.`,
          evidence,
          location,
        }),
      );
    }
    if (!cookie.httpOnly) {
      findings.push(
        makeFinding('SS-COOKIE-002', {
          severity: cookie.sessionLike ? 'medium' : 'low',
          title: `Cookie "${cookie.name}" is missing the HttpOnly attribute`,
          detail: cookie.sessionLike
            ? 'The name suggests a session or authentication cookie. Without HttpOnly any script running in the page, including injected script, can read it.'
            : 'Without HttpOnly the cookie is readable from script. That is fine for values the front end needs, and worth confirming for everything else.',
          remediation: `Add the HttpOnly attribute to the "${cookie.name}" cookie unless page script must read it.`,
          evidence,
          location,
        }),
      );
    }
    if (cookie.sameSite === null || cookie.sameSite === 'invalid') {
      findings.push(
        makeFinding('SS-COOKIE-003', {
          title: `Cookie "${cookie.name}" has no valid SameSite attribute`,
          remediation: `Set SameSite=Lax (or Strict) on the "${cookie.name}" cookie. Use SameSite=None; Secure only for cookies that must be sent cross-site.`,
          evidence,
          location,
        }),
      );
    }
    if (cookie.sameSite === 'None' && !cookie.secure) {
      findings.push(
        makeFinding('SS-COOKIE-004', {
          title: `Cookie "${cookie.name}" uses SameSite=None without Secure`,
          remediation: `Add Secure to the "${cookie.name}" cookie, or change SameSite to Lax or Strict.`,
          evidence,
          location,
        }),
      );
    }
    if (lowerName.startsWith('__secure-') && !cookie.secure) {
      findings.push(
        makeFinding('SS-COOKIE-005', {
          title: `Cookie "${cookie.name}" uses the __Secure- prefix without Secure`,
          remediation: 'Add the Secure attribute. Browsers reject __Secure- cookies that lack it.',
          evidence,
          location,
        }),
      );
    }
    if (lowerName.startsWith('__host-')) {
      const problems = [];
      if (!cookie.secure) problems.push('missing Secure');
      if (cookie.path !== '/') problems.push('Path is not /');
      if (cookie.domain !== null) problems.push('Domain attribute is present');
      if (problems.length > 0) {
        findings.push(
          makeFinding('SS-COOKIE-005', {
            title: `Cookie "${cookie.name}" breaks the __Host- prefix rules`,
            detail: `__Host- cookies must be Secure, have Path=/, and have no Domain attribute. Problems: ${problems.join(', ')}.`,
            remediation: 'Set the cookie with Secure; Path=/ and no Domain attribute.',
            evidence,
            location,
          }),
        );
      }
    }
  }
  return { cookies, findings };
}
