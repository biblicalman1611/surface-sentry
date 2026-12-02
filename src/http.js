// Minimal HTTP client built on node:http and node:https.
//
// fetch() is deliberately not used: it merges duplicate headers, hides the
// raw header list, and follows redirects on its own. An auditor needs to see
// every Set-Cookie line, every duplicate security header, and every hop.

import http from 'node:http';
import https from 'node:https';
import { USER_AGENT } from './version.js';
import { visibleControls } from './sanitize.js';

export const DEFAULT_TIMEOUT_MS = 10000;
export const DEFAULT_MAX_BODY_BYTES = 256 * 1024;
export const MAX_REDIRECTS = 5;

const REDIRECT_STATUS = new Set([301, 302, 303, 307, 308]);

/**
 * Turn Node's flat rawHeaders array into a lower-cased multimap.
 * { 'set-cookie': ['a=1', 'b=2'], 'server': ['nginx'] }
 */
export function headersFromRaw(rawHeaders) {
  const map = Object.create(null);
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    // Header names and values come from the audited server. Control and
    // bidi override characters are made visible here so that nothing
    // downstream can print them raw into a terminal or a report.
    const name = visibleControls(String(rawHeaders[i]).toLowerCase());
    if (!Object.prototype.hasOwnProperty.call(map, name)) map[name] = [];
    map[name].push(visibleControls(String(rawHeaders[i + 1])));
  }
  return map;
}

/** First value of a header in a multimap, or undefined. */
export function firstHeader(headers, name) {
  const values = headers && headers[name.toLowerCase()];
  return values && values.length > 0 ? values[0] : undefined;
}

/**
 * Perform a single request. Only GET and HEAD are allowed: this tool is
 * read-only by design and refuses to send anything else.
 *
 * Certificate validation is disabled for this request on purpose. The TLS
 * module reports certificate problems as findings; the header audit should
 * still be able to read what the server sends. No credentials are ever sent.
 */
export function request(urlString, options = {}) {
  const {
    method = 'GET',
    headers = {},
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxBodyBytes = DEFAULT_MAX_BODY_BYTES,
    userAgent = USER_AGENT,
  } = options;

  return new Promise((resolve, reject) => {
    if (method !== 'GET' && method !== 'HEAD') {
      reject(Object.assign(new Error(`method not allowed: ${method}`), { code: 'ERR_METHOD_NOT_ALLOWED' }));
      return;
    }
    let url;
    try {
      url = new URL(urlString);
    } catch {
      reject(Object.assign(new Error(`invalid URL: ${urlString}`), { code: 'ERR_INVALID_URL' }));
      return;
    }
    const transport = url.protocol === 'https:' ? https : url.protocol === 'http:' ? http : null;
    if (!transport) {
      reject(Object.assign(new Error(`unsupported protocol: ${url.protocol}`), { code: 'ERR_UNSUPPORTED_PROTOCOL' }));
      return;
    }

    let settled = false;
    let timer = null;
    const done = (fn, value) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      fn(value);
    };

    const requestOptions = {
      method,
      agent: false,
      headers: { 'User-Agent': userAgent, Accept: '*/*', ...headers },
    };
    if (transport === https) requestOptions.rejectUnauthorized = false;

    const req = transport.request(url, requestOptions, (res) => {
      const chunks = [];
      let size = 0;
      let truncated = false;
      const finish = () => {
        done(resolve, {
          url: url.href,
          statusCode: res.statusCode,
          statusMessage: res.statusMessage,
          httpVersion: res.httpVersion,
          rawHeaders: res.rawHeaders.slice(),
          headers: headersFromRaw(res.rawHeaders),
          body: Buffer.concat(chunks).toString('utf8'),
          bodyBytes: size,
          bodyTruncated: truncated,
        });
      };
      res.on('data', (chunk) => {
        if (truncated) return;
        if (size + chunk.length > maxBodyBytes) {
          chunks.push(chunk.subarray(0, maxBodyBytes - size));
          size = maxBodyBytes;
          truncated = true;
          finish();
          req.destroy();
          return;
        }
        chunks.push(chunk);
        size += chunk.length;
      });
      res.on('end', finish);
      res.on('error', (err) => done(reject, err));
    });

    timer = setTimeout(() => {
      const err = Object.assign(new Error(`request timed out after ${timeoutMs} ms: ${url.href}`), { code: 'ETIMEDOUT' });
      done(reject, err);
      req.destroy();
    }, timeoutMs);

    req.on('error', (err) => done(reject, err));
    req.end();
  });
}

/**
 * True when two hostnames are the same host or one is a subdomain of the
 * other (example.com and www.example.com). Deliberately conservative: sibling
 * hosts and unrelated domains are different sites.
 */
export function isSameSite(a, b) {
  const x = String(a || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  const y = String(b || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (x === '' || y === '') return false;
  return x === y || x.endsWith(`.${y}`) || y.endsWith(`.${x}`);
}

/**
 * Follow redirects manually and keep every hop.
 *
 * When options.stayOnSite names a host, a redirect that leaves that site is
 * recorded but not followed: the auditor only talks to hosts the operator
 * named. Returns { hops, final, tooManyRedirects, offsite } where offsite is
 * the URL that was not followed, or null.
 */
export async function requestWithRedirects(urlString, options = {}, requestFn = request) {
  const maxRedirects = options.maxRedirects === undefined ? MAX_REDIRECTS : options.maxRedirects;
  const stayOnSite = options.stayOnSite || null;
  const hops = [];
  let current = urlString;
  for (let i = 0; i <= maxRedirects; i += 1) {
    const response = await requestFn(current, options);
    hops.push(response);
    const location = firstHeader(response.headers, 'location');
    if (!REDIRECT_STATUS.has(response.statusCode) || !location) {
      return { hops, final: response, tooManyRedirects: false, offsite: null };
    }
    let next;
    try {
      next = new URL(location, response.url || current);
    } catch {
      return { hops, final: response, tooManyRedirects: false, offsite: null };
    }
    if (next.protocol !== 'http:' && next.protocol !== 'https:') {
      return { hops, final: response, tooManyRedirects: false, offsite: null };
    }
    if (stayOnSite && !isSameSite(next.hostname, stayOnSite)) {
      return { hops, final: response, tooManyRedirects: false, offsite: next.href };
    }
    current = next.href;
  }
  return { hops, final: hops[hops.length - 1], tooManyRedirects: true, offsite: null };
}

/** Compact, value-free summary of a redirect chain for reports. */
export function summarizeHops(hops) {
  return hops.map((hop) => ({
    url: hop.url,
    statusCode: hop.statusCode,
    location: firstHeader(hop.headers, 'location') || null,
  }));
}
