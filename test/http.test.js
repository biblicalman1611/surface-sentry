import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { request, requestWithRedirects, headersFromRaw, firstHeader, summarizeHops, isSameSite } from '../src/http.js';
import { USER_AGENT, VERSION } from '../src/version.js';
import { listen } from '../testkit/servers.js';

describe('headersFromRaw', () => {
  test('lower-cases names and keeps duplicates in order', () => {
    const headers = headersFromRaw(['Set-Cookie', 'a=1', 'X-Test', 'one', 'set-cookie', 'b=2', 'X-TEST', 'two']);
    assert.deepEqual({ ...headers }, { 'set-cookie': ['a=1', 'b=2'], 'x-test': ['one', 'two'] });
    assert.equal(firstHeader(headers, 'X-Test'), 'one');
    assert.equal(firstHeader(headers, 'missing'), undefined);
  });
});

describe('headersFromRaw with hostile input', () => {
  test('header names that collide with Object.prototype members are stored as data', () => {
    const headers = headersFromRaw(['constructor', 'x', '__proto__', 'y', 'toString', 'z', 'Server', 'nginx']);
    assert.deepEqual(headers.constructor, ['x']);
    assert.deepEqual(headers.__proto__, ['y']);
    assert.deepEqual(headers.tostring, ['z']);
    assert.equal(firstHeader(headers, 'server'), 'nginx');
    assert.equal({}.polluted, undefined);
  });

  test('control and bidi override characters in values are made visible', () => {
    const headers = headersFromRaw(['Server', 'nginx\u009b2J\u202eevil', 'X-Powered-By', 'a\u001b[31mb']);
    assert.deepEqual(headers.server, ['nginx\\x9b2J\\u202eevil']);
    assert.deepEqual(headers['x-powered-by'], ['a\\x1b[31mb']);
  });
});

describe('isSameSite', () => {
  test('a host, its subdomains and its parent are the same site', () => {
    assert.equal(isSameSite('example.com', 'example.com'), true);
    assert.equal(isSameSite('www.example.com', 'example.com'), true);
    assert.equal(isSameSite('example.com', 'www.example.com'), true);
    assert.equal(isSameSite('EXAMPLE.com.', 'example.com'), true);
    assert.equal(isSameSite('[::1]', '::1'), true);
  });

  test('siblings, look-alikes and unrelated hosts are different sites', () => {
    assert.equal(isSameSite('login.example.net', 'example.com'), false);
    assert.equal(isSameSite('notexample.com', 'example.com'), false);
    assert.equal(isSameSite('example.com.attacker.example', 'example.com'), false);
    assert.equal(isSameSite('a.example.com', 'b.example.com'), false);
    assert.equal(isSameSite('169.254.169.254', 'example.com'), false);
    assert.equal(isSameSite('', 'example.com'), false);
  });
});

describe('requestWithRedirects with stayOnSite', () => {
  const responder = (routes) => async (url) => {
    const spec = routes[url];
    if (!spec) throw new Error(`unexpected request to ${url}`);
    return { url, statusCode: spec.status, headers: spec.location ? { location: [spec.location] } : {}, body: '' };
  };

  test('follows redirects to a subdomain', async () => {
    const chain = await requestWithRedirects('https://example.com/', { stayOnSite: 'example.com' }, responder({
      'https://example.com/': { status: 301, location: 'https://www.example.com/' },
      'https://www.example.com/': { status: 200 },
    }));
    assert.equal(chain.final.url, 'https://www.example.com/');
    assert.equal(chain.offsite, null);
  });

  test('records but never requests a redirect to another site', async () => {
    const chain = await requestWithRedirects('https://example.com/', { stayOnSite: 'example.com' }, responder({
      'https://example.com/': { status: 302, location: 'https://login.example.net/start' },
    }));
    assert.equal(chain.hops.length, 1);
    assert.equal(chain.final.statusCode, 302);
    assert.equal(chain.offsite, 'https://login.example.net/start');
  });

  test('does not follow a redirect to a cloud metadata address', async () => {
    const chain = await requestWithRedirects('https://example.com/', { stayOnSite: 'example.com' }, responder({
      'https://example.com/': { status: 302, location: 'http://169.254.169.254/latest/meta-data/' },
    }));
    assert.equal(chain.offsite, 'http://169.254.169.254/latest/meta-data/');
  });

  test('stops at a redirect to a non-HTTP scheme', async () => {
    const chain = await requestWithRedirects('https://example.com/', {}, responder({
      'https://example.com/': { status: 302, location: 'file:///etc/hostname' },
    }));
    assert.equal(chain.hops.length, 1);
    assert.equal(chain.offsite, null);
  });

  test('without stayOnSite every http(s) redirect is followed, as before', async () => {
    const chain = await requestWithRedirects('https://example.com/', {}, responder({
      'https://example.com/': { status: 302, location: 'https://other.example.net/' },
      'https://other.example.net/': { status: 200 },
    }));
    assert.equal(chain.final.url, 'https://other.example.net/');
  });
});

describe('request against a local server', () => {
  let srv;
  const seen = [];

  before(async () => {
    srv = await listen((req, res) => {
      seen.push({ method: req.method, url: req.url, headers: req.headers });
      const url = new URL(req.url, 'http://127.0.0.1');
      if (url.pathname === '/dupes') {
        res.writeHead(200, ['Set-Cookie', 'a=1; Secure', 'Set-Cookie', 'b=2', 'X-Frame-Options', 'DENY', 'X-Frame-Options', 'SAMEORIGIN', 'Content-Type', 'text/plain']);
        res.end('ok');
      } else if (url.pathname === '/big') {
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.end(Buffer.alloc(400 * 1024, 0x61));
      } else if (url.pathname === '/slow') {
        // Never answers; the client timeout has to end this.
      } else if (url.pathname === '/drip') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.write('first');
        // Headers and a first chunk, then silence.
      } else if (url.pathname === '/hop') {
        const n = Number(url.searchParams.get('n') || 0);
        if (n > 0) {
          res.writeHead(302, { Location: `/hop?n=${n - 1}` });
          res.end();
        } else {
          res.writeHead(200, { 'Content-Type': 'text/plain' });
          res.end('landed');
        }
      } else if (url.pathname === '/absolute') {
        res.writeHead(301, { Location: `http://127.0.0.1:${srv.port}/hop?n=0` });
        res.end();
      } else if (url.pathname === '/no-location') {
        res.writeHead(302);
        res.end('redirect without a Location header');
      } else if (url.pathname === '/loop') {
        res.writeHead(302, { Location: '/loop' });
        res.end();
      } else {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('hello');
      }
    });
  });

  after(async () => {
    await srv.close();
  });

  test('returns status, body, and the identifying User-Agent', async () => {
    const res = await request(`${srv.origin}/`);
    assert.equal(res.statusCode, 200);
    assert.equal(res.body, 'hello');
    assert.equal(res.bodyTruncated, false);
    const last = seen[seen.length - 1];
    assert.equal(last.method, 'GET');
    assert.equal(last.headers['user-agent'], USER_AGENT);
    assert.match(USER_AGENT, new RegExp(`^surface-sentry/${VERSION.replace(/\./g, '\\.')} \\(\\+https://github\\.com/`));
  });

  test('keeps duplicate headers and every Set-Cookie line', async () => {
    const res = await request(`${srv.origin}/dupes`);
    assert.deepEqual(res.headers['set-cookie'], ['a=1; Secure', 'b=2']);
    assert.deepEqual(res.headers['x-frame-options'], ['DENY', 'SAMEORIGIN']);
  });

  test('sends extra headers such as Origin', async () => {
    await request(`${srv.origin}/`, { headers: { Origin: 'https://surface-sentry-probe.example' } });
    assert.equal(seen[seen.length - 1].headers.origin, 'https://surface-sentry-probe.example');
  });

  test('caps the body and reports truncation', async () => {
    const res = await request(`${srv.origin}/big`);
    assert.equal(res.bodyTruncated, true);
    assert.equal(res.bodyBytes, 256 * 1024);
    assert.equal(res.body.length, 256 * 1024);
    const small = await request(`${srv.origin}/big`, { maxBodyBytes: 1000 });
    assert.equal(small.bodyBytes, 1000);
  });

  test('times out when the server never answers', async () => {
    await assert.rejects(request(`${srv.origin}/slow`, { timeoutMs: 150 }), (err) => err.code === 'ETIMEDOUT');
  });

  test('times out when the server stalls mid-body', async () => {
    await assert.rejects(request(`${srv.origin}/drip`, { timeoutMs: 150 }), (err) => err.code === 'ETIMEDOUT');
  });

  test('refuses anything but GET and HEAD', async () => {
    for (const method of ['POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS']) {
      await assert.rejects(request(`${srv.origin}/`, { method }), (err) => err.code === 'ERR_METHOD_NOT_ALLOWED');
    }
    const head = await request(`${srv.origin}/`, { method: 'HEAD' });
    assert.equal(head.statusCode, 200);
    assert.equal(head.body, '');
  });

  test('rejects bad URLs and unsupported schemes', async () => {
    await assert.rejects(request('not a url'), (err) => err.code === 'ERR_INVALID_URL');
    await assert.rejects(request('ftp://127.0.0.1/'), (err) => err.code === 'ERR_UNSUPPORTED_PROTOCOL');
  });

  test('rejects with the socket error when the port is closed', async () => {
    const temp = await listen(() => {});
    const origin = temp.origin;
    await temp.close();
    await assert.rejects(request(`${origin}/`, { timeoutMs: 2000 }), (err) => err.code === 'ECONNREFUSED');
  });

  test('follows a relative redirect chain and records every hop', async () => {
    const chain = await requestWithRedirects(`${srv.origin}/hop?n=3`);
    assert.equal(chain.tooManyRedirects, false);
    assert.equal(chain.hops.length, 4);
    assert.equal(chain.final.body, 'landed');
    assert.deepEqual(
      summarizeHops(chain.hops).map((hop) => [hop.statusCode, hop.location]),
      [
        [302, '/hop?n=2'],
        [302, '/hop?n=1'],
        [302, '/hop?n=0'],
        [200, null],
      ],
    );
  });

  test('follows an absolute redirect', async () => {
    const chain = await requestWithRedirects(`${srv.origin}/absolute`);
    assert.equal(chain.final.url, `${srv.origin}/hop?n=0`);
    assert.equal(chain.final.statusCode, 200);
  });

  test('stops after five redirects', async () => {
    const chain = await requestWithRedirects(`${srv.origin}/loop`);
    assert.equal(chain.tooManyRedirects, true);
    assert.equal(chain.hops.length, 6);
    const exact = await requestWithRedirects(`${srv.origin}/hop?n=5`);
    assert.equal(exact.tooManyRedirects, false);
    assert.equal(exact.final.statusCode, 200);
  });

  test('a redirect status without Location is treated as final', async () => {
    const chain = await requestWithRedirects(`${srv.origin}/no-location`);
    assert.equal(chain.hops.length, 1);
    assert.equal(chain.final.statusCode, 302);
  });
});
