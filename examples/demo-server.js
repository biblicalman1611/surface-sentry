#!/usr/bin/env node
// A tiny local HTTP server with two header profiles, used for the README
// sample output, the CI smoke test, and for trying the tool without touching
// anyone's real site. It binds to 127.0.0.1 only.
//
//   node examples/demo-server.js [port] [weak|hardened]
//
// The profile argument sets the default profile for "/" and for
// /.well-known/security.txt. The paths /weak and /hardened always serve the
// named profile.

import http from 'node:http';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const PAGE = '<!doctype html><html><head><title>surface-sentry demo</title></head><body><h1>surface-sentry demo</h1></body></html>\n';

function weakHeaders(req) {
  const headers = [
    ['Content-Type', 'text/html; charset=utf-8'],
    ['Server', 'demo-httpd/1.4.2'],
    ['X-Powered-By', 'DemoFramework'],
    ['Content-Security-Policy', "default-src *; script-src 'self' 'unsafe-inline' 'unsafe-eval' https:"],
    ['X-Frame-Options', 'ALLOW-FROM https://partner.example'],
    ['Referrer-Policy', 'unsafe-url'],
    ['Set-Cookie', 'sessionid=demo-value-not-a-secret; Path=/'],
    ['Set-Cookie', 'theme=dark; Path=/; SameSite=None'],
  ];
  // Deliberately broken CORS: echo any Origin and allow credentials.
  if (req.headers.origin) {
    headers.push(['Access-Control-Allow-Origin', req.headers.origin]);
    headers.push(['Access-Control-Allow-Credentials', 'true']);
  }
  return headers;
}

function hardenedHeaders() {
  return [
    ['Content-Type', 'text/html; charset=utf-8'],
    ['Strict-Transport-Security', 'max-age=31536000; includeSubDomains'],
    [
      'Content-Security-Policy',
      "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    ],
    ['X-Frame-Options', 'DENY'],
    ['X-Content-Type-Options', 'nosniff'],
    ['Referrer-Policy', 'strict-origin-when-cross-origin'],
    ['Permissions-Policy', 'camera=(), microphone=(), geolocation=()'],
    ['Set-Cookie', '__Host-session=demo-value-not-a-secret; Path=/; Secure; HttpOnly; SameSite=Strict'],
    ['Vary', 'Origin'],
  ];
}

function securityTxt(origin) {
  const expires = new Date(Date.now() + 180 * 24 * 60 * 60 * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
  return [
    '# Demo file served by surface-sentry examples/demo-server.js',
    'Contact: mailto:security@example.com',
    `Expires: ${expires}`,
    'Preferred-Languages: en',
    `Canonical: ${origin}/.well-known/security.txt`,
    '',
  ].join('\n');
}

export function createDemoServer({ profile = 'weak' } = {}) {
  return http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const origin = `http://${req.headers.host}`;
    const send = (status, headers, body) => {
      const flat = [];
      for (const [name, value] of headers) flat.push(name, value);
      res.writeHead(status, flat);
      res.end(req.method === 'HEAD' ? undefined : body);
    };
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      send(405, [['Content-Type', 'text/plain'], ['Allow', 'GET, HEAD']], 'method not allowed\n');
      return;
    }
    if (url.pathname === '/.well-known/security.txt') {
      if (profile === 'hardened') {
        send(200, [['Content-Type', 'text/plain; charset=utf-8']], securityTxt(origin));
      } else {
        send(404, [['Content-Type', 'text/html; charset=utf-8']], '<!doctype html><title>Not found</title>\n');
      }
      return;
    }
    if (url.pathname === '/weak' || (url.pathname === '/' && profile === 'weak')) {
      send(200, weakHeaders(req), PAGE);
      return;
    }
    if (url.pathname === '/hardened' || (url.pathname === '/' && profile === 'hardened')) {
      send(200, hardenedHeaders(), PAGE);
      return;
    }
    send(404, [['Content-Type', 'text/html; charset=utf-8']], '<!doctype html><title>Not found</title>\n');
  });
}

const invokedDirectly = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) {
  const port = Number(process.argv[2] || 0);
  const profile = process.argv[3] === 'hardened' ? 'hardened' : 'weak';
  const server = createDemoServer({ profile });
  server.listen(port, '127.0.0.1', () => {
    const address = server.address();
    process.stdout.write(`demo server (${profile} profile) listening on http://127.0.0.1:${address.port}\n`);
  });
}
