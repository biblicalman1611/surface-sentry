// Shared helpers for integration tests. Lives outside test/ so the test
// runner does not treat it as a test file.

import http from 'node:http';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

/** Start an HTTP server on 127.0.0.1 with an ephemeral port. */
export function listen(handler) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        server,
        port,
        origin: `http://127.0.0.1:${port}`,
        close: () =>
          new Promise((done) => {
            if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
            server.close(() => done());
          }),
      });
    });
  });
}

/**
 * Generate a throwaway self-signed certificate with the openssl CLI.
 * Returns null when openssl is missing or cannot produce one, so callers can
 * skip instead of fail. The key lives in a temp directory and is deleted by
 * cleanup(); nothing is ever written into the repository.
 *
 * A config file is used instead of -addext because the LibreSSL build that
 * ships with macOS does not handle -addext.
 */
export function generateSelfSignedCert({ commonName = 'localhost', days = 30, san = 'DNS:localhost,IP:127.0.0.1' } = {}) {
  let dir;
  try {
    dir = mkdtempSync(path.join(tmpdir(), 'surface-sentry-test-'));
    const keyPath = path.join(dir, 'key.pem');
    const certPath = path.join(dir, 'cert.pem');
    const configPath = path.join(dir, 'openssl.cnf');
    writeFileSync(
      configPath,
      [
        '[req]',
        'distinguished_name = dn',
        'x509_extensions = v3',
        'prompt = no',
        '[dn]',
        `CN = ${commonName}`,
        '[v3]',
        `subjectAltName = ${san}`,
        '',
      ].join('\n'),
    );
    execFileSync(
      'openssl',
      ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', keyPath, '-out', certPath, '-days', String(days), '-config', configPath],
      { stdio: 'ignore' },
    );
    const material = { key: readFileSync(keyPath), cert: readFileSync(certPath) };
    const owned = dir;
    return { ...material, cleanup: () => rmSync(owned, { recursive: true, force: true }) };
  } catch {
    if (dir) rmSync(dir, { recursive: true, force: true });
    return null;
  }
}

/** Collect everything written to a fake stream. */
export function sink({ isTTY = false } = {}) {
  const chunks = [];
  return {
    isTTY,
    write: (chunk) => {
      chunks.push(String(chunk));
      return true;
    },
    text: () => chunks.join(''),
  };
}
