import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { visibleControls, visibleControlsKeepNewlines } from '../src/sanitize.js';
import { summarizeCertificate } from '../src/tls.js';
import { parseSecurityTxt } from '../src/securitytxt.js';
import { headersFromRaw } from '../src/http.js';
import { evaluateHeaders } from '../src/headers.js';
import { renderText } from '../src/report/text.js';
import { renderMarkdown } from '../src/report/markdown.js';
import { scoreFindings, summarizeCategories } from '../src/score.js';

const ESC = '\u001b';

describe('visibleControls', () => {
  test('escapes C0, DEL, C1 and bidi override characters', () => {
    assert.equal(visibleControls(`a${ESC}[2Jb\u0000c\u007fd\u009be\u202ef`), 'a\\x1b[2Jb\\x00c\\x7fd\\x9be\\u202ef');
  });

  test('leaves ordinary text untouched', () => {
    assert.equal(visibleControls("default-src 'self'; img-src data:"), "default-src 'self'; img-src data:");
  });

  test('the multi-line variant keeps CR and LF only', () => {
    assert.equal(visibleControlsKeepNewlines(`a\r\nb\tc${ESC}`), 'a\r\nb\\x09c\\x1b');
  });
});

describe('server-controlled strings are escaped where they enter the program', () => {
  test('certificate subject and issuer fields', () => {
    const summary = summarizeCertificate({
      subject: { CN: `evil${ESC}[2K.example` },
      issuer: { CN: 'Issuer', O: `Org${ESC}]0;title\u0007` },
      subjectaltname: `DNS:a${ESC}b.example`,
      valid_from: 'Jan  1 00:00:00 2026 GMT',
      valid_to: 'Jan  1 00:00:00 2027 GMT',
    });
    assert.equal(summary.subjectCN, 'evil\\x1b[2K.example');
    assert.equal(summary.issuerOrganization, 'Org\\x1b]0;title\\x07');
    assert.deepEqual(summary.subjectAltNames.dns, ['a\\x1bb.example']);
    assert.doesNotMatch(JSON.stringify(summary), /\\u001b/);
  });

  test('security.txt field values', () => {
    const parsed = parseSecurityTxt(`Contact: mailto:sec@example.com${ESC}[1A\nExpires: 2027-01-01T00:00:00Z\n`);
    assert.deepEqual(parsed.fields.contact, ['mailto:sec@example.com\\x1b[1A']);
    assert.equal(parsed.fields.expires.length, 1);
  });

  test('a hostile header value cannot inject control sequences or lines into a report', () => {
    const headers = headersFromRaw(['Server', `nginx/1.2\u009b2J\u009b1A`, 'X-Powered-By', `PHP${ESC}[31m`]);
    const evaluated = evaluateHeaders(headers, { host: 'example.com', isHttps: true });
    const scored = scoreFindings(evaluated.findings);
    const result = {
      url: 'https://example.com/',
      tls: { status: 'skipped', reason: 'test' },
      http: { finalUrl: 'https://example.com/', statusCode: 200, hops: [{ statusCode: 200, url: 'https://example.com/' }], plainHttp: null },
      cookies: [],
      securityTxt: null,
      cors: null,
      error: null,
      findings: evaluated.findings,
      summary: scored.counts,
      score: scored.score,
      grade: scored.grade,
      categories: summarizeCategories(evaluated.findings),
    };
    for (const rendered of [renderText([result], { color: false }), renderMarkdown([result], { now: new Date('2026-06-01T00:00:00Z') })]) {
      // eslint-disable-next-line no-control-regex
      assert.doesNotMatch(rendered, /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/);
      assert.match(rendered, /nginx\/1\.2\\x9b2J/);
    }
  });
});
