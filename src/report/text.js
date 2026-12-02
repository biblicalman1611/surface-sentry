// Plain text report. ANSI color is applied only when the caller asks for it.

import { NAME, VERSION } from '../version.js';

const COLORS = {
  critical: '\u001b[1;31m',
  high: '\u001b[31m',
  medium: '\u001b[33m',
  low: '\u001b[36m',
  info: '\u001b[2m',
  bold: '\u001b[1m',
  dim: '\u001b[2m',
  green: '\u001b[32m',
  reset: '\u001b[0m',
};

function painter(color) {
  return (style, text) => (color ? `${COLORS[style]}${text}${COLORS.reset}` : text);
}

function indent(text, prefix) {
  return String(text)
    .split('\n')
    .map((line) => `${prefix}${line}`)
    .join('\n');
}

function summaryLine(summary) {
  return `critical ${summary.critical}  high ${summary.high}  medium ${summary.medium}  low ${summary.low}  info ${summary.info}`;
}

function tlsLines(tls) {
  if (!tls) return ['  not inspected'];
  if (tls.status === 'skipped') return [`  skipped: ${tls.reason}`];
  if (tls.status === 'error') return [`  error: ${tls.reason}`];
  const cert = tls.certificate || {};
  const sans = cert.subjectAltNames ? [...cert.subjectAltNames.dns, ...cert.subjectAltNames.ip] : [];
  const lines = [
    `  Protocol:   ${tls.protocol || '(unknown)'} (${(tls.cipher && tls.cipher.name) || 'unknown cipher'})`,
    `  Subject:    ${cert.subjectCN || cert.subject || '(none)'}`,
    `  SAN:        ${sans.length > 0 ? sans.join(', ') : '(none)'}`,
    `  Issuer:     ${cert.issuerCN || cert.issuer || '(unknown)'}${cert.issuerOrganization ? ` (${cert.issuerOrganization})` : ''}`,
    `  Valid:      ${cert.validFrom || '?'} to ${cert.validTo || '?'}`,
    `  Expires in: ${tls.daysRemaining === null || tls.daysRemaining === undefined ? '?' : `${tls.daysRemaining} day(s)`}`,
    `  Trusted:    ${tls.authorized ? 'yes' : `no (${tls.authorizationError || 'unknown'})`}`,
  ];
  const legacy = tls.legacyProtocols;
  if (legacy) {
    if (legacy.status === 'accepted') lines.push(`  TLS 1.0/1.1: accepted (${legacy.protocol})`);
    else if (legacy.status === 'rejected') lines.push('  TLS 1.0/1.1: rejected by server');
    else lines.push(`  TLS 1.0/1.1: not tested (${legacy.reason})`);
  }
  return lines;
}

export function renderTextResult(result, options = {}) {
  const paint = painter(Boolean(options.color));
  const out = [];
  out.push(`${paint('bold', 'Target:')}  ${result.url}`);
  if (result.http && result.http.finalUrl && result.http.finalUrl !== result.url) {
    out.push(`${paint('bold', 'Final:')}   ${result.http.finalUrl} (HTTP ${result.http.statusCode})`);
  } else if (result.http) {
    out.push(`${paint('bold', 'Status:')}  HTTP ${result.http.statusCode}`);
  }
  if (result.error) {
    out.push(`${paint('high', 'Error:')}   ${result.error}`);
    out.push(`${paint('bold', 'Grade:')}   not graded (audit incomplete)`);
  } else {
    out.push(`${paint('bold', 'Grade:')}   ${result.grade} (score ${result.score}/100)`);
  }
  out.push(`${paint('bold', 'Summary:')} ${summaryLine(result.summary)}`);
  out.push('');

  out.push(paint('bold', 'TLS'));
  out.push(...tlsLines(result.tls));
  out.push('');

  if (result.http) {
    out.push(paint('bold', 'HTTP'));
    if (result.http.hops.length > 1) {
      out.push(`  Redirects:  ${result.http.hops.map((hop) => `${hop.statusCode} ${hop.url}`).join(' -> ')}`);
    }
    if (result.http.offsiteRedirect) out.push(`  Off-site:   redirect to ${result.http.offsiteRedirect} was not followed`);
    const plain = result.http.plainHttp;
    if (plain) out.push(`  Plain HTTP: ${plain.status}${plain.detail ? ` (${plain.detail})` : ''}`);
    if (result.securityTxt) {
      const sec = result.securityTxt;
      out.push(
        `  security.txt: ${sec.status}${sec.url ? ` at ${sec.url}` : ''}${sec.expires ? `, expires ${sec.expires}` : ''}${sec.signed ? ', PGP signed' : ''}`,
      );
    }
    if (result.cookies.length > 0) {
      out.push(`  Cookies:    ${result.cookies.map((c) => c.name).join(', ')} (values are never recorded)`);
    }
    if (result.cors) {
      out.push(`  CORS probe: ${result.cors.status}${result.cors.reason ? ` (${result.cors.reason})` : ''}`);
    }
    out.push('');
  }

  out.push(paint('bold', 'Categories'));
  for (const category of result.categories) {
    const worst = category.worst ? category.worst.toUpperCase() : 'none';
    const state =
      category.status !== 'checked'
        ? category.status
        : category.findings === 0
          ? 'ok'
          : `${category.findings} finding(s), worst ${worst}`;
    out.push(`  ${category.label.padEnd(24)} ${state}`);
  }
  out.push('');

  out.push(paint('bold', `Findings (${result.findings.length})`));
  if (result.findings.length === 0) out.push('  none');
  for (const finding of result.findings) {
    const tag = `[${finding.severity.toUpperCase()}]`;
    out.push(`  ${paint(finding.severity, tag)} ${finding.ruleId} ${finding.title}`);
    out.push(indent(finding.detail, '      '));
    if (finding.evidence) out.push(indent(`Evidence: ${finding.evidence}`, '      '));
    if (finding.remediation) out.push(indent(`Fix: ${finding.remediation}`, '      '));
    out.push('');
  }
  return `${out.join('\n').replace(/\n+$/, '')}\n`;
}

export function renderText(results, options = {}) {
  const paint = painter(Boolean(options.color));
  const header = paint('dim', `${NAME} ${VERSION}  read-only posture audit`);
  const blocks = results.map((result) => renderTextResult(result, options));
  return `${header}\n\n${blocks.join(`\n${'-'.repeat(72)}\n\n`)}`;
}
