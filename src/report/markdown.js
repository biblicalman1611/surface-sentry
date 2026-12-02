import { NAME, VERSION } from '../version.js';

function cell(text) {
  return String(text === null || text === undefined ? '' : text)
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, '<br>');
}

function code(text) {
  return `\`${String(text).replace(/`/g, "'")}\``;
}

export function renderMarkdownResult(result) {
  const out = [];
  out.push(`## ${result.url}`);
  out.push('');
  if (result.error) {
    out.push(`**Audit incomplete:** ${result.error}`);
  } else {
    out.push(`**Grade ${result.grade}** (score ${result.score}/100)`);
  }
  out.push('');
  out.push('| Critical | High | Medium | Low | Info |');
  out.push('| ---: | ---: | ---: | ---: | ---: |');
  const s = result.summary;
  out.push(`| ${s.critical} | ${s.high} | ${s.medium} | ${s.low} | ${s.info} |`);
  out.push('');

  out.push('### Overview');
  out.push('');
  out.push('| Check | Result |');
  out.push('| --- | --- |');
  const tls = result.tls;
  if (tls && tls.status === 'inspected') {
    const cert = tls.certificate || {};
    out.push(`| TLS protocol | ${cell(tls.protocol)} (${cell(tls.cipher && tls.cipher.name)}) |`);
    out.push(`| Certificate subject | ${cell(cert.subjectCN || cert.subject)} |`);
    out.push(`| Certificate issuer | ${cell(cert.issuerCN || cert.issuer)} |`);
    out.push(`| Certificate expiry | ${cell(cert.validTo)} (${cell(tls.daysRemaining)} day(s)) |`);
    out.push(`| Chain trusted | ${tls.authorized ? 'yes' : `no (${cell(tls.authorizationError)})`} |`);
    const legacy = tls.legacyProtocols || {};
    out.push(`| TLS 1.0/1.1 | ${cell(legacy.status === 'accepted' ? `accepted (${legacy.protocol})` : legacy.status === 'rejected' ? 'rejected' : `not tested (${legacy.reason})`)} |`);
  } else if (tls) {
    out.push(`| TLS | ${cell(tls.status)}: ${cell(tls.reason)} |`);
  }
  if (result.http) {
    out.push(`| Final URL | ${cell(result.http.finalUrl)} (HTTP ${result.http.statusCode}) |`);
    if (result.http.offsiteRedirect) out.push(`| Off-site redirect | ${cell(result.http.offsiteRedirect)} (not followed) |`);
    if (result.http.plainHttp) out.push(`| Plain HTTP | ${cell(result.http.plainHttp.status)} |`);
  }
  if (result.securityTxt) {
    out.push(`| security.txt | ${cell(result.securityTxt.status)}${result.securityTxt.expires ? `, expires ${cell(result.securityTxt.expires)}` : ''} |`);
  }
  if (result.cookies && result.cookies.length > 0) {
    out.push(`| Cookies seen | ${cell(result.cookies.map((c) => c.name).join(', '))} |`);
  }
  if (result.cors) out.push(`| CORS probe | ${cell(result.cors.status)} |`);
  out.push('');

  out.push('### Categories');
  out.push('');
  out.push('| Category | Status | Findings | Worst |');
  out.push('| --- | --- | ---: | --- |');
  for (const category of result.categories) {
    out.push(`| ${cell(category.label)} | ${cell(category.status)} | ${category.findings} | ${category.worst ? category.worst.toUpperCase() : ''} |`);
  }
  out.push('');

  out.push(`### Findings (${result.findings.length})`);
  out.push('');
  if (result.findings.length === 0) {
    out.push('No findings.');
    out.push('');
    return out.join('\n');
  }
  out.push('| Severity | Rule | Finding | Evidence | Remediation |');
  out.push('| --- | --- | --- | --- | --- |');
  for (const finding of result.findings) {
    out.push(
      `| ${finding.severity.toUpperCase()} | ${finding.ruleId} | ${cell(finding.title)} | ${finding.evidence ? code(cell(finding.evidence)) : ''} | ${cell(finding.remediation)} |`,
    );
  }
  out.push('');
  return out.join('\n');
}

export function renderMarkdown(results, options = {}) {
  const generatedAt = options.now instanceof Date ? options.now.toISOString() : new Date().toISOString();
  const out = [`# ${NAME} report`, '', `Generated ${generatedAt} by ${NAME} ${VERSION}. Read-only checks.`, ''];
  for (const result of results) out.push(renderMarkdownResult(result));
  return `${out.join('\n').replace(/\n+$/, '')}\n`;
}
