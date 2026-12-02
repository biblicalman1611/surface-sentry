// SARIF 2.1.0 output for GitHub code scanning and other SARIF consumers.

import { createHash } from 'node:crypto';
import { RULES, ruleIndex } from '../rules.js';
import { NAME, VERSION, INFORMATION_URI } from '../version.js';

export const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';

const LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
const SECURITY_SEVERITY = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '0.0' };

export function sarifLevel(severity) {
  return LEVEL[severity] || 'note';
}

function sarifRules() {
  return RULES.map((rule) => ({
    id: rule.id,
    name: rule.name,
    shortDescription: { text: rule.shortDescription },
    fullDescription: { text: rule.fullDescription },
    helpUri: rule.helpUri,
    help: { text: `${rule.fullDescription} See ${rule.helpUri}` },
    defaultConfiguration: { level: sarifLevel(rule.defaultSeverity) },
    properties: {
      tags: ['security', rule.category],
      'security-severity': SECURITY_SEVERITY[rule.defaultSeverity],
    },
  }));
}

function fingerprint(parts) {
  return createHash('sha256').update(parts.join('\u0000')).digest('hex').slice(0, 32);
}

function messageText(finding) {
  const parts = [finding.title];
  if (finding.detail && finding.detail !== finding.title) parts.push(finding.detail);
  if (finding.evidence) parts.push(`Evidence: ${finding.evidence}`);
  if (finding.remediation) parts.push(`Remediation: ${finding.remediation}`);
  return parts.join('\n');
}

/**
 * Build a SARIF log object.
 *
 * options.artifact: repository-relative path used as the physicalLocation of
 * every result. GitHub code scanning only displays results that point at a
 * file, and a network finding has no natural file, so the caller picks one
 * (for example the infrastructure definition of the audited site). Without
 * it, results carry logicalLocations only.
 */
export function buildSarif(results, options = {}) {
  const artifact = options.artifact ? String(options.artifact).replace(/\\/g, '/').replace(/^\.\//, '') : null;
  const sarifResults = [];
  for (const result of results) {
    for (const finding of result.findings || []) {
      const component = (finding.location && finding.location.component) || 'target';
      const host = (finding.location && finding.location.target) || result.host;
      const location = {
        logicalLocations: [{ name: component, fullyQualifiedName: `${host}/${component}`, kind: 'resource' }],
      };
      if (artifact) {
        location.physicalLocation = { artifactLocation: { uri: artifact }, region: { startLine: 1 } };
      }
      sarifResults.push({
        ruleId: finding.ruleId,
        ruleIndex: ruleIndex(finding.ruleId),
        level: sarifLevel(finding.severity),
        message: { text: messageText(finding) },
        locations: [location],
        partialFingerprints: {
          'surfaceSentry/v1': fingerprint([finding.ruleId, host, component]),
        },
        properties: {
          severity: finding.severity,
          'security-severity': SECURITY_SEVERITY[finding.severity] || '0.0',
          target: result.url,
        },
      });
    }
  }
  return {
    $schema: SARIF_SCHEMA,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: NAME,
            version: VERSION,
            semanticVersion: VERSION,
            informationUri: INFORMATION_URI,
            rules: sarifRules(),
          },
        },
        results: sarifResults,
      },
    ],
  };
}

export function renderSarif(results, options = {}) {
  return `${JSON.stringify(buildSarif(results, options), null, 2)}\n`;
}
