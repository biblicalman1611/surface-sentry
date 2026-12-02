// Public library surface.

export { visibleControls, visibleControlsKeepNewlines } from './sanitize.js';
export { audit, normalizeTarget, isLoopbackHost, TargetError } from './audit.js';

export { RULES, SEVERITIES, CATEGORIES, getRule, makeFinding, severityRank, compareSeverity } from './rules.js';

export {
  inspectTls,
  probeLegacyTls,
  evaluateCertificate,
  evaluateLegacyProbe,
  hostnameMatchesCertificate,
  parseSubjectAltName,
  summarizeCertificate,
  classifyLegacyProbeError,
  daysUntil,
  DEFAULT_WARN_DAYS,
} from './tls.js';

export { request, requestWithRedirects, headersFromRaw, firstHeader, summarizeHops } from './http.js';

export {
  parseHsts,
  evaluateHsts,
  evaluateClickjacking,
  evaluateContentTypeOptions,
  evaluateReferrerPolicy,
  evaluatePermissionsPolicy,
  evaluateDisclosure,
  evaluateHeaders,
} from './headers.js';

export { parseCsp, splitPolicies, analyzePolicy, evaluateCsp, effectiveScriptSources } from './csp.js';

export { parseSetCookie, evaluateCookies, looksLikeSessionCookie } from './cookies.js';

export { parseSecurityTxt, stripPgpArmor, evaluateSecurityTxt, fetchSecurityTxt, looksLikeHtml } from './securitytxt.js';

export { evaluateCors, corsProbeFromResponse, PROBE_ORIGIN, NULL_ORIGIN } from './cors.js';

export { scoreFindings, countBySeverity, summarizeCategories, sortFindings, DEDUCTIONS, GRADE_BANDS } from './score.js';

export { renderText } from './report/text.js';
export { renderJson, buildJsonReport } from './report/json.js';
export { renderMarkdown } from './report/markdown.js';
export { renderSarif, buildSarif, sarifLevel, SARIF_SCHEMA } from './report/sarif.js';

export { NAME, VERSION, USER_AGENT } from './version.js';
