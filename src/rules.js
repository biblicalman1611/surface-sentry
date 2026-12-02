// Rule catalogue. Every finding the tool can emit is declared here so that
// the SARIF driver metadata, the README rule table, and the evaluators all
// share one source of truth.

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

const RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

export function severityRank(severity) {
  return Object.prototype.hasOwnProperty.call(RANK, severity) ? RANK[severity] : -1;
}

export function compareSeverity(a, b) {
  return severityRank(b) - severityRank(a);
}

const RFC = (n) => `https://www.rfc-editor.org/rfc/rfc${n}`;
const MDN = (path) => `https://developer.mozilla.org/en-US/docs/Web/HTTP/${path}`;

export const RULES = [
  // TLS
  {
    id: 'SS-TLS-001',
    name: 'CertificateExpired',
    category: 'tls',
    shortDescription: 'The TLS certificate has expired.',
    fullDescription: 'The leaf certificate presented by the server is past its notAfter date. Browsers and API clients reject the connection.',
    helpUri: RFC(5280),
    defaultSeverity: 'critical',
  },
  {
    id: 'SS-TLS-002',
    name: 'CertificateNotYetValid',
    category: 'tls',
    shortDescription: 'The TLS certificate is not yet valid.',
    fullDescription: 'The leaf certificate has a notBefore date in the future. Clients with a correct clock reject the connection.',
    helpUri: RFC(5280),
    defaultSeverity: 'high',
  },
  {
    id: 'SS-TLS-003',
    name: 'CertificateExpiringSoon',
    category: 'tls',
    shortDescription: 'The TLS certificate is close to expiry.',
    fullDescription: 'The leaf certificate expires within the warning window. High at 7 days or fewer, medium inside the configured --warn-days window.',
    helpUri: RFC(5280),
    defaultSeverity: 'medium',
  },
  {
    id: 'SS-TLS-004',
    name: 'CertificateHostnameMismatch',
    category: 'tls',
    shortDescription: 'The TLS certificate does not cover the requested hostname.',
    fullDescription: 'None of the certificate subjectAltName entries (or the subject CN when no DNS SAN exists) match the hostname that was requested.',
    helpUri: RFC(9525),
    defaultSeverity: 'high',
  },
  {
    id: 'SS-TLS-005',
    name: 'CertificateChainUntrusted',
    category: 'tls',
    shortDescription: 'The certificate chain is not trusted.',
    fullDescription: 'The chain could not be validated against the local trust store, for example a self-signed certificate or a missing intermediate.',
    helpUri: RFC(5280),
    defaultSeverity: 'high',
  },
  {
    id: 'SS-TLS-006',
    name: 'DeprecatedTlsNegotiated',
    category: 'tls',
    shortDescription: 'A deprecated TLS protocol version was negotiated.',
    fullDescription: 'The default handshake settled on TLS 1.0 or TLS 1.1, both formally deprecated by RFC 8996.',
    helpUri: RFC(8996),
    defaultSeverity: 'high',
  },
  {
    id: 'SS-TLS-007',
    name: 'DeprecatedTlsAccepted',
    category: 'tls',
    shortDescription: 'The server still accepts TLS 1.0 or TLS 1.1.',
    fullDescription: 'A handshake capped at TLS 1.1 succeeded. Modern clients negotiate a newer version, but the deprecated versions remain available to downgrade-capable attackers and legacy clients (RFC 8996).',
    helpUri: RFC(8996),
    defaultSeverity: 'medium',
  },
  {
    id: 'SS-TLS-008',
    name: 'TlsHandshakeFailed',
    category: 'tls',
    shortDescription: 'The TLS handshake could not be completed.',
    fullDescription: 'The auditor could not complete a TLS handshake with the target, so certificate and protocol checks could not run.',
    helpUri: RFC(8446),
    defaultSeverity: 'high',
  },
  // HTTP transport
  {
    id: 'SS-HTTP-001',
    name: 'PlainHttpWithoutRedirect',
    category: 'http',
    shortDescription: 'Content is served over plain HTTP without redirecting to HTTPS.',
    fullDescription: 'A request to the http:// origin returned content instead of a redirect to https://. Visitors who type the bare hostname or follow an http link stay on an unencrypted connection.',
    helpUri: MDN('Reference/Headers/Strict-Transport-Security'),
    defaultSeverity: 'medium',
  },
  {
    id: 'SS-HTTP-002',
    name: 'HttpsRedirectsToHttp',
    category: 'http',
    shortDescription: 'An HTTPS URL redirects to plain HTTP.',
    fullDescription: 'The redirect chain that starts on https:// ends on an http:// URL, which downgrades the visitor to an unencrypted connection.',
    helpUri: MDN('Reference/Headers/Strict-Transport-Security'),
    defaultSeverity: 'high',
  },
  // Headers
  {
    id: 'SS-HTTP-003',
    name: 'OffsiteRedirectNotFollowed',
    category: 'http',
    shortDescription: 'The target redirects to a different site, which was not followed.',
    fullDescription: 'Redirects are followed only while they stay on the named host or its subdomains, so the audit never sends requests to a site the operator did not name. Page-level header checks are skipped for the redirect response itself.',
    helpUri: `${RFC(9110)}#section-15.4`,
    defaultSeverity: 'info',
  },
  {
    id: 'SS-HDR-001',
    name: 'HstsMissing',
    category: 'headers',
    shortDescription: 'Strict-Transport-Security header is missing.',
    fullDescription: 'Without HSTS a browser will still attempt plain HTTP connections, which allows TLS stripping on hostile networks.',
    helpUri: RFC(6797),
    defaultSeverity: 'high',
  },
  {
    id: 'SS-HDR-002',
    name: 'HstsWeakMaxAge',
    category: 'headers',
    shortDescription: 'Strict-Transport-Security max-age is missing, zero, or too short.',
    fullDescription: 'max-age=0 removes the HSTS entry, a missing max-age makes the header invalid, and short lifetimes leave long windows in which a returning visitor is unprotected. High for zero or invalid, medium under 180 days, low under one year.',
    helpUri: RFC(6797),
    defaultSeverity: 'medium',
  },
  {
    id: 'SS-HDR-003',
    name: 'HstsNoIncludeSubDomains',
    category: 'headers',
    shortDescription: 'Strict-Transport-Security lacks includeSubDomains.',
    fullDescription: 'Without includeSubDomains, sibling hosts can be reached over plain HTTP and used to set or read parent-domain cookies.',
    helpUri: RFC(6797),
    defaultSeverity: 'low',
  },
  {
    id: 'SS-HDR-004',
    name: 'HstsPreloadRequirementsNotMet',
    category: 'headers',
    shortDescription: 'HSTS preload directive is present but preload requirements are not met.',
    fullDescription: 'The preload list requires max-age of at least 31536000 and includeSubDomains alongside the preload directive.',
    helpUri: 'https://hstspreload.org/',
    defaultSeverity: 'low',
  },
  {
    id: 'SS-HDR-005',
    name: 'ClickjackingProtectionMissing',
    category: 'headers',
    shortDescription: 'No framing protection (X-Frame-Options or CSP frame-ancestors).',
    fullDescription: 'The response sets neither X-Frame-Options DENY/SAMEORIGIN nor a Content-Security-Policy frame-ancestors directive, so any site can embed the page in a frame.',
    helpUri: MDN('Reference/Headers/X-Frame-Options'),
    defaultSeverity: 'medium',
  },
  {
    id: 'SS-HDR-006',
    name: 'XFrameOptionsDeprecatedOrInvalid',
    category: 'headers',
    shortDescription: 'X-Frame-Options uses a deprecated or invalid value.',
    fullDescription: 'ALLOW-FROM is not supported by current browsers, and conflicting or unknown values are ignored. Use CSP frame-ancestors for allow-listing.',
    helpUri: MDN('Reference/Headers/X-Frame-Options'),
    defaultSeverity: 'low',
  },
  {
    id: 'SS-HDR-007',
    name: 'ContentTypeOptionsMissing',
    category: 'headers',
    shortDescription: 'X-Content-Type-Options: nosniff is missing.',
    fullDescription: 'Without nosniff, browsers may MIME-sniff responses and treat non-script content as script or style.',
    helpUri: MDN('Reference/Headers/X-Content-Type-Options'),
    defaultSeverity: 'low',
  },
  {
    id: 'SS-HDR-008',
    name: 'ReferrerPolicyMissing',
    category: 'headers',
    shortDescription: 'Referrer-Policy header is missing or has no valid value.',
    fullDescription: 'Without an explicit policy the browser default applies, which can differ between browsers and versions.',
    helpUri: MDN('Reference/Headers/Referrer-Policy'),
    defaultSeverity: 'low',
  },
  {
    id: 'SS-HDR-009',
    name: 'ReferrerPolicyUnsafe',
    category: 'headers',
    shortDescription: 'Referrer-Policy leaks full URLs to other origins.',
    fullDescription: 'unsafe-url and no-referrer-when-downgrade send the full URL, including path and query string, to third-party origins.',
    helpUri: MDN('Reference/Headers/Referrer-Policy'),
    defaultSeverity: 'low',
  },
  {
    id: 'SS-HDR-010',
    name: 'PermissionsPolicyMissing',
    category: 'headers',
    shortDescription: 'Permissions-Policy header is missing.',
    fullDescription: 'Without a Permissions-Policy, embedded third-party content inherits default access to powerful browser features.',
    helpUri: MDN('Reference/Headers/Permissions-Policy'),
    defaultSeverity: 'low',
  },
  {
    id: 'SS-HDR-011',
    name: 'VersionDisclosure',
    category: 'headers',
    shortDescription: 'Response headers disclose software or version details.',
    fullDescription: 'Server version strings, X-Powered-By, and X-AspNet-Version give an attacker a free fingerprint of the stack.',
    helpUri: 'https://owasp.org/www-project-secure-headers/',
    defaultSeverity: 'low',
  },
  // CSP
  {
    id: 'SS-CSP-001',
    name: 'CspMissing',
    category: 'csp',
    shortDescription: 'Content-Security-Policy header is missing.',
    fullDescription: 'Without a CSP there is no browser-enforced second line of defense against cross-site scripting.',
    helpUri: MDN('Reference/Headers/Content-Security-Policy'),
    defaultSeverity: 'medium',
  },
  {
    id: 'SS-CSP-002',
    name: 'CspReportOnly',
    category: 'csp',
    shortDescription: 'Only a report-only Content-Security-Policy is present.',
    fullDescription: 'Content-Security-Policy-Report-Only reports violations but does not block anything.',
    helpUri: MDN('Reference/Headers/Content-Security-Policy-Report-Only'),
    defaultSeverity: 'low',
  },
  {
    id: 'SS-CSP-003',
    name: 'CspUnsafeInline',
    category: 'csp',
    shortDescription: "CSP allows 'unsafe-inline' scripts.",
    fullDescription: "'unsafe-inline' in the effective script source list allows injected inline scripts to run. When a nonce, hash, or 'strict-dynamic' is also present, modern browsers ignore 'unsafe-inline' and the finding is informational.",
    helpUri: 'https://www.w3.org/TR/CSP3/',
    defaultSeverity: 'high',
  },
  {
    id: 'SS-CSP-004',
    name: 'CspUnsafeEval',
    category: 'csp',
    shortDescription: "CSP allows 'unsafe-eval'.",
    fullDescription: "'unsafe-eval' allows string-to-code functions such as eval() and new Function().",
    helpUri: 'https://www.w3.org/TR/CSP3/',
    defaultSeverity: 'medium',
  },
  {
    id: 'SS-CSP-005',
    name: 'CspBroadScriptSource',
    category: 'csp',
    shortDescription: 'CSP script sources include a wildcard or a whole scheme.',
    fullDescription: "A script source list containing *, https:, http:, or data: allows script from effectively any host. When 'strict-dynamic' is present, browsers ignore these sources and the finding is informational.",
    helpUri: 'https://www.w3.org/TR/CSP3/',
    defaultSeverity: 'high',
  },
  {
    id: 'SS-CSP-006',
    name: 'CspObjectSrcUnrestricted',
    category: 'csp',
    shortDescription: 'CSP does not restrict object-src.',
    fullDescription: "Neither object-src nor a restrictive default-src is set, so plugin content is not restricted. object-src 'none' is the recommended value.",
    helpUri: 'https://www.w3.org/TR/CSP3/',
    defaultSeverity: 'low',
  },
  {
    id: 'SS-CSP-007',
    name: 'CspBaseUriMissing',
    category: 'csp',
    shortDescription: 'CSP does not set base-uri.',
    fullDescription: 'base-uri does not fall back to default-src. Without it an injected <base> tag can redirect relative script URLs.',
    helpUri: 'https://www.w3.org/TR/CSP3/',
    defaultSeverity: 'low',
  },
  {
    id: 'SS-CSP-008',
    name: 'CspNoScriptRestriction',
    category: 'csp',
    shortDescription: 'CSP does not restrict script sources.',
    fullDescription: 'The policy has neither script-src nor default-src, so it places no restriction on script execution.',
    helpUri: 'https://www.w3.org/TR/CSP3/',
    defaultSeverity: 'medium',
  },
  {
    id: 'SS-CSP-009',
    name: 'CspFrameAncestorsWildcard',
    category: 'csp',
    shortDescription: 'CSP frame-ancestors allows any origin.',
    fullDescription: 'frame-ancestors with * or a bare scheme allows any site to frame the page.',
    helpUri: MDN('Reference/Headers/Content-Security-Policy/frame-ancestors'),
    defaultSeverity: 'medium',
  },
  // Cookies
  {
    id: 'SS-COOKIE-001',
    name: 'CookieMissingSecure',
    category: 'cookies',
    shortDescription: 'Cookie is set without the Secure attribute.',
    fullDescription: 'A cookie without Secure is sent over plain HTTP. High when the cookie name looks like a session or authentication cookie, medium otherwise.',
    helpUri: MDN('Reference/Headers/Set-Cookie'),
    defaultSeverity: 'medium',
  },
  {
    id: 'SS-COOKIE-002',
    name: 'CookieMissingHttpOnly',
    category: 'cookies',
    shortDescription: 'Cookie is set without the HttpOnly attribute.',
    fullDescription: 'A cookie without HttpOnly is readable from script. Medium when the cookie name looks like a session or authentication cookie, low otherwise.',
    helpUri: MDN('Reference/Headers/Set-Cookie'),
    defaultSeverity: 'low',
  },
  {
    id: 'SS-COOKIE-003',
    name: 'CookieMissingSameSite',
    category: 'cookies',
    shortDescription: 'Cookie is set without an explicit SameSite attribute.',
    fullDescription: 'Without SameSite the behavior depends on browser defaults, which differ between browsers.',
    helpUri: MDN('Reference/Headers/Set-Cookie'),
    defaultSeverity: 'low',
  },
  {
    id: 'SS-COOKIE-004',
    name: 'CookieSameSiteNoneWithoutSecure',
    category: 'cookies',
    shortDescription: 'Cookie uses SameSite=None without Secure.',
    fullDescription: 'Browsers reject SameSite=None cookies that are not also Secure.',
    helpUri: MDN('Reference/Headers/Set-Cookie'),
    defaultSeverity: 'medium',
  },
  {
    id: 'SS-COOKIE-005',
    name: 'CookiePrefixViolation',
    category: 'cookies',
    shortDescription: 'Cookie name prefix requirements are not met.',
    fullDescription: '__Secure- cookies must be Secure. __Host- cookies must be Secure, have Path=/, and have no Domain attribute. Browsers reject cookies that break these rules.',
    helpUri: 'https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis',
    defaultSeverity: 'medium',
  },
  // security.txt
  {
    id: 'SS-SECTXT-001',
    name: 'SecurityTxtMissing',
    category: 'securitytxt',
    shortDescription: 'No security.txt file was found.',
    fullDescription: 'RFC 9116 defines /.well-known/security.txt so that researchers can find a vulnerability reporting contact.',
    helpUri: RFC(9116),
    defaultSeverity: 'low',
  },
  {
    id: 'SS-SECTXT-002',
    name: 'SecurityTxtWrongContentType',
    category: 'securitytxt',
    shortDescription: 'security.txt is not served as text/plain.',
    fullDescription: 'RFC 9116 section 3 requires the file to be served with the text/plain media type.',
    helpUri: RFC(9116),
    defaultSeverity: 'low',
  },
  {
    id: 'SS-SECTXT-003',
    name: 'SecurityTxtNoContact',
    category: 'securitytxt',
    shortDescription: 'security.txt has no Contact field.',
    fullDescription: 'Contact is a required field in RFC 9116. Without it the file does not tell a reporter where to send a report.',
    helpUri: RFC(9116),
    defaultSeverity: 'medium',
  },
  {
    id: 'SS-SECTXT-004',
    name: 'SecurityTxtExpiresInvalid',
    category: 'securitytxt',
    shortDescription: 'security.txt Expires field is missing, duplicated, or unparseable.',
    fullDescription: 'RFC 9116 requires exactly one Expires field holding an RFC 3339 timestamp.',
    helpUri: RFC(9116),
    defaultSeverity: 'low',
  },
  {
    id: 'SS-SECTXT-005',
    name: 'SecurityTxtExpired',
    category: 'securitytxt',
    shortDescription: 'security.txt has expired.',
    fullDescription: 'The Expires date has passed. Per RFC 9116 the contents should then be considered stale and must not be used.',
    helpUri: RFC(9116),
    defaultSeverity: 'medium',
  },
  {
    id: 'SS-SECTXT-006',
    name: 'SecurityTxtExpiringSoon',
    category: 'securitytxt',
    shortDescription: 'security.txt expires within 30 days.',
    fullDescription: 'The Expires date is less than 30 days away. Refresh the file before it goes stale.',
    helpUri: RFC(9116),
    defaultSeverity: 'low',
  },
  {
    id: 'SS-SECTXT-007',
    name: 'SecurityTxtExpiresFarFuture',
    category: 'securitytxt',
    shortDescription: 'security.txt Expires is more than a year away.',
    fullDescription: 'RFC 9116 recommends that Expires be less than a year in the future so that stale contact details age out.',
    helpUri: RFC(9116),
    defaultSeverity: 'info',
  },
  {
    id: 'SS-SECTXT-008',
    name: 'SecurityTxtLegacyPathOnly',
    category: 'securitytxt',
    shortDescription: 'security.txt exists only at the legacy top-level path.',
    fullDescription: 'The file was found at /security.txt but not at /.well-known/security.txt, which is the location RFC 9116 requires.',
    helpUri: RFC(9116),
    defaultSeverity: 'low',
  },
  {
    id: 'SS-SECTXT-009',
    name: 'SecurityTxtCanonicalMismatch',
    category: 'securitytxt',
    shortDescription: 'security.txt Canonical field does not match the URL it was fetched from.',
    fullDescription: 'When Canonical is present, RFC 9116 expects one of its values to match the URL used to retrieve the file.',
    helpUri: RFC(9116),
    defaultSeverity: 'low',
  },
  // CORS
  {
    id: 'SS-CORS-001',
    name: 'CorsReflectsOriginWithCredentials',
    category: 'cors',
    shortDescription: 'CORS reflects an arbitrary Origin and allows credentials.',
    fullDescription: 'The response echoed an unrelated Origin in Access-Control-Allow-Origin together with Access-Control-Allow-Credentials: true. Any website can then read authenticated responses on behalf of a logged-in visitor.',
    helpUri: MDN('Guides/CORS'),
    defaultSeverity: 'high',
  },
  {
    id: 'SS-CORS-002',
    name: 'CorsReflectsOrigin',
    category: 'cors',
    shortDescription: 'CORS reflects an arbitrary Origin (without credentials).',
    fullDescription: 'The response echoed an unrelated Origin in Access-Control-Allow-Origin. Without credentials the exposure is limited to content any anonymous client could fetch, but reflection is rarely intended.',
    helpUri: MDN('Guides/CORS'),
    defaultSeverity: 'low',
  },
  {
    id: 'SS-CORS-003',
    name: 'CorsWildcardWithCredentials',
    category: 'cors',
    shortDescription: 'CORS combines a wildcard origin with credentials.',
    fullDescription: 'Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true is an invalid combination that browsers refuse. It signals a misconfigured CORS layer that deserves review.',
    helpUri: 'https://fetch.spec.whatwg.org/#http-cors-protocol',
    defaultSeverity: 'medium',
  },
  {
    id: 'SS-CORS-004',
    name: 'CorsNullOriginWithCredentials',
    category: 'cors',
    shortDescription: 'CORS allows the null origin with credentials.',
    fullDescription: 'Access-Control-Allow-Origin: null with credentials lets sandboxed iframes and local files, which any attacker can create, read authenticated responses.',
    helpUri: MDN('Guides/CORS'),
    defaultSeverity: 'high',
  },
];

const BY_ID = new Map(RULES.map((rule, index) => [rule.id, { rule, index }]));

export function getRule(id) {
  const entry = BY_ID.get(id);
  return entry ? entry.rule : undefined;
}

export function ruleIndex(id) {
  const entry = BY_ID.get(id);
  return entry ? entry.index : -1;
}

export const CATEGORIES = [
  { id: 'tls', label: 'TLS' },
  { id: 'http', label: 'HTTP transport' },
  { id: 'headers', label: 'Security headers' },
  { id: 'csp', label: 'Content-Security-Policy' },
  { id: 'cookies', label: 'Cookies' },
  { id: 'securitytxt', label: 'security.txt' },
  { id: 'cors', label: 'CORS' },
];

/**
 * Build a finding from the catalogue. Severity and title default to the
 * rule's values and can be overridden per instance.
 */
export function makeFinding(ruleId, fields = {}) {
  const rule = getRule(ruleId);
  if (!rule) throw new Error(`unknown rule id: ${ruleId}`);
  const finding = {
    ruleId,
    severity: fields.severity || rule.defaultSeverity,
    title: fields.title || rule.shortDescription.replace(/\.$/, ''),
    detail: fields.detail || rule.fullDescription,
    remediation: fields.remediation || '',
  };
  if (fields.evidence !== undefined && fields.evidence !== null && fields.evidence !== '') {
    finding.evidence = String(fields.evidence);
  }
  if (fields.location) finding.location = fields.location;
  return finding;
}

export function categoryOf(ruleId) {
  const rule = getRule(ruleId);
  return rule ? rule.category : 'other';
}
