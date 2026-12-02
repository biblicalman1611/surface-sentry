import { parseArgs } from 'node:util';
import { writeFile } from 'node:fs/promises';
import { audit as defaultAudit, TargetError, normalizeTarget } from './audit.js';
import { severityRank } from './rules.js';
import { renderText } from './report/text.js';
import { renderJson } from './report/json.js';
import { renderMarkdown } from './report/markdown.js';
import { renderSarif } from './report/sarif.js';
import { NAME, VERSION } from './version.js';
import { DEFAULT_TIMEOUT_MS } from './http.js';
import { DEFAULT_WARN_DAYS } from './tls.js';

export const EXIT_OK = 0;
export const EXIT_FINDINGS = 1;
export const EXIT_ERROR = 2;

const FORMATS = ['text', 'json', 'markdown', 'sarif'];
const FAIL_ON = ['critical', 'high', 'medium', 'low', 'never'];

export const HELP = `${NAME} ${VERSION}
Read-only web, TLS, and security-hygiene posture auditor.
Only audit systems you own or are explicitly authorized to assess.

Usage:
  ${NAME} [options] <target> [<target> ...]

A target is a URL (https://example.com/app) or a bare hostname (example.com).

Options:
  -f, --format <fmt>        text | json | markdown | sarif (default: text)
  -o, --output <file>       write the report to a file instead of stdout
      --fail-on <level>     critical | high | medium | low | never (default: high)
      --timeout <ms>        per-request timeout in milliseconds (default: ${DEFAULT_TIMEOUT_MS})
      --warn-days <n>       certificate expiry warning window in days (default: ${DEFAULT_WARN_DAYS})
      --sarif-artifact <p>  repository file to anchor SARIF results to
                            (GitHub code scanning needs a file location)
      --no-cors-probe       skip the two Origin-header GET requests
      --no-legacy-tls-probe skip the TLS 1.0/1.1 handshake attempt
      --no-color            disable ANSI color in text output
      --quiet               suppress progress messages on stderr
  -V, --version             print the version
  -h, --help                print this help

Exit codes:
  0  no findings at or above the --fail-on level
  1  at least one finding at or above the --fail-on level
  2  usage error, or a target could not be audited
`;

const OPTIONS = {
  format: { type: 'string', short: 'f', default: 'text' },
  output: { type: 'string', short: 'o' },
  'fail-on': { type: 'string', default: 'high' },
  timeout: { type: 'string' },
  'warn-days': { type: 'string' },
  'sarif-artifact': { type: 'string' },
  'no-cors-probe': { type: 'boolean', default: false },
  'no-legacy-tls-probe': { type: 'boolean', default: false },
  'no-color': { type: 'boolean', default: false },
  quiet: { type: 'boolean', default: false },
  version: { type: 'boolean', short: 'V', default: false },
  help: { type: 'boolean', short: 'h', default: false },
};

export class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UsageError';
  }
}

function positiveInteger(value, flag, { allowZero = false } = {}) {
  if (!/^\d+$/.test(String(value))) throw new UsageError(`${flag} expects a whole number, got "${value}"`);
  const n = Number(value);
  if (!allowZero && n === 0) throw new UsageError(`${flag} must be greater than zero`);
  return n;
}

/** Parse argv into a validated configuration object. Throws UsageError. */
export function parseCliArgs(argv) {
  let parsed;
  try {
    parsed = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true });
  } catch (err) {
    throw new UsageError(err.message);
  }
  const { values, positionals } = parsed;
  const config = {
    help: values.help,
    version: values.version,
    targets: positionals,
    format: String(values.format).toLowerCase(),
    output: values.output || null,
    failOn: String(values['fail-on']).toLowerCase(),
    timeoutMs: values.timeout === undefined ? DEFAULT_TIMEOUT_MS : positiveInteger(values.timeout, '--timeout'),
    warnDays: values['warn-days'] === undefined ? DEFAULT_WARN_DAYS : positiveInteger(values['warn-days'], '--warn-days', { allowZero: true }),
    sarifArtifact: values['sarif-artifact'] || null,
    corsProbe: !values['no-cors-probe'],
    legacyTlsProbe: !values['no-legacy-tls-probe'],
    color: !values['no-color'],
    quiet: values.quiet,
  };
  if (config.help || config.version) return config;
  if (!FORMATS.includes(config.format)) {
    throw new UsageError(`unknown format "${values.format}" (expected ${FORMATS.join(', ')})`);
  }
  if (!FAIL_ON.includes(config.failOn)) {
    throw new UsageError(`unknown --fail-on level "${values['fail-on']}" (expected ${FAIL_ON.join(', ')})`);
  }
  if (config.targets.length === 0) throw new UsageError('no target given');
  for (const target of config.targets) {
    try {
      normalizeTarget(target);
    } catch (err) {
      throw new UsageError(err.message);
    }
  }
  return config;
}

/** Decide the exit code from results and the --fail-on threshold. */
export function exitCodeFor(results, failOn) {
  if (results.some((result) => result.error)) return EXIT_ERROR;
  if (failOn === 'never') return EXIT_OK;
  const threshold = severityRank(failOn);
  const hit = results.some((result) => result.findings.some((finding) => severityRank(finding.severity) >= threshold));
  return hit ? EXIT_FINDINGS : EXIT_OK;
}

export function shouldUseColor(config, stream, env) {
  if (!config.color) return false;
  if (config.output) return false;
  if (env.NO_COLOR !== undefined && env.NO_COLOR !== '') return false;
  return Boolean(stream && stream.isTTY);
}

export function render(results, config, options = {}) {
  switch (config.format) {
    case 'json':
      return renderJson(results, options);
    case 'markdown':
      return renderMarkdown(results, options);
    case 'sarif':
      return renderSarif(results, { artifact: config.sarifArtifact });
    default:
      return renderText(results, { color: options.color });
  }
}

/**
 * CLI entry point. Returns the process exit code.
 * io can replace stdout, stderr, env, and the audit function for tests.
 */
export async function main(argv, io = {}) {
  const stdout = io.stdout || process.stdout;
  const stderr = io.stderr || process.stderr;
  const env = io.env || process.env;
  const auditFn = io.audit || defaultAudit;

  let config;
  try {
    config = parseCliArgs(argv);
  } catch (err) {
    stderr.write(`${NAME}: ${err.message}\nRun "${NAME} --help" for usage.\n`);
    return EXIT_ERROR;
  }
  if (config.help) {
    stdout.write(HELP);
    return EXIT_OK;
  }
  if (config.version) {
    stdout.write(`${VERSION}\n`);
    return EXIT_OK;
  }

  const results = [];
  for (const target of config.targets) {
    if (!config.quiet) stderr.write(`${NAME}: auditing ${target}\n`);
    try {
      results.push(
        await auditFn(target, {
          timeoutMs: config.timeoutMs,
          warnDays: config.warnDays,
          corsProbe: config.corsProbe,
          legacyTlsProbe: config.legacyTlsProbe,
        }),
      );
    } catch (err) {
      const message = err instanceof TargetError ? err.message : `unexpected failure: ${err.message}`;
      stderr.write(`${NAME}: ${target}: ${message}\n`);
      return EXIT_ERROR;
    }
  }

  const text = render(results, config, { color: shouldUseColor(config, stdout, env) });
  if (config.output) {
    try {
      await writeFile(config.output, text, 'utf8');
    } catch (err) {
      stderr.write(`${NAME}: cannot write ${config.output}: ${err.message}\n`);
      return EXIT_ERROR;
    }
    if (!config.quiet) stderr.write(`${NAME}: wrote ${config.format} report to ${config.output}\n`);
  } else {
    stdout.write(text);
  }
  for (const result of results) {
    if (result.error) stderr.write(`${NAME}: ${result.target}: ${result.error}\n`);
  }
  return exitCodeFor(results, config.failOn);
}
