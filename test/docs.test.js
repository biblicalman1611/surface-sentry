import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { ruleTable } from '../scripts/rule-table.js';
import { RULES } from '../src/rules.js';
import { DEDUCTIONS } from '../src/score.js';
import { HELP } from '../src/cli.js';
import { VERSION } from '../src/version.js';
import { main } from '../src/cli.js';
import { createDemoServer } from '../examples/demo-server.js';
import { sink } from '../testkit/servers.js';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (file) => readFileSync(path.join(root, file), 'utf8');

function walk(dir, out = []) {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === '.git' || name === '.DS_Store') continue;
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

describe('sample output is real output', () => {
  test('examples/weak-profile.output.txt and the README excerpt match a live run against the demo server', async () => {
    const server = createDemoServer({ profile: 'weak' });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const { port } = server.address();
      const stdout = sink();
      const code = await main([`http://127.0.0.1:${port}/`, '--quiet'], { stdout, stderr: sink(), env: {} });
      assert.equal(code, 1);
      const actual = stdout.text().split(`127.0.0.1:${port}`).join('127.0.0.1:18787');
      const recorded = read('examples/weak-profile.output.txt');
      assert.equal(actual, recorded);
      const sample = /```text\n(surface-sentry [\s\S]*?)\n```/.exec(read('README.md'));
      assert.ok(sample, 'README contains a sample output block');
      assert.ok(recorded.startsWith(sample[1]), 'README excerpt is the start of the recorded output');
    } finally {
      if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
  });
});

describe('documentation stays in sync with the code', () => {
  test('the README rule table matches the rule catalogue', () => {
    const readme = read('README.md');
    const start = readme.indexOf('<!-- rule-table:start -->');
    const end = readme.indexOf('<!-- rule-table:end -->');
    assert.ok(start !== -1 && end > start, 'rule table markers are present');
    const embedded = readme.slice(start + '<!-- rule-table:start -->'.length, end).trim();
    assert.equal(embedded, ruleTable());
    for (const rule of RULES) assert.ok(embedded.includes(rule.id), rule.id);
  });

  test('the README grading table matches the deduction constants', () => {
    const readme = read('README.md');
    for (const [severity, points] of Object.entries(DEDUCTIONS)) {
      assert.match(readme, new RegExp(`\\| ${severity} \\| ${points} \\|`), severity);
    }
  });

  test('every CLI option in --help is documented in the README', () => {
    const readme = read('README.md');
    const flags = HELP.match(/--[a-z][a-z-]+/g) || [];
    assert.ok(flags.length >= 10);
    for (const flag of new Set(flags)) assert.ok(readme.includes(flag), `${flag} is documented`);
  });

  test('package.json, CHANGELOG, and README agree on the version', () => {
    assert.equal(JSON.parse(read('package.json')).version, VERSION);
    assert.ok(read('CHANGELOG.md').includes(`## [${VERSION}]`));
    assert.ok(read('README.md').includes(`surface-sentry/${VERSION} (+https://github.com/biblicalman1611/surface-sentry)`));
  });

  test('the package declares no dependencies', () => {
    const pkg = JSON.parse(read('package.json'));
    assert.equal(pkg.dependencies, undefined);
    assert.equal(pkg.devDependencies, undefined);
    assert.equal(pkg.engines.node, '>=20');
    assert.equal(pkg.license, 'MIT');
  });

  test('README and SECURITY state the authorized-use requirement', () => {
    assert.match(read('README.md'), /only against systems you own or have explicit permission to assess/);
    assert.match(read('SECURITY.md'), /only against systems you own or have explicit permission to assess/);
    assert.match(read('SECURITY.md'), /adam@fifthandseven\.com/);
  });

  test('every file in the repository is plain ASCII', () => {
    const offenders = [];
    for (const file of walk(root)) {
      const text = readFileSync(file, 'utf8');
      const lines = text.split('\n');
      for (let i = 0; i < lines.length; i += 1) {
        // eslint-disable-next-line no-control-regex
        if (/[^\x09\x0A\x0D\x20-\x7E]/.test(lines[i])) offenders.push(`${path.relative(root, file)}:${i + 1}`);
      }
    }
    assert.deepEqual(offenders, []);
  });

  test('CI actions are pinned to full commit SHAs', () => {
    const workflow = read('.github/workflows/ci.yml');
    const uses = workflow.match(/uses:\s*\S+/g) || [];
    assert.ok(uses.length >= 2);
    for (const line of uses) assert.match(line, /@[0-9a-f]{40}$/, line);
    assert.match(workflow, /permissions:\n {2}contents: read/);
  });
});
