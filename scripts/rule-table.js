#!/usr/bin/env node
// Prints the Markdown rule table that README.md embeds. A unit test checks
// that the README copy matches this output, so the two cannot drift.

import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { RULES } from '../src/rules.js';

export function ruleTable() {
  const lines = ['| Rule | Default severity | What it flags |', '| --- | --- | --- |'];
  for (const rule of RULES) {
    lines.push(`| [${rule.id}](${rule.helpUri}) | ${rule.defaultSeverity} | ${rule.shortDescription.replace(/\|/g, '\\|')} |`);
  }
  return lines.join('\n');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.stdout.write(`${ruleTable()}\n`);
}
