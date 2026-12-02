import { NAME, VERSION, INFORMATION_URI } from '../version.js';

/** Stable JSON envelope: { tool, generatedAt, results: [...] }. */
export function buildJsonReport(results, options = {}) {
  const generatedAt = options.now instanceof Date ? options.now.toISOString() : new Date().toISOString();
  return {
    tool: { name: NAME, version: VERSION, informationUri: INFORMATION_URI },
    generatedAt,
    results,
  };
}

export function renderJson(results, options = {}) {
  return `${JSON.stringify(buildJsonReport(results, options), null, 2)}\n`;
}
