// Grading. Deliberately simple and documented so that a grade can be
// reproduced by hand from the list of findings.

import { CATEGORIES, categoryOf, compareSeverity, SEVERITIES } from './rules.js';

export const DEDUCTIONS = { critical: 40, high: 20, medium: 10, low: 3, info: 0 };

export const GRADE_BANDS = [
  { grade: 'A', min: 90 },
  { grade: 'B', min: 80 },
  { grade: 'C', min: 65 },
  { grade: 'D', min: 50 },
  { grade: 'F', min: 0 },
];

export function countBySeverity(findings) {
  const counts = {};
  for (const severity of SEVERITIES) counts[severity] = 0;
  for (const finding of findings) {
    if (Object.prototype.hasOwnProperty.call(counts, finding.severity)) counts[finding.severity] += 1;
  }
  return counts;
}

/**
 * Score = 100 minus the deduction for every finding, floored at 0.
 * Any critical finding caps the grade at F regardless of score.
 */
export function scoreFindings(findings) {
  const counts = countBySeverity(findings);
  let score = 100;
  for (const severity of SEVERITIES) score -= counts[severity] * DEDUCTIONS[severity];
  if (score < 0) score = 0;
  let grade = 'F';
  for (const band of GRADE_BANDS) {
    if (score >= band.min) {
      grade = band.grade;
      break;
    }
  }
  if (counts.critical > 0) grade = 'F';
  return { score, grade, counts };
}

/** Per-category summary: number of findings and the worst severity. */
export function summarizeCategories(findings, statuses = {}) {
  return CATEGORIES.map((category) => {
    const own = findings.filter((f) => categoryOf(f.ruleId) === category.id);
    const sorted = own.slice().sort((a, b) => compareSeverity(a.severity, b.severity));
    return {
      id: category.id,
      label: category.label,
      status: statuses[category.id] || 'checked',
      findings: own.length,
      worst: sorted.length > 0 ? sorted[0].severity : null,
    };
  });
}

export function sortFindings(findings) {
  return findings
    .map((finding, index) => ({ finding, index }))
    .sort((a, b) => compareSeverity(a.finding.severity, b.finding.severity) || a.index - b.index)
    .map((entry) => entry.finding);
}
