// @vitest-environment node
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

const lines = fs
  .readFileSync(path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md'), 'utf8')
  .split('\n');

const LIFECYCLE_TEST = 'barrier lifecycle on a barrier-isolated tenant';

// The operation rows of the "## TenantService" section only: later tables
// (the audit) also start lines with the operation name.
function sectionRows(): string[] {
  const start = lines.findIndex((l) => l.startsWith('## TenantService'));
  expect(start).toBeGreaterThanOrEqual(0);
  const next = lines.findIndex((l, i) => i > start && l.startsWith('## '));
  return lines.slice(start, next < 0 ? undefined : next).filter((l) => l.startsWith('| `TenantService.'));
}

function statusCell(row: string): string {
  const parts = row.split('|');
  return parts[parts.length - 2].trim();
}

describe('coverage matrix: TenantService', () => {
  it('keeps the barrier verbs partial and names go-quicbaas#358 and the skipped lifecycle test', () => {
    for (const op of ['InitTenantBarrier', 'UnsealTenantBarrier', 'SealTenantBarrier']) {
      const row = sectionRows().filter((l) => l.startsWith(`| \`TenantService.${op}\` |`));
      expect(row, op).toHaveLength(1);
      const status = statusCell(row[0]);
      expect(status.startsWith('partial:'), op).toBe(true);
      expect(status, op).toContain('go-quicbaas#358');
      expect(status, op).toContain(`"${LIFECYCLE_TEST}", skipped`);
    }
  });

  it('the spec carries the skipped lifecycle test with a gap annotation', () => {
    const spec = fs.readFileSync(path.resolve(process.cwd(), 'e2e/real-server/tenant-barrier.spec.ts'), 'utf8');
    expect(spec).toContain(`test('${LIFECYCLE_TEST}:`);
    expect(spec).toContain("type: 'gap'");
    expect(spec).toContain("test.skip(true, 'waits on go-quicbaas#358");
  });

  it('the status summary counts the TenantService rows', () => {
    const cells = sectionRows().map(statusCell);
    const total = cells.length;
    const covered = cells.filter((c) => c === 'covered').length;
    const partial = cells.filter((c) => c.startsWith('partial')).length;
    const missing = cells.filter((c) => c.startsWith('missing')).length;
    const notUI = cells.filter((c) => c.startsWith('not-UI')).length;
    const blocked = cells.filter((c) => c.startsWith('blocked')).length;
    expect(covered + partial + missing + notUI + blocked).toBe(total);
    const summary = lines.filter((l) => l.startsWith('| TenantService |'));
    expect(summary).toEqual([
      `| TenantService | ${total} | ${covered} | ${partial} | ${missing} | ${notUI} | ${blocked} |`,
    ]);
  });
});
