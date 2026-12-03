import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

// #2509: the coverage matrix is the route audit's evidence, so every spec it
// cites must exist. A bare name is under web/e2e/, a real-server/ name under
// web/e2e/real-server/ and a web/e2e/... name is from the repository root.

const matrix = fs.readFileSync(path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md'), 'utf8');
const e2e = path.resolve(process.cwd(), 'e2e');

function citedSpecs(text: string): string[] {
  const names = new Set<string>();
  for (const m of text.matchAll(/`([\w./-]+\.spec\.ts)`/g)) names.add(m[1]);
  return [...names].sort();
}

function resolve(name: string): string {
  return path.join(e2e, name.startsWith('web/e2e/') ? name.slice('web/e2e/'.length) : name);
}

describe('coverage matrix spec citations', () => {
  const cited = citedSpecs(matrix);

  it('cites specs', () => {
    expect(cited.length).toBeGreaterThan(0);
  });

  it('cites only specs that exist', () => {
    expect(cited.filter((name) => !fs.existsSync(resolve(name)))).toEqual([]);
  });

  it('cites no mocked spec this port deleted', () => {
    const deleted = ['ca', 'dashboard', 'auth', 'compute', 'devices', 'iam', 'invitations', 'ntp', 'overlay', 'provisioning', 'registry', 'tpm-ops', 'vpn'];
    expect(cited.filter((name) => deleted.some((d) => name === `${d}.spec.ts`))).toEqual([]);
  });
});
