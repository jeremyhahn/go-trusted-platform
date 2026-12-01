// @vitest-environment node
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

// #2055 (epic #1665): the IDevIDService rows the IAK, identity and TPM status
// pages and their real-server specs ship are covered, CreateIAKCSR included.

const matrixPath = path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md');
const lines = fs.readFileSync(matrixPath, 'utf8').split('\n');

const md = (p: string) => '`' + p + '`';

const iakPage = '(dashboard)/devices/idevid/iak/page.tsx';
const identityPage = '(dashboard)/devices/idevid/identity/page.tsx';
const statusPage = '(dashboard)/tpm/status/page.tsx';
const iakSpec = 'real-server/idevid-iak.spec.ts';
const identitySpec = 'real-server/idevid-identity.spec.ts';
const idevidSpec = 'real-server/tpm-idevid.spec.ts';

// [operation, REST, pages cell, spec]
const rows: Array<[string, string, string, string]> = [
  ['IDevIDService.HasIDevID', 'GET /exists', md(identityPage), identitySpec],
  ['IDevIDService.GenerateIAK', 'POST /iak/generate', md(iakPage), iakSpec],
  ['IDevIDService.HasIAK', 'GET /iak/exists', md(iakPage), iakSpec],
  ['IDevIDService.DeleteIAK', 'DELETE /iak', md(iakPage), iakSpec],
  ['IDevIDService.CreateIAKCSR', 'POST /iak/csr', md(iakPage), iakSpec],
  ['IDevIDService.CreateLDevID', 'POST /ldevid', md(statusPage), idevidSpec],
  ['IDevIDService.InstallIDevIDCertificate', 'POST /certificate', md(identityPage), identitySpec],
  ['IDevIDService.InstallIAKCertificate', 'POST /iak/certificate', md(iakPage), iakSpec],
  [
    'IDevIDService.DeleteIAKCertificate',
    'DELETE /iak/certificate',
    `${md(iakPage)}<br>${md('(dashboard)/tpm/keys/page.tsx')} (read-only)`,
    iakSpec,
  ],
  ['IDevIDService.GetDeviceAttributes', 'GET /attributes', md(identityPage), identitySpec],
  ['IDevIDService.FlushTransientContexts', 'POST /flush', md(identityPage), identitySpec],
  ['IDevIDService.ActivateCredential', 'POST /activate-credential', md(identityPage), identitySpec],
];

describe('coverage matrix: IDevIDService rows (#2055)', () => {
  for (const [op, route, pages, spec] of rows) {
    it(`lists ${op} as covered by ${spec}`, () => {
      const want = `| \`${op}\` | \`${route}\` | ${pages} | - | ${md(spec)} | covered |`;
      expect(lines.filter((l) => l === want), op).toHaveLength(1);
    });
  }

  it('lists no IDevIDService row as missing', () => {
    expect(lines.filter((l) => l.startsWith('| `IDevIDService.') && l.endsWith('| missing |'))).toHaveLength(0);
  });

  it('counts the IDevIDService rows in the summary', () => {
    expect(lines.filter((l) => l === '| IDevIDService | 20 | 20 | 0 | 0 | 0 | 0 |')).toHaveLength(1);
  });

  it('names files that exist', () => {
    expect(fs.existsSync(path.resolve(process.cwd(), '..', 'web', 'src', 'app', '(dashboard)', 'devices', 'idevid', 'iak', 'page.tsx'))).toBe(true);
    expect(fs.existsSync(path.resolve(process.cwd(), '..', 'web', 'src', 'app', '(dashboard)', 'devices', 'idevid', 'identity', 'page.tsx'))).toBe(true);
    expect(fs.existsSync(path.resolve(process.cwd(), '..', 'web', 'src', 'app', '(dashboard)', 'tpm', 'status', 'page.tsx'))).toBe(true);
    expect(fs.existsSync(path.resolve(process.cwd(), '..', 'web', 'e2e', 'real-server', 'idevid-iak.spec.ts'))).toBe(true);
    expect(fs.existsSync(path.resolve(process.cwd(), '..', 'web', 'e2e', 'real-server', 'idevid-identity.spec.ts'))).toBe(true);
    expect(fs.existsSync(path.resolve(process.cwd(), '..', 'web', 'e2e', 'real-server', 'tpm-idevid.spec.ts'))).toBe(true);
  });
});
