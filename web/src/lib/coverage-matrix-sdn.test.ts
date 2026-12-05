// @vitest-environment node
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

// #2064 (epic #1665): the SDNService bridge and port rows whose page and
// real-server spec exist are covered.

const matrixPath = path.resolve(process.cwd(), '..', 'docs', 'ui', 'coverage-matrix.md');
const lines = fs.readFileSync(matrixPath, 'utf8').split('\n');

const md = (p: string) => '`' + p + '`';

const sdnPage = '(dashboard)/networking/sdn/page.tsx';
const portsPage = '(dashboard)/networking/ports/page.tsx';

const portActionsSpec = 'real-server/sdn-port-actions.spec.ts';
const bridgesSpec = 'real-server/sdn-bridges.spec.ts';

// [operation, REST, Web page, Playwright spec]
const rows: Array<[string, string, string, string]> = [
  ['SDNService.DeleteBridge', 'DELETE /bridges/{name}', sdnPage, bridgesSpec],
  ['SDNService.GetBridge', 'GET /bridges/{name}', sdnPage, bridgesSpec],
  ['SDNService.GetPort', 'GET /bridges/{name}/ports/{port}/state', portsPage, portActionsSpec],
  ['SDNService.SetPortState', 'PUT /bridges/{name}/ports/{port}/state', portsPage, portActionsSpec],
  ['SDNService.AuthenticatePort', 'POST /bridges/{name}/ports/{port}/auth', portsPage, portActionsSpec],
  ['SDNService.RevokePortAuth', 'DELETE /bridges/{name}/ports/{port}/auth', portsPage, portActionsSpec],
  ['SDNService.GetPortStats', 'GET /bridges/{name}/ports/{port}/stats', portsPage, bridgesSpec],
];

describe('coverage matrix: SDNService bridge and port rows (#2064)', () => {
  for (const [op, route, page, spec] of rows) {
    it(`lists ${op} as covered by ${spec}`, () => {
      const want = `| \`${op}\` | \`${route}\` | ${md(page)} | - | ${md(spec)} | covered |`;
      expect(lines.filter((l) => l === want), op).toHaveLength(1);
    });
  }

  it('counts the SDNService rows in the summary', () => {
    const counts = { covered: 0, partial: 0, missing: 0, 'not-UI': 0, 'blocked: integration': 0 };
    const opRows = lines.filter((l) => l.startsWith('| `SDNService.'));
    for (const l of opRows) {
      const cells = l.split('|').map((c) => c.trim());
      const status = cells[cells.length - 2] ?? '';
      const key = (Object.keys(counts) as (keyof typeof counts)[]).find(
        (k) => status === k || status.startsWith(`${k}:`),
      );
      expect(key, l).toBeDefined();
      if (key) counts[key] += 1;
    }
    const want = `| SDNService | ${opRows.length} | ${counts.covered} | ${counts.partial} | ${counts.missing} | ${counts['not-UI']} | ${counts['blocked: integration']} |`;
    expect(lines.filter((l) => l === want), want).toHaveLength(1);
  });

  it('credits the policies page with CreatePolicy, not ApplyPolicy', () => {
    const create =
      '| `SDNService.CreatePolicy` | `POST /policies/create` | `(dashboard)/networking/policies/page.tsx` | - | `real-server/sdn-policies.spec.ts` | covered |';
    expect(lines.filter((l) => l === create)).toHaveLength(1);
    expect(lines.filter((l) => l === '| `SDNService.ApplyPolicy` | `POST /policies` | - | - | - | missing |')).toHaveLength(1);
  });

  it('lists the zone operations on the zones page, covered by its real-server spec (#2065)', () => {
    for (const op of ['CreateNetworkZone', 'UpdateNetworkZone', 'DeleteNetworkZone', 'ListNetworkZones']) {
      const row = lines.filter((l) => l.startsWith(`| \`SDNService.${op}\` |`));
      expect(row, op).toHaveLength(1);
      // #2065: real-server/networking-zones.spec.ts visits the page, so the rows are covered.
      expect(row[0], op).toContain('`(dashboard)/networking/zones/page.tsx` | - | `real-server/networking-zones.spec.ts` | covered |');
    }
  });

  it('names files that exist', () => {
    const sdnPagePath = path.resolve(process.cwd(), 'src/app/(dashboard)/networking/sdn/page.tsx');
    expect(fs.existsSync(sdnPagePath), sdnPage).toBe(true);
    const portsPagePath = path.resolve(process.cwd(), 'src/app/(dashboard)/networking/ports/page.tsx');
    expect(fs.existsSync(portsPagePath), portsPage).toBe(true);
    const portActionsSpecPath = path.resolve(process.cwd(), 'e2e/real-server/sdn-port-actions.spec.ts');
    expect(fs.existsSync(portActionsSpecPath), portActionsSpec).toBe(true);
    const bridgesSpecPath = path.resolve(process.cwd(), 'e2e/real-server/sdn-bridges.spec.ts');
    expect(fs.existsSync(bridgesSpecPath), bridgesSpec).toBe(true);
  });
});
