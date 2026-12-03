/**
 * Unit check of the #2036 plan, without a browser or a server:
 *
 *   node web/e2e/real-server/plan-2036.check.ts
 *
 * (Node strips the types.) Codex round 13 P1 on #2509: the branch carries
 * production changes beyond the four #2036 ports; docs/plans/2036.md names
 * each of them, with the finding it answers, so the review can hold the diff
 * against it. Exits non-zero on the first failure.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const plan = fs.readFileSync(
  path.join(import.meta.dirname, '..', '..', '..', 'docs', 'plans', '2036.md'),
  'utf8',
);

for (const port of ['ntp.spec.ts', 'overlay-vteps.spec.ts', 'provisioning-sessions.spec.ts', 'registry-seeded.spec.ts']) {
  assert.ok(plan.includes(port), `plan names the #2036 port ${port}`);
}
assert.ok(plan.includes('docs/plans/1665-port-1.md'), 'plan names the part-1 (#2035) plan the branch also carries');

for (const file of [
  'pkg/webservice/v1/rest/iam/doc.go',
  'sdk/javascript/src/services/iam-service.ts',
  'web/src/app/(dashboard)/devices/vtpm/page.tsx',
  'web/src/app/(dashboard)/iam/apps/page.tsx',
  'web/src/app/(dashboard)/iam/tokens/page.tsx',
  'web/src/app/(dashboard)/iam/users/page.tsx',
  'web/src/app/admin/invitations/page.tsx',
  'web/src/components/features/tenant/member-role-editor.tsx',
  'web/src/components/ui/command.tsx',
  'web/src/components/ui/data-table-faceted-filter.tsx',
  'web/src/components/ui/data-table.tsx',
]) {
  assert.ok(plan.includes(file), `plan names the production change in ${file}`);
}

console.log('plan-2036.check: ok');
