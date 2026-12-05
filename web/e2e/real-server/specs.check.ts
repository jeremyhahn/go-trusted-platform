/**
 * Unit check of the real-server harness files, without a browser or a server:
 *
 *   node web/e2e/real-server/specs.check.ts
 *
 * (Node strips the types.) The test daemon config must point the embedded
 * server's AAGUID gate at the allowlist global-setup writes, and every browser
 * context auth.spec.ts creates by hand must carry the fixture base URL.
 * Exits non-zero on the first failure.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

// A computed specifier: tsc (the web typecheck) does not resolve it, so the
// `.ts` extension Node needs is not a TS5097 error there.
const modPath = path.join(import.meta.dirname, 'fixtures', 'soft-authenticator.ts');
const sa: typeof import('./fixtures/soft-authenticator') = await import(modPath);

const config = fs.readFileSync(path.join(import.meta.dirname, 'platformd.test.yaml'), 'utf8');
const want = `  webauthn-aaguid-allowlist-file: webauthn-attestation/${sa.ATTESTATION_FILES.aaguidAllowlist}`;
assert.ok(config.split('\n').includes(want), `platformd.test.yaml carries "${want}"`);
assert.ok(config.split('\n').includes('vtpm:'), 'platformd.test.yaml has a vtpm block');
assert.ok(config.split('\n').includes('  base-dir: trusted-data/vtpm'), 'the vtpm base-dir sits in the run directory');
// The runner has swtpm but no OVMF package: the harness writes blank firmware
// files in the run directory and the config names them, so createBundle can
// copy the vars template (#2071).
assert.ok(
  config.split('\n').includes('  ovmf-code: trusted-data/ovmf/OVMF_CODE.fd'),
  'the vtpm ovmf-code sits in the run directory',
);
assert.ok(
  config.split('\n').includes('  ovmf-vars: trusted-data/ovmf/OVMF_VARS.fd'),
  'the vtpm ovmf-vars sits in the run directory',
);
const setup = fs.readFileSync(path.join(import.meta.dirname, 'global-setup.ts'), 'utf8');
assert.ok(setup.includes("'trusted-data/ovmf'"), 'global-setup.ts creates trusted-data/ovmf');
assert.ok(setup.includes('OVMF_CODE.fd'), 'global-setup.ts writes OVMF_CODE.fd');
assert.ok(setup.includes('OVMF_VARS.fd'), 'global-setup.ts writes OVMF_VARS.fd');
const detailSpec = fs.readFileSync(path.join(import.meta.dirname, 'vtpm-bundle-detail.spec.ts'), 'utf8');
assert.doesNotMatch(detailSpec, /MISSING_SWTPM/, 'vtpm-bundle-detail.spec.ts skips no createBundle refusal');
assert.doesNotMatch(detailSpec, /\bgap\(/, 'vtpm-bundle-detail.spec.ts records no gap');

// createBundle needs swtpm and swtpm_setup (pkg/swtpm): the Web Console E2E
// job installs them on a GitHub-hosted runner and checks them on a
// self-hosted one, and an untouched new bundle validates (#2071).
const ci = fs.readFileSync(path.join(import.meta.dirname, '..', '..', '..', '.github', 'workflows', 'ci.yml'), 'utf8');
assert.ok(
  ci.includes('sudo apt-get install -y cpio libssl-dev swtpm swtpm-tools'),
  'ci.yml installs swtpm and swtpm-tools on a GitHub-hosted runner',
);
assert.ok(ci.includes('command -v swtpm_setup'), 'ci.yml checks swtpm_setup on a self-hosted runner');
assert.doesNotMatch(detailSpec, /valid\|invalid/, 'vtpm-bundle-detail.spec.ts accepts no either-verdict match');
assert.ok(detailSpec.includes("toHaveText('valid')"), 'vtpm-bundle-detail.spec.ts asserts the exact valid verdict');

const vtpmSpec = fs.readFileSync(path.join(import.meta.dirname, 'vtpm-runtime.spec.ts'), 'utf8');
assert.ok(
  vtpmSpec.includes("test('drives a running bundle through every runtime control'"),
  'vtpm-runtime.spec.ts has the runtime flow test',
);

const spec = fs.readFileSync(path.join(import.meta.dirname, 'auth.spec.ts'), 'utf8');
const calls = [...spec.matchAll(/browser\.newContext\(([^)]*)\)/g)];
assert.ok(calls.length > 0, 'auth.spec.ts creates at least one browser context');
for (const call of calls) {
  assert.match(call[1], /\bbaseURL\b/, `newContext call names baseURL: ${call[0]}`);
}

// The tenant routes are system-only (#2053): the tenants test runs as the
// system admin, creates a disposable tenant, cancels then confirms its delete,
// and never passes on the tenant admin's refusal.
const groups = fs.readFileSync(path.join(import.meta.dirname, 'iam-groups-members.spec.ts'), 'utf8');
assert.ok(groups.includes('systemPage'), 'iam-groups-members.spec.ts uses the systemPage fixture');
assert.ok(groups.includes('systemRequest'), 'iam-groups-members.spec.ts uses the systemRequest fixture');
assert.match(
  groups,
  /#tenant-new-id|getByLabel\('Tenant ID'/,
  'iam-groups-members.spec.ts fills the Tenant ID field',
);
assert.match(
  groups,
  /getByRole\('button', \{ name: 'Cancel'/,
  'iam-groups-members.spec.ts clicks Cancel in the delete dialog',
);
assert.match(
  groups,
  /getByRole\('button', \{ name: 'Delete', exact: true \}\)/,
  'iam-groups-members.spec.ts clicks Delete in the delete dialog',
);
assert.doesNotMatch(
  groups,
  /if \(!res\.success\) \{\s*await expect\([^;]*'Error Loading Tenants'/,
  'iam-groups-members.spec.ts does not pass the tenants test on a list refusal',
);

// The Network Zones page has an h1 and a card title with the same text, so a
// heading locator must name its level; and the create form already selects
// the hypervisor port class, so clicking it would leave none (Create Zone off).
const zones = fs.readFileSync(path.join(import.meta.dirname, 'networking-zones.spec.ts'), 'utf8');
const headings = [...zones.matchAll(/getByRole\('heading',\s*\{[^}]*name:\s*'Network Zones'[^}]*\}/g)];
assert.ok(headings.length > 0, 'networking-zones.spec.ts locates the Network Zones heading');
for (const h of headings) {
  assert.match(h[0], /\blevel:\s*1\b/, `Network Zones heading locator names level 1: ${h[0]}`);
}
assert.ok(
  !zones.includes("#port-class-hypervisor').click()"),
  'networking-zones.spec.ts does not click the default hypervisor port class',
);
assert.match(
  zones,
  /#port-class-hypervisor'\)\)\.toHaveAttribute\('data-state', 'checked'\)/,
  'networking-zones.spec.ts asserts the hypervisor port class is checked',
);

// The seeded registry spec (#2063) runs against the real platformd: it seeds
// its images with the /v2 push fixture and the real-server fixtures, never a
// page.route mock or api-mock, and every context it opens names baseURL.
const registry = fs.readFileSync(path.join(import.meta.dirname, 'registry-seeded.spec.ts'), 'utf8');
assert.match(
  registry,
  /import\s*\{[^}]*\bpushTestImage\b[^}]*\}\s*from\s*'\.\/fixtures\/registry-seed'/,
  'registry-seeded.spec.ts imports pushTestImage from ./fixtures/registry-seed',
);
assert.match(
  registry,
  /import\s*\{[^}]*\brequestFetch\b[^}]*\}\s*from\s*'\.\/fixtures'/,
  'registry-seeded.spec.ts imports requestFetch from ./fixtures',
);
assert.match(
  registry,
  /import\s*\{[^}]*\btest\b[^}]*\}\s*from\s*'\.\/fixtures'/,
  'registry-seeded.spec.ts imports test from ./fixtures',
);
assert.doesNotMatch(registry, /page\.route\(/, 'registry-seeded.spec.ts mocks no route with page.route(');
assert.doesNotMatch(registry, /api-mock/, 'registry-seeded.spec.ts does not use api-mock');
for (const call of registry.matchAll(/browser\.newContext\(([^)]*)\)/g)) {
  assert.match(call[1], /\bbaseURL\b/, `registry-seeded.spec.ts newContext call names baseURL: ${call[0]}`);
}

// CreateUser answers the bare user inside the envelope the SDK unwraps
// (#2053, Codex round 12): the members test reads the created user's ID
// through createdUserId, which takes the bare and the wrapped shapes.
const userIdPath = path.join(import.meta.dirname, 'fixtures', 'iam-user-id.ts');
const uid: typeof import('./fixtures/iam-user-id') = await import(userIdPath);
assert.equal(uid.createdUserId({ id: 'u1' }), 'u1', 'createdUserId reads the bare resource');
assert.equal(uid.createdUserId({ user: { id: 'u2' } }), 'u2', 'createdUserId reads the wrapped shape');
assert.equal(uid.createdUserId({ payload: { id: 'u3' } }), 'u3', 'createdUserId reads the bare resource under payload');
assert.equal(uid.createdUserId({ payload: { user: { id: 'u4' } } }), 'u4', 'createdUserId reads the wrapped shape under payload');
assert.equal(uid.createdUserId({ id: '' }), undefined, 'createdUserId refuses an empty ID');
assert.equal(uid.createdUserId(null), undefined, 'createdUserId answers undefined for no body');
assert.ok(groups.includes('createdUserId('), 'iam-groups-members.spec.ts reads the user ID with createdUserId');
assert.ok(!groups.includes('?.user?.id'), 'iam-groups-members.spec.ts reads no ?.user?.id');

const caPort = fs.readFileSync(path.join(import.meta.dirname, 'ca-port.spec.ts'), 'utf8');
assert.ok(!caPort.includes("includes('ACTIVE')"), 'ca-port.spec.ts reads the server status CERTIFICATE_STATUS_VALID, not ACTIVE');
assert.ok(caPort.includes('getCRL('), 'ca-port.spec.ts reads revocation from the CA CRL, not the listing');
assert.ok(!caPort.includes('if (!res.success) return [];'), 'ca-port.spec.ts fails a failed certificate listing instead of reading it as empty');
assert.ok(!caPort.includes('if (!res.success) return new Set();'), 'ca-port.spec.ts fails a failed CRL read instead of reading it as empty');
assert.ok(caPort.includes('Failed to issue certificate: '), 'ca-port.spec.ts asserts the issue refusal the console shows');
assert.ok(caPort.includes('Failed to revoke certificate: '), 'ca-port.spec.ts asserts the revoke refusal the console shows');
assert.ok(caPort.includes('Certificate revoked successfully'), 'ca-port.spec.ts asserts the revoke success the console shows');

const computeSpec = fs.readFileSync(path.join(import.meta.dirname, 'compute-port.spec.ts'), 'utf8');
assert.ok(computeSpec.includes('startContainer('), 'compute-port.spec.ts: the Stop case starts the seeded container');
assert.ok(computeSpec.includes("'CONTAINER_STATE_RUNNING'"), 'compute-port.spec.ts: the Stop case waits for the seeded container to run');
// Codex round 10 on #2509: a failed GET /api/v1/compute/vms toasts
// 'Error loading VMs' on the snapshots page; 'Error loading snapshots' is the
// snapshot-list request, which never runs without VMs.
assert.ok(!/error loading snapshots/i.test(computeSpec), 'compute-port.spec.ts expects no snapshot-list error for a VM-list answer');
assert.ok(computeSpec.includes('/error loading vms/i'), 'compute-port.spec.ts expects the VM-list error on the snapshots page');

// The device lookup spec (#2049) must not pass on server errors: an enabled
// lookup answers exactly 200 or 404, and a seeded device and profile are found.
const lookup = fs.readFileSync(path.join(import.meta.dirname, 'device-lookup.spec.ts'), 'utf8');
assert.ok(!lookup.includes("not.toHaveText('')"), "device-lookup.spec.ts has no not.toHaveText('') fallback");
assert.ok(lookup.includes('sdk.device.createProfile('), 'device-lookup.spec.ts seeds a profile');
assert.ok(lookup.includes('sdk.device.createDevice('), 'device-lookup.spec.ts seeds a device');
assert.ok(lookup.includes('toBe(404)'), 'device-lookup.spec.ts requires a 404 for an unknown key');
assert.ok(lookup.includes('toBe(200)'), 'device-lookup.spec.ts requires a 200 for an enabled read');
assert.doesNotMatch(lookup, /page\.route\(/, 'device-lookup.spec.ts mocks no route with page.route(');

console.log('specs.check: ok');
