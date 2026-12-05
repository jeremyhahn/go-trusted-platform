/**
 * Unit check of the Network Zones real-server spec, without a browser or a
 * server:
 *
 *   node web/e2e/real-server/networking-zones.check.ts
 *
 * (Node strips the types.) The spec must read back the effect of the update
 * and the delete: after Save Changes it reads the zone through
 * listNetworkZones() and compares its isolate value, and after Delete it
 * proves the zone is absent from the list and the refreshed page.
 * Exits non-zero on the first failure.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const specPath = path.join(import.meta.dirname, 'networking-zones.spec.ts');
const spec = fs.readFileSync(specPath, 'utf8');

assert.ok(
  !spec.includes('does not assert that a deleted zone leaves the list'),
  'networking-zones.spec.ts still says it does not assert that a deleted zone leaves the list',
);

assert.match(
  spec,
  /mutation\(adminPage, 'PUT', zonePath\)[\s\S]*listNetworkZones\(\)[\s\S]*isolate/,
  'after the PUT the spec must read the zone through listNetworkZones() and compare isolate',
);

assert.match(
  spec,
  /mutation\(adminPage, 'DELETE', zonePath\)[\s\S]*listNetworkZones\(\)[\s\S]*not\.toContain\(name\)/,
  'after the DELETE the spec must read listNetworkZones() and assert the name is absent',
);

const afterDelete = spec.slice(spec.indexOf("mutation(adminPage, 'DELETE', zonePath)"));
assert.match(
  afterDelete,
  /toBeHidden\(\)/,
  'after the DELETE the spec must assert the zone row is hidden on the refreshed page',
);

// A built-in zone's name cell also holds a "built-in" badge, so its accessible
// name is "<zone> built-in": an exact cell-name lookup never matches it.
assert.ok(
  !spec.includes("getByRole('cell', { name: zone.name, exact: true })"),
  'the list test must not look up a zone cell by its exact accessible name (a built-in badge shares the cell)',
);
// A zone name can equal its lifecycle role (quarantine), so a text lookup inside
// any cell matches both the name and the role badge: find the name by its test id.
assert.ok(
  !spec.includes("getByRole('cell').getByText(zone.name"),
  'the list test must not match the zone name by text inside a cell (the Lifecycle Role badge can hold the same text)',
);
assert.ok(
  spec.includes('getByTestId(`zone-name-${zone.name}`)'),
  'the list test must find each zone name by getByTestId(`zone-name-${zone.name}`)',
);

console.log('networking-zones.check: ok');
