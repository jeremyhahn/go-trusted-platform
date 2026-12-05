/**
 * Unit check of the real-server IAM applications port, without a browser or a server:
 *
 *   node web/e2e/real-server/iam-apps-port.check.ts
 *
 * (Node strips the types.) Every case of the Applications and Access Control
 * describes of the mocked web/e2e/iam.spec.ts must be ported to
 * iam-apps-port.spec.ts against the real server, or listed there as a gap or as
 * covered by another real-server spec. The port must not mock a route.
 * Exits non-zero on the first failure.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const port = fs.readFileSync(path.join(import.meta.dirname, 'iam-apps-port.spec.ts'), 'utf8');

assert.ok(port.includes("from './fixtures'"), "iam-apps-port.spec.ts imports the harness from './fixtures'");

for (const banned of [
  'page.route(',
  'context.route(',
  'route.fulfill(',
  'api-mock',
  'dashboard-api-mocks',
  'device-api-mock',
  'auth-setup',
  'test.skip(',
]) {
  assert.ok(!port.includes(banned), `iam-apps-port.spec.ts does not use ${banned}`);
}

const MOCKED: string[] = [
  'should display applications list',
  'should show statistics cards',
  'should open register application dialog',
  'should show empty state when no applications',
  'should show application row actions',
  'should navigate to application details on view',
  'should delete application with confirmation',
  'should cancel delete when confirmation is declined',
  'should select multiple applications with checkboxes',
  'should handle API errors gracefully',
  'should handle delete API error',
  'should search/filter applications',
  'should display grant types badges correctly',
  'should handle row click navigation to details',
  'should show loading state',
  'should show toast when rotate secret is clicked',
  'should display client ID truncated in table',
  'should display redirect URIs count',
  'should navigate to edit on edit action',
  'should allow tenant members to view users',
  'should redirect unauthenticated users to login',
];

for (const t of MOCKED) {
  assert.ok(port.includes(t), `iam-apps-port.spec.ts ports or lists: ${t}`);
}

// The View case asserts the app on the page the click reached: it must not
// load the __placeholder__ page itself or rewrite the URL with pushState.
const viewStart = port.indexOf("test('should navigate to application details on view'");
assert.ok(viewStart >= 0, 'iam-apps-port.spec.ts has the View navigation case');
const viewEnd = port.indexOf('\n    test(', viewStart + 1);
const view = port.slice(viewStart, viewEnd < 0 ? undefined : viewEnd);
assert.ok(!view.includes('__placeholder__'), 'the View case does not load the placeholder page itself');
assert.ok(!view.includes('pushState'), 'the View case does not rewrite the URL after the click');
const click = view.indexOf("getByRole('menuitem', { name: /view/i }).click()");
assert.ok(click >= 0, 'the View case clicks View');
for (const shown of ['getByText(name, { exact: true })', "getByText('https://app.example.com/view'"]) {
  assert.ok(view.indexOf(shown, click) > click, `the View case asserts ${shown} after the click`);
}

console.log('iam-apps-port.check: ok');
