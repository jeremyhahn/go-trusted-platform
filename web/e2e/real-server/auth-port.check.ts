/**
 * Unit check of the auth port, without a browser or a server:
 *
 *   node web/e2e/real-server/auth-port.check.ts
 *
 * (Node strips the types.) Exits non-zero on the first failure.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const port = fs.readFileSync(path.join(import.meta.dirname, 'auth-port.spec.ts'), 'utf8');

assert.ok(port.includes("from './fixtures'"), 'auth-port.spec.ts runs on the real-server fixtures');
for (const banned of ['page.route(', 'context.route(', 'route.fulfill(', 'test.skip(']) {
  assert.ok(!port.includes(banned), `auth-port.spec.ts carries no ${banned}`);
}

// Codex round 13 P1 on #2509: the mocked auth spec submitted a refused
// invitation and required an error; the port submits one to the server.
assert.ok(port.includes('/api/v1/webauthn/registration/begin'), 'a case submits registration with an invitation');
assert.ok(port.includes('.toBe(404)'), 'the unknown invitation is refused with 404 at registration begin');
assert.ok(port.includes('Unable to start registration'), 'the refusal shows its error on the page');
assert.ok(port.includes("c.name === 'jwt'"), 'the case checks that no session cookie was set');
assert.ok(port.includes('SoftAuthenticator'), 'an authenticator answers, so an accepted invitation would sign in');

console.log('auth-port.check: ok');
