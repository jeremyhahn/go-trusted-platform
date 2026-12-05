/**
 * Unit check of the system-admin claim helpers, without a browser or a server:
 *
 *   node web/e2e/real-server/fixtures/system-admin.check.ts
 *
 * (Node strips the types.) The bootstrap admin bundle sits in the quicbaas
 * data dir of the run directory, the claim signature is ECDSA (ASN.1 DER)
 * over SHA-256 of the raw challenge, base64 in JSON, and a missing bundle
 * file is an error naming the path. Exits non-zero on the first failure.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import os from 'node:os';
import path from 'node:path';

// A computed specifier: tsc (the web typecheck) does not resolve it, so the
// `.ts` extension Node needs is not a TS5097 error there.
const modPath = path.join(import.meta.dirname, 'system-admin.ts');
const sa: typeof import('./system-admin') = await import(modPath);

const paths = sa.adminBundlePaths('/run');
assert.equal(paths.cert, '/run/trusted-data/quicbaas/admin/admin.crt', 'admin.crt path');
assert.equal(paths.key, '/run/trusted-data/quicbaas/admin/admin.key', 'admin.key path');
console.log('system-admin.check: bundle paths ok');

const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const challenge = 'claim-challenge-0123456789';
const sig = sa.signClaimChallenge(challenge, keyPem);
assert.equal(typeof sig, 'string', 'signature is a string');
assert.ok(
  crypto.verify('sha256', Buffer.from(challenge), publicKey, Buffer.from(sig, 'base64')),
  'signature verifies over the raw challenge',
);
assert.ok(
  !crypto.verify('sha256', Buffer.from(challenge + 'x'), publicKey, Buffer.from(sig, 'base64')),
  'signature does not verify over another challenge',
);
console.log('system-admin.check: claim signature ok');

const missing = path.join(os.tmpdir(), `system-admin-check-missing-${process.pid}`);
assert.throws(
  () => sa.readAdminBundle(missing),
  (err: unknown) => err instanceof Error && err.message.includes(sa.adminBundlePaths(missing).cert),
  'a missing bundle names the path it tried',
);
console.log('system-admin.check: missing bundle error ok');

// The daemon's ResponseWriter.Success200 nests the result under `payload`;
// a handler that writes its object itself answers it bare.
assert.deepEqual(
  sa.unwrapPayload({ code: 200, success: true, payload: { challenge: 'c' } }),
  { challenge: 'c' },
  'a {payload} envelope is unwrapped',
);
assert.deepEqual(sa.unwrapPayload({ challenge: 'c' }), { challenge: 'c' }, 'a bare object is returned as is');
assert.deepEqual(sa.unwrapPayload({ data: { challenge: 'c' } }), { challenge: 'c' }, 'a {data} envelope is unwrapped');
console.log('system-admin.check: payload envelope ok');

console.log('system-admin.check: ok');
