/**
 * A system-tenant session for the real-server specs (row #2053), through the
 * existing pre-auth bootstrap admin claim (pkg/webservice/v1/adminclaim):
 *
 *   1. read the bootstrap admin bundle (admin.crt, admin.key) from the
 *      quicbaas data dir of the run directory;
 *   2. GET  /api/v1/admin/claim/status;
 *   3. POST /api/v1/admin/claim/challenge, sign the raw challenge with the
 *      admin key (ECDSA, ASN.1 DER over SHA-256, base64 in JSON);
 *   4. POST /api/v1/admin/claim/verify for the single-use claim token;
 *   5. POST /api/v1/admin/claim/passkey/begin (X-Admin-Claim), answer the
 *      creation options with a software authenticator in a browser context,
 *      POST /api/v1/admin/claim/passkey/finish (X-Admin-Claim, X-Session-Id)
 *      for the console bearer of the system admin.
 *
 * The claim is refused once claimed, so the session is saved in the run
 * directory and a later worker (or a retried one) reuses it.
 *
 * Only node: builtins are imported as values, so `node system-admin.check.ts`
 * loads this file without a bundler.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Browser } from '@playwright/test';
import type { SoftAuthenticator } from './soft-authenticator';

const CLAIM = '/api/v1/admin/claim';
const CLAIM_TOKEN_HEADER = 'X-Admin-Claim';
const SESSION_ID_HEADER = 'X-Session-Id';
const SESSION_FILE = 'system-admin-session.json';

/** The console session of the system admin. */
export interface SystemSession {
  token: string;
  tenant_id: string;
}

export interface AdminBundle {
  certPem: string;
  keyPem: string;
}

/** The bootstrap admin bundle files under the run directory dir. */
export function adminBundlePaths(dir: string): { cert: string; key: string } {
  const admin = path.join(dir, 'trusted-data', 'quicbaas', 'admin');
  return { cert: path.join(admin, 'admin.crt'), key: path.join(admin, 'admin.key') };
}

/** Reads the bootstrap admin bundle; a missing file is an error naming its path. */
export function readAdminBundle(dir: string): AdminBundle {
  const { cert, key } = adminBundlePaths(dir);
  for (const file of [cert, key]) {
    if (!fs.existsSync(file)) {
      throw new Error(`[real-server] bootstrap admin bundle file ${file} is missing`);
    }
  }
  return { certPem: fs.readFileSync(cert, 'utf8'), keyPem: fs.readFileSync(key, 'utf8') };
}

/** The claim proof: ECDSA (ASN.1 DER) over SHA-256 of the raw challenge, base64. */
export function signClaimChallenge(challenge: string, keyPem: string): string {
  return crypto.sign('sha256', Buffer.from(challenge), keyPem).toString('base64');
}

/** The saved session file of the run directory dir. */
export function sessionFile(dir: string): string {
  return path.join(dir, SESSION_FILE);
}

function plainObject(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

/**
 * The payload of a response body: the daemon's ResponseWriter.Success200
 * nests it under `payload`; a {data} envelope is unwrapped too; any other
 * body is returned as is.
 */
export function unwrapPayload(body: unknown): Record<string, unknown> {
  const b = (body ?? {}) as Record<string, unknown>;
  if (plainObject(b.payload)) return b.payload;
  if (plainObject(b.data)) return b.data;
  return b;
}

const payload = unwrapPayload;

function readSavedSession(dir: string): SystemSession {
  const file = sessionFile(dir);
  if (!fs.existsSync(file)) {
    throw new Error(`[real-server] the system admin is already claimed and ${file} is missing: cannot reuse the session`);
  }
  return JSON.parse(fs.readFileSync(file, 'utf8')) as SystemSession;
}

/**
 * Claims the system tenant through the bootstrap admin claim (or reuses the
 * session saved in dir when it is already claimed). authenticator answers
 * the passkey registration; it is installed in a context of its own.
 */
export async function claimSystemSession(
  browser: Browser,
  baseURL: string,
  dir: string,
  authenticator: SoftAuthenticator,
): Promise<SystemSession> {
  const bundle = readAdminBundle(dir);
  const context = await browser.newContext({ baseURL, ignoreHTTPSErrors: true });
  try {
    const request = context.request;
    const call = async (
      method: 'GET' | 'POST',
      route: string,
      opts: { headers?: Record<string, string>; data?: string } = {},
    ): Promise<Record<string, unknown>> => {
      const res = await request.fetch(`${CLAIM}${route}`, {
        method,
        headers: { 'Content-Type': 'application/json', ...opts.headers },
        data: opts.data,
        failOnStatusCode: false,
      });
      const text = await res.text();
      if (!res.ok()) throw new Error(`[real-server] ${method} ${CLAIM}${route}: ${res.status()} ${text}`);
      return text ? (JSON.parse(text) as Record<string, unknown>) : {};
    };

    const status = payload(await call('GET', '/status'));
    if (status.claimed === true) return readSavedSession(dir);

    const challenge = payload(await call('POST', '/challenge')).challenge;
    if (typeof challenge !== 'string' || !challenge) throw new Error('[real-server] the claim challenge is empty');
    const verified = payload(
      await call('POST', '/verify', {
        data: JSON.stringify({
          challenge,
          certificate_pem: bundle.certPem,
          signature: signClaimChallenge(challenge, bundle.keyPem),
        }),
      }),
    );
    const claimToken = verified.claim_token;
    if (typeof claimToken !== 'string' || !claimToken) throw new Error('[real-server] verify returned no claim_token');

    // BeginPasskey writes the creation object itself; read it through the
    // envelope first and keep the top-level read as the fallback.
    const begun = await call('POST', '/passkey/begin', { headers: { [CLAIM_TOKEN_HEADER]: claimToken } });
    const creation = payload(begun);
    const sessionId = creation.session_id ?? begun.session_id;
    if (typeof sessionId !== 'string' || !sessionId) throw new Error('[real-server] passkey/begin returned no session_id');
    const publicKey = (creation.publicKey ?? begun.publicKey) as Record<string, unknown> | undefined;
    if (!publicKey) throw new Error('[real-server] passkey/begin returned no publicKey options');

    await authenticator.install(context);
    const page = await context.newPage();
    await page.goto('/');
    const attestation = await page.evaluate(async (pk: Record<string, unknown>) => {
      const dec = (s: string): ArrayBuffer => {
        let t = s.replace(/-/g, '+').replace(/_/g, '/');
        while (t.length % 4) t += '=';
        const bin = atob(t);
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out.buffer;
      };
      const user = pk.user as Record<string, unknown>;
      const exclude = (pk.excludeCredentials as Array<Record<string, unknown>> | undefined) ?? [];
      const options = {
        ...pk,
        challenge: dec(pk.challenge as string),
        user: { ...user, id: dec(user.id as string) },
        excludeCredentials: exclude.map((c) => ({ ...c, id: dec(c.id as string) })),
      } as unknown as PublicKeyCredentialCreationOptions;
      const cred = (await navigator.credentials.create({ publicKey: options })) as
        | (Credential & { toJSON(): unknown })
        | null;
      if (!cred) throw new Error('navigator.credentials.create returned null');
      return cred.toJSON();
    }, publicKey);

    const finished = payload(
      await call('POST', '/passkey/finish', {
        headers: { [CLAIM_TOKEN_HEADER]: claimToken, [SESSION_ID_HEADER]: sessionId },
        data: JSON.stringify(attestation),
      }),
    );
    if (typeof finished.token !== 'string' || !finished.token) throw new Error('[real-server] passkey/finish returned no token');
    const session: SystemSession = { token: finished.token, tenant_id: String(finished.tenant_id ?? '') };
    fs.writeFileSync(sessionFile(dir), JSON.stringify(session), { mode: 0o600 });
    return session;
  } finally {
    await context.close();
  }
}
