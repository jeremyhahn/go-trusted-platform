import { test as base, expect, type APIRequestContext, type BrowserContext, type Page } from '@playwright/test';
import { PlatformClient } from 'trusted-platform-sdk';
import fs from 'node:fs';
import { e2ePort, runAttestation, stateFile, type ServerState } from '../global-setup';
import { SoftAuthenticator } from './soft-authenticator';
import { claimSystemSession, type SystemSession } from './system-admin';

/**
 * Real-server fixtures (#2034, epic #1665).
 *
 *  - adminPage: a page signed in as the harness admin through the real
 *    WebAuthn ceremony, answered by the software authenticator (ruling 1028
 *    Q1 (c)). The first test of a worker registers the admin (self-service
 *    registration makes it the admin of a new tenant); later tests log in
 *    with the same passkey. Each test gets its own browser context.
 *  - sdk: the SDK PlatformClient on adminPage's session (the context's
 *    cookie jar, so the jwt cookie the server set).
 *  - tenant: the tenant the admin's session belongs to (its jwt tenant_id).
 *  - memberPage: a page signed in as a new member of tenant, registered
 *    through an invitation (ruling 1849); needs freshOwner.
 *
 * The config seeds no tenant (platformd.test.yaml): the admin and its tenant
 * are created over the API here.
 */

export interface Tenant {
  id: string;
  name: string;
}

/** The harness admin of one worker: its passkey lives in the authenticator. */
export interface AdminAccount {
  email: string;
  authenticator: SoftAuthenticator;
}

interface WorkerFixtures {
  adminAccount: AdminAccount;
  systemSession: SystemSession;
}

interface TestFixtures {
  /**
   * freshOwner: adminPage registers a new account for each test instead of
   * logging the worker's account back in. Registration mints the session
   * from the stored user record, so its JWT carries is_tenant_owner for the
   * tenant the registration created; the login ceremony's session does not.
   * A suite whose server routes check tenant ownership sets
   * test.use({ freshOwner: true }).
   */
  freshOwner: boolean;
  adminPage: Page;
  /**
   * memberPage: a page signed in as a new tenant member of `tenant` (ruling
   * 1849). The fixture makes sure the tenant has a `member` role, invites a
   * unique email to it with the admin's sdk, and registers that email
   * through /auth/webauthn?invitation=<token> with its own software
   * authenticator, in its own browser context. Creating an invitation needs
   * tenant ownership, so a suite using memberPage also sets
   * test.use({ freshOwner: true }).
   */
  memberPage: Page;
  sdk: PlatformClient;
  tenant: Tenant;
  systemPage: Page;
  systemRequest: APIRequestContext;
}

/** The run directory of the platformd global-setup started. */
function runDir(): string {
  const file = stateFile(e2ePort());
  if (!fs.existsSync(file)) {
    throw new Error(`[real-server] ${file} is missing: global-setup did not start platformd`);
  }
  return (JSON.parse(fs.readFileSync(file, 'utf8')) as ServerState).dir;
}

/** A context with the software authenticator answering every page of it. */
export async function authenticatedContext(
  context: BrowserContext,
  authenticator: SoftAuthenticator,
): Promise<BrowserContext> {
  await authenticator.install(context);
  return context;
}

/** The claims of the jwt session cookie of context. */
export async function sessionClaims(context: BrowserContext): Promise<Record<string, unknown>> {
  const jwt = (await context.cookies()).find((c) => c.name === 'jwt');
  if (!jwt) throw new Error('[real-server] no jwt session cookie');
  const payload = jwt.value.split('.')[1];
  return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as Record<string, unknown>;
}

/** A fetch over a Playwright request context (its cookies, its TLS settings). */
export function requestFetch(request: APIRequestContext): typeof fetch {
  return async (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((v, k) => {
      headers[k] = v;
    });
    const body = init?.body;
    const res = await request.fetch(url, {
      method: init?.method ?? 'GET',
      headers,
      data: body == null ? undefined : typeof body === 'string' ? body : Buffer.from(await new Response(body).arrayBuffer()),
      failOnStatusCode: false,
      maxRedirects: 0,
    });
    const status = res.status();
    const noBody = status === 204 || status === 205 || status === 304 || init?.method === 'HEAD';
    return new Response(noBody ? null : new Uint8Array(await res.body()), { status, statusText: res.statusText(), headers: res.headers() });
  };
}

/** Registers email through the console form; resolves on /dashboard. */
async function registerAdmin(page: Page, email: string): Promise<void> {
  await page.goto('/auth/webauthn?status=not_registered');
  await page.getByPlaceholder('Enter your email').fill(email);
  await page.getByRole('button', { name: /register/i }).click();
  await expect(page).toHaveURL(/\/dashboard/, { timeout: 30_000 });
}

/** Logs in with the authenticator's passkey; resolves on /dashboard. */
async function loginAdmin(page: Page): Promise<void> {
  await page.goto('/auth/webauthn?status=registered');
  await page.getByRole('button', { name: /log in/i }).click();
  await expect(page).toHaveURL(/\/dashboard/, { timeout: 30_000 });
}

/**
 * Makes sure tenantId has a `member` role (the invitations page default);
 * a tenant registration creates none, so the first caller creates it.
 */
export async function ensureMemberRole(sdk: PlatformClient, tenantId: string): Promise<void> {
  const listed = await sdk.iam.listRoles({ tenantId });
  expect(listed.success, `listRoles: ${JSON.stringify(listed.error)}`).toBe(true);
  const roles = ((listed.data ?? {}) as { roles?: { name?: string }[] }).roles ?? [];
  if (roles.some((r) => r.name === 'member')) return;
  const created = await sdk.iam.createRole({
    tenantId,
    name: 'member',
    description: 'e2e invitation role (the invitations page default)',
    permissions: ['devices:*'],
  });
  expect(created.success, `createRole(member): ${JSON.stringify(created.error)}`).toBe(true);
}

/** Registers through an invitation link; resolves on /dashboard. */
async function registerMember(page: Page, token: string, email: string): Promise<void> {
  await page.goto(`/auth/webauthn?invitation=${encodeURIComponent(token)}`);
  const field = page.getByPlaceholder('Enter your email');
  if (!(await field.inputValue())) await field.fill(email);
  await page.getByRole('button', { name: /register/i }).click();
  await expect(page).toHaveURL(/\/dashboard/, { timeout: 30_000 });
}

export const test = base.extend<TestFixtures, WorkerFixtures>({
  adminAccount: [
    async ({}, use, workerInfo) => {
      await use({
        email: `e2e-admin-w${workerInfo.workerIndex}-${Date.now().toString(36)}@example.com`,
        authenticator: new SoftAuthenticator(runAttestation()),
      });
    },
    { scope: 'worker' },
  ],

  freshOwner: [false, { option: true }],

  adminPage: async ({ browser, adminAccount, baseURL, freshOwner }, use, testInfo) => {
    const account: AdminAccount = freshOwner
      ? {
          email: `e2e-owner-w${testInfo.workerIndex}-${Date.now().toString(36)}-${testInfo.testId.slice(0, 8)}@example.com`,
          authenticator: new SoftAuthenticator(runAttestation()),
        }
      : adminAccount;
    const context = await authenticatedContext(
      await browser.newContext({ baseURL, ignoreHTTPSErrors: true }),
      account.authenticator,
    );
    try {
      const page = await context.newPage();
      if (account.authenticator.count === 0) {
        await registerAdmin(page, account.email);
      } else {
        await loginAdmin(page);
      }
      await use(page);
    } finally {
      await context.close();
    }
  },

  sdk: async ({ adminPage, baseURL }, use) => {
    await use(
      new PlatformClient({
        baseUrl: new URL('/api', baseURL).href,
        fetch: requestFetch(adminPage.context().request),
        retry: { maxRetries: 0 },
      }),
    );
  },

  tenant: async ({ adminPage, sdk }, use) => {
    const id = (await sessionClaims(adminPage.context())).tenant_id;
    if (typeof id !== 'string' || !id) throw new Error('[real-server] the admin session carries no tenant_id');
    const res = await sdk.tenant.getTenant(id);
    if (!res.success || !res.data) throw new Error(`[real-server] getTenant(${id}): ${JSON.stringify(res.error)}`);
    await use({ id, name: res.data.tenant.name });
  },

  memberPage: async ({ browser, baseURL, sdk, tenant }, use, testInfo) => {
    await ensureMemberRole(sdk, tenant.id);
    const email = `e2e-member-w${testInfo.workerIndex}-${Date.now().toString(36)}-${testInfo.testId.slice(0, 8)}@example.com`;
    const res = await sdk.invitation.create({ email, role: 'member' });
    expect(res.success, `invitation.create(member): ${JSON.stringify(res.error)}`).toBe(true);
    const token = ((res.data ?? {}) as { invitation?: { token?: string } }).invitation?.token ?? '';
    expect(token, 'invitation.create answered no token').not.toBe('');
    const context = await authenticatedContext(
      await browser.newContext({ baseURL, ignoreHTTPSErrors: true }),
      new SoftAuthenticator(runAttestation()),
    );
    try {
      const page = await context.newPage();
      await registerMember(page, token, email);
      await use(page);
    } finally {
      await context.close();
    }
  },

  // The system-tenant session, claimed once through the bootstrap admin
  // claim and reused from the run directory after that (#2053).
  systemSession: [
    async ({ browser }, use, workerInfo) => {
      const baseURL = workerInfo.project.use.baseURL;
      if (!baseURL) throw new Error('[real-server] the project sets no baseURL');
      await use(await claimSystemSession(browser, baseURL, runDir(), new SoftAuthenticator(runAttestation())));
    },
    { scope: 'worker' },
  ],

  systemPage: async ({ browser, systemSession, baseURL }, provide) => {
    if (!baseURL) throw new Error('[real-server] the project sets no baseURL');
    const context = await browser.newContext({ baseURL, ignoreHTTPSErrors: true });
    try {
      await context.addCookies([{ name: 'jwt', value: systemSession.token, url: baseURL }]);
      await provide(await context.newPage());
    } finally {
      await context.close();
    }
  },

  systemRequest: async ({ systemPage }, provide) => {
    await provide(systemPage.context().request);
  },
});

export { expect };
