import { test, expect } from './fixtures/index.js';

/**
 * The tenant records (/api/v1/iam/tenants) are system-only
 * (pkg/webservice/v1/rest/iam/router.go, systemOnly): the system-tenant
 * session the bootstrap admin claim gives lists them, the tenant admin the
 * harness registers is refused (row #2053).
 */

/** The tenants array of a list response, whether or not it is enveloped. */
function tenantsOf(body: unknown): unknown {
  if (Array.isArray(body)) return body;
  const b = body as { tenants?: unknown; payload?: { tenants?: unknown }; data?: { tenants?: unknown } } | null;
  return b?.payload?.tenants ?? b?.tenants ?? b?.data?.tenants;
}

test.describe('IAM system tenant', () => {
  test('the system-tenant session lists tenants', async ({ systemRequest }) => {
    const res = await systemRequest.get('/api/v1/iam/tenants');
    expect(res.status()).toBe(200);
    expect(Array.isArray(tenantsOf(await res.json()))).toBe(true);
  });

  test('the tenant admin is refused the tenant list', async ({ adminPage }) => {
    const res = await adminPage.context().request.get('/api/v1/iam/tenants');
    expect(res.status()).toBe(403);
  });
});
