/**
 * The app secret rotation call must post to the route the server registers
 * (pkg/webservice/v1/rest/iam/router.go: /tenants/{tenant}/apps/{id}/rotate);
 * a /rotate-secret path answers 404 on a real server.
 */
import { describe, it, expect, vi } from 'vitest';
import { IAMService } from '../iam-service.js';
import type { ApiClient } from '../../client/api-client.js';

function createMockApiClient(): ApiClient {
  return {
    get: vi.fn(),
    post: vi.fn().mockResolvedValue({ success: true, data: {} }),
    put: vi.fn(),
    patch: vi.fn(),
    delete: vi.fn(),
    head: vi.fn(),
    options: vi.fn(),
    fetch: vi.fn(),
    baseUrl: 'https://api.example.com',
  } as unknown as ApiClient;
}

describe('IAMService app routes', () => {
  it('rotateAppSecret posts to the server-registered /rotate route', async () => {
    const client = createMockApiClient();
    const service = new IAMService(client);
    await service.rotateAppSecret('tenant-1', 'app-1');
    expect(client.post).toHaveBeenCalledTimes(1);
    const url = vi.mocked(client.post).mock.calls[0][0] as string;
    expect(url.endsWith('/v1/iam/tenants/tenant-1/apps/app-1/rotate')).toBe(true);
    expect(url).not.toContain('rotate-secret');
  });
});
