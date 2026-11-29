/**
 * IAMService wire shapes (#2053): group members and the permission check use
 * the server's REST routes (pkg/webservice/v1/rest/iam/router.go) and its
 * snake_case JSON.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { IAMService } from '../iam-service.js';
import type { ApiClient } from '../../client/api-client.js';

function createMockApiClient(): ApiClient {
  return {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    patch: vi.fn(),
    delete: vi.fn(),
    head: vi.fn(),
    options: vi.fn(),
    fetch: vi.fn(),
    baseUrl: 'https://api.example.com',
  } as unknown as ApiClient;
}

describe('IAMService wire shapes', () => {
  let mockClient: ApiClient;
  let service: IAMService;

  beforeEach(() => {
    mockClient = createMockApiClient();
    service = new IAMService(mockClient);
  });

  it('addGroupMember posts to /groups/<g>/members/<u> with no body', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({ data: {}, status: 200 } as never);

    await service.addGroupMember({ tenantId: 't 1', groupId: 'g/1', userId: 'u-1' });

    const call = vi.mocked(mockClient.post).mock.calls[0];
    expect(call[0]).toBe('/v1/iam/tenants/t%201/groups/g%2F1/members/u-1');
    expect(call[1]).toBeUndefined();
  });

  it('removeGroupMember deletes /groups/<g>/members/<u>', async () => {
    vi.mocked(mockClient.delete).mockResolvedValue({ data: {}, status: 200 } as never);

    await service.removeGroupMember({ tenantId: 't1', groupId: 'g1', userId: 'u-1' });

    expect(vi.mocked(mockClient.delete).mock.calls[0][0]).toBe(
      '/v1/iam/tenants/t1/groups/g1/members/u-1',
    );
  });

  it('listTenants sends the page size as limit and the offset', async () => {
    vi.mocked(mockClient.get).mockResolvedValue({ data: { tenants: [], total: 0 }, status: 200 } as never);

    await service.listTenants({ pageSize: 50, offset: 100 });

    const url = vi.mocked(mockClient.get).mock.calls[0][0] as string;
    const query = new URLSearchParams(url.split('?')[1]);
    expect(url.startsWith('/v1/iam/tenants?')).toBe(true);
    expect(query.get('limit')).toBe('50');
    expect(query.get('offset')).toBe('100');
  });

  it('checkPermission posts the snake_case body to /tenants/<t>/permissions/check', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({
      data: {
        allowed: true,
        matched_policy: 'p1',
        matched_rule: 'r1',
        evaluation_time_ns: 42,
      },
      status: 200,
    } as never);

    const res = await service.checkPermission({
      tenantId: 't1',
      subjectId: 'u-1',
      roles: ['admin'],
      groups: ['ops'],
      action: 'read',
      resource: 'devices/*',
    });

    const call = vi.mocked(mockClient.post).mock.calls[0];
    expect(call[0]).toBe('/v1/iam/tenants/t1/permissions/check');
    expect(call[1]).toEqual({
      subject_id: 'u-1',
      roles: ['admin'],
      groups: ['ops'],
      action: 'read',
      resource: 'devices/*',
    });
    expect(res.data).toMatchObject({
      allowed: true,
      matchedPolicy: 'p1',
      matchedRule: 'r1',
      evaluationTimeNs: 42,
    });
  });
});
