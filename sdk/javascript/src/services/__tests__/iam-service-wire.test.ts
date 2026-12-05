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

    expect(mockClient.post).toHaveBeenCalledWith('/v1/iam/tenants/t%201/groups/g%2F1/members/u-1');
  });

  it('removeGroupMember deletes /groups/<g>/members/<u>', async () => {
    vi.mocked(mockClient.delete).mockResolvedValue({ data: {}, status: 200 } as never);

    await service.removeGroupMember({ tenantId: 't1', groupId: 'g1', userId: 'u-1' });

    expect(mockClient.delete).toHaveBeenCalledWith('/v1/iam/tenants/t1/groups/g1/members/u-1');
  });

  it('listTenants sends the page size as limit and the offset', async () => {
    vi.mocked(mockClient.get).mockResolvedValue({ data: { tenants: [], total: 0 }, status: 200 } as never);

    await service.listTenants({ pageSize: 50, offset: 100 });

    const call = vi.mocked(mockClient.get).mock.calls[0];
    if (!call) {
      throw new Error('listTenants made no GET');
    }
    const url = call[0];
    const query = new URLSearchParams(url.split('?')[1]);
    expect(url.startsWith('/v1/iam/tenants?')).toBe(true);
    expect(query.get('limit')).toBe('50');
    expect(query.get('offset')).toBe('100');
  });

  it('listTenants reads the int64 total the server writes as a decimal string', async () => {
    vi.mocked(mockClient.get).mockResolvedValue({
      success: true,
      data: { tenants: [{ id: 'a' }], total: '53' },
    } as never);

    const res = await service.listTenants({ pageSize: 50, offset: 50 });

    expect(res.success).toBe(true);
    expect(res.data?.total).toBe(53);
    expect(res.data?.tenants).toEqual([{ id: 'a' }]);
  });

  it('listTenants keeps a numeric total and drops one that is not a count', async () => {
    vi.mocked(mockClient.get).mockResolvedValueOnce({ success: true, data: { tenants: [], total: 7 } } as never);
    expect((await service.listTenants()).data?.total).toBe(7);

    vi.mocked(mockClient.get).mockResolvedValueOnce({ success: true, data: { tenants: [], total: 'many' } } as never);
    const res = await service.listTenants();
    expect(res.data).toBeDefined();
    expect(res.data && 'total' in res.data).toBe(false);
  });

  it('listTenants returns a failure as it is', async () => {
    const failure = { success: false, error: { code: 'FORBIDDEN', message: 'no' } };
    vi.mocked(mockClient.get).mockResolvedValue(failure as never);

    expect(await service.listTenants()).toEqual(failure);
  });

  it('checkPermission posts the snake_case body to /tenants/<t>/permissions/check', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({
      data: {
        allowed: true,
        matched_policy: 'p1',
        matched_rule: 'r1',
        evaluation_time_ns: 42,
      },
      success: true,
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

    expect(mockClient.post).toHaveBeenCalledWith('/v1/iam/tenants/t1/permissions/check', {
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

  it('checkPermission answers an explicit false as a denial', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: { allowed: false } } as never);

    const res = await service.checkPermission({ tenantId: 't1', subjectId: 'u-1', action: 'read', resource: 'r' });

    expect(res.success).toBe(true);
    expect(res.data?.allowed).toBe(false);
  });

  it('checkPermission answers an empty payload as an error, not a denial', async () => {
    // ApiClient unwraps a success envelope with a null payload to {}.
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: {} } as never);

    const res = await service.checkPermission({ tenantId: 't1', subjectId: 'u-1', action: 'read', resource: 'r' });

    expect(res.success).toBe(false);
    expect(res.data).toBeUndefined();
    expect(res.error?.message).toMatch(/no allowed verdict/);
  });

  it.each([
    ['a bare JSON null', null],
    ['an empty non-JSON body', ''],
    ['no payload at all', undefined],
  ])('checkPermission answers a success with %s as an error, not a verdict', async (_label, data) => {
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data } as never);

    const res = await service.checkPermission({ tenantId: 't1', subjectId: 'u-1', action: 'read', resource: 'r' });

    expect(res.success).toBe(false);
    expect(res.data).toBeUndefined();
    expect(res.error?.message).toMatch(/no allowed verdict/);
  });

  it('checkPermission returns a transport failure as it is', async () => {
    const failure = { success: false, error: { code: 'NETWORK_ERROR', message: 'down' } };
    vi.mocked(mockClient.post).mockResolvedValue(failure as never);

    const res = await service.checkPermission({ tenantId: 't1', subjectId: 'u-1', action: 'read', resource: 'r' });

    expect(res).toEqual(failure);
  });
});
