/**
 * Unit tests for the EAB request wire shapes (#2050).
 *
 * The daemon's list handler reads the query keys profile_id, tenant_id,
 * status, page and page_size (pkg/webservice/v1/rest/eab/handlers.go); a key
 * spelled any other way is silently ignored, so the list comes back
 * unfiltered. These pin the keys the service sends and the paths of the
 * create, get, revoke and delete calls.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { EABService, InvalidEABProfileIdError } from '../eab-service.js';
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

/** The URL of the first call made through method. */
function sentUrl(fn: unknown): URL {
  const url = String(vi.mocked(fn as (u: string) => unknown).mock.calls[0]?.[0]);
  return new URL(url, 'https://api.example.com');
}

describe('EABService wire shapes', () => {
  let service: EABService;
  let mockClient: ApiClient;

  beforeEach(() => {
    mockClient = createMockApiClient();
    service = new EABService(mockClient);
  });

  it('names every list filter after the query key the handler reads', async () => {
    await service.list({ profileId: '7', tenantId: 'acme', status: 'ACTIVE', page: 2, pageSize: 25 });

    const url = sentUrl(mockClient.get);
    expect(url.pathname).toBe('/v1/eab/credentials');
    const query = Object.fromEntries(url.searchParams.entries());
    expect(query).toEqual({
      profile_id: '7',
      tenant_id: 'acme',
      status: 'active',
      page: '2',
      page_size: '25',
    });
  });

  it('sends no query when the caller supplied no filter', async () => {
    await service.list();

    expect([...sentUrl(mockClient.get).searchParams.keys()]).toEqual([]);
  });

  it('creates, gets, revokes and deletes on the credential routes', async () => {
    await service.create({ profileId: '7', tenantId: 'acme', expiresInSeconds: 3600 });
    await service.get(5);
    await service.revoke(5);
    await service.delete(5);

    const posts = vi.mocked(mockClient.post).mock.calls;
    expect(posts[0]?.[0]).toBe('/v1/eab/credentials');
    expect(posts[0]?.[1]).toEqual({ profileId: '7', tenantId: 'acme', expiresInSeconds: 3600 });
    expect(posts[1]?.[0]).toBe('/v1/eab/credentials/5/revoke');
    expect(sentUrl(mockClient.get).pathname).toBe('/v1/eab/credentials/5');
    expect(sentUrl(mockClient.delete).pathname).toBe('/v1/eab/credentials/5');
  });

  it('gets the enrollment URL on the routed /url path', async () => {
    await service.getEnrollmentURL(5);

    const url = sentUrl(mockClient.get);
    expect(url.pathname).toBe('/v1/eab/credentials/5/url');
    expect([...url.searchParams.keys()]).toEqual([]);
  });

  it('looks a credential up by key ID', async () => {
    await service.getByKeyId('kid-five');

    expect(sentUrl(mockClient.get).pathname).toBe('/v1/eab/credentials/key/kid-five');
  });

  it('posts the key ID and HMAC key to the validate route', async () => {
    await service.validate({ keyId: 'kid-five', hmacKey: 'c2VjcmV0' });

    const posts = vi.mocked(mockClient.post).mock.calls;
    expect(posts[0]?.[0]).toBe('/v1/eab/credentials/validate');
    expect(posts[0]?.[1]).toEqual({ keyId: 'kid-five', hmacKey: 'c2VjcmV0' });
  });

  it('gets the QR code with the size in the query', async () => {
    await service.getQRCode(5, 256);

    const url = sentUrl(mockClient.get);
    expect(url.pathname).toBe('/v1/eab/credentials/5/qrcode');
    expect(Object.fromEntries(url.searchParams.entries())).toEqual({ size: '256' });
  });

  it('marks a credential used on the /used route', async () => {
    await service.markUsed(5);

    const posts = vi.mocked(mockClient.post).mock.calls;
    expect(posts[0]?.[0]).toBe('/v1/eab/credentials/5/used');
    expect(posts[0]?.[1]).toEqual({});
  });

  it('posts the cleanup tenant to the cleanup route, and an empty body without one', async () => {
    await service.cleanupExpired({ tenantId: 'acme' });
    await service.cleanupExpired();

    const posts = vi.mocked(mockClient.post).mock.calls;
    expect(posts[0]).toEqual(['/v1/eab/credentials/cleanup', { tenantId: 'acme' }]);
    expect(posts[1]).toEqual(['/v1/eab/credentials/cleanup', {}]);
  });

  // The handlers answer through protojson, which spells an enum by its full
  // name (EAB_CREDENTIAL_STATUS_ACTIVE); callers read the short names the
  // EABCredentialStatus type declares.
  it('decodes the protojson status names on list, get and getByKeyId', async () => {
    vi.mocked(mockClient.get)
      .mockResolvedValueOnce({
        success: true,
        data: { credentials: [{ id: '5', keyId: 'kid-five', profileId: '7', status: 'EAB_CREDENTIAL_STATUS_ACTIVE' }] },
      } as never)
      .mockResolvedValueOnce({ success: true, data: { credential: { status: 'EAB_CREDENTIAL_STATUS_USED' } } } as never)
      .mockResolvedValueOnce({ success: true, data: { credential: { status: 'EAB_CREDENTIAL_STATUS_REVOKED' } } } as never);

    const listed = await service.list();
    const got = await service.get(5);
    const byKey = await service.getByKeyId('kid-five');

    expect(listed.data?.credentials[0]?.status).toBe('ACTIVE');
    expect(got.data?.credential.status).toBe('USED');
    expect(byKey.data?.credential.status).toBe('REVOKED');
  });

  // eabStatusFilterFromQuery accepts the lowercase names and the full enum
  // names only; ACTIVE is a 400 "unknown status filter".
  it.each(['ACTIVE', 'REVOKED', 'EXPIRED', 'USED'] as const)(
    'sends every list status filter in a spelling the handler accepts (%s)',
    async (status) => {
      await service.list({ status });

      expect(sentUrl(mockClient.get).searchParams.get('status')).toBe(status.toLowerCase());
    },
  );

  it('keeps a uint64 profile ID as its exact decimal string', async () => {
    await service.create({ profileId: '18446744073709551615', tenantId: 'acme' });

    const posts = vi.mocked(mockClient.post).mock.calls;
    expect(posts[0]?.[1]).toEqual({ profileId: '18446744073709551615', tenantId: 'acme' });
  });

  it('refuses a profile ID outside the uint64 range', async () => {
    await expect(service.create({ profileId: '18446744073709551616', tenantId: 'acme' })).rejects.toThrow();
    await expect(service.create({ profileId: 'abc', tenantId: 'acme' })).rejects.toThrow();

    expect(mockClient.post).not.toHaveBeenCalled();
  });

  // A uint64 above 2^53 has no exact JavaScript number: 9007199254740993
  // would go out as 9007199254740992 and filter on another profile.
  it('filters the list on a uint64 profile ID as its exact decimal string', async () => {
    await service.list({ profileId: '9007199254740993' });

    expect(sentUrl(mockClient.get).searchParams.get('profile_id')).toBe('9007199254740993');
  });

  it('refuses a list profile filter outside the uint64 range and sends nothing', async () => {
    await expect(service.list({ profileId: '18446744073709551616' })).rejects.toThrow(InvalidEABProfileIdError);
    await expect(service.list({ profileId: 'abc' })).rejects.toThrow(InvalidEABProfileIdError);

    expect(mockClient.get).not.toHaveBeenCalled();
  });
});
