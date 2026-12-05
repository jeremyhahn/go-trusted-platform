/**
 * InvitationService.accept wire shape (#2056).
 *
 * The server answers POST /api/v1/invitations/accept with the proto
 * AcceptInvitationResponse { status, invitation, timestamp }; accept() hands
 * that body through with the invitation's served proto enum status
 * normalized, as get() does.
 */

import { describe, it, expect, expectTypeOf, vi, beforeEach } from 'vitest';
import { InvitationService } from '../invitation-service.js';
import type { ApiClient } from '../../client/api-client.js';
import type { AcceptInvitationResponse, Invitation } from '../../types/invitation.js';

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

const acceptedInvitation: Invitation = {
  id: '7',
  token: 'tok-1',
  tenantId: 'tenant-1',
  email: 'user@example.com',
  role: 'member',
  status: 'accepted',
  expiresAt: '2026-02-01T00:00:00Z',
  createdAt: '2025-12-01T00:00:00Z',
  acceptedAt: '2026-01-01T00:00:00Z',
  invitedById: 'admin-1',
};

describe('InvitationService.accept wire shape', () => {
  let service: InvitationService;
  let mockClient: ApiClient;

  beforeEach(() => {
    mockClient = createMockApiClient();
    service = new InvitationService(mockClient);
  });

  it('reads the served status and accepted invitation', async () => {
    // The server marshals the proto enum by name; accept() normalizes it.
    const served = {
      status: { success: true, message: 'accepted' },
      invitation: {
        ...acceptedInvitation,
        status: 'INVITATION_STATUS_ACCEPTED' as unknown as Invitation['status'],
      },
      timestamp: '2026-01-01T00:00:00Z',
    };
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: served });

    const result = await service.accept({ token: 'tok-1', userId: 'u-1' });

    expect(mockClient.post).toHaveBeenCalledTimes(1);
    expect(mockClient.post).toHaveBeenCalledWith('/v1/invitations/accept', {
      token: 'tok-1',
      userId: 'u-1',
    });
    expect(result.data?.invitation?.status).toBe('accepted');
    expect(result.data?.status).toEqual(served.status);
    expect(result.data?.status.success).toBe(true);
    expect(result.data?.status.message).toBe('accepted');
    expect(result.data?.invitation?.id).toBe('7');
  });

  it('reads a reply that carries no invitation', async () => {
    // The accept reply may omit the invitation, so the type marks it optional.
    expectTypeOf<AcceptInvitationResponse['invitation']>().toEqualTypeOf<Invitation | undefined>();
    const served = { status: { success: true, message: 'accepted' } };
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: served });

    const result = await service.accept({ token: 'tok-1', userId: 'u-1' });

    expect(result.data?.status.success).toBe(true);
    expect(result.data?.invitation).toBeUndefined();
  });
});
