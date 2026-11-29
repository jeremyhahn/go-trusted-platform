// #2053: the group detail page adds and removes members through the SDK
// (POST/DELETE /iam/tenants/{tenant}/groups/{id}/members/{user}); each
// control follows its capability op.
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import GroupDetailClient from './group-detail-client';

const router = { push: vi.fn(), back: vi.fn() };
vi.mock('next/navigation', () => ({
  useParams: () => ({ id: 'g1' }),
  usePathname: () => '/iam/groups/g1',
  useRouter: () => router,
}));

vi.mock('@/utils/dynamic-route', () => ({
  resolveDynamicId: () => 'g1',
}));

const authResult = { tenantId: 't-1', isLoading: false };
vi.mock('@/contexts/AuthContext', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/contexts/AuthContext')>()),
  useAuth: () => authResult,
}));

const caps = vi.hoisted(() => ({ loading: false, capability: vi.fn() }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: caps.loading,
    error: undefined,
    capability: caps.capability,
  }),
}));

const h = vi.hoisted(() => ({
  toast: vi.fn(),
  refetch: vi.fn(),
  iam: {
    getGroup: vi.fn(),
    deleteGroup: vi.fn(),
    addGroupMember: vi.fn(),
    removeGroupMember: vi.fn(),
  },
}));
vi.mock('@/hooks', () => ({
  useIAM: () => h.iam,
  useToast: () => ({ toast: h.toast }),
  useApi: (fetcher: () => unknown, _deps: unknown[], opts?: { enabled?: boolean }) => {
    if (opts?.enabled !== false) {
      fetcher();
    }
    return {
      data: { group: { name: 'admins', description: '', members: ['u-7'], roles: [] } },
      loading: false,
      isLoading: false,
      error: null,
      refetch: h.refetch,
    };
  },
  useMutation: (
    fn: (v: unknown) => unknown,
    opts?: { onSuccess?: (r: unknown) => void; onError?: (e: unknown) => void },
  ) => ({
    mutate: (v: unknown) => Promise.resolve(fn(v)).then(opts?.onSuccess, opts?.onError),
    isLoading: false,
  }),
}));

const addOp = 'POST /api/v1/iam/tenants/{tenant}/groups/{id}/members/{user}';
const removeOp = 'DELETE /api/v1/iam/tenants/{tenant}/groups/{id}/members/{user}';
const reason = 'not-configured: iam';

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function button(name: string) {
  return screen.getByRole('button', { name }) as HTMLButtonElement;
}

describe('GroupDetailClient members', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    h.iam.getGroup.mockReset();
    h.iam.addGroupMember.mockReset().mockResolvedValue({ data: {} });
    h.iam.removeGroupMember.mockReset().mockResolvedValue({ data: {} });
    h.refetch.mockReset();
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('Add member calls addGroupMember with the typed user id and re-reads the group', async () => {
    render(<GroupDetailClient />);

    fireEvent.change(screen.getByLabelText('User ID'), { target: { value: 'u-9' } });
    fireEvent.click(button('Add member'));

    await waitFor(() =>
      expect(h.iam.addGroupMember).toHaveBeenCalledWith({
        tenantId: 't-1',
        groupId: 'g1',
        userId: 'u-9',
      }),
    );
    await waitFor(() => expect(h.refetch).toHaveBeenCalled());
  });

  it('Remove calls removeGroupMember for that member and re-reads the group', async () => {
    render(<GroupDetailClient />);

    expect(screen.getByText('u-7')).toBeTruthy();
    fireEvent.click(button('Remove'));

    await waitFor(() =>
      expect(h.iam.removeGroupMember).toHaveBeenCalledWith({
        tenantId: 't-1',
        groupId: 'g1',
        userId: 'u-7',
      }),
    );
    await waitFor(() => expect(h.refetch).toHaveBeenCalled());
  });

  it('withholds Add member while its op is off', () => {
    offOnly(addOp);
    render(<GroupDetailClient />);

    const add = button('Add member');
    expect(add.disabled).toBe(true);
    expect(add.getAttribute('title')).toBe(reason);
    expect(add.getAttribute('data-capability-op')).toBe(addOp);
    fireEvent.click(add);
    expect(h.iam.addGroupMember).not.toHaveBeenCalled();
    expect(button('Remove').disabled).toBe(false);
  });

  it('withholds Remove while its op is off', () => {
    offOnly(removeOp);
    render(<GroupDetailClient />);

    const rm = button('Remove');
    expect(rm.disabled).toBe(true);
    expect(rm.getAttribute('title')).toBe(reason);
    expect(rm.getAttribute('data-capability-op')).toBe(removeOp);
    fireEvent.click(rm);
    expect(h.iam.removeGroupMember).not.toHaveBeenCalled();
    expect(button('Add member').disabled).toBe(false);
  });
});
