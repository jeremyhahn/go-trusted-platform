// #2053: the group detail page carries Add member and Remove controls
// (POST/DELETE /iam/tenants/{tenant}/groups/{id}/members/{user}). The pinned
// go-quicbaas SDK's embedded transport has no Group AddMember/RemoveMember
// (docs/SPEC.md, #949), so both are held off with an integration reason even
// when the server enables their ops, and no SDK member call is ever sent.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import GroupDetailClient, { GROUP_MEMBERS_UNAVAILABLE_REASON } from './group-detail-client';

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

  it('holds Add member and Remove off with the integration reason while every op is on', () => {
    render(<GroupDetailClient />);

    expect(screen.getByText('u-7')).toBeTruthy();
    const add = button('Add member');
    expect(add.disabled).toBe(true);
    expect(add.getAttribute('title')).toBe(GROUP_MEMBERS_UNAVAILABLE_REASON);
    expect(add.getAttribute('data-capability-enabled')).toBe('false');
    expect(add.getAttribute('data-capability-op')).toBe(addOp);
    for (const rm of screen.getAllByRole('button', { name: 'Remove' }) as HTMLButtonElement[]) {
      expect(rm.disabled).toBe(true);
      expect(rm.getAttribute('title')).toBe(GROUP_MEMBERS_UNAVAILABLE_REASON);
      expect(rm.getAttribute('data-capability-enabled')).toBe('false');
      expect(rm.getAttribute('data-capability-op')).toBe(removeOp);
    }
    expect((screen.getByLabelText('User ID') as HTMLInputElement).disabled).toBe(true);
  });

  it('submitting the add form calls neither SDK member method', async () => {
    render(<GroupDetailClient />);

    fireEvent.change(screen.getByLabelText('User ID'), { target: { value: 'u-9' } });
    const form = screen.getByLabelText('User ID').closest('form');
    expect(form).not.toBeNull();
    fireEvent.submit(form as HTMLFormElement);
    fireEvent.click(button('Add member'));
    fireEvent.click(button('Remove'));

    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(h.iam.addGroupMember).not.toHaveBeenCalled();
    expect(h.iam.removeGroupMember).not.toHaveBeenCalled();
  });

  it('withholds Add member while its op is off', () => {
    offOnly(addOp);
    render(<GroupDetailClient />);

    const add = button('Add member');
    expect(add.disabled).toBe(true);
    expect(add.getAttribute('title')).toBe(GROUP_MEMBERS_UNAVAILABLE_REASON);
    expect(add.getAttribute('data-capability-op')).toBe(addOp);
    fireEvent.click(add);
    expect(h.iam.addGroupMember).not.toHaveBeenCalled();
    expect(button('Remove').disabled).toBe(true);
  });

  it('withholds Remove while its op is off', () => {
    offOnly(removeOp);
    render(<GroupDetailClient />);

    const rm = button('Remove');
    expect(rm.disabled).toBe(true);
    expect(rm.getAttribute('title')).toBe(GROUP_MEMBERS_UNAVAILABLE_REASON);
    expect(rm.getAttribute('data-capability-op')).toBe(removeOp);
    fireEvent.click(rm);
    expect(h.iam.removeGroupMember).not.toHaveBeenCalled();
    expect(button('Add member').disabled).toBe(true);
  });
});
