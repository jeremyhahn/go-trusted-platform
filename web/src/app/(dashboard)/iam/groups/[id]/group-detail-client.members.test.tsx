// #2053: the group detail page carries Add member and Remove controls
// (POST/DELETE /iam/tenants/{tenant}/groups/{id}/members/{user}). They are
// enabled when the server offers their ops and send the SDK member calls.
// When the server answers 501 or 503 (a backend without Group
// AddMember/RemoveMember, as the embedded deployment, docs/SPEC.md #949),
// that control shows the server's reason and is held off; the other stays.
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
  // The GET group answer useApi hands the page; null keeps the default.
  answer: null as unknown,
  iam: {
    getGroup: vi.fn(),
    deleteGroup: vi.fn(),
    addGroupMember: vi.fn(),
    removeGroupMember: vi.fn(),
  },
}));
// The real useMutation: it rejects with a MutationError and keeps the SDK
// error (with its SERVICE_NOT_CONFIGURED details) in cause.
vi.mock('@/hooks', async () => ({
  useIAM: () => h.iam,
  useToast: () => ({ toast: h.toast }),
  useApi: (fetcher: () => unknown, _deps: unknown[], opts?: { enabled?: boolean }) => {
    if (opts?.enabled !== false) {
      fetcher();
    }
    return {
      data: h.answer ?? { group: { name: 'admins', description: '', members: ['u-7'], roles: [] } },
      loading: false,
      isLoading: false,
      error: null,
      refetch: h.refetch,
    };
  },
  useMutation: (await vi.importActual<typeof import('trusted-platform-sdk')>('trusted-platform-sdk'))
    .useMutation,
}));

const addOp = 'POST /api/v1/iam/tenants/{tenant}/groups/{id}/members/{user}';
const removeOp = 'DELETE /api/v1/iam/tenants/{tenant}/groups/{id}/members/{user}';
const reason = 'not-configured: iam';

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

// A 503 holds a control off only with the SERVICE_NOT_CONFIGURED reason.
function unavailableDetails(status: number) {
  return status === 503 ? { reason: 'SERVICE_NOT_CONFIGURED' } : undefined;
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
    h.answer = null;
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  function addForm(): HTMLFormElement {
    const form = screen.getByLabelText('User ID').closest('form');
    expect(form).not.toBeNull();
    return form as HTMLFormElement;
  }

  function expectHeldOff(el: HTMLButtonElement, op: string, message: string) {
    expect(el.disabled).toBe(true);
    expect(el.getAttribute('data-capability-op')).toBe(op);
    expect(el.getAttribute('data-capability-enabled')).toBe('false');
    expect(el.getAttribute('data-integration-gap')).toBe('true');
    expect(el.getAttribute('title')).toContain(message);
  }

  it('enables Add member and Remove while the server offers their ops', () => {
    render(<GroupDetailClient />);

    expect(screen.getByText('u-7')).toBeTruthy();
    const input = screen.getByLabelText('User ID') as HTMLInputElement;
    expect(input.disabled).toBe(false);
    fireEvent.change(input, { target: { value: 'u-9' } });
    const add = button('Add member');
    expect(add.disabled).toBe(false);
    expect(add.getAttribute('data-capability-enabled')).toBe('true');
    expect(add.getAttribute('data-capability-op')).toBe(addOp);
    expect(add.getAttribute('data-integration-gap')).toBeNull();
    const rm = button('Remove');
    expect(rm.disabled).toBe(false);
    expect(rm.getAttribute('data-capability-enabled')).toBe('true');
    expect(rm.getAttribute('data-capability-op')).toBe(removeOp);
  });

  it('submitting the add form adds the typed member', async () => {
    render(<GroupDetailClient />);

    fireEvent.change(screen.getByLabelText('User ID'), { target: { value: 'u-9' } });
    fireEvent.submit(addForm());

    await waitFor(() =>
      expect(h.iam.addGroupMember).toHaveBeenCalledWith({ tenantId: 't-1', groupId: 'g1', userId: 'u-9' }),
    );
    await waitFor(() => expect(h.refetch).toHaveBeenCalled());
    expect(h.iam.removeGroupMember).not.toHaveBeenCalled();
  });

  it('the REST GetGroup wire shape gives a Remove per member, refreshed after an add', async () => {
    // The answer of GET /api/v1/iam/tenants/{tenant}/groups/{id}: snake_case,
    // members are user IDs, no member_ids field (Codex P1, review 6138231810).
    h.answer = { id: 'g1', tenant_id: 't-1', name: 'admins', members: ['u-1', 'u-2'] };
    const { rerender } = render(<GroupDetailClient />);

    expect(screen.getByText('u-1')).toBeTruthy();
    expect(screen.getByText('u-2')).toBeTruthy();
    expect(screen.getAllByRole('button', { name: 'Remove' })).toHaveLength(2);
    expect(screen.queryByTestId('iam-group-members-listing-unavailable')).toBeNull();

    h.refetch.mockImplementation(() => {
      h.answer = { id: 'g1', tenant_id: 't-1', name: 'admins', members: ['u-1', 'u-2', 'u-9'] };
    });
    fireEvent.change(screen.getByLabelText('User ID'), { target: { value: 'u-9' } });
    fireEvent.submit(addForm());
    await waitFor(() => expect(h.refetch).toHaveBeenCalled());
    rerender(<GroupDetailClient />);

    expect(screen.getByText('u-9')).toBeTruthy();
    expect(screen.getAllByRole('button', { name: 'Remove' })).toHaveLength(3);
  });

  it('an unavailable member listing shows the reason, not an empty group', () => {
    // GET group answers 200 with members_unavailable when ListGroupMembers
    // fails (Codex round 10 P1): the page must not render "0 members".
    h.answer = { id: 'g1', tenant_id: 't-1', name: 'admins', members_unavailable: 'iam: list members: unavailable' };
    render(<GroupDetailClient />);

    expect(screen.getByText('admins')).toBeTruthy();
    expect(screen.getByTestId('iam-group-members-listing-unavailable').textContent).toContain(
      'iam: list members: unavailable',
    );
    expect(screen.queryByText('0 members')).toBeNull();
    expect(screen.queryByText('No members')).toBeNull();
    expect(screen.getByText('members unavailable')).toBeTruthy();
    expect(button('Add member').disabled).toBe(false);
  });

  it('an add to a group whose members are unavailable says the member was added', async () => {
    // The embedded SDK serves no Group ListMembers: GET group answers
    // members_unavailable before and after a successful add, so the page
    // names the added member next to the reason (real-server E2E on #2521).
    const unlisted = { id: 'g1', tenant_id: 't-1', name: 'admins', members_unavailable: 'no listing' };
    h.answer = unlisted;
    h.refetch.mockImplementation(() => {
      h.answer = { ...unlisted };
    });
    const { rerender } = render(<GroupDetailClient />);
    expect(screen.queryByTestId('iam-group-member-added')).toBeNull();

    fireEvent.change(screen.getByLabelText('User ID'), { target: { value: 'u-9' } });
    fireEvent.submit(addForm());
    await waitFor(() => expect(h.refetch).toHaveBeenCalled());
    rerender(<GroupDetailClient />);

    expect(screen.getByTestId('iam-group-members-listing-unavailable').textContent).toContain('no listing');
    expect(screen.getByTestId('iam-group-member-added').textContent).toContain('u-9');
    // The member is not listed, so no exact-text row and no Remove appear.
    expect(screen.queryByText('u-9', { exact: true })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Remove' })).toBeNull();
    expect(screen.queryByTestId('iam-group-add-unavailable')).toBeNull();
    expect(button('Add member').disabled).toBe(false);
  });

  it('a failed add names no added member', async () => {
    h.answer = { id: 'g1', tenant_id: 't-1', name: 'admins', members_unavailable: 'no listing' };
    h.iam.addGroupMember.mockResolvedValue({ success: false, error: { status: 400, message: 'bad user' } });
    render(<GroupDetailClient />);

    fireEvent.change(screen.getByLabelText('User ID'), { target: { value: 'u-9' } });
    fireEvent.submit(addForm());
    await waitFor(() => expect(h.iam.addGroupMember).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 0));

    expect(screen.queryByTestId('iam-group-member-added')).toBeNull();
  });

  it('an empty User ID sends no add', async () => {
    render(<GroupDetailClient />);
    fireEvent.submit(addForm());
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(h.iam.addGroupMember).not.toHaveBeenCalled();
  });

  it('Remove removes that member', async () => {
    render(<GroupDetailClient />);

    fireEvent.click(button('Remove'));
    await waitFor(() =>
      expect(h.iam.removeGroupMember).toHaveBeenCalledWith({ tenantId: 't-1', groupId: 'g1', userId: 'u-7' }),
    );
    await waitFor(() => expect(h.refetch).toHaveBeenCalled());
  });

  it.each([501, 503])('a %i answer to Add member holds Add off with its reason and leaves Remove', async (status) => {
    h.iam.addGroupMember.mockResolvedValue({
      success: false,
      error: { status, message: 'no Group AddMember', details: unavailableDetails(status) },
    });
    render(<GroupDetailClient />);

    fireEvent.change(screen.getByLabelText('User ID'), { target: { value: 'u-9' } });
    fireEvent.submit(addForm());

    await waitFor(() => expect(button('Add member').disabled).toBe(true));
    expectHeldOff(button('Add member'), addOp, 'no Group AddMember');
    expect(button('Add member').getAttribute('title')).toContain(`HTTP ${status}`);
    expect((screen.getByLabelText('User ID') as HTMLInputElement).disabled).toBe(true);
    expect(screen.getByTestId('iam-group-add-unavailable').textContent).toContain('no Group AddMember');
    // RemoveMember may still exist on this backend (Codex round 16).
    const rm = button('Remove');
    expect(rm.disabled).toBe(false);
    expect(rm.getAttribute('data-integration-gap')).toBeNull();
    expect(screen.queryByTestId('iam-group-remove-unavailable')).toBeNull();
    fireEvent.click(rm);
    await waitFor(() =>
      expect(h.iam.removeGroupMember).toHaveBeenCalledWith({ tenantId: 't-1', groupId: 'g1', userId: 'u-7' }),
    );
  });

  it.each([501, 503])('a %i answer to Remove holds Remove off with its reason and leaves Add', async (status) => {
    h.iam.removeGroupMember.mockRejectedValue(
      Object.assign(new Error('no Group RemoveMember'), { status, details: unavailableDetails(status) }),
    );
    render(<GroupDetailClient />);

    fireEvent.click(button('Remove'));

    await waitFor(() => expect(button('Remove').disabled).toBe(true));
    expectHeldOff(button('Remove'), removeOp, 'no Group RemoveMember');
    expect(screen.getByTestId('iam-group-remove-unavailable').textContent).toContain('no Group RemoveMember');
    expect(h.refetch).not.toHaveBeenCalled();
    const add = button('Add member');
    expect(add.disabled).toBe(false);
    expect(add.getAttribute('data-integration-gap')).toBeNull();
    expect((screen.getByLabelText('User ID') as HTMLInputElement).disabled).toBe(false);
    expect(screen.queryByTestId('iam-group-add-unavailable')).toBeNull();
  });

  it.each([500, 503])('a %i without SERVICE_NOT_CONFIGURED toasts and keeps the controls available', async (status) => {
    h.iam.addGroupMember.mockResolvedValue({ success: false, error: { status, message: 'boom' } });
    render(<GroupDetailClient />);

    fireEvent.change(screen.getByLabelText('User ID'), { target: { value: 'u-9' } });
    fireEvent.submit(addForm());

    await waitFor(() =>
      expect(h.toast).toHaveBeenCalledWith(expect.objectContaining({ title: 'Failed to add member', description: 'boom' })),
    );
    expect(button('Add member').getAttribute('data-integration-gap')).toBeNull();
    expect(button('Add member').disabled).toBe(false);
    expect(screen.queryByTestId('iam-group-add-unavailable')).toBeNull();
    expect(screen.queryByTestId('iam-group-remove-unavailable')).toBeNull();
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
