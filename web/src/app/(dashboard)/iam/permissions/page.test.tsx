// #2053: the permissions page carries a "Check permission" card for the
// server's POST /api/v1/iam/tenants/{tenant}/permissions/check. The card is
// enabled when the server offers the op, and sends the check. When the server
// answers 501 or the SERVICE_NOT_CONFIGURED 503 (a backend without the check, as the
// embedded deployment without an IAM decision point), the card shows the
// server's reason and holds the button off. Other failures show an alert.
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import PermissionsPage from './page';

vi.mock('next/navigation', () => ({
  usePathname: () => '/iam/permissions',
  useRouter: () => ({ push: vi.fn(), back: vi.fn() }),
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
  iam: {
    listGroups: vi.fn(),
    listPolicies: vi.fn(),
    listRoles: vi.fn(),
    checkPermission: vi.fn(),
    getUser: vi.fn(),
  },
}));
const api = vi.hoisted(() => ({ error: null as unknown }));
vi.mock('@/hooks', () => ({
  useIAM: () => h.iam,
  useToast: () => ({ toast: vi.fn() }),
  useApi: () => ({
    data: { groups: [], policies: [], roles: [] },
    loading: false,
    isLoading: false,
    error: api.error,
    refetch: vi.fn(),
  }),
}));

vi.mock('@/components/ui/data-table', () => ({
  createSelectColumn: () => ({ id: 'select' }),
  DataTable: () => <div data-testid="table" />,
}));

const checkOp = 'POST /api/v1/iam/tenants/{tenant}/permissions/check';

function fill() {
  fireEvent.change(screen.getByLabelText('Subject'), { target: { value: 'alice' } });
  fireEvent.change(screen.getByLabelText('Resource'), { target: { value: '/api/v1/secrets/*' } });
  fireEvent.change(screen.getByLabelText('Action'), { target: { value: 'read' } });
}

describe('PermissionsPage check permission', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    h.iam.checkPermission.mockReset();
    h.iam.getUser.mockReset();
    h.iam.getUser.mockResolvedValue({ success: true, data: { user: { id: 'alice', roles: [], groups: [] } } });
    api.error = null;
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  function button(): HTMLButtonElement {
    return screen.getByRole('button', { name: 'Check permission' }) as HTMLButtonElement;
  }

  async function submit() {
    fill();
    const form = button().closest('form');
    expect(form).not.toBeNull();
    fireEvent.submit(form as HTMLFormElement);
    await waitFor(() => expect(h.iam.checkPermission).toHaveBeenCalledTimes(1));
  }

  it('sends the check and shows the answer when the server offers the op', async () => {
    h.iam.checkPermission.mockResolvedValue({ success: true, data: { allowed: true, matchedPolicy: 'p-read' } });
    render(<PermissionsPage />);

    expect(screen.queryByTestId('iam-permission-check-unavailable')).toBeNull();
    for (const label of ['Subject', 'Resource', 'Action']) {
      expect((screen.getByLabelText(label) as HTMLInputElement).disabled).toBe(false);
    }
    fill();
    expect(button().disabled).toBe(false);
    expect(button().getAttribute('data-capability-enabled')).toBe('true');
    expect(button().getAttribute('data-integration-gap')).toBeNull();

    await submit();
    expect(h.iam.checkPermission).toHaveBeenCalledWith({
      tenantId: 't-1',
      subjectId: 'alice',
      roles: [],
      groups: [],
      resource: '/api/v1/secrets/*',
      action: 'read',
    });
    const result = await screen.findByTestId('iam-permission-check-result');
    expect(result.textContent).toContain('Allowed');
    expect(result.textContent).toContain('p-read');
  });

  it("evaluates the subject's assigned roles and groups", async () => {
    // The decision point evaluates only what the request carries: a user
    // granted the action through an assigned role must be checked with it.
    h.iam.getUser.mockResolvedValue({
      success: true,
      data: { user: { id: 'alice', roles: ['secret-reader'], groups: ['ops'] } },
    });
    h.iam.checkPermission.mockImplementation(async (req: { roles?: string[] }) => ({
      success: true,
      data: { allowed: (req.roles ?? []).includes('secret-reader'), matchedPolicy: 'role:secret-reader' },
    }));
    render(<PermissionsPage />);

    fill();
    await submit();
    expect(h.iam.getUser).toHaveBeenCalledWith('t-1', 'alice');
    expect(h.iam.checkPermission).toHaveBeenCalledWith(
      expect.objectContaining({ subjectId: 'alice', roles: ['secret-reader'], groups: ['ops'] })
    );
    const result = await screen.findByTestId('iam-permission-check-result');
    expect(result.textContent).toContain('Allowed');
  });

  it('sends no check when the subject cannot be resolved', async () => {
    h.iam.getUser.mockResolvedValue({ success: false, error: { status: 404, message: 'user not found' } });
    render(<PermissionsPage />);

    fill();
    fireEvent.submit(button().closest('form') as HTMLFormElement);
    await waitFor(() => expect(h.iam.getUser).toHaveBeenCalledTimes(1));
    expect(await screen.findByText(/user not found/)).toBeTruthy();
    expect(h.iam.checkPermission).not.toHaveBeenCalled();
    expect(screen.queryByTestId('iam-permission-check-result')).toBeNull();
  });

  it("forwards the subject's attributes so an attribute-based verdict is right", async () => {
    h.iam.getUser.mockResolvedValue({
      success: true,
      data: { user: { id: 'alice', roles: [], groups: [], attributes: { clearance: 'secret' } } },
    });
    h.iam.checkPermission.mockImplementation(async (req: { attributes?: Record<string, string> }) => ({
      success: true,
      data: { allowed: req.attributes?.clearance === 'secret' },
    }));
    render(<PermissionsPage />);

    fill();
    await submit();
    expect(h.iam.checkPermission).toHaveBeenCalledWith(
      expect.objectContaining({ subjectId: 'alice', attributes: { clearance: 'secret' } })
    );
    const result = await screen.findByTestId('iam-permission-check-result');
    expect(result.textContent).toContain('Allowed');
  });

  it.each([
    ['an empty body', {}],
    ['a null user', { user: null }],
    ['a record for another subject', { user: { id: 'bob', roles: ['admin'] } }],
    ['a record with no id', { user: { roles: ['admin'] } }],
  ])('sends no check when the lookup returns %s', async (_label, data) => {
    h.iam.getUser.mockResolvedValue({ success: true, data });
    render(<PermissionsPage />);

    fill();
    fireEvent.submit(button().closest('form') as HTMLFormElement);
    expect(await screen.findByText(/no record for subject alice/)).toBeTruthy();
    expect(h.iam.checkPermission).not.toHaveBeenCalled();
    expect(screen.queryByTestId('iam-permission-check-result')).toBeNull();
  });

  it('hides the verdict once the subject no longer matches the checked request', async () => {
    h.iam.checkPermission.mockResolvedValue({ success: true, data: { allowed: true } });
    render(<PermissionsPage />);
    fill();
    await submit();
    expect((await screen.findByTestId('iam-permission-check-result')).textContent).toContain('Allowed');

    fireEvent.change(screen.getByLabelText('Subject'), { target: { value: 'bob' } });
    expect(screen.queryByTestId('iam-permission-check-result')).toBeNull();

    // Back to the checked subject: the verdict is for this request again.
    fireEvent.change(screen.getByLabelText('Subject'), { target: { value: 'alice' } });
    expect(screen.getByTestId('iam-permission-check-result').textContent).toContain('Allowed');
  });

  it('locks the inputs while a check is in flight', async () => {
    let answer: (v: unknown) => void = () => {};
    h.iam.checkPermission.mockReturnValue(new Promise((r) => { answer = r; }));
    render(<PermissionsPage />);
    fill();
    fireEvent.submit(button().closest('form') as HTMLFormElement);
    await waitFor(() => expect(h.iam.checkPermission).toHaveBeenCalled());
    for (const label of ['Subject', 'Resource', 'Action']) {
      expect((screen.getByLabelText(label) as HTMLInputElement).disabled).toBe(true);
    }
    answer({ success: true, data: { allowed: false } });
    expect((await screen.findByTestId('iam-permission-check-result')).textContent).toContain('Denied');
    for (const label of ['Subject', 'Resource', 'Action']) {
      expect((screen.getByLabelText(label) as HTMLInputElement).disabled).toBe(false);
    }
  });

  it.each([501, 503])('shows the server reason and holds the check off on a %i answer', async (status) => {
    h.iam.checkPermission.mockResolvedValue({
      success: false,
      error: {
        status,
        message: 'IAM decision point not configured',
        details: status === 503 ? { reason: 'SERVICE_NOT_CONFIGURED' } : undefined,
      },
    });
    render(<PermissionsPage />);
    await submit();

    const note = await screen.findByTestId('iam-permission-check-unavailable');
    expect(note.textContent).toContain('IAM decision point not configured');
    expect(note.textContent).toContain(`HTTP ${status}`);
    expect(button().disabled).toBe(true);
    expect(button().getAttribute('data-integration-gap')).toBe('true');
    expect(button().getAttribute('title')).toContain('IAM decision point not configured');
    expect(screen.queryByText('Permission check failed')).toBeNull();
    expect(screen.queryByTestId('iam-permission-check-result')).toBeNull();
  });

  it('treats a thrown 503 the same as a returned one', async () => {
    h.iam.checkPermission.mockRejectedValue(
      Object.assign(new Error('pep unavailable'), { status: 503, details: { reason: 'SERVICE_NOT_CONFIGURED' } }),
    );
    render(<PermissionsPage />);
    await submit();

    const note = await screen.findByTestId('iam-permission-check-unavailable');
    expect(note.textContent).toContain('pep unavailable');
    expect(button().disabled).toBe(true);
  });

  it.each([500, 503])('shows a %i without SERVICE_NOT_CONFIGURED as an error and keeps the check available', async (status) => {
    h.iam.checkPermission.mockResolvedValue({ success: false, error: { status, message: 'boom' } });
    render(<PermissionsPage />);
    await submit();

    expect(await screen.findByText('boom')).toBeTruthy();
    expect(screen.queryByTestId('iam-permission-check-unavailable')).toBeNull();
    expect(button().getAttribute('data-integration-gap')).toBeNull();
    expect(button().disabled).toBe(false);
  });

  it('gates the button on the permission-check op', () => {
    caps.capability.mockImplementation((op: string) =>
      op === checkOp ? { enabled: false, reason: 'not-configured: iam' } : { enabled: true },
    );
    render(<PermissionsPage />);
    fill();
    expect(button().getAttribute('data-capability-op')).toBe(checkOp);
    expect(button().disabled).toBe(true);
    expect(button().getAttribute('title')).toBe('not-configured: iam');
    fireEvent.click(button());
    expect(h.iam.checkPermission).not.toHaveBeenCalled();
  });

  it('a failed listing still renders the Check permission card', () => {
    api.error = new Error('policies: not implemented');
    render(<PermissionsPage />);
    expect(screen.getByText('Error Loading Data')).toBeTruthy();
    expect(screen.getByText('policies: not implemented')).toBeTruthy();
    expect(screen.getByTestId('iam-permission-check')).toBeTruthy();
  });

  it('a failed listing shows unknown counts and no empty tables', () => {
    api.error = new Error('lists: unavailable');
    render(<PermissionsPage />);
    for (const list of ['groups', 'policies', 'permissions', 'resources']) {
      expect(screen.getByTestId(`iam-permissions-count-${list}`).textContent).toBe('—');
    }
    expect(screen.getByRole('tab', { name: 'Groups (—)' })).toBeTruthy();
    expect(screen.getByTestId('iam-permissions-groups-not-loaded')).toBeTruthy();
    expect(screen.queryByTestId('table')).toBeNull();
  });

  it('a loaded listing shows its counts', () => {
    render(<PermissionsPage />);
    expect(screen.getByTestId('iam-permissions-count-groups').textContent).toBe('0');
    expect(screen.queryByTestId('iam-permissions-groups-not-loaded')).toBeNull();
  });

  it('offers the check when the three list operations are disabled', async () => {
    caps.capability.mockImplementation((op: string) =>
      op === checkOp ? { enabled: true } : { enabled: false, reason: 'not-configured: iam' },
    );
    h.iam.checkPermission.mockResolvedValue({ success: true, data: { allowed: true } });
    render(<PermissionsPage />);
    expect(screen.getByTestId('iam-permissions-not-enabled')).toBeTruthy();
    fill();
    expect(button().disabled).toBe(false);
    await submit();
    expect((await screen.findByTestId('iam-permission-check-result')).textContent).toContain('Allowed');
  });
});
