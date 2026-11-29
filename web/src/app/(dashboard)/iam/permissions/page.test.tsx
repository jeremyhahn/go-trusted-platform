// #2053: the permissions page carries a "Check permission" card. It posts the
// typed subject, resource and action to the SDK's checkPermission (the server's
// POST /api/v1/iam/tenants/{tenant}/permissions/check) and shows the answer.
// The button sits behind that op's capability gate.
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
  },
}));
vi.mock('@/hooks', () => ({
  useIAM: () => h.iam,
  useToast: () => ({ toast: vi.fn() }),
  useApi: () => ({
    data: { groups: [], policies: [], roles: [] },
    loading: false,
    isLoading: false,
    error: null,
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
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('posts subject, resource and action and shows allowed', async () => {
    h.iam.checkPermission.mockResolvedValue({ data: { allowed: true, matchedPolicy: 'p-read' } });
    render(<PermissionsPage />);
    fill();
    fireEvent.click(screen.getByRole('button', { name: 'Check permission' }));

    await waitFor(() =>
      expect(screen.getByTestId('iam-permission-check-result').textContent).toContain('Allowed'),
    );
    expect(h.iam.checkPermission).toHaveBeenCalledWith({
      tenantId: 't-1',
      subjectId: 'alice',
      resource: '/api/v1/secrets/*',
      action: 'read',
    });
    expect(screen.getByTestId('iam-permission-check-result').textContent).toContain('p-read');
  });

  it('shows denied when the server denies', async () => {
    h.iam.checkPermission.mockResolvedValue({ data: { allowed: false, reason: 'no matching rule' } });
    render(<PermissionsPage />);
    fill();
    fireEvent.click(screen.getByRole('button', { name: 'Check permission' }));

    await waitFor(() =>
      expect(screen.getByTestId('iam-permission-check-result').textContent).toContain('Denied'),
    );
    expect(screen.getByTestId('iam-permission-check-result').textContent).toContain('no matching rule');
  });

  it('gates the button on the permission-check op', () => {
    caps.capability.mockImplementation((op: string) =>
      op === checkOp ? { enabled: false, reason: 'not-configured: iam' } : { enabled: true },
    );
    render(<PermissionsPage />);
    fill();
    const button = screen.getByRole('button', { name: 'Check permission' });
    expect(button.getAttribute('data-capability-op')).toBe(checkOp);
    expect((button as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(button);
    expect(h.iam.checkPermission).not.toHaveBeenCalled();
  });
});
