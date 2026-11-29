// #2053: the permissions page carries a "Check permission" card for the
// server's POST /api/v1/iam/tenants/{tenant}/permissions/check. The embedded
// IAM decision point (IAM.PEP) is not configured, so the card shows as
// unavailable with a reason, its inputs and button are disabled and no check
// is sent, whatever the op's capability says. The button keeps its op gate.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import PermissionsPage from './page';
import { PERMISSION_CHECK_UNAVAILABLE_REASON } from './check-permission-unavailable';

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

  it('shows the card as unavailable and sends no check while every op is on', async () => {
    h.iam.checkPermission.mockResolvedValue({ data: { allowed: true, matchedPolicy: 'p-read' } });
    render(<PermissionsPage />);

    expect(screen.getByTestId('iam-permission-check')).toBeTruthy();
    expect(screen.getByTestId('iam-permission-check-unavailable').textContent).toBe(
      PERMISSION_CHECK_UNAVAILABLE_REASON,
    );
    const button = screen.getByRole('button', { name: 'Check permission' }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
    expect(button.getAttribute('title')).toBe(PERMISSION_CHECK_UNAVAILABLE_REASON);
    expect(button.getAttribute('data-capability-enabled')).toBe('false');
    for (const label of ['Subject', 'Resource', 'Action']) {
      expect((screen.getByLabelText(label) as HTMLInputElement).disabled).toBe(true);
    }

    fill();
    const form = button.closest('form');
    expect(form).not.toBeNull();
    fireEvent.submit(form as HTMLFormElement);
    fireEvent.click(button);
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(h.iam.checkPermission).not.toHaveBeenCalled();
    expect(screen.queryByTestId('iam-permission-check-result')).toBeNull();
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
    expect(button.getAttribute('title')).toBe(PERMISSION_CHECK_UNAVAILABLE_REASON);
    fireEvent.click(button);
    expect(h.iam.checkPermission).not.toHaveBeenCalled();
  });
});
