// #2053: the IAM tenants page lists, creates and deletes tenants through the
// SDK (GET/POST /api/v1/iam/tenants, DELETE /api/v1/iam/tenants/{tenant}).
// Each control sits behind its op's capability gate; delete asks first.
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import TenantsPage from './page';

vi.mock('next/navigation', () => ({
  usePathname: () => '/iam/tenants',
  useRouter: () => ({ push: vi.fn(), back: vi.fn() }),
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
  iam: { listTenants: vi.fn(), createTenant: vi.fn(), deleteTenant: vi.fn() },
  refetch: vi.fn(),
  toast: vi.fn(),
}));
vi.mock('@/hooks', () => ({
  useIAM: () => h.iam,
  useToast: () => ({ toast: h.toast }),
  useApi: (fetcher: () => unknown, _deps: unknown[], opts?: { enabled?: boolean }) => {
    if (opts?.enabled !== false) {
      fetcher();
    }
    return {
      data: {
        tenants: [
          { id: 'acme', name: 'Acme', createdAt: '2026-01-01T00:00:00Z', updatedAt: '' },
          { id: 'globex', name: 'Globex', createdAt: '', updatedAt: '' },
        ],
        total: 2,
        timestamp: '',
      },
      isLoading: false,
      error: null,
      refetch: h.refetch,
    };
  },
}));

const listOp = 'GET /api/v1/iam/tenants';
const createOp = 'POST /api/v1/iam/tenants';
const deleteOp = 'DELETE /api/v1/iam/tenants/{tenant}';
const reason = 'not-configured: iam';

function off(...ops: string[]) {
  caps.capability.mockImplementation((op: string) =>
    ops.includes(op) ? { enabled: false, reason } : { enabled: true },
  );
}

describe('TenantsPage', () => {
  beforeEach(() => {
    caps.loading = false;
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    h.iam.listTenants.mockReset();
    h.iam.listTenants.mockResolvedValue({ data: { tenants: [] } });
    h.iam.createTenant.mockReset();
    h.iam.deleteTenant.mockReset();
    h.refetch.mockReset();
    h.toast.mockReset();
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('lists the tenants', () => {
    render(<TenantsPage />);
    expect(h.iam.listTenants).toHaveBeenCalled();
    expect(screen.getByText('acme')).toBeTruthy();
    expect(screen.getByText('Globex')).toBeTruthy();
  });

  it('does not list when the list op is off and says so', () => {
    off(listOp);
    render(<TenantsPage />);
    expect(h.iam.listTenants).not.toHaveBeenCalled();
    expect(screen.getByTestId('iam-tenants-not-enabled').textContent).toContain(reason);
  });

  it('creates a tenant with the typed id and name', async () => {
    h.iam.createTenant.mockResolvedValue({ data: { id: 'initech', name: 'Initech' } });
    render(<TenantsPage />);
    fireEvent.change(screen.getByLabelText('Tenant ID'), { target: { value: 'initech' } });
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Initech' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create tenant' }));

    await waitFor(() => expect(h.iam.createTenant).toHaveBeenCalledWith({ id: 'initech', name: 'Initech' }));
    await waitFor(() => expect(h.refetch).toHaveBeenCalled());
  });

  it('deletes a tenant only after the confirm', async () => {
    h.iam.deleteTenant.mockResolvedValue({ data: { success: true } });
    render(<TenantsPage />);
    fireEvent.click(screen.getByRole('button', { name: 'Delete tenant acme' }));
    expect(h.iam.deleteTenant).not.toHaveBeenCalled();

    fireEvent.click(await screen.findByRole('button', { name: 'Delete' }));
    await waitFor(() => expect(h.iam.deleteTenant).toHaveBeenCalledWith('acme'));
    await waitFor(() => expect(h.refetch).toHaveBeenCalled());
  });

  it('gates create and delete on their ops', () => {
    off(createOp, deleteOp);
    render(<TenantsPage />);
    const create = screen.getByRole('button', { name: 'Create tenant' }) as HTMLButtonElement;
    expect(create.getAttribute('data-capability-op')).toBe(createOp);
    expect(create.disabled).toBe(true);
    const del = screen.getByRole('button', { name: 'Delete tenant acme' }) as HTMLButtonElement;
    expect(del.getAttribute('data-capability-op')).toBe(deleteOp);
    expect(del.disabled).toBe(true);
  });
});
