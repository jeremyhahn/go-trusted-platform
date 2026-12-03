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
  // live makes the useApi mock render what the page's fetcher resolves to.
  live: false,
}));
vi.mock('@/hooks', async () => {
  const React = await import('react');
  return {
  useIAM: () => h.iam,
  useToast: () => ({ toast: h.toast }),
  useApi: (fetcher: () => Promise<unknown>, deps: unknown[], opts?: { enabled?: boolean }) => {
    const [live, setLive] = React.useState<unknown>(undefined);
    React.useEffect(() => {
      if (opts?.enabled !== false && h.live) {
        void fetcher().then((r) => setLive((r as { data?: unknown }).data));
      }
      // Refetches when the deps change, as useApi does.
      // eslint-disable-next-line react-hooks/exhaustive-deps
    }, deps);
    if (h.live) {
      return { data: live, isLoading: live === undefined, error: null, refetch: h.refetch };
    }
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
  };
});

// The SDK resolves a failed call to an error response; it does not throw.
const forbidden = {
  success: false,
  error: { code: 'FORBIDDEN', message: 'tenant write forbidden', status: 403 },
};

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
    h.live = false;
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

  it('reports a create error response and keeps the typed inputs', async () => {
    h.iam.createTenant.mockResolvedValue(forbidden);
    render(<TenantsPage />);
    fireEvent.change(screen.getByLabelText('Tenant ID'), { target: { value: 'initech' } });
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Initech' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create tenant' }));

    await waitFor(() =>
      expect(h.toast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Create tenant failed', description: 'tenant write forbidden' }),
      ),
    );
    expect(h.toast).not.toHaveBeenCalledWith(expect.objectContaining({ title: 'Tenant created' }));
    expect((screen.getByLabelText('Tenant ID') as HTMLInputElement).value).toBe('initech');
    expect((screen.getByLabelText('Name') as HTMLInputElement).value).toBe('Initech');
    expect(h.refetch).not.toHaveBeenCalled();
  });

  it('reports a delete error response and keeps the confirmation open', async () => {
    h.iam.deleteTenant.mockResolvedValue(forbidden);
    render(<TenantsPage />);
    fireEvent.click(screen.getByRole('button', { name: 'Delete tenant acme' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Delete' }));

    await waitFor(() =>
      expect(h.toast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Delete tenant failed', description: 'tenant write forbidden' }),
      ),
    );
    expect(h.toast).not.toHaveBeenCalledWith(expect.objectContaining({ title: 'Tenant deleted' }));
    expect(screen.getByText('Delete tenant acme?')).toBeTruthy();
    expect(h.refetch).not.toHaveBeenCalled();
  });

  it('loads one page at a time and Next/Previous move the server offset', async () => {
    h.live = true;
    const all = Array.from({ length: 53 }, (_, i) => ({
      id: `t${String(i).padStart(2, '0')}`,
      name: `Tenant ${i}`,
      createdAt: '',
      updatedAt: '',
    }));
    h.iam.listTenants.mockImplementation((req?: { pageSize?: number; offset?: number }) => {
      const limit = req?.pageSize ?? 50;
      const offset = req?.offset ?? 0;
      return Promise.resolve({
        success: true,
        data: { tenants: all.slice(offset, offset + limit), total: all.length, timestamp: '' },
      });
    });
    render(<TenantsPage />);

    // The first page only: one request, offset 0, tenants past 50 not fetched.
    expect(await screen.findByText('t00')).toBeTruthy();
    expect(screen.getByText('t49')).toBeTruthy();
    expect(screen.queryByText('t50')).toBeNull();
    expect(h.iam.listTenants).toHaveBeenCalledTimes(1);
    expect(h.iam.listTenants).toHaveBeenCalledWith(expect.objectContaining({ pageSize: 50, offset: 0 }));
    expect(screen.getByText('Tenants (53)')).toBeTruthy();
    const previous = screen.getByRole('button', { name: 'Previous' }) as HTMLButtonElement;
    expect(previous.disabled).toBe(true);

    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    expect(await screen.findByText('t52')).toBeTruthy();
    expect(screen.queryByText('t00')).toBeNull();
    expect(h.iam.listTenants).toHaveBeenCalledTimes(2);
    expect(h.iam.listTenants).toHaveBeenLastCalledWith(expect.objectContaining({ pageSize: 50, offset: 50 }));
    expect((screen.getByRole('button', { name: 'Next' }) as HTMLButtonElement).disabled).toBe(true);

    fireEvent.click(screen.getByRole('button', { name: 'Previous' }));
    expect(await screen.findByText('t00')).toBeTruthy();
    expect(h.iam.listTenants).toHaveBeenLastCalledWith(expect.objectContaining({ offset: 0 }));
  });

  it('holds the pager and row actions on the shown page while the next page loads', async () => {
    h.live = true;
    const all = Array.from({ length: 53 }, (_, i) => ({
      id: `t${String(i).padStart(2, '0')}`,
      name: `Tenant ${i}`,
      createdAt: '',
      updatedAt: '',
    }));
    let release: (() => void) | undefined;
    h.iam.listTenants.mockImplementation((req?: { pageSize?: number; offset?: number }) => {
      const offset = req?.offset ?? 0;
      const answer = {
        success: true,
        data: { tenants: all.slice(offset, offset + 50), total: all.length, timestamp: '' },
      };
      if (offset === 0) return Promise.resolve(answer);
      return new Promise((resolve) => {
        release = () => resolve(answer);
      });
    });
    render(<TenantsPage />);
    expect(await screen.findByText('t00')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    // The slow page has not arrived: the first page's rows stay with their
    // own range, and nothing on them can be acted on.
    await waitFor(() => expect(release).toBeDefined());
    expect(screen.getByText('t00')).toBeTruthy();
    expect(screen.getByText(/^1–50/)).toBeTruthy();
    expect((screen.getByRole('button', { name: 'Next' }) as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByRole('button', { name: 'Previous' }) as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByRole('button', { name: 'Delete tenant t00' }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    expect(h.iam.listTenants).toHaveBeenCalledTimes(2);

    release?.();
    expect(await screen.findByText('t52')).toBeTruthy();
    expect(screen.getByText(/^51–53/)).toBeTruthy();
    expect((screen.getByRole('button', { name: 'Delete tenant t52' }) as HTMLButtonElement).disabled).toBe(false);
    expect((screen.getByRole('button', { name: 'Previous' }) as HTMLButtonElement).disabled).toBe(false);
  });
});
