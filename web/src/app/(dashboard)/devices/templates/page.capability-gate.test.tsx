// #2033: the device templates list page reads the capability gate. With the
// GET op off the server reason shows in place of the table; Create Template
// and Duplicate follow POST, Edit Template follows PUT, Delete follows DELETE.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import DeviceTemplatesPage from './page';

const router = vi.hoisted(() => ({ push: vi.fn(), back: vi.fn() }));
vi.mock('next/navigation', () => ({
  usePathname: () => '/devices/templates',
  useRouter: () => router,
}));

const caps = vi.hoisted(() => ({ capability: vi.fn() }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: caps.capability,
  }),
}));

const h = vi.hoisted(() => ({
  toast: vi.fn(),
  refetch: vi.fn(),
  create: vi.fn(),
  remove: vi.fn(),
}));
vi.mock('@/hooks', () => ({
  useToast: () => ({ toast: h.toast }),
  useDeviceTemplates: () => ({
    templates: [
      {
        id: 7,
        name: 'tmpl-one',
        description: 'first template',
        role: 'server',
        config: {},
        match_rules: [],
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      },
    ],
    isLoading: false,
    error: null,
    refetch: h.refetch,
    create: { mutateAsync: h.create, isLoading: false },
    remove: { mutateAsync: h.remove, isLoading: false },
  }),
}));

vi.mock('@/components/ui/dropdown-menu', async (importOriginal) => {
  const Pass = ({ children }: { children?: ReactNode }) => <>{children}</>;
  const Item = ({
    children,
    disabled,
    title,
    onClick,
  }: {
    children?: ReactNode;
    disabled?: boolean;
    title?: string;
    onClick?: () => void;
  }) => (
    <button role="menuitem" disabled={disabled} title={title} onClick={onClick}>
      {children}
    </button>
  );
  return {
    ...(await importOriginal<typeof import('@/components/ui/dropdown-menu')>()),
    DropdownMenu: Pass,
    DropdownMenuTrigger: Pass,
    DropdownMenuContent: Pass,
    DropdownMenuLabel: Pass,
    DropdownMenuSeparator: () => null,
    DropdownMenuItem: Item,
  };
});

const listOp = 'GET /api/v1/device/templates';
const createOp = 'POST /api/v1/device/templates';
const updateOp = 'PUT /api/v1/device/templates/{id:[0-9]+}';
const deleteOp = 'DELETE /api/v1/device/templates/{id:[0-9]+}';
const reason = 'not-configured: device';

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function button(name: string) {
  return screen.getByRole('button', { name }) as HTMLButtonElement;
}

function item(name: string) {
  return screen.getByRole('menuitem', { name }) as HTMLButtonElement;
}

describe('DeviceTemplatesPage capability gate', () => {
  let confirmSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    for (const fn of [h.toast, h.refetch, h.create, h.remove, router.push]) fn.mockReset();
    confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('shows the reason in place of the table when the list op is off', () => {
    offOnly(listOp);
    render(<DeviceTemplatesPage />);

    expect(screen.getByTestId('templates-not-enabled').textContent).toContain(reason);
    expect(screen.queryByText('tmpl-one')).toBeNull();
    const refresh = button('Refresh');
    expect(refresh.disabled).toBe(true);
    expect(refresh.getAttribute('title')).toBe(reason);
  });

  it('withholds Create Template and Duplicate while the create op is off', () => {
    offOnly(createOp);
    render(<DeviceTemplatesPage />);

    const add = button('Create Template');
    expect(add.disabled).toBe(true);
    expect(add.getAttribute('title')).toBe(reason);
    const dup = item('Duplicate');
    expect(dup.disabled).toBe(true);
    expect(dup.getAttribute('title')).toBe(reason);
    expect(item('Edit Template').disabled).toBe(false);

    fireEvent.click(dup);
    expect(h.create).not.toHaveBeenCalled();
  });

  it('withholds Edit Template while the update op is off', () => {
    offOnly(updateOp);
    render(<DeviceTemplatesPage />);

    const edit = item('Edit Template');
    expect(edit.disabled).toBe(true);
    expect(edit.getAttribute('title')).toBe(reason);

    fireEvent.click(edit);
    expect(router.push).not.toHaveBeenCalled();
  });

  it('withholds Delete while the delete op is off', () => {
    offOnly(deleteOp);
    render(<DeviceTemplatesPage />);

    const del = item('Delete');
    expect(del.disabled).toBe(true);
    expect(del.getAttribute('title')).toBe(reason);

    fireEvent.click(del);
    expect(confirmSpy).not.toHaveBeenCalled();
    expect(h.remove).not.toHaveBeenCalled();
  });

  it('offers every control when the server does', () => {
    render(<DeviceTemplatesPage />);

    expect(screen.getByText('tmpl-one')).toBeTruthy();
    expect(screen.queryByTestId('templates-not-enabled')).toBeNull();
    for (const name of ['Refresh', 'Create Template']) {
      const b = button(name);
      expect(b.disabled).toBe(false);
      expect(b.hasAttribute('title')).toBe(false);
    }
    for (const name of ['Edit Template', 'Duplicate', 'Delete']) {
      const i = item(name);
      expect(i.disabled).toBe(false);
      expect(i.hasAttribute('title')).toBe(false);
    }
  });
});
