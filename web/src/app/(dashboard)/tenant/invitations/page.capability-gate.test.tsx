// #2033: the tenant Invitations page reads the capability gate. The list is
// not fetched when its GET op is off, Send Invitation follows POST, each row's
// Resend follows POST .../resend and Cancel follows POST .../revoke, the
// route invitations.revoke calls.
import * as React from 'react';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import InvitationsPage from './page';

const invitations = [
  {
    id: 'inv-pending',
    email: 'pending-invitee',
    role: 'member',
    status: 'INVITATION_STATUS_PENDING',
    createdAt: '2026-11-01T00:00:00Z',
    expiresAt: '2099-11-04T00:00:00Z',
  },
];

const h = vi.hoisted(() => ({
  revoke: vi.fn(),
  resend: vi.fn(),
  create: vi.fn(),
  listOpts: vi.fn(),
  toast: vi.fn(),
  listRoles: vi.fn(() => Promise.resolve({ success: true, data: { roles: [] } })),
}));

const invitationHooks = {
  create: { mutateAsync: h.create, isLoading: false },
  revoke: { mutateAsync: h.revoke, isLoading: false },
  resend: { mutateAsync: h.resend, isLoading: false },
};
const listResult = { data: { invitations }, isLoading: false, error: null, refetch: vi.fn() };
const toastResult = { toast: h.toast };
const authResult = { isLoading: false, tenantId: 'tenant-1' };
const iamResult = { listRoles: h.listRoles };
const rolesResult = { data: null, isLoading: false, error: null, refetch: vi.fn() };

vi.mock('@/contexts/AuthContext', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/contexts/AuthContext')>()),
  useAuth: () => authResult,
}));

const caps = vi.hoisted(() => ({ capability: vi.fn() }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: caps.capability,
    reload: () => {},
  }),
}));

vi.mock('@/hooks', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/hooks')>()),
  useToast: () => toastResult,
  useInvitation: () => invitationHooks,
  useInvitationList: (opts?: { enabled?: boolean }) => {
    h.listOpts(opts);
    return listResult;
  },
  useIAM: () => iamResult,
  useApi: () => rolesResult,
}));

// The Radix menu does not settle in jsdom, so items render inline. The stand-in
// passes onClick through whatever disabled says, so the page itself must keep a
// withheld item from acting.
vi.mock('@/components/ui/dropdown-menu', async (importOriginal) => {
  const Pass = ({ children }: { children?: React.ReactNode }) => <>{children}</>;
  const Item = ({
    children,
    disabled,
    title,
    onClick,
  }: {
    children?: React.ReactNode;
    disabled?: boolean;
    title?: string;
    onClick?: () => void;
  }) => (
    <div role="menuitem" aria-disabled={disabled ? 'true' : undefined} title={title} onClick={onClick}>
      {children}
    </div>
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

const listOp = 'GET /api/v1/invitations';
const createOp = 'POST /api/v1/invitations';
const resendOp = 'POST /api/v1/invitations/{id:[0-9]+}/resend';
// Cancel calls invitations.revoke, which is POST .../revoke.
const revokeOp = 'POST /api/v1/invitations/{id:[0-9]+}/revoke';
const deleteOp = 'DELETE /api/v1/invitations/{id:[0-9]+}';
const reason = 'not-configured: invitation';

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function sendButton() {
  return screen.getByRole('button', { name: /^send invitation$/i }) as HTMLButtonElement;
}

function item(name: string): HTMLElement {
  const row = screen.getByText('pending-invitee').closest('tr');
  if (!row) throw new Error('no table row for pending-invitee');
  return within(row).getByText(name).closest('[role="menuitem"]') as HTMLElement;
}

describe('InvitationsPage capability gate', () => {
  beforeEach(() => {
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    h.revoke.mockReset();
    h.resend.mockReset();
    h.listOpts.mockReset();
    vi.spyOn(window, 'confirm').mockReturnValue(true);
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('does not fetch invitations and shows the reason when the list op is off', () => {
    offOnly(listOp);
    render(<InvitationsPage />);

    expect(h.listOpts).toHaveBeenCalled();
    for (const [opts] of h.listOpts.mock.calls) {
      expect(opts?.enabled).toBe(false);
    }
    expect(screen.getByTestId('invitations-not-enabled').textContent).toContain(reason);
    expect(screen.queryByText('pending-invitee')).toBeNull();
  });

  it('withholds Send Invitation with the server reason', () => {
    offOnly(createOp);
    render(<InvitationsPage />);

    const send = sendButton();
    expect(send.disabled).toBe(true);
    expect(send.getAttribute('title')).toBe(reason);
  });

  it('withholds Resend while the resend op is off', () => {
    offOnly(resendOp);
    render(<InvitationsPage />);

    const resend = item('Resend Invitation');
    expect(resend.getAttribute('aria-disabled')).toBe('true');
    expect(resend.getAttribute('title')).toBe(reason);
    fireEvent.click(resend);
    expect(h.resend).not.toHaveBeenCalled();
  });

  it('withholds Cancel while the revoke op is off', () => {
    offOnly(revokeOp);
    render(<InvitationsPage />);

    const cancel = item('Cancel Invitation');
    expect(cancel.getAttribute('aria-disabled')).toBe('true');
    expect(cancel.getAttribute('title')).toBe(reason);
    fireEvent.click(cancel);
    expect(window.confirm).not.toHaveBeenCalled();
    expect(h.revoke).not.toHaveBeenCalled();
  });

  it('keeps Cancel on while only the DELETE op is off, since Cancel revokes', () => {
    offOnly(deleteOp);
    render(<InvitationsPage />);

    const cancel = item('Cancel Invitation');
    expect(cancel.getAttribute('aria-disabled')).toBeNull();
  });

  it('offers every control when the server does', () => {
    render(<InvitationsPage />);

    expect(h.listOpts).toHaveBeenLastCalledWith(expect.objectContaining({ enabled: true }));
    expect(screen.getByText('pending-invitee')).toBeTruthy();
    const send = sendButton();
    expect(send.disabled).toBe(false);
    expect(send.hasAttribute('title')).toBe(false);
    for (const name of ['Resend Invitation', 'Cancel Invitation']) {
      const el = item(name);
      expect(el.getAttribute('aria-disabled')).toBeNull();
      expect(el.hasAttribute('title')).toBe(false);
    }
  });
});
