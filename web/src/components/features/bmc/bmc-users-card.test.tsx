import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import { BMCUsersCard } from './bmc-users-card';

// Test passwords are generated per run, never literals in the source.
const newUserSecret = crypto.randomUUID();
const changedSecret = crypto.randomUUID();

// #2039: the BMC users card lists a profile's IPMI users (ListUsers), adds
// one (CreateUser), deletes one after a confirm (DeleteUser) and sets a
// password or a privilege (SetUserPassword / SetUserPrivilege) through the
// real SDK client. Every control is gated on the server's capabilities
// listing; the list is not read when its op is off.

const CAPS_PATH = 'GET /api/v1/capabilities';
const USERS_PATH = '/api/v1/bmc/42/users';

const LIST_OP = 'GET /api/v1/bmc/{profileID:[0-9]+}/users';
const CREATE_OP = 'POST /api/v1/bmc/{profileID:[0-9]+}/users';
const DELETE_OP = 'DELETE /api/v1/bmc/{profileID:[0-9]+}/users/{slot:[0-9]+}';
const PASSWORD_OP = 'PUT /api/v1/bmc/{profileID:[0-9]+}/users/{slot:[0-9]+}/password';
const PRIVILEGE_OP = 'PUT /api/v1/bmc/{profileID:[0-9]+}/users/{slot:[0-9]+}/privilege';
const USER_OPS = [LIST_OP, CREATE_OP, DELETE_OP, PASSWORD_OP, PRIVILEGE_OP];

function caps(off: string[] = []): Answer {
  const capabilities = USER_OPS.map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: bmc' }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

const users = ok([
  { slot: 2, username: 'admin', enabled: true, privilege: 4, channel: 1 },
  { slot: 3, username: 'ops', enabled: false, privilege: 3, channel: 1 },
]);

function renderCard() {
  render(withControlPlane(<BMCUsersCard profileID="42" />));
}

async function click(button: HTMLElement) {
  await act(async () => {
    fireEvent.click(button);
  });
}

async function row(slot: number) {
  return within(await screen.findByTestId(`bmc-user-${slot}`));
}

async function enabledButton(scope: { getByRole: typeof screen.getByRole }, name: string) {
  let button!: HTMLButtonElement;
  await waitFor(() => {
    button = scope.getByRole('button', { name }) as HTMLButtonElement;
    expect(button.getAttribute('data-capability-enabled')).toBe('true');
  });
  return button;
}

describe('BMCUsersCard', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('lists the users with the privilege by name', async () => {
    const sent = stubControlPlane({ [CAPS_PATH]: caps(), [`GET ${USERS_PATH}`]: users });
    renderCard();

    const admin = await row(2);
    expect(admin.getByText('admin')).toBeDefined();
    expect(admin.getByText('Enabled')).toBeDefined();
    expect(admin.getByText('administrator', { selector: 'td' })).toBeDefined();
    const ops = await row(3);
    expect(ops.getByText('ops')).toBeDefined();
    expect(ops.getByText('Disabled')).toBeDefined();
    expect(ops.getByText('operator', { selector: 'td' })).toBeDefined();
    expect(sent.some((r) => r.method === 'GET' && r.path === USERS_PATH)).toBe(true);
  });

  it('adds a user through POST /bmc/{id}/users', async () => {
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      [`GET ${USERS_PATH}`]: users,
      [`POST ${USERS_PATH}`]: ok({ slot: 5, username: 'new', enabled: true, privilege: 2, channel: 1 }),
    });
    renderCard();
    await row(2);

    fireEvent.change(screen.getByLabelText('Slot'), { target: { value: '5' } });
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'new' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: newUserSecret } });
    fireEvent.change(screen.getByLabelText('Privilege'), { target: { value: 'user' } });
    await click(await enabledButton(screen, 'Add user'));

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: USERS_PATH,
        body: { slot: 5, username: 'new', enabled: true, privilege: 'user', channel: 1, password: newUserSecret },
      }),
    );
    expect(await screen.findByText('User created: new in slot 5')).toBeDefined();
    expect((screen.getByLabelText('Password') as HTMLInputElement).value).toBe('');
    expect((screen.getByLabelText('Password') as HTMLInputElement).type).toBe('password');
  });

  it('creates users on channel 1 only and edits them there', async () => {
    // ListUsers reads channel 1, so a user created on another channel could
    // not be listed or edited: the form has no channel input.
    const withNew = ok([
      { slot: 2, username: 'admin', enabled: true, privilege: 4, channel: 1 },
      { slot: 5, username: 'new', enabled: true, privilege: 2, channel: 1 },
    ]);
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      [`GET ${USERS_PATH}`]: withNew,
      [`POST ${USERS_PATH}`]: ok({ slot: 5, username: 'new', enabled: true, privilege: 2, channel: 1 }),
      [`PUT ${USERS_PATH}/5/privilege`]: ok({ status: 'ok' }),
    });
    renderCard();
    const created = await row(5);

    expect(screen.queryByLabelText('Channel')).toBeNull();
    expect(screen.getByRole('columnheader', { name: 'Channel' })).toBeDefined();
    expect(created.getByTestId('bmc-user-5-channel').textContent).toBe('1');

    fireEvent.change(screen.getByLabelText('Slot'), { target: { value: '5' } });
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'new' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: newUserSecret } });
    await click(await enabledButton(screen, 'Add user'));
    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: USERS_PATH,
        body: { slot: 5, username: 'new', enabled: true, privilege: 'user', channel: 1, password: newUserSecret },
      }),
    );

    const again = await row(5);
    fireEvent.change(again.getByLabelText('Privilege for slot 5'), { target: { value: 'no-access' } });
    await click(await enabledButton(again, 'Set privilege'));
    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'PUT',
        path: `${USERS_PATH}/5/privilege`,
        body: { privilege: 'no-access', channel: 1 },
      }),
    );
  });

  it('refuses a slot that is not a whole number', async () => {
    stubControlPlane({ [CAPS_PATH]: caps(), [`GET ${USERS_PATH}`]: users });
    renderCard();
    await row(2);

    fireEvent.change(screen.getByLabelText('Slot'), { target: { value: '5x' } });
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'new' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: newUserSecret } });
    expect((screen.getByRole('button', { name: 'Add user' }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('deletes a user only after the confirm dialog', async () => {
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      [`GET ${USERS_PATH}`]: users,
      [`DELETE ${USERS_PATH}/3`]: ok({ status: 'ok' }),
    });
    renderCard();

    await click(await enabledButton(await row(3), 'Delete'));
    await screen.findByText('Delete user ops?');
    expect(sent.some((r) => r.method === 'DELETE')).toBe(false);
    await click(screen.getByRole('button', { name: 'Confirm' }));

    await waitFor(() => expect(sent).toContainEqual({ method: 'DELETE', path: `${USERS_PATH}/3`, body: undefined }));
    expect(await screen.findByText('User deleted: slot 3')).toBeDefined();
  });

  it('sets a password through PUT /bmc/{id}/users/{slot}/password', async () => {
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      [`GET ${USERS_PATH}`]: users,
      [`PUT ${USERS_PATH}/2/password`]: ok({ status: 'ok' }),
    });
    renderCard();

    await click(await enabledButton(await row(2), 'Set password'));
    const input = (await screen.findByLabelText('New password')) as HTMLInputElement;
    expect(input.type).toBe('password');
    fireEvent.change(input, { target: { value: changedSecret } });
    await click(screen.getByRole('button', { name: 'Save password' }));

    await waitFor(() =>
      expect(sent).toContainEqual({ method: 'PUT', path: `${USERS_PATH}/2/password`, body: { password: changedSecret } }),
    );
    expect(await screen.findByText('Password set: slot 2')).toBeDefined();
  });

  it('sets a privilege through PUT /bmc/{id}/users/{slot}/privilege', async () => {
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      [`GET ${USERS_PATH}`]: users,
      [`PUT ${USERS_PATH}/2/privilege`]: ok({ status: 'ok' }),
    });
    renderCard();

    const admin = await row(2);
    fireEvent.change(admin.getByLabelText('Privilege for slot 2'), { target: { value: 'operator' } });
    await click(await enabledButton(admin, 'Set privilege'));

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'PUT',
        path: `${USERS_PATH}/2/privilege`,
        body: { privilege: 'operator', channel: 1 },
      }),
    );
    expect(await screen.findByText('Privilege set: slot 2 operator')).toBeDefined();
  });

  it('keeps Set privilege off for a disabled user', async () => {
    // SetUserPrivilege (IPMI Set User Access) never enables an account, so
    // the card offers no level but no-access on a disabled user.
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      [`GET ${USERS_PATH}`]: users,
      [`PUT ${USERS_PATH}/3/privilege`]: ok({ status: 'ok' }),
    });
    renderCard();

    const ops = await row(3);
    fireEvent.change(ops.getByLabelText('Privilege for slot 3'), { target: { value: 'operator' } });
    const button = ops.getByRole('button', { name: 'Set privilege' }) as HTMLButtonElement;
    await waitFor(() => expect(button.getAttribute('data-capability-enabled')).toBe('true'));
    expect(button.disabled).toBe(true);
    expect(button.title).toBe('The account is disabled; this card cannot enable it');
    await click(button);
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(sent.some((r) => r.method === 'PUT')).toBe(false);
  });

  it('sets no-access on a disabled user without the enable dialog', async () => {
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      [`GET ${USERS_PATH}`]: users,
      [`PUT ${USERS_PATH}/3/privilege`]: ok({ status: 'ok' }),
    });
    renderCard();

    const ops = await row(3);
    fireEvent.change(ops.getByLabelText('Privilege for slot 3'), { target: { value: 'no-access' } });
    await click(await enabledButton(ops, 'Set privilege'));

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'PUT',
        path: `${USERS_PATH}/3/privilege`,
        body: { privilege: 'no-access', channel: 1 },
      }),
    );
    expect(screen.queryByText('Enable user ops?')).toBeNull();
  });

  it("shows the server's refusal of the list verbatim", async () => {
    stubControlPlane({ [CAPS_PATH]: caps(), [`GET ${USERS_PATH}`]: refused(404, 'bmc: profile not found: 42') });
    renderCard();

    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('Users unavailable: bmc: profile not found: 42');
    expect(screen.queryByTestId('bmc-user-2')).toBeNull();
  });

  it('withholds the writes the server does not offer', async () => {
    const sent = stubControlPlane({
      [CAPS_PATH]: caps([CREATE_OP, DELETE_OP, PASSWORD_OP, PRIVILEGE_OP]),
      [`GET ${USERS_PATH}`]: users,
    });
    renderCard();

    const admin = await row(2);
    for (const [scope, name] of [
      [screen, 'Add user'],
      [admin, 'Delete'],
      [admin, 'Set password'],
      [admin, 'Set privilege'],
    ] as const) {
      await waitFor(() => {
        const button = scope.getByRole('button', { name }) as HTMLButtonElement;
        expect(button.getAttribute('data-capability-enabled')).toBe('false');
        expect(button.getAttribute('title')).toBe('not-configured: bmc');
        expect(button.disabled).toBe(true);
      });
      await click(scope.getByRole('button', { name }));
    }

    expect(sent.some((r) => r.method !== 'GET')).toBe(false);
    expect(screen.queryByText('Delete user admin?')).toBeNull();
  });

  it('does not read the list when its op is off', async () => {
    const sent = stubControlPlane({ [CAPS_PATH]: caps(USER_OPS), [`GET ${USERS_PATH}`]: users });
    renderCard();

    const status = await screen.findByTestId('bmc-users-status');
    await waitFor(() => expect(status.textContent).toBe('Users list not fetched: not-configured: bmc'));
    await waitFor(() => {
      const button = screen.getByRole('button', { name: 'Add user' }) as HTMLButtonElement;
      expect(button.getAttribute('title')).toBe('not-configured: bmc');
      expect(button.disabled).toBe(true);
    });
    expect(sent.some((r) => r.path === USERS_PATH)).toBe(false);
    expect(screen.queryByTestId('bmc-user-2')).toBeNull();
  });
});
