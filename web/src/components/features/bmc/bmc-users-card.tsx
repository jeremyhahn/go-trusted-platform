'use client';

/**
 * BMCUsersCard lists a BMC profile's IPMI users (ListUsers), adds one
 * (CreateUser), deletes one after a confirm dialog (DeleteUser) and sets a
 * user's password or channel privilege (SetUserPassword / SetUserPrivilege)
 * through useBMCUsers, which calls the SDK API client. Every control is gated
 * on the server's capabilities listing, and the list is not read while its op
 * is off. A password lives only in its password input until the call is sent;
 * it is cleared whatever the reply, and never logged. A refusal from the
 * control plane is shown verbatim. A privilege change on a disabled user asks
 * first, because the BMC enables the account for any level except no-access.
 */

import { useCallback, useEffect, useState } from 'react';

import { Button } from '@/components/ui/button';
import { Gated } from '@/components/features/capabilities/gated';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Checkbox } from '@/components/ui/checkbox';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useToast } from '@/hooks/use-toast';
import {
  BMC_PRIVILEGES,
  bmcPrivilegeName,
  isBMCPrivilege,
  useBMCUsers,
  type BMCPrivilege,
  type BMCUserEntry,
} from '@/hooks/use-bmc-users';

// The server's ops for these controls (pkg/webservice/v1/bmc/routes.go).
export const BMC_LIST_USERS_OP = 'GET /api/v1/bmc/{profileID:[0-9]+}/users';
export const BMC_CREATE_USER_OP = 'POST /api/v1/bmc/{profileID:[0-9]+}/users';
export const BMC_DELETE_USER_OP = 'DELETE /api/v1/bmc/{profileID:[0-9]+}/users/{slot:[0-9]+}';
export const BMC_USER_PASSWORD_OP = 'PUT /api/v1/bmc/{profileID:[0-9]+}/users/{slot:[0-9]+}/password';
export const BMC_USER_PRIVILEGE_OP = 'PUT /api/v1/bmc/{profileID:[0-9]+}/users/{slot:[0-9]+}/privilege';

// IPMI channel numbers 1-15 are addressable; the server masks the channel to
// its low four bits, so anything outside this range would land on another channel.
const CHANNEL_MIN = 1;
const CHANNEL_MAX = 15;

// wholeNumber parses the whole trimmed text as a decimal integer, or NaN
// ("1x" and "1.5" are refused, where parseInt would read 1).
function wholeNumber(text: string): number {
  const trimmed = text.trim();
  return /^\d+$/.test(trimmed) ? Number(trimmed) : Number.NaN;
}

const SELECT_CLASS = 'h-9 rounded-md border border-input bg-transparent px-3 text-sm';

export interface BMCUsersCardProps {
  profileID: string;
}

type Pending = { kind: 'delete' | 'password' | 'privilege'; user: BMCUserEntry; level?: BMCPrivilege } | null;

function errorText(e: unknown): string {
  return e instanceof Error ? e.message : 'The control plane did not answer';
}

export function BMCUsersCard({ profileID }: BMCUsersCardProps) {
  const ops = useBMCUsers(profileID);
  const { toast } = useToast();
  const { loading: capsLoading, capability } = useCapabilities();
  const listCap = capability(BMC_LIST_USERS_OP);
  const canList = listCap.enabled;

  const [users, setUsers] = useState<BMCUserEntry[] | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const [privileges, setPrivileges] = useState<Record<number, BMCPrivilege>>({});
  const [busy, setBusy] = useState(false);
  const [pending, setPending] = useState<Pending>(null);
  const [newPassword, setNewPassword] = useState('');

  const [slot, setSlot] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [privilege, setPrivilege] = useState<BMCPrivilege>('user');
  const [channel, setChannel] = useState('1');
  const [enabled, setEnabled] = useState(true);

  const reload = useCallback(async () => {
    try {
      const res = await ops.listUsers();
      if (res.success && res.data) {
        setUsers(res.data);
        setListError(null);
      } else {
        setUsers(null);
        setListError(res.error?.message ?? 'The control plane did not answer');
      }
    } catch (e) {
      setUsers(null);
      setListError(errorText(e));
    }
  }, [ops]);

  useEffect(() => {
    if (!canList) {
      return;
    }
    // State is set only in the read's callbacks, and not after unmount or a
    // change of op or profile.
    let live = true;
    ops.listUsers().then(
      (res) => {
        if (!live) return;
        if (res.success && res.data) {
          setUsers(res.data);
          setListError(null);
        } else {
          setUsers(null);
          setListError(res.error?.message ?? 'The control plane did not answer');
        }
      },
      (e: unknown) => {
        if (!live) return;
        setUsers(null);
        setListError(errorText(e));
      },
    );
    return () => {
      live = false;
    };
  }, [canList, ops]);

  // write runs one user write, reports it and rereads the list when the
  // list op is on: a lost reply does not show the write was skipped.
  const write = async (
    call: () => Promise<{ success: boolean; error?: { message?: string } }>,
    done: { title: string; description: string },
    failed: string,
  ) => {
    setBusy(true);
    try {
      const res = await call();
      if (res.success) {
        toast({ ...done, variant: 'success' });
      } else {
        toast({
          title: failed,
          description: res.error?.message ?? 'The control plane refused the request',
          variant: 'destructive',
        });
      }
    } catch (e) {
      toast({ title: failed, description: errorText(e), variant: 'destructive' });
    } finally {
      if (canList) {
        await reload();
      }
      setBusy(false);
    }
  };

  const slotNumber = wholeNumber(slot);
  const channelNumber = wholeNumber(channel);
  const channelValid = channelNumber >= CHANNEL_MIN && channelNumber <= CHANNEL_MAX;
  const createReady = slotNumber > 0 && channelValid && username.trim() !== '' && password !== '';

  const createUser = async () => {
    if (!createReady) {
      return;
    }
    const secret = password;
    setPassword('');
    const name = username.trim();
    await write(
      () =>
        ops.createUser({ slot: slotNumber, username: name, enabled, privilege, channel: channelNumber, password: secret }),
      { title: 'User created', description: `${name} in slot ${slotNumber}` },
      'Create user failed',
    );
  };

  const confirmPending = async () => {
    const target = pending;
    setPending(null);
    if (!target) {
      return;
    }
    if (target.kind === 'delete') {
      await write(
        () => ops.deleteUser(target.user.slot),
        { title: 'User deleted', description: `slot ${target.user.slot}` },
        'Delete user failed',
      );
      return;
    }
    if (target.kind === 'privilege') {
      await writePrivilege(target.user, target.level ?? rowPrivilege(target.user));
      return;
    }
    const secret = newPassword;
    setNewPassword('');
    await write(
      () => ops.setUserPassword(target.user.slot, secret),
      { title: 'Password set', description: `slot ${target.user.slot}` },
      'Set password failed',
    );
  };

  const writePrivilege = async (user: BMCUserEntry, level: BMCPrivilege) => {
    await write(
      () => ops.setUserPrivilege(user.slot, level, user.channel),
      { title: 'Privilege set', description: `slot ${user.slot} ${level}` },
      'Set privilege failed',
    );
  };

  // The BMC enables the account for any privilege except no-access, so a
  // change on a disabled user waits for an explicit confirm.
  const setUserPrivilege = async (user: BMCUserEntry) => {
    const level = rowPrivilege(user);
    if (!user.enabled && level !== 'no-access') {
      setPending({ kind: 'privilege', user, level });
      return;
    }
    await writePrivilege(user, level);
  };

  const rowPrivilege = (user: BMCUserEntry): BMCPrivilege => {
    const chosen = privileges[user.slot];
    if (chosen) {
      return chosen;
    }
    const name = bmcPrivilegeName(user.privilege);
    return isBMCPrivilege(name) ? name : 'user';
  };

  let status: string | null = null;
  if (capsLoading) {
    status = 'Reading capabilities';
  } else if (!canList) {
    status = `Users list not fetched: ${listCap.reason ?? 'not offered'}`;
  } else if (!listError && users === null) {
    status = 'Reading users';
  } else if (users && users.length === 0) {
    status = 'No users';
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Users</CardTitle>
        <CardDescription>IPMI users on the BMC: add, delete, set a password or a channel privilege.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        {status ? <p data-testid="bmc-users-status">{status}</p> : null}
        {listError ? (
          <p role="alert" className="text-sm text-destructive">
            Users unavailable: {listError}
          </p>
        ) : null}
        {users && users.length > 0 ? (
          <table data-testid="bmc-users" className="w-full text-sm">
            <thead>
              <tr className="text-left">
                <th>Slot</th>
                <th>Username</th>
                <th>State</th>
                <th>Privilege</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {users.map((user) => (
                <tr key={user.slot} data-testid={`bmc-user-${user.slot}`}>
                  <td>{user.slot}</td>
                  <td>{user.username}</td>
                  <td>{user.enabled ? 'Enabled' : 'Disabled'}</td>
                  <td>{bmcPrivilegeName(user.privilege)}</td>
                  <td className="flex flex-wrap items-center gap-2 py-1">
                    <select
                      aria-label={`Privilege for slot ${user.slot}`}
                      className={SELECT_CLASS}
                      value={rowPrivilege(user)}
                      onChange={(e) => {
                        const v = e.target.value;
                        if (isBMCPrivilege(v)) {
                          setPrivileges((p) => ({ ...p, [user.slot]: v }));
                        }
                      }}
                    >
                      {BMC_PRIVILEGES.map((p) => (
                        <option key={p} value={p}>
                          {p}
                        </option>
                      ))}
                    </select>
                    <Gated op={BMC_USER_PRIVILEGE_OP}>
                      <Button size="sm" variant="outline" onClick={() => void setUserPrivilege(user)} disabled={busy}>
                        Set privilege
                      </Button>
                    </Gated>
                    <Gated op={BMC_USER_PASSWORD_OP}>
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => setPending({ kind: 'password', user })}
                        disabled={busy}
                      >
                        Set password
                      </Button>
                    </Gated>
                    <Gated op={BMC_DELETE_USER_OP}>
                      <Button
                        size="sm"
                        variant="destructive"
                        onClick={() => setPending({ kind: 'delete', user })}
                        disabled={busy}
                      >
                        Delete
                      </Button>
                    </Gated>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : null}

        <section className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="space-y-1">
              <Label htmlFor="bmc-user-slot">Slot</Label>
              <Input id="bmc-user-slot" inputMode="numeric" value={slot} onChange={(e) => setSlot(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label htmlFor="bmc-user-name">Username</Label>
              <Input id="bmc-user-name" value={username} onChange={(e) => setUsername(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label htmlFor="bmc-user-password">Password</Label>
              <Input
                id="bmc-user-password"
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="bmc-user-privilege">Privilege</Label>
              <select
                id="bmc-user-privilege"
                className={SELECT_CLASS}
                value={privilege}
                onChange={(e) => {
                  if (isBMCPrivilege(e.target.value)) {
                    setPrivilege(e.target.value);
                  }
                }}
              >
                {BMC_PRIVILEGES.map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </select>
            </div>
            <div className="space-y-1">
              <Label htmlFor="bmc-user-channel">Channel</Label>
              <Input
                id="bmc-user-channel"
                inputMode="numeric"
                value={channel}
                onChange={(e) => setChannel(e.target.value)}
              />
              {channel.trim() !== '' && !channelValid && (
                <p data-testid="bmc-user-channel-error" className="text-xs text-destructive">
                  Channel must be a whole number from {CHANNEL_MIN} to {CHANNEL_MAX}.
                </p>
              )}
            </div>
            <div className="flex items-center gap-2 pt-6">
              <Checkbox id="bmc-user-enabled" checked={enabled} onCheckedChange={(v) => setEnabled(v === true)} />
              <Label htmlFor="bmc-user-enabled">Enabled</Label>
            </div>
          </div>
          <Gated op={BMC_CREATE_USER_OP}>
            <Button onClick={() => void createUser()} disabled={busy || !createReady}>
              Add user
            </Button>
          </Gated>
        </section>
      </CardContent>

      <Dialog
        open={pending !== null}
        onOpenChange={(open) => {
          if (!open) {
            setPending(null);
            setNewPassword('');
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {pending?.kind === 'delete'
                ? `Delete user ${pending.user.username}?`
                : pending?.kind === 'privilege'
                  ? `Enable user ${pending.user.username}?`
                  : `Set the password of ${pending?.user.username ?? ''}`}
            </DialogTitle>
            <DialogDescription>
              {pending?.kind === 'delete'
                ? `Slot ${pending.user.slot} on BMC profile ${profileID} loses its user.`
                : pending?.kind === 'privilege'
                  ? `Slot ${pending.user.slot} on BMC profile ${profileID} is disabled. Setting the ${pending.level ?? ''} privilege enables the account again.`
                  : `Slot ${pending?.user.slot ?? ''} on BMC profile ${profileID}.`}
            </DialogDescription>
          </DialogHeader>
          {pending?.kind === 'password' ? (
            <div className="space-y-1">
              <Label htmlFor="bmc-user-new-password">New password</Label>
              <Input
                id="bmc-user-new-password"
                type="password"
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
              />
            </div>
          ) : null}
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => {
                setPending(null);
                setNewPassword('');
              }}
              disabled={busy}
            >
              Cancel
            </Button>
            {pending?.kind === 'privilege' ? (
              <Button onClick={() => void confirmPending()} disabled={busy}>
                Enable and set privilege
              </Button>
            ) : pending?.kind === 'delete' ? (
              <Button variant="destructive" onClick={() => void confirmPending()} disabled={busy}>
                Confirm
              </Button>
            ) : (
              <Button onClick={() => void confirmPending()} disabled={busy || newPassword === ''}>
                Save password
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
