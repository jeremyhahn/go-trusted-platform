'use client';

/**
 * TenantBarrierCard shows a tenant's barrier status and offers Initialize,
 * Unseal and Seal, each in the capability gate on its POST op. The status read
 * is withheld, with the server's reason, when its op is not offered (#2067).
 */

import { useCallback, useEffect, useRef, useState } from 'react';

import { Gated } from '@/components/features/capabilities/gated';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useTenantBarrier, type TenantBarrierStatus } from '@/hooks/use-tenant-barrier';

interface ActionResult {
  success: boolean;
  error?: { message?: string };
}

/**
 * The card is keyed by the tenant: a new tenant mounts a fresh card, so a
 * passphrase typed, an error shown or a status read for one tenant never
 * carries over to the next, and nothing in flight for the old one lands on it.
 */
export function TenantBarrierCard({ tenantId }: { tenantId: string }) {
  return <TenantBarrierCardFor key={tenantId} tenantId={tenantId} />;
}

function TenantBarrierCardFor({ tenantId }: { tenantId: string }) {
  const barrier = useTenantBarrier();
  const statusCap = useCapabilities().capability('GET /api/v1/tenants/{id}/barrier');
  const [status, setStatus] = useState<TenantBarrierStatus | null>(null);
  // Set when a mutation starts: the shown status may no longer hold, so it
  // is cleared and the card says the status is unknown until a fresh read
  // answers (a failed read leaves it unknown, with a retry).
  const [statusUnknown, setStatusUnknown] = useState(false);
  const [initPassphrase, setInitPassphrase] = useState('');
  // The init passphrase is typed twice: a typo would leave a barrier no one
  // can unseal, so Initialize stays off until both entries match.
  const [initConfirm, setInitConfirm] = useState('');
  const initMismatch = initConfirm !== '' && initConfirm !== initPassphrase;
  const [unsealKey, setUnsealKey] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Each status read takes a generation; only the newest one may set the
  // status or the error, so an earlier read that answers last is dropped.
  const loadGeneration = useRef(0);

  const load = useCallback(async () => {
    if (!statusCap.enabled) {
      return;
    }
    const generation = ++loadGeneration.current;
    try {
      const res = await barrier.getStatus(tenantId);
      if (generation !== loadGeneration.current) {
        return;
      }
      if (res.success) {
        setStatus(res.data?.barrierStatus ?? null);
        setStatusUnknown(false);
      } else {
        setError(res.error?.message ?? 'request failed');
      }
    } catch (e) {
      if (generation === loadGeneration.current) {
        setError(e instanceof Error ? e.message : 'request failed');
      }
    }
  }, [barrier, tenantId, statusCap.enabled]);

  useEffect(() => {
    void load();
    return () => {
      // A new tenant (or unmount) takes a new generation: a read still in
      // flight for the old one is dropped.
      loadGeneration.current += 1;
    };
  }, [load]);

  // A tenant whose isolation type has no per-tenant barrier (prefix) has
  // nothing to show or act on; an absent isolation keeps today's card.
  const noBarrier = !!status?.isolation && !['barrier', 'volume', 'raft'].includes(status.isolation);

  const run = async (action: () => Promise<ActionResult>, onSuccess?: () => void) => {
    // A mutation takes a new generation: a status read started before it
    // (the first load, a retry) answers with the old state and is dropped,
    // so it cannot restore that state or clear "Status unknown".
    loadGeneration.current += 1;
    setBusy(true);
    setError(null);
    setStatus(null);
    setStatusUnknown(true);
    try {
      try {
        const res = await action();
        if (res.success) {
          onSuccess?.();
        } else {
          setError(res.error?.message ?? 'request failed');
        }
      } catch (e) {
        setError(e instanceof Error ? e.message : 'request failed');
      }
      // The controls stay busy until the status read after the mutation answers.
      await load();
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>Barrier</CardTitle>
        <CardDescription>The tenant&apos;s key barrier: its status, initialization, unseal and seal.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {!statusCap.enabled ? (
          <p className="text-sm text-muted-foreground">{statusCap.reason}</p>
        ) : (
          <div data-testid="tenant-barrier-status" className="flex flex-wrap items-center gap-4 text-sm">
            {statusUnknown && (
              <>
                <span data-testid="tenant-barrier-status-unknown">Status unknown</span>
                <Button size="sm" variant="outline" disabled={busy} onClick={() => void load()}>
                  Retry status
                </Button>
              </>
            )}
            {status && noBarrier && (
              <span data-testid="tenant-barrier-not-applicable">Not applicable: {status.isolation} isolation</span>
            )}
            {status && !noBarrier && (
              <>
                <span>{status.sealed ? 'Sealed' : 'Unsealed'}</span>
                <span>{status.initialized ? 'Initialized' : 'Not initialized'}</span>
                {status.strategy && <span>{status.strategy}</span>}
                {status.hardwareBacked && <span>Hardware-backed</span>}
              </>
            )}
          </div>
        )}

        <div className="flex flex-wrap items-end gap-4">
          <div className="space-y-1">
            <Label htmlFor="tenant-barrier-init-passphrase">Barrier passphrase</Label>
            <Input
              id="tenant-barrier-init-passphrase"
              data-testid="tenant-barrier-init-passphrase"
              type="password"
              autoComplete="off"
              disabled={noBarrier}
              value={initPassphrase}
              onChange={(e) => setInitPassphrase(e.target.value)}
            />
            <p className="text-xs text-muted-foreground">Sent once to initialize the barrier; never stored. The server refuses an empty passphrase.</p>
          </div>
          <div className="space-y-1">
            <Label htmlFor="tenant-barrier-init-passphrase-confirm">Confirm barrier passphrase</Label>
            <Input
              id="tenant-barrier-init-passphrase-confirm"
              data-testid="tenant-barrier-init-passphrase-confirm"
              type="password"
              autoComplete="off"
              disabled={noBarrier}
              value={initConfirm}
              onChange={(e) => setInitConfirm(e.target.value)}
            />
            {initMismatch && (
              <p data-testid="tenant-barrier-init-mismatch" className="text-xs text-destructive">
                The passphrases do not match.
              </p>
            )}
          </div>
          <Gated op="POST /api/v1/tenants/{id}/barrier/init">
            <Button
              disabled={noBarrier || busy || initPassphrase === '' || initConfirm !== initPassphrase}
              onClick={() =>
                run(
                  () => barrier.init(tenantId, initPassphrase),
                  () => {
                    setInitPassphrase('');
                    setInitConfirm('');
                  },
                )
              }
            >
              Initialize
            </Button>
          </Gated>
        </div>

        <div className="flex flex-wrap items-end gap-4">
          <div className="space-y-1">
            <Label htmlFor="tenant-barrier-unseal-key">Unseal passphrase</Label>
            <Input
              id="tenant-barrier-unseal-key"
              type="password"
              autoComplete="off"
              disabled={noBarrier}
              value={unsealKey}
              onChange={(e) => setUnsealKey(e.target.value)}
            />
            <p className="text-xs text-muted-foreground">The barrier passphrase given at initialization; sent as its UTF-8 bytes and never stored. The server refuses an empty one.</p>
          </div>
          <Gated op="POST /api/v1/tenants/{id}/barrier/unseal">
            <Button disabled={noBarrier || busy || unsealKey === ''} onClick={() => run(() => barrier.unseal(tenantId, unsealKey), () => setUnsealKey(''))}>
              Unseal
            </Button>
          </Gated>
          <Gated op="POST /api/v1/tenants/{id}/barrier/seal">
            <Button variant="outline" disabled={noBarrier || busy} onClick={() => run(() => barrier.seal(tenantId))}>
              Seal
            </Button>
          </Gated>
        </div>

        {error && (
          <p role="alert" className="text-sm text-destructive">
            {error}
          </p>
        )}
      </CardContent>
    </Card>
  );
}
