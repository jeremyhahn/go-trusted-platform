'use client';

/**
 * TenantQuotaCheck asks the server whether the tenant's quota has room for an
 * amount of one resource (POST /api/v1/tenants/{id}/quota-check, through the
 * SDK's TenantService.checkQuota), in the capability gate on that op (#2067).
 */

import { useRef, useState } from 'react';

import { Gated } from '@/components/features/capabilities/gated';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useTenant } from '@/hooks';

/** The resources the tenant manager checks (pkg/tenant/quota/types.go). */
export const QUOTA_CHECK_RESOURCES = [
  'vms',
  'containers',
  'vcpus',
  'memory',
  'disk',
  'bridges',
  'ports',
  'bandwidth',
  'snapshots',
] as const;

interface CheckAnswer {
  available: boolean;
  message?: string;
}

export function TenantQuotaCheck({ tenantId }: { tenantId: string }) {
  const tenant = useTenant();
  const [resource, setResource] = useState<string>(QUOTA_CHECK_RESOURCES[0]);
  const [amount, setAmount] = useState('1');
  const [busy, setBusy] = useState(false);
  const [answer, setAnswer] = useState<CheckAnswer | null>(null);
  const [error, setError] = useState<string | null>(null);

  // The amount is an int64 on the wire but a JS number here: a decimal past
  // Number.MAX_SAFE_INTEGER would round to a different amount, so only plain
  // decimals from 1 up to that bound are sent.
  const digits = amount.trim();
  const amountDecimal = /^[1-9][0-9]*$/.test(digits);
  const amountTooLarge = amountDecimal && BigInt(digits) > BigInt(Number.MAX_SAFE_INTEGER);
  const amountValid = amountDecimal && !amountTooLarge;
  const parsed = amountValid ? Number(digits) : NaN;

  // checkGeneration drops an answer whose inputs changed while it was in
  // flight: it would answer for a resource or amount no longer shown (F13).
  const checkGeneration = useRef(0);

  // An input edit clears the answer and error shown for the previous inputs.
  const inputsChanged = () => {
    checkGeneration.current += 1;
    setAnswer(null);
    setError(null);
  };

  const check = async () => {
    const generation = ++checkGeneration.current;
    setBusy(true);
    setError(null);
    setAnswer(null);
    try {
      const res = await tenant.checkQuota({ tenantId, resource, amount: parsed });
      if (generation !== checkGeneration.current) {
        return;
      }
      if (res.success && res.data) {
        setAnswer({ available: Boolean(res.data.available), message: res.data.message });
      } else {
        setError(res.error?.message ?? 'request failed');
      }
    } catch (e) {
      if (generation === checkGeneration.current) {
        setError(e instanceof Error ? e.message : 'request failed');
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle>Check quota</CardTitle>
        <CardDescription>Ask whether the tenant&apos;s quota has room for an amount of one resource.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex flex-wrap items-end gap-4">
          <div className="space-y-1">
            <Label htmlFor="tenant-quota-check-resource">Resource</Label>
            <select
              id="tenant-quota-check-resource"
              className="flex h-10 rounded-md border border-input bg-background px-3 py-2 text-sm"
              value={resource}
              onChange={(e) => {
                setResource(e.target.value);
                inputsChanged();
              }}
            >
              {QUOTA_CHECK_RESOURCES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </div>
          <div className="space-y-1">
            <Label htmlFor="tenant-quota-check-amount">Amount</Label>
            <Input
              id="tenant-quota-check-amount"
              type="number"
              min={1}
              step={1}
              value={amount}
              onChange={(e) => {
                setAmount(e.target.value);
                inputsChanged();
              }}
            />
            {amountTooLarge && (
              <p data-testid="tenant-quota-check-amount-too-large" className="text-xs text-destructive">
                The amount must be at most {Number.MAX_SAFE_INTEGER}.
              </p>
            )}
          </div>
          <Gated op="POST /api/v1/tenants/{id}/quota-check">
            <Button disabled={busy || !amountValid} onClick={() => void check()}>
              Check quota
            </Button>
          </Gated>
        </div>

        <div data-testid="tenant-quota-check-result" className="text-sm">
          {answer &&
            (answer.available ? (
              <span>Available{answer.message ? `: ${answer.message}` : ''}</span>
            ) : (
              <span className="text-destructive">{answer.message || 'Not available'}</span>
            ))}
          {error && (
            <span role="alert" className="text-destructive">
              {error}
            </span>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
