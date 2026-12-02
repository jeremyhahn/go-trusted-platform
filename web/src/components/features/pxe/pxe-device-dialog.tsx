'use client';

import { useEffect, useState } from 'react';
import { Loader2 } from 'lucide-react';
import type { ApiResponse, PXEDeviceInfo, ProvisioningEvent, ProvisioningState } from 'trusted-platform-sdk';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { Gated } from '@/components/features/capabilities/gated';
import { useCapabilities } from '@/hooks/use-capabilities';
import { usePXE, useToast } from '@/hooks';
import { PXE_OPS, pxeErrorMessage } from './ops';

/** The provisioning states an operator can set (UpdateState). */
export const PROVISIONING_STATES: ProvisioningState[] = [
  'DISCOVERED',
  'BOOTING',
  'INSTALLING',
  'INSTALL_COMPLETE',
  'ENROLLING',
  'ENROLLED',
  'AUTHORIZING',
  'AUTHORIZED',
  'FAILED',
  'QUARANTINED',
];

export interface PXEDeviceDialogProps {
  /** The device to show, by id (GetDevice). */
  deviceId?: string;
  /** The device to show, by MAC address (GetDeviceByMAC) when no id is given. */
  mac?: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Called after a confirmed write succeeds, so the caller re-reads its list. */
  onChanged?: () => void;
}

type Pending = { kind: 'state'; state: ProvisioningState } | { kind: 'enrolled'; serial: string };

/**
 * One PXE device: its fields and provisioning events (GetDevice or
 * GetDeviceByMAC, GetEvents), with Set state (UpdateState) and Mark enrolled
 * (SetDeviceEnrolled), each behind a confirmation and gated on the server's
 * capability answer (#2062).
 */
export function PXEDeviceDialog({ deviceId, mac, open, onOpenChange, onChanged }: PXEDeviceDialogProps) {
  const pxe = usePXE();
  const { toast } = useToast();
  const { loading: capsLoading, capability } = useCapabilities();
  const eventsCap = capability(PXE_OPS.events);

  const [device, setDevice] = useState<PXEDeviceInfo | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [events, setEvents] = useState<ProvisioningEvent[] | null>(null);
  const [reload, setReload] = useState(0);
  const [newState, setNewState] = useState<ProvisioningState>('DISCOVERED');
  const [serial, setSerial] = useState('');
  const [pending, setPending] = useState<Pending | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open || (!deviceId && !mac)) return;
    let live = true;
    const read = async () => {
      try {
        const res = deviceId ? await pxe.getDevice(deviceId) : await pxe.getDeviceByMAC(mac ?? '');
        if (!live) return;
        if (res.success === false || !res.data?.device) {
          setLoadError(pxeErrorMessage(res));
          return;
        }
        setLoadError(null);
        setDevice(res.data.device);
      } catch (err) {
        if (live) setLoadError(pxeErrorMessage(err));
      }
    };
    void read();
    return () => {
      live = false;
    };
  }, [open, deviceId, mac, pxe, reload]);

  const id = device?.id;
  const eventsEnabled = !capsLoading && eventsCap.enabled;
  useEffect(() => {
    if (!open || !id || !eventsEnabled) return;
    let live = true;
    const read = async () => {
      try {
        const res = await pxe.getEvents(id);
        if (live) setEvents(res.success === false ? [] : (res.data?.events ?? []));
      } catch {
        if (live) setEvents([]);
      }
    };
    void read();
    return () => {
      live = false;
    };
  }, [open, id, eventsEnabled, pxe, reload]);

  // Reset when the dialog closes, during render rather than in an effect
  // (react.dev "adjusting state when a prop changes").
  const [prevOpen, setPrevOpen] = useState(open);
  if (open !== prevOpen) {
    setPrevOpen(open);
    if (!open) {
      setDevice(null);
      setLoadError(null);
      setEvents(null);
      setPending(null);
      setSerial('');
    }
  }

  const write = async (title: string, call: () => Promise<ApiResponse<unknown>>) => {
    setBusy(true);
    try {
      const res = await call();
      if (res.success === false) {
        toast({ title: 'PXE request failed', description: pxeErrorMessage(res), variant: 'destructive' });
        return;
      }
      toast({ title, description: device?.macAddress ?? '', variant: 'success' });
      setPending(null);
      setReload((n) => n + 1);
      onChanged?.();
    } catch (err) {
      toast({ title: 'PXE request failed', description: pxeErrorMessage(err), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  const onConfirm = () => {
    if (!pending || !id) return;
    if (pending.kind === 'state') {
      const state = pending.state;
      void write('Device state updated', () => pxe.updateState({ deviceId: id, state }));
    } else {
      const certificateSerial = pending.serial;
      void write('Device marked enrolled', () => pxe.setDeviceEnrolled({ deviceId: id, certificateSerial }));
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle>PXE device</DialogTitle>
          <DialogDescription>{`Provisioning record and events of device ${device?.macAddress ?? mac ?? deviceId ?? ''}`}</DialogDescription>
        </DialogHeader>

        {loadError ? (
          <p role="alert" className="text-sm text-destructive">
            {loadError}
          </p>
        ) : !device ? (
          <p className="text-sm text-muted-foreground">
            <Loader2 className="inline-block h-4 w-4 animate-spin mr-2" />
            Loading device…
          </p>
        ) : (
          <div className="space-y-4">
            <dl className="grid grid-cols-2 gap-2 text-sm" data-testid="pxe-device-fields">
              <dt className="text-muted-foreground">ID</dt>
              <dd className="font-mono">{device.id}</dd>
              <dt className="text-muted-foreground">MAC Address</dt>
              <dd className="font-mono">{device.macAddress}</dd>
              <dt className="text-muted-foreground">State</dt>
              <dd>{device.state}</dd>
              <dt className="text-muted-foreground">Reason</dt>
              <dd>{device.stateReason || '-'}</dd>
              <dt className="text-muted-foreground">Certificate</dt>
              <dd className="font-mono">{device.certificateSerial || '-'}</dd>
            </dl>

            <div className="grid gap-2 sm:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="pxe-new-state">New state</Label>
                <select
                  id="pxe-new-state"
                  className="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm"
                  value={newState}
                  onChange={(e) => setNewState(e.target.value as ProvisioningState)}
                >
                  {PROVISIONING_STATES.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
                <Gated op={PXE_OPS.updateState}>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={busy}
                    onClick={() => setPending({ kind: 'state', state: newState })}
                  >
                    Set state
                  </Button>
                </Gated>
              </div>
              <div className="space-y-2">
                <Label htmlFor="pxe-cert-serial">Certificate serial</Label>
                <Input id="pxe-cert-serial" value={serial} onChange={(e) => setSerial(e.target.value)} />
                <Gated op={PXE_OPS.setEnrolled}>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={busy || serial.trim() === ''}
                    onClick={() => setPending({ kind: 'enrolled', serial: serial.trim() })}
                  >
                    Mark enrolled
                  </Button>
                </Gated>
              </div>
            </div>

            {pending ? (
              <div className="rounded-md border border-border p-3 space-y-2" data-testid="pxe-device-confirm">
                <p className="text-sm">
                  {pending.kind === 'state'
                    ? `Set device ${device.id} to ${pending.state}? The server records the change as a provisioning event.`
                    : `Mark device ${device.id} enrolled with certificate ${pending.serial}?`}
                </p>
                <div className="flex gap-2">
                  <Button variant="outline" size="sm" disabled={busy} onClick={() => setPending(null)}>
                    Cancel
                  </Button>
                  <Button size="sm" disabled={busy} onClick={onConfirm}>
                    Confirm
                  </Button>
                </div>
              </div>
            ) : null}

            <div className="space-y-2" data-testid="pxe-device-events" data-capability-op={PXE_OPS.events}>
              <h3 className="text-sm font-medium">Events</h3>
              {!eventsEnabled ? (
                <p className="text-sm text-muted-foreground">{capsLoading ? 'checking server capabilities' : eventsCap.reason}</p>
              ) : events === null ? (
                <p className="text-sm text-muted-foreground">Loading events…</p>
              ) : events.length === 0 ? (
                <p className="text-sm text-muted-foreground">No events recorded.</p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Time</TableHead>
                      <TableHead>Event</TableHead>
                      <TableHead>Transition</TableHead>
                      <TableHead>Error</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {events.map((e) => (
                      <TableRow key={e.id}>
                        <TableCell className="font-mono text-xs">{e.timestamp}</TableCell>
                        <TableCell>{e.eventType}</TableCell>
                        <TableCell>{`${e.fromState ?? '-'} → ${e.toState ?? '-'}`}</TableCell>
                        <TableCell>{e.error || '-'}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
