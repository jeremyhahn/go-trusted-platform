'use client';
import { Button } from '@/components/ui/button';

export interface PXEConfirmProps {
  /** What the write will do, shown above Cancel and Confirm. */
  message: string;
  /** True while the confirmed write is in flight. */
  busy: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}

/**
 * The confirm step every PXE write goes through before it reaches the
 * server: the PXE device dialog and the device page both show it.
 */
export function PXEConfirm({ message, busy, onCancel, onConfirm }: PXEConfirmProps) {
  return (
    <div className="rounded-md border border-border p-3 space-y-2" data-testid="pxe-device-confirm">
      <p className="text-sm">{message}</p>
      <div className="flex gap-2">
        <Button variant="outline" size="sm" disabled={busy} onClick={onCancel}>
          Cancel
        </Button>
        <Button size="sm" disabled={busy} onClick={onConfirm}>
          Confirm
        </Button>
      </div>
    </div>
  );
}
