'use client';

/**
 * Device Detail Page
 * Display detailed information about a specific device
 */

import { useState, useEffect } from 'react';
import { deriveDeviceStatus } from '@/lib/device-status';
import { useParams, usePathname, useRouter } from 'next/navigation';
import { resolveDynamicId } from '@/utils/dynamic-route';
import { ArrowLeft, Shield, FileText, Key, Trash2, Power, BanIcon } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { DeviceCard } from '@/components/features/devices/device-card';
import { TPMInfo } from '@/components/features/devices/tpm-info';
import { DeviceReportCard } from '@/components/features/attestation/device-report-card';
import { AttestCertCard } from '@/components/features/attestation/attest-cert-card';
import { DeviceAttestCard } from '@/components/features/attestation/device-attest-card';
import { DeviceModelCard } from '@/components/features/devices/device-model-card';
import { DeviceSerialCard } from '@/components/features/devices/device-serial-card';
import { DeviceActivateCard } from '@/components/features/devices/device-activate-card';
import { useToast } from '@/hooks/use-toast';
import { useDevice, useMutation } from '@/hooks';
import { useDeviceToggle } from '@/hooks/use-device-toggle';
import {
  DEVICE_REVOKED_NO_TOGGLE,
  deviceDisableConfirmation,
  deviceToggle,
  type DeviceToggle,
} from '@/lib/device-lifecycle';
import type { DeviceDetail, AttestationRecord, DeviceCertificate } from '@/types/device';

// Device as the REST endpoint emits it: snake_case enrollment fields (#329).
interface DeviceWire {
  id: string | number;
  attest_pub?: string;
  attest_cert?: string;
  ek_cert?: string;
  event_log?: string;
  signing_pub?: string;
  created_at?: string;
  updated_at?: string;
  last_heartbeat_at?: string;
  last_heartbeat_addr?: string;
  state?: string;
  serial?: string;
  model?: string;
}

export default function DeviceDetailPage() {
  const params = useParams();
  const pathname = usePathname();
  const router = useRouter();
  const { toast } = useToast();
  const deviceService = useDevice();
  const deviceId = resolveDynamicId(params, pathname, 'devices');

  const [device, setDevice] = useState<DeviceDetail | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  const fetchDevice = async () => {
    setIsLoading(true);
    try {
      // Wire field names differ from the SDK Device type — #329 follow-ups.
      const response = await deviceService.getDevice(deviceId);

      if (response.data) {
        setDevice(normalizeDevice(response.data as unknown as DeviceWire));
      } else {
        throw new Error('Failed to fetch device');
      }
    } catch (error) {
      toast({
        title: 'Error',
        description: error instanceof Error ? error.message : 'Failed to fetch device',
        variant: 'destructive',
      });
    } finally {
      setIsLoading(false);
    }
  };

  // normalizeDevice reshapes the raw SDK/REST device payload into the
  // DeviceDetail shape this page expects — deriving a display name, a
  // lifecycle status and a device type the API does not carry.
  //
  // It used to read each field under BOTH spellings (`raw.attestPub ||
  // raw.attest_pub`) because the SDK declared camelCase for fields the server
  // sends in snake_case. #329 fixed the declarations, so the wire name is now
  // the only one, and the dual reads collapsed. The list page does the same
  // reshaping — keep them in sync.
  // Wire field names differ from the SDK Device type — #329 follow-ups.
  function normalizeDevice(raw: DeviceWire): DeviceDetail {
    const attestPub = raw.attest_pub;
    const attestCert: string | undefined = raw.attest_cert || undefined;
    const ekCert = raw.ek_cert;
    const eventLog = raw.event_log;
    const signingPub = raw.signing_pub;
    const createdAt = raw.created_at;
    const updatedAt = raw.updated_at;
    const lastHeartbeatAt = raw.last_heartbeat_at;
    const lastHeartbeatAddr: string | undefined = raw.last_heartbeat_addr || undefined;
    const lifecycleState: string = raw.state || '';
    const serial: string | undefined = raw.serial || undefined;
    const model: string | undefined = raw.model || undefined;
    return {
      id: String(raw.id),
      // Use the hostname-derived serial as the user-visible name. Falls
      // back to model only when no serial was supplied (manual UI
      // registration where serial is optional).
      name: serial || model || 'Unknown',
      // Devices enrolled via ACME enroll-01 are hardware nodes with a
      // real TPM. The Device entity doesn't yet carry a separate
      // physical/virtual type flag, so default to physical to match
      // the list-page transformer.
      type: 'physical',
      model,
      serial,
      // Enforcement states always win; otherwise the badge derives from
      // heartbeat freshness with the same five-minute threshold as the
      // list page: never-seen → unknown, fresh → online, stale → offline.
      status: deriveDeviceStatus(lifecycleState, lastHeartbeatAt),
      state: lifecycleState || undefined,
      // Liveness is the node's last mTLS heartbeat, never updated_at.
      lastSeen: lastHeartbeatAt || undefined,
      registeredAt: createdAt || new Date().toISOString(),
      tpm: attestPub ? {
        manufacturer: model || 'Unknown',
        version: '2.0',
        firmwareVersion: '1.0',
        hasEK: !!ekCert,
        hasSRK: false,
        hasAKCert: !!attestCert,
      } : undefined,
      attestCert,
      lastHeartbeatAddr,
      endorsementKey: ekCert ? {
        id: `${raw.id}-ek`,
        keyType: 'RSA',
        publicKey: ekCert,
        created_at: createdAt || new Date().toISOString(),
      } : undefined,
      // Attestation history + per-device certificate list are populated
      // by separate endpoints (not yet wired into the WebUI), so leave
      // empty rather than dropping invented rows in.
      attestationHistory: [],
      certificates: [],
      // Carry through the raw enrollment blobs in case downstream
      // components need them. The cast widens DeviceDetail without DeviceDetail without
      // touching its declared shape; the local type is permissive enough
      // because the page already carries the extra fields through.
      ...(eventLog ? { eventLog } : {}),
      ...(signingPub ? { signingPub } : {}),
    } as DeviceDetail;
  }

  useEffect(() => {
    if (deviceId) {
      fetchDevice();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [deviceId]);

  // Per-device attestation is the collector's cached report, rendered by
  // DeviceReportCard below with its age; "Refresh attestation" there enqueues
  // a collection (202) and never returns a quote (#226, #428).

  // Enable / Disable call the control plane's dedicated lifecycle
  // transitions (#250), never the generic PUT (#252). The re-read after a
  // transition moves the badge to the state the control plane recorded.
  const toggleMutation = useDeviceToggle(fetchDevice);

  const handleToggle = (toggle: DeviceToggle) => {
    if (!device) return;
    if (toggle === 'disable' && !confirm(deviceDisableConfirmation(device.name))) {
      return;
    }
    toggleMutation.mutate({ id: device.id, toggle });
  };

  const deleteMutation = useMutation(
    async (_: void) => {
      // Wire field names differ from the SDK Device type — #329 follow-ups.
      return await deviceService.deleteDevice(deviceId);
    },
    {
      onSuccess: () => {
        toast({
          title: 'Success',
          description: 'Device deleted successfully',
        });
        router.push('/devices');
      },
      onError: (error) => {
        toast({
          title: 'Error',
          description: error.message || 'Failed to delete device',
          variant: 'destructive',
        });
      },
    }
  );

  const handleDelete = async () => {
    if (!device) return;

    if (!confirm(`Are you sure you want to delete ${device.name}? This action cannot be undone.`)) {
      return;
    }

    deleteMutation.mutate(undefined);
  };

  const formatDate = (date: string) => {
    return new Date(date).toLocaleString('en-US', {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  };

  const getAttestationStatusBadge = (status: AttestationRecord['status']) => {
    const variants: Record<AttestationRecord['status'], { variant: 'default' | 'secondary' | 'destructive'; label: string }> = {
      passed: { variant: 'default', label: 'Passed' },
      failed: { variant: 'destructive', label: 'Failed' },
      pending: { variant: 'secondary', label: 'Pending' },
    };

    const { variant, label } = variants[status];
    return <Badge variant={variant}>{label}</Badge>;
  };

  const getCertificateStatusBadge = (status: DeviceCertificate['status']) => {
    const variants: Record<DeviceCertificate['status'], { variant: 'default' | 'secondary' | 'destructive'; label: string }> = {
      active: { variant: 'default', label: 'Active' },
      revoked: { variant: 'destructive', label: 'Revoked' },
      expired: { variant: 'secondary', label: 'Expired' },
    };

    const { variant, label } = variants[status];
    return <Badge variant={variant}>{label}</Badge>;
  };

  // Only the first load shows the spinner: a re-read after a card action keeps
  // every card mounted, so the Activate result and the edit cards' state stay.
  if (isLoading && !device) {
    return (
      <div className="flex items-center justify-center py-12">
        <div className="text-center">
          <div className="inline-block h-8 w-8 animate-spin rounded-full border-4 border-solid border-current border-r-transparent motion-reduce:animate-[spin_1.5s_linear_infinite]" />
          <p className="mt-2 text-sm text-muted-foreground">Loading device details...</p>
        </div>
      </div>
    );
  }

  if (!device) {
    return (
      <div className="flex flex-col items-center justify-center py-12">
        <p className="text-lg font-medium">Device not found</p>
        <Button className="mt-4" onClick={() => router.push('/devices')}>
          <ArrowLeft className="mr-2 h-4 w-4" />
          Back to Devices
        </Button>
      </div>
    );
  }

  const toggle = deviceToggle(device.state);

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-4">
          <Button variant="ghost" size="icon" onClick={() => router.back()}>
            <ArrowLeft className="h-5 w-5" />
          </Button>
          <div>
            <h1 className="text-3xl font-bold tracking-tight">{device.name}</h1>
            <p className="text-muted-foreground">Device details and management</p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            disabled={toggle === null || toggleMutation.isLoading}
            title={toggle === null ? DEVICE_REVOKED_NO_TOGGLE : undefined}
            onClick={() => toggle && handleToggle(toggle)}
          >
            {toggle === 'enable' ? (
              <>
                <Power className="mr-2 h-4 w-4" />
                Enable
              </>
            ) : (
              <>
                <BanIcon className="mr-2 h-4 w-4" />
                Disable
              </>
            )}
          </Button>
          <Button variant="destructive" onClick={handleDelete}>
            <Trash2 className="mr-2 h-4 w-4" />
            Delete
          </Button>
        </div>
      </div>

      <div className="grid gap-6 md:grid-cols-2">
        <DeviceCard device={device} />
        <TPMInfo tpm={device.tpm} />
      </div>

      <DeviceReportCard deviceId={device.id} />

      <DeviceModelCard deviceId={device.id} model={device.model} onSaved={fetchDevice} />

      <DeviceSerialCard deviceId={device.id} serial={device.serial} onSaved={fetchDevice} />
      <DeviceActivateCard serial={device.serial} state={device.state} model={device.model} onChecked={fetchDevice} />

      {device.endorsementKey && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Key className="h-5 w-5" />
              Endorsement Key
            </CardTitle>
            <CardDescription>
              TPM endorsement key information
            </CardDescription>
          </CardHeader>
          <CardContent>
            <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <dt className="text-sm font-medium text-muted-foreground">Key Type</dt>
                <dd className="mt-1">
                  <Badge variant="outline">{device.endorsementKey.keyType}</Badge>
                </dd>
              </div>
              <div>
                <dt className="text-sm font-medium text-muted-foreground">Created</dt>
                <dd className="mt-1 text-sm">{formatDate(device.endorsementKey.createdAt)}</dd>
              </div>
              <div className="sm:col-span-2">
                <dt className="text-sm font-medium text-muted-foreground">Public Key</dt>
                <dd className="mt-1">
                  <code className="block rounded bg-muted p-2 text-xs font-mono break-all">
                    {device.endorsementKey.publicKey}
                  </code>
                </dd>
              </div>
            </dl>
          </CardContent>
        </Card>
      )}

      {(device.tpm || device.attestCert) && (
        <AttestCertCard deviceId={device.id} attestCert={device.attestCert} onRecorded={fetchDevice} />
      )}

      {device.tpm && <DeviceAttestCard deviceId={device.id} />}

      <Tabs defaultValue="attestations" className="space-y-4">
        <TabsList>
          <TabsTrigger value="attestations">
            <Shield className="mr-2 h-4 w-4" />
            Attestation History
          </TabsTrigger>
          <TabsTrigger value="certificates">
            <FileText className="mr-2 h-4 w-4" />
            Certificates
          </TabsTrigger>
        </TabsList>

        <TabsContent value="attestations">
          <Card>
            <CardHeader>
              <CardTitle>Attestation History</CardTitle>
              <CardDescription>
                Recent attestation records for this device
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="rounded-md border border-border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Timestamp</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>PCR Count</TableHead>
                      <TableHead className="text-right">Details</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(device.attestationHistory || []).length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={4} className="text-center text-muted-foreground">
                          No attestation records found
                        </TableCell>
                      </TableRow>
                    ) : (
                      (device.attestationHistory || []).map((record) => (
                        <TableRow key={record.id}>
                          <TableCell className="text-sm">
                            {formatDate(record.timestamp)}
                          </TableCell>
                          <TableCell>
                            {getAttestationStatusBadge(record.status)}
                          </TableCell>
                          <TableCell>
                            {Object.keys(record.pcrValues).length} PCRs
                          </TableCell>
                          <TableCell className="text-right">
                            <Button variant="ghost" size="sm">
                              View Details
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="certificates">
          <Card>
            <CardHeader>
              <CardTitle>Device Certificates</CardTitle>
              <CardDescription>
                Certificates associated with this device
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="rounded-md border border-border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Type</TableHead>
                      <TableHead>Subject</TableHead>
                      <TableHead>Serial Number</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Expires</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(device.certificates || []).length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={5} className="text-center text-muted-foreground">
                          No certificates found
                        </TableCell>
                      </TableRow>
                    ) : (
                      (device.certificates || []).map((cert) => (
                        <TableRow key={cert.id}>
                          <TableCell>
                            <Badge variant="outline">{cert.type}</Badge>
                          </TableCell>
                          <TableCell className="text-sm">{cert.subject}</TableCell>
                          <TableCell>
                            <code className="text-xs font-mono">{cert.serialNumber}</code>
                          </TableCell>
                          <TableCell>
                            {getCertificateStatusBadge(cert.status)}
                          </TableCell>
                          <TableCell className="text-sm text-muted-foreground">
                            {formatDate(cert.expiresAt)}
                          </TableCell>
                        </TableRow>
                      ))
                    )}
                  </TableBody>
                </Table>
              </div>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
