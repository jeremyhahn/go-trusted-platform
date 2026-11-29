'use client';

import { useState, useMemo, useCallback, useRef } from 'react';
import { Plus, RefreshCw, Cable, Wifi, WifiOff, AlertCircle, Loader2 } from 'lucide-react';
import { ColumnDef } from '@tanstack/react-table';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { DataTable, createSelectColumn } from '@/components/ui/data-table';
import { DataTableColumnHeader } from '@/components/ui/data-table-column-header';
import { DataTableRowActions } from '@/components/ui/data-table-row-actions';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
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
import { Textarea } from '@/components/ui/textarea';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useToast } from '@/hooks/use-toast';
import { useSDN, useApi } from '@/hooks';
import type { Port, PortStats, PortType } from 'trusted-platform-sdk';
import { portState, readUint64, type SDNPortState } from '@/lib/sdn-wire';
import { useSDNPortState } from '@/hooks/use-sdn-port-state';
import { useSDNPortAuth } from '@/hooks/use-sdn-port-auth';
import { useCapabilities } from '@/hooks/use-capabilities';
import { Gated } from '@/components/features/capabilities/gated';

// The ops each port control calls (#2064); a control is disabled with the
// server's reason while its op is not offered.
const PORT_OPS = {
  getState: 'GET /api/v1/sdn/bridges/{name}/ports/{port}/state',
  setState: 'PUT /api/v1/sdn/bridges/{name}/ports/{port}/state',
  stats: 'GET /api/v1/sdn/bridges/{name}/ports/{port}/stats',
  authenticate: 'POST /api/v1/sdn/bridges/{name}/ports/{port}/auth',
  revokeAuth: 'DELETE /api/v1/sdn/bridges/{name}/ports/{port}/auth',
} as const;

// Types for SDN Port management
interface SDNPort {
  id: string;
  name: string;
  number: number;
  switch: string;
  macAddress: string;
  status: SDNPortState;
  speed: string;
  duplex: 'full' | 'half' | 'auto';
  vlanId?: number;
  rxPackets: number;
  txPackets: number;
  rxBytes: number;
  txBytes: number;
  rxErrors: number;
  txErrors: number;
  lastSeen: string;
}

function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

export default function SDNPortsPage() {
  const { toast } = useToast();
  const sdn = useSDN();
  const [selectedBridgeId, setSelectedBridgeId] = useState<string>('');
  const [createOpen, setCreateOpen] = useState(false);
  const [createName, setCreateName] = useState('');
  const [createType, setCreateType] = useState<PortType>('PORT_TYPE_INTERNAL');
  const [createSubmitting, setCreateSubmitting] = useState(false);
  const [statsPort, setStatsPort] = useState<SDNPort | null>(null);
  const [portStats, setPortStats] = useState<PortStats | null>(null);
  const [statsError, setStatsError] = useState<string | null>(null);
  // statsRequest is the generation of the current stats read.
  const statsRequest = useRef(0);
  const [togglePort, setTogglePort] = useState<SDNPort | null>(null);
  const [toggleBusy, setToggleBusy] = useState(false);
  const portStateApi = useSDNPortState(selectedBridgeId, togglePort?.id ?? '');
  const [detailsPort, setDetailsPort] = useState<SDNPort | null>(null);
  const [detailsState, setDetailsState] = useState<Port | null>(null);
  const [detailsError, setDetailsError] = useState<string | null>(null);
  // detailsRequest is the generation of the current state read.
  const detailsRequest = useRef(0);
  const [authPort, setAuthPort] = useState<SDNPort | null>(null);
  const [authPem, setAuthPem] = useState('');
  const [authBusy, setAuthBusy] = useState(false);
  const [revokePort, setRevokePort] = useState<SDNPort | null>(null);
  const [revokeBusy, setRevokeBusy] = useState(false);
  const authApi = useSDNPortAuth(selectedBridgeId, authPort?.id ?? revokePort?.id ?? '');
  const { capability } = useCapabilities();

  // Fetch bridges to get the first bridge ID
  const {
    data: bridgesData,
    isLoading: bridgesLoading,
    error: bridgesError,
    refetch: refetchBridges,
  } = useApi(
    () => sdn.listBridges(),
    [],
    {
      onSuccess: (data) => {
        if (data.bridges && data.bridges.length > 0 && !selectedBridgeId) {
          setSelectedBridgeId(data.bridges[0].id);
        }
      },
      onError: (err) => {
        toast({
          title: 'Error loading bridges',
          description: err.message,
          variant: 'destructive',
        });
      },
    }
  );

  // Fetch ports for the selected bridge
  const {
    data: portsData,
    isLoading: portsLoading,
    error: portsError,
    refetch: refetchPorts,
  } = useApi(
    () => selectedBridgeId ? sdn.listPorts({ bridgeId: selectedBridgeId }) : Promise.resolve({ success: true, data: { ports: [] } }),
    [selectedBridgeId],
    {
      onError: (err) => {
        toast({
          title: 'Error loading ports',
          description: err.message,
          variant: 'destructive',
        });
      },
    }
  );

  // Transform SDK ports to UI format
  const ports = useMemo<SDNPort[]>(() => {
    if (!portsData?.ports) return [];
    return portsData.ports.map((port: Port, index: number) => ({
      id: port.id,
      name: port.config?.name || `port-${index}`,
      number: index + 1,
      switch: selectedBridgeId,
      macAddress: port.config?.macAddress || 'N/A',
      status: portState(port.status),
      speed: 'N/A',
      duplex: 'auto' as const,
      vlanId: port.config?.vlan,
      rxPackets: readUint64(port.stats?.packetsReceived),
      txPackets: readUint64(port.stats?.packetsSent),
      rxBytes: readUint64(port.stats?.bytesReceived),
      txBytes: readUint64(port.stats?.bytesSent),
      rxErrors: readUint64(port.stats?.errors),
      txErrors: readUint64(port.stats?.errors),
      lastSeen: port.updatedAt || new Date().toISOString(),
    }));
  }, [portsData, selectedBridgeId]);

  const isLoading = bridgesLoading || portsLoading;
  const error = bridgesError || portsError;

  const fetchPorts = useCallback(() => {
    refetchBridges();
    if (selectedBridgeId) {
      refetchPorts();
    }
  }, [refetchBridges, refetchPorts, selectedBridgeId]);

  /**
   * handleViewPort reads the port's state from the switch through GetPort
   * (GET /sdn/bridges/{name}/ports/{port}/state) and shows it in a dialog; a
   * refusal is shown in the dialog. An answer for a closed read is dropped.
   */
  const handleViewPort = async (port: SDNPort) => {
    if (!capability(PORT_OPS.getState).enabled) return;
    const generation = ++detailsRequest.current;
    setDetailsPort(port);
    setDetailsState(null);
    setDetailsError(null);
    try {
      const response = await sdn.getPort(selectedBridgeId, port.id);
      if (generation !== detailsRequest.current) return;
      if (response.error !== undefined) {
        setDetailsError(response.error.message);
        return;
      }
      setDetailsState(response.data?.port ?? null);
    } catch (err) {
      if (generation !== detailsRequest.current) return;
      setDetailsError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleAuthenticatePort = (port: SDNPort) => {
    if (!capability(PORT_OPS.authenticate).enabled) return;
    setAuthPem('');
    setAuthPort(port);
  };

  /** confirmAuthenticate posts the PEM certificate through AuthenticatePort (POST .../auth). */
  const confirmAuthenticate = async () => {
    if (!authPort || !authPem.trim()) return;
    setAuthBusy(true);
    try {
      const res = await authApi.authenticatePEM(authPem);
      if (res.error) {
        toast({ title: 'Port authentication refused', description: res.error.message, variant: 'destructive' });
        return;
      }
      toast({ title: 'Port authenticated', description: res.data?.status?.message });
      setAuthPort(null);
      setAuthPem('');
      refetchPorts();
    } catch (err) {
      toast({
        title: 'Port authentication refused',
        description: err instanceof Error ? err.message : String(err),
        variant: 'destructive',
      });
    } finally {
      setAuthBusy(false);
    }
  };

  /** handleRevokeAuth asks the operator to confirm before the port's authentication is dropped. */
  const handleRevokeAuth = (port: SDNPort) => {
    if (!capability(PORT_OPS.revokeAuth).enabled) return;
    setRevokePort(port);
  };

  /** confirmRevoke drops the port's authentication through RevokePortAuth (DELETE .../auth). */
  const confirmRevoke = async () => {
    if (!revokePort) return;
    setRevokeBusy(true);
    try {
      const res = await authApi.revoke();
      if (res.error) {
        toast({ title: 'Revoke refused', description: res.error.message, variant: 'destructive' });
        return;
      }
      toast({ title: 'Port authentication revoked', description: res.data?.status?.message });
      setRevokePort(null);
      refetchPorts();
    } catch (err) {
      toast({
        title: 'Revoke refused',
        description: err instanceof Error ? err.message : String(err),
        variant: 'destructive',
      });
    } finally {
      setRevokeBusy(false);
    }
  };

  /**
   * handlePortStats reads the port's counters from the switch through
   * GET /sdn/bridges/{name}/ports/{port}/stats. The SDK reports a refusal in
   * the response, not by throwing, so the error is read from it and shown in
   * the dialog instead of a row of zeros. An answer for a read the operator
   * closed or replaced is dropped.
   */
  const handlePortStats = async (port: SDNPort) => {
    if (!capability(PORT_OPS.stats).enabled) return;
    const generation = ++statsRequest.current;
    setStatsPort(port);
    setPortStats(null);
    setStatsError(null);
    try {
      const response = await sdn.getPortStats(selectedBridgeId, port.id);
      if (generation !== statsRequest.current) return;
      if (response.error !== undefined) {
        setStatsError(response.error.message);
        return;
      }
      setPortStats(response.data?.stats ?? null);
    } catch (err) {
      if (generation !== statsRequest.current) return;
      setStatsError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleEditPort = (port: SDNPort) => {
    toast({
      title: 'Edit Port',
      description: `Editing port ${port.name}`,
    });
  };

  /** handleTogglePort asks the operator to confirm before the port's admin state changes. */
  const handleTogglePort = (port: SDNPort) => {
    if (!capability(PORT_OPS.setState).enabled) return;
    setTogglePort(port);
  };

  /**
   * confirmToggle sets the confirmed port's admin state through SetPortState
   * (PUT /sdn/bridges/{name}/ports/{port}/state): an up port goes down, any
   * other goes up. The server's message is shown on success or refusal.
   */
  const confirmToggle = async () => {
    if (!togglePort) return;
    const disabling = togglePort.status === 'up';
    setToggleBusy(true);
    try {
      const res = await portStateApi.setPortState({ adminState: disabling ? 'down' : 'up' });
      if (res.error) {
        toast({
          title: 'Port state change refused',
          description: res.error.message,
          variant: 'destructive',
        });
        return;
      }
      toast({
        title: disabling ? 'Port disabled' : 'Port enabled',
        description: res.data?.status?.message,
      });
      setTogglePort(null);
      refetchPorts();
    } catch (err) {
      toast({
        title: 'Port state change refused',
        description: err instanceof Error ? err.message : String(err),
        variant: 'destructive',
      });
    } finally {
      setToggleBusy(false);
    }
  };

  const handleDeletePort = async (port: SDNPort) => {
    if (!selectedBridgeId) return;
    try {
      await sdn.deletePort(selectedBridgeId, port.id);
      toast({
        title: 'Port Deleted',
        description: `Port ${port.name} has been deleted`,
      });
      refetchPorts();
    } catch (err) {
      toast({
        title: 'Error deleting port',
        description: err instanceof Error ? err.message : 'Unknown error',
        variant: 'destructive',
      });
    }
  };

  /** gate gives a row action its disabled state and reason from the op's capability. */
  const gate = (op: string): { disabled: boolean; title?: string } => {
    const cap = capability(op);
    return { disabled: !cap.enabled, title: cap.enabled ? undefined : cap.reason };
  };

  const columns: ColumnDef<SDNPort>[] = [
    createSelectColumn<SDNPort>(),
    {
      accessorKey: 'name',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title="Name" />
      ),
      cell: ({ row }) => (
        <div className="flex items-center gap-2">
          <Cable className="h-4 w-4 text-muted-foreground" />
          <span className="font-medium">{row.getValue('name')}</span>
        </div>
      ),
    },
    {
      accessorKey: 'number',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title="Port #" />
      ),
      cell: ({ row }) => (
        <span className="font-mono">{row.getValue('number')}</span>
      ),
    },
    {
      accessorKey: 'switch',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title="Switch" />
      ),
      cell: ({ row }) => (
        <Badge variant="outline">{row.getValue('switch')}</Badge>
      ),
    },
    {
      accessorKey: 'macAddress',
      header: 'MAC Address',
      cell: ({ row }) => (
        <span className="font-mono text-sm">{row.getValue('macAddress')}</span>
      ),
    },
    {
      accessorKey: 'status',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title="Status" />
      ),
      cell: ({ row }) => {
        const status = row.getValue('status') as string;
        const statusConfig = {
          up: {
            icon: Wifi,
            className: 'bg-green-500/10 text-green-500 border-green-500/20',
          },
          down: {
            icon: WifiOff,
            className: 'bg-red-500/10 text-red-500 border-red-500/20',
          },
          blocked: {
            icon: WifiOff,
            className: 'bg-yellow-500/10 text-yellow-500 border-yellow-500/20',
          },
        };
        const config = statusConfig[status as keyof typeof statusConfig];
        const Icon = config.icon;
        return (
          <Badge variant="outline" className={config.className}>
            <Icon className="h-3 w-3 mr-1" />
            {status}
          </Badge>
        );
      },
      filterFn: (row, id, value) => {
        return value.includes(row.getValue(id));
      },
    },
    {
      accessorKey: 'speed',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title="Speed" />
      ),
    },
    {
      accessorKey: 'vlanId',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title="VLAN" />
      ),
      cell: ({ row }) => {
        const vlanId = row.getValue('vlanId') as number | undefined;
        return vlanId ? (
          <Badge variant="secondary">VLAN {vlanId}</Badge>
        ) : (
          <span className="text-muted-foreground">-</span>
        );
      },
    },
    {
      accessorKey: 'rxBytes',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title="RX Traffic" />
      ),
      cell: ({ row }) => formatBytes(row.getValue('rxBytes')),
    },
    {
      accessorKey: 'txBytes',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title="TX Traffic" />
      ),
      cell: ({ row }) => formatBytes(row.getValue('txBytes')),
    },
    {
      id: 'actions',
      cell: ({ row }) => (
        <DataTableRowActions
          row={row.original}
          actions={[
            { label: 'View Details', onClick: handleViewPort, ...gate(PORT_OPS.getState) },
            { label: 'Port Statistics', onClick: handlePortStats, ...gate(PORT_OPS.stats) },
            { label: 'Edit', onClick: handleEditPort },
            {
              label: row.original.status === 'up' ? 'Disable' : 'Enable',
              onClick: handleTogglePort,
              ...gate(PORT_OPS.setState),
            },
            { label: 'Authenticate', onClick: handleAuthenticatePort, ...gate(PORT_OPS.authenticate) },
            { label: 'Revoke Auth', onClick: handleRevokeAuth, ...gate(PORT_OPS.revokeAuth) },
            {
              label: 'Delete',
              onClick: handleDeletePort,
              variant: 'destructive',
              separator: true,
            },
          ]}
        />
      ),
    },
  ];

  const stats = {
    total: ports.length,
    up: ports.filter((p) => p.status === 'up').length,
    down: ports.filter((p) => p.status === 'down').length,
    blocked: ports.filter((p) => p.status === 'blocked').length,
  };

  const handleBulkDelete = async (selectedPorts: SDNPort[]) => {
    if (!selectedBridgeId) return;
    try {
      await Promise.all(
        selectedPorts.map((p) => sdn.deletePort(selectedBridgeId, p.id))
      );
      toast({
        title: 'Ports Deleted',
        description: `${selectedPorts.length} ports have been deleted`,
      });
      refetchPorts();
    } catch (err) {
      toast({
        title: 'Error deleting ports',
        description: err instanceof Error ? err.message : 'Unknown error',
        variant: 'destructive',
      });
    }
  };

  // Show error state
  if (error) {
    return (
      <div className="container mx-auto py-6">
        <Alert variant="destructive">
          <AlertCircle className="h-4 w-4" />
          <AlertTitle>Error Loading Ports</AlertTitle>
          <AlertDescription>
            {error.message}
            <Button
              variant="outline"
              size="sm"
              className="ml-4"
              onClick={fetchPorts}
            >
              Retry
            </Button>
          </AlertDescription>
        </Alert>
      </div>
    );
  }

  // Show loading state
  if (isLoading && ports.length === 0) {
    return (
      <div className="container mx-auto py-6">
        <Card>
          <CardContent className="py-6 flex items-center justify-center">
            <Loader2 className="h-6 w-6 animate-spin mr-2" />
            <span>Loading ports...</span>
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">SDN Ports</h1>
          <p className="text-muted-foreground mt-1">
            Manage switch ports and network interfaces
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="icon" onClick={fetchPorts} disabled={isLoading}>
            <RefreshCw className={`h-4 w-4 ${isLoading ? 'animate-spin' : ''}`} />
          </Button>
          <Button onClick={() => setCreateOpen(true)} disabled={!selectedBridgeId}>
            <Plus className="mr-2 h-4 w-4" />
            Add Port
          </Button>
        </div>
      </div>

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Add Port</DialogTitle>
            <DialogDescription>
              Add a port to bridge {selectedBridgeId || 'unknown'}.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="port-name">Name *</Label>
              <Input
                id="port-name"
                value={createName}
                onChange={(e) => setCreateName(e.target.value)}
                placeholder="eth0"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="port-type">Type</Label>
              <Select value={createType} onValueChange={(v) => setCreateType(v as PortType)}>
                <SelectTrigger id="port-type"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="PORT_TYPE_INTERNAL">internal</SelectItem>
                  <SelectItem value="PORT_TYPE_PHYSICAL">physical</SelectItem>
                  <SelectItem value="PORT_TYPE_TAP">tap</SelectItem>
                  <SelectItem value="PORT_TYPE_VETH">veth</SelectItem>
                  <SelectItem value="PORT_TYPE_VXLAN">vxlan</SelectItem>
                  <SelectItem value="PORT_TYPE_GRE">gre</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreateOpen(false)}>Cancel</Button>
            <Button
              disabled={!createName || createSubmitting || !selectedBridgeId}
              onClick={async () => {
                setCreateSubmitting(true);
                try {
                  await sdn.addPort({
                    bridgeId: selectedBridgeId,
                    config: { name: createName, type: createType },
                  });
                  toast({ title: 'Port added', variant: 'success' });
                  setCreateOpen(false);
                  setCreateName('');
                  refetchPorts();
                } catch (err) {
                  toast({
                    title: 'Failed to add port',
                    description: err instanceof Error ? err.message : 'Unknown error',
                    variant: 'destructive',
                  });
                } finally {
                  setCreateSubmitting(false);
                }
              }}
            >
              {createSubmitting && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              Add
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={statsPort !== null}
        onOpenChange={(open) => {
          if (!open) {
            statsRequest.current += 1;
            setStatsPort(null);
            setPortStats(null);
            setStatsError(null);
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Port statistics: {statsPort?.name}</DialogTitle>
            <DialogDescription>
              Counters the switch reports for this port on bridge {selectedBridgeId || 'unknown'}.
            </DialogDescription>
          </DialogHeader>
          {statsError !== null ? (
            <Alert variant="destructive">
              <AlertCircle className="h-4 w-4" />
              <AlertDescription>
                The switch returned no statistics for {statsPort?.name}: {statsError}
              </AlertDescription>
            </Alert>
          ) : portStats !== null ? (
            <dl className="grid grid-cols-2 gap-2 text-sm">
              {[
                ['Packets received', readUint64(portStats.packetsReceived).toLocaleString('en-US')],
                ['Packets sent', readUint64(portStats.packetsSent).toLocaleString('en-US')],
                ['Bytes received', formatBytes(readUint64(portStats.bytesReceived))],
                ['Bytes sent', formatBytes(readUint64(portStats.bytesSent))],
                ['Errors', readUint64(portStats.errors).toLocaleString('en-US')],
                ['Dropped', readUint64(portStats.dropped).toLocaleString('en-US')],
              ].map(([label, value]) => (
                <div key={label} className="contents">
                  <dt className="text-muted-foreground">{label}</dt>
                  <dd className="font-mono text-right">{value}</dd>
                </div>
              ))}
            </dl>
          ) : (
            <div className="flex items-center gap-2 text-sm text-muted-foreground">
              <Loader2 className="h-4 w-4 animate-spin" />
              Loading statistics...
            </div>
          )}
        </DialogContent>
      </Dialog>

      <Dialog
        open={togglePort !== null}
        onOpenChange={(open) => {
          if (!open) setTogglePort(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {togglePort?.status === 'up' ? 'Disable' : 'Enable'} port {togglePort?.name}?
            </DialogTitle>
            <DialogDescription>
              {togglePort?.status === 'up'
                ? `Disabling cuts the port's traffic on bridge ${selectedBridgeId || 'unknown'}.`
                : `Enabling lets the port's traffic pass on bridge ${selectedBridgeId || 'unknown'} again.`}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setTogglePort(null)}>
              Cancel
            </Button>
            <Gated op={PORT_OPS.setState}>
              <Button
                variant={togglePort?.status === 'up' ? 'destructive' : 'default'}
                disabled={toggleBusy}
                onClick={confirmToggle}
              >
                {toggleBusy && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                {togglePort?.status === 'up' ? 'Disable port' : 'Enable port'}
              </Button>
            </Gated>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={detailsPort !== null}
        onOpenChange={(open) => {
          if (!open) {
            detailsRequest.current += 1;
            setDetailsPort(null);
            setDetailsState(null);
            setDetailsError(null);
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Port details: {detailsPort?.name}</DialogTitle>
            <DialogDescription>
              The state the switch reports for this port on bridge {selectedBridgeId || 'unknown'}.
            </DialogDescription>
          </DialogHeader>
          {detailsError !== null ? (
            <Alert variant="destructive">
              <AlertCircle className="h-4 w-4" />
              <AlertDescription>
                The switch returned no state for {detailsPort?.name}: {detailsError}
              </AlertDescription>
            </Alert>
          ) : detailsState !== null ? (
            <dl className="grid grid-cols-2 gap-2 text-sm">
              {[
                ['ID', detailsState.id],
                ['Name', detailsState.config?.name ?? detailsPort?.name ?? ''],
                ['MAC address', detailsState.config?.macAddress ?? 'N/A'],
                ['Status', portState(detailsState.status)],
                ['VLAN', detailsState.config?.vlan !== undefined ? String(detailsState.config.vlan) : '-'],
                ['Updated', detailsState.updatedAt ?? '-'],
              ].map(([label, value]) => (
                <div key={label} className="contents">
                  <dt className="text-muted-foreground">{label}</dt>
                  <dd className="font-mono text-right">{value}</dd>
                </div>
              ))}
            </dl>
          ) : (
            <div className="flex items-center gap-2 text-sm text-muted-foreground">
              <Loader2 className="h-4 w-4 animate-spin" />
              Loading state...
            </div>
          )}
        </DialogContent>
      </Dialog>

      <Dialog
        open={authPort !== null}
        onOpenChange={(open) => {
          if (!open) setAuthPort(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Authenticate port {authPort?.name}</DialogTitle>
            <DialogDescription>
              Present a PEM certificate for this port on bridge {selectedBridgeId || 'unknown'}.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            <Label htmlFor="port-auth-pem">Certificate (PEM)</Label>
            <Textarea
              id="port-auth-pem"
              value={authPem}
              onChange={(e) => setAuthPem(e.target.value)}
              placeholder="-----BEGIN CERTIFICATE-----"
              rows={8}
              className="font-mono text-xs"
            />
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setAuthPort(null)}>
              Cancel
            </Button>
            <Gated op={PORT_OPS.authenticate}>
              <Button disabled={authBusy || !authPem.trim()} onClick={confirmAuthenticate}>
                {authBusy && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                Authenticate port
              </Button>
            </Gated>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={revokePort !== null}
        onOpenChange={(open) => {
          if (!open) setRevokePort(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Revoke authentication for port {revokePort?.name}?</DialogTitle>
            <DialogDescription>
              Revoking drops the port&apos;s authentication on bridge {selectedBridgeId || 'unknown'}.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setRevokePort(null)}>
              Cancel
            </Button>
            <Gated op={PORT_OPS.revokeAuth}>
              <Button variant="destructive" disabled={revokeBusy} onClick={confirmRevoke}>
                {revokeBusy && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                Revoke
              </Button>
            </Gated>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <div className="grid gap-4 md:grid-cols-4">
        <div className="rounded-lg border border-border bg-card p-6">
          <div className="text-sm font-medium text-muted-foreground">Total Ports</div>
          <div className="text-3xl font-bold mt-2">{stats.total}</div>
        </div>
        <div className="rounded-lg border border-border bg-card p-6">
          <div className="text-sm font-medium text-muted-foreground">Up</div>
          <div className="text-3xl font-bold mt-2 text-green-500">{stats.up}</div>
        </div>
        <div className="rounded-lg border border-border bg-card p-6">
          <div className="text-sm font-medium text-muted-foreground">Down</div>
          <div className="text-3xl font-bold mt-2 text-red-500">{stats.down}</div>
        </div>
        <div className="rounded-lg border border-border bg-card p-6">
          <div className="text-sm font-medium text-muted-foreground">Blocked</div>
          <div className="text-3xl font-bold mt-2 text-yellow-500">{stats.blocked}</div>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Cable className="h-5 w-5" />
            Network Ports
          </CardTitle>
        </CardHeader>
        <CardContent>
          <DataTable
            columns={columns}
            data={ports}
            loading={isLoading}
            searchKey="name"
            searchPlaceholder="Search ports..."
            filterableColumns={[
              {
                id: 'status',
                title: 'Status',
                options: [
                  { label: 'Up', value: 'up' },
                  { label: 'Down', value: 'down' },
                  { label: 'Blocked', value: 'blocked' },
                ],
              },
            ]}
            bulkActions={[
              {
                label: 'Delete',
                onClick: handleBulkDelete,
                variant: 'destructive',
              },
            ]}
            pagination
            pageSize={10}
          />
        </CardContent>
      </Card>
    </div>
  );
}
