'use client';

import * as React from 'react';
import { RefreshCw, Activity, Lock, AlertCircle, Loader2 } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { isServiceNotConfigured } from 'trusted-platform-sdk';
import { useGateway, useApi, useToast, useReportedGateways } from '@/hooks';
import { GatewaySnapshotDetail } from '@/components/features/networking/gateway-snapshot-detail';
import { GatewayModeCard } from '@/components/features/networking/gateway-mode-card';
import { maskToModes } from '@/hooks/use-gateway-mode';
import { GatewaySnapshotsCard } from '@/components/features/networking/gateway-snapshots-card';
import { Gated } from '@/components/features/capabilities/gated';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useCapabilities } from '@/hooks/use-capabilities';

// The server's op strings gating the BGP and IP allocation controls (#2051).
const OP_LIST_BGP_PEERS = 'GET /api/v1/gateway/bgp/peers';
const OP_ANNOUNCE_PREFIX = 'POST /api/v1/gateway/bgp/prefixes';
const OP_WITHDRAW_PREFIX = 'DELETE /api/v1/gateway/bgp/prefixes';
const OP_LIST_ALLOCATIONS = 'GET /api/v1/gateway/ipam/allocations';
const OP_ALLOCATE_IP = 'POST /api/v1/gateway/ipam/allocations';
const OP_RELEASE_IP = 'DELETE /api/v1/gateway/ipam/allocations';

export default function APIGatewayPage() {
  const { toast } = useToast();
  const gateway = useGateway();

  // Reported gateways consume /api/v1/gateway/state — the platform
  // control-plane surface that gatewayd POSTs telemetry into. This
  // path is independent of the SDK GatewayService gRPC calls below;
  // the data flows regardless of whether the gRPC backend is
  // reachable, so the WebUI stays useful even when gatewayd hasn't
  // attached itself to the in-process service.
  const {
    gateways: reportedGateways,
    isLoading: reportedLoading,
    error: reportedError,
    refetch: fetchReportedGateways,
  } = useReportedGateways({ refreshMs: 30_000 });

  // The datapath detail below shows one gateway at a time: the operator
  // picks a row, and the sections rendered are the ones that gateway's
  // services actually report.
  const [selectedGatewayId, setSelectedGatewayId] = React.useState<string | null>(null);
  const selectedGateway =
    reportedGateways.find((g) => g.gateway_id === selectedGatewayId) ?? reportedGateways[0] ?? null;

  // Fetch gateway status
  const {
    data: statusData,
    isLoading: statusLoading,
    error: statusError,
    refetch: refetchStatus,
  } = useApi(
    () => gateway.getStatus(),
    [],
    {
      onError: (err) => {
        // A structured 503 means gatewayd is not wired on this node
        // (e.g. a control plane) — rendered as an informational state
        // below, not an error toast.
        if (isServiceNotConfigured(err)) {
          return;
        }
        toast({
          title: 'Error loading gateway status',
          description: err.message,
          variant: 'destructive',
        });
      },
    }
  );

  // Fetch BGP status
  const {
    data: bgpStatusData,
    isLoading: bgpStatusLoading,
    error: bgpStatusError,
    refetch: refetchBGPStatus,
  } = useApi(
    () => gateway.getBGPStatus(),
    [],
    {
      onError: (err) => {
        // A structured 503 means gatewayd is not wired on this node
        // (e.g. a control plane) — rendered as an informational state
        // below, not an error toast.
        if (isServiceNotConfigured(err)) {
          return;
        }
        toast({
          title: 'Error loading BGP status',
          description: err.message,
          variant: 'destructive',
        });
      },
    }
  );

  // Fetch announced prefixes
  const {
    data: prefixesData,
    isLoading: prefixesLoading,
    error: prefixesError,
    refetch: refetchPrefixes,
  } = useApi(
    () => gateway.listAnnouncedPrefixes(),
    [],
    {
      onError: (err) => {
        // A structured 503 means gatewayd is not wired on this node
        // (e.g. a control plane) — rendered as an informational state
        // below, not an error toast.
        if (isServiceNotConfigured(err)) {
          return;
        }
        toast({
          title: 'Error loading announced prefixes',
          description: err.message,
          variant: 'destructive',
        });
      },
    }
  );

  // Fetch IPAM pools
  const {
    data: ipamPoolsData,
    isLoading: ipamPoolsLoading,
    error: ipamPoolsError,
    refetch: refetchIPAMPools,
  } = useApi(
    () => gateway.listIPAMPools(),
    [],
    {
      onError: (err) => {
        // A structured 503 means gatewayd is not wired on this node
        // (e.g. a control plane) — rendered as an informational state
        // below, not an error toast.
        if (isServiceNotConfigured(err)) {
          return;
        }
        toast({
          title: 'Error loading IPAM pools',
          description: err.message,
          variant: 'destructive',
        });
      },
    }
  );

  const isLoading = statusLoading || bgpStatusLoading || prefixesLoading || ipamPoolsLoading;
  // The gateway service can be deployed without a backing controller
  // (gatewayd not running). The status endpoint's typed 503 "gateway
  // not configured" decides that without waiting on the other three
  // reads: the SDK retries a 503 for several seconds, and the local cards
  // (mode, BGP announce, IPAM) must not render for a service that is
  // absent. A server that still answers one of the other local reads
  // (platformd serves IPAM without gatewayd) is not absent: the page then
  // shows the cards with what each read answered.
  const otherLocalAnswered = (
    [
      [bgpStatusData, bgpStatusError],
      [prefixesData, prefixesError],
      [ipamPoolsData, ipamPoolsError],
    ] as const
  ).some(([data, error]) => data != null || (error != null && !isServiceNotConfigured(error)));
  const allUnavailable = isServiceNotConfigured(statusError) && !otherLocalAnswered;
  // Until the first status answer arrives the page cannot tell an absent
  // gatewayd from a running one, so it shows no local controls yet.
  const statusPending = statusLoading && !statusData && !statusError;
  // A not-configured status next to an answered local read: gatewayd is
  // absent but platformd still serves some cards. The page says gatewayd is
  // absent above those cards, and a not-configured read is that notice, not
  // an error.
  const gatewaydAbsent = isServiceNotConfigured(statusError);
  const localError = allUnavailable
    ? undefined
    : [statusError, bgpStatusError, prefixesError, ipamPoolsError].find(
        (e) => e != null && !(gatewaydAbsent && isServiceNotConfigured(e)),
      );

  const status = statusData?.status || null;
  const bgpStatus = bgpStatusData?.status || null;
  const announcedPrefixes = prefixesData?.prefixes || [];
  const ipamPools = ipamPoolsData?.pools || [];

  // The BGP peer and IP allocation reads run only when the server offers
  // them; a withheld read shows the server's reason instead (#2051).
  // Allocations are shown only for the pool they were read for.
  const { loading: capsLoading, capability } = useCapabilities();
  const peersCap = capability(OP_LIST_BGP_PEERS);
  const allocationsCap = capability(OP_LIST_ALLOCATIONS);

  const {
    data: peersData,
    error: peersError,
    isLoading: peersLoading,
    refetch: refetchPeers,
  } = useApi(() => gateway.listBGPPeers(), [peersCap.enabled], {
    enabled: !capsLoading && peersCap.enabled,
  });
  // platformd does not wire a BGP speaker yet (docs/gateway/api.md §3):
  // the typed not-configured 503 is a stated state, and the page offers
  // no announce or withdraw against it (#2051, PR #2519).
  const bgpNotConfigured =
    isServiceNotConfigured(peersError) ||
    isServiceNotConfigured(bgpStatusError) ||
    isServiceNotConfigured(prefixesError);
  const bgpPeers = peersData?.peers || [];

  const [pickedPoolId, setPickedPoolId] = React.useState<string>('');
  const poolId = pickedPoolId || ipamPools[0]?.id || '';
  type AllocationsAnswer = Awaited<ReturnType<typeof gateway.listAllocations>>;
  const [heldAllocations, setHeldAllocations] = React.useState<{
    poolId: string;
    allocations: NonNullable<AllocationsAnswer['data']>['allocations'];
    error?: { message?: string };
  } | null>(null);
  const [reloadTick, setReloadTick] = React.useState(0);
  const allocationsReadable = !capsLoading && allocationsCap.enabled && poolId !== '';
  React.useEffect(() => {
    if (!allocationsReadable) return;
    let cancelled = false;
    const askedPoolId = poolId;
    gateway.listAllocations({ poolId: askedPoolId }).then(
      (response) => {
        if (cancelled) return;
        setHeldAllocations({
          poolId: askedPoolId,
          allocations: response.data?.allocations || [],
          error: response.error,
        });
      },
      (err: unknown) => {
        if (cancelled) return;
        setHeldAllocations({
          poolId: askedPoolId,
          allocations: [],
          error: { message: err instanceof Error ? err.message : String(err) },
        });
      },
    );
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- the read reruns on the pool, the capability and a reload only
  }, [poolId, allocationsReadable, reloadTick]);
  const refetchAllocations = () => setReloadTick((tick) => tick + 1);
  const held = heldAllocations !== null && heldAllocations.poolId === poolId ? heldAllocations : null;
  const allocationsLoading = held === null;
  const allocationsError = held?.error;
  const allocations = held?.allocations || [];

  const [newPrefix, setNewPrefix] = React.useState('');
  const [newNextHop, setNewNextHop] = React.useState('');
  const [newDeviceId, setNewDeviceId] = React.useState('');
  const [newHostname, setNewHostname] = React.useState('');
  const [writing, setWriting] = React.useState(false);

  // runWrite sends one write, toasts the server's refusal, and reads the
  // affected list again on success.
  const runWrite = async (
    label: string,
    send: () => Promise<{ error?: { message?: string } }>,
    after: () => unknown,
  ): Promise<boolean> => {
    setWriting(true);
    try {
      const response = await send();
      if (response.error) {
        toast({ title: `${label} failed`, description: response.error.message ?? 'request refused', variant: 'destructive' });
        return false;
      }
      toast({ title: `${label} done` });
      void after();
      return true;
    } catch (err) {
      toast({
        title: `${label} failed`,
        description: err instanceof Error ? err.message : String(err),
        variant: 'destructive',
      });
      return false;
    } finally {
      setWriting(false);
    }
  };

  const announcePrefix = async (event: React.FormEvent) => {
    event.preventDefault();
    const prefix = newPrefix.trim();
    if (prefix === '') return;
    const nextHop = newNextHop.trim();
    const done = await runWrite(
      'AnnouncePrefix',
      () => gateway.announcePrefix(nextHop === '' ? { prefix } : { prefix, nextHop }),
      () => {
        refetchPrefixes();
        refetchBGPStatus();
      },
    );
    if (done) {
      setNewPrefix('');
      setNewNextHop('');
    }
  };

  const withdrawPrefix = async (prefix: string) => {
    if (!window.confirm(`Withdraw ${prefix} from every BGP peer?`)) return;
    await runWrite('WithdrawPrefix', () => gateway.withdrawPrefix({ prefix }), () => {
      refetchPrefixes();
      refetchBGPStatus();
    });
  };

  const allocateIP = async (event: React.FormEvent) => {
    event.preventDefault();
    const deviceId = newDeviceId.trim();
    if (poolId === '' || deviceId === '') return;
    const hostname = newHostname.trim();
    const done = await runWrite(
      'AllocateIP',
      () => gateway.allocateIP(hostname === '' ? { poolId, deviceId } : { poolId, deviceId, hostname }),
      () => {
        void refetchAllocations();
        refetchIPAMPools();
      },
    );
    if (done) {
      setNewDeviceId('');
      setNewHostname('');
    }
  };

  const releaseIP = async (ip: string) => {
    if (!window.confirm(`Release ${ip}?`)) return;
    await runWrite('ReleaseIP', () => gateway.releaseIP({ ip }), () => {
      void refetchAllocations();
      refetchIPAMPools();
    });
  };

  const fetchData = () => {
    void fetchReportedGateways();
    refetchStatus();
    refetchBGPStatus();
    refetchPrefixes();
    refetchIPAMPools();
    // Refresh also rereads the BGP peers and the picked pool's allocations;
    // each stays behind its capability (useApi's refetch and the allocations
    // effect both return early when the read is not offered).
    void refetchPeers();
    refetchAllocations();
  };

  // The legacy SDK-backed view (Status / BGP / IPAM cards below)
  // can hang or error when no in-process GatewayService gRPC
  // backend is reachable. Don't block the entire page on it — the
  // Reported Gateways card above still renders useful telemetry
  // from the control-plane endpoint. We log the error inline if
  // there is one and let the rest of the page render.

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">Gateway</h1>
          <p className="text-muted-foreground mt-1">
            Manage gateway configuration, BGP routing, and IPAM
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="icon" onClick={fetchData} disabled={isLoading}>
            <RefreshCw className={`h-4 w-4 ${isLoading ? 'animate-spin' : ''}`} />
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Reported Gateways</CardTitle>
          <CardDescription>
            Live telemetry posted by each gatewayd via{' '}
            <code className="font-mono text-xs">POST /api/v1/gateway/telemetry</code>.
            Updates every 30 seconds.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {reportedLoading && reportedGateways.length === 0 ? (
            <p className="text-sm text-muted-foreground py-4">
              <Loader2 className="inline-block h-4 w-4 animate-spin mr-2" />
              Loading reported gateways…
            </p>
          ) : reportedError ? (
            <p className="text-sm text-destructive">
              Failed to load: {reportedError}
            </p>
          ) : reportedGateways.length === 0 ? (
            <p className="text-sm text-muted-foreground py-4">
              No gatewayd processes have reported yet. Start gatewayd
              with the platform CP base URL in its config to populate
              this view.
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Gateway ID</TableHead>
                  <TableHead>Hostname</TableHead>
                  <TableHead>Mode</TableHead>
                  <TableHead>Health</TableHead>
                  <TableHead>BGP</TableHead>
                  <TableHead>Last Report</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {reportedGateways.map((g) => (
                  <TableRow
                    key={g.gateway_id}
                    onClick={() => setSelectedGatewayId(g.gateway_id)}
                    className={
                      g.gateway_id === selectedGateway?.gateway_id
                        ? 'cursor-pointer bg-muted/50'
                        : 'cursor-pointer'
                    }
                  >
                    <TableCell className="font-mono text-xs">
                      {g.gateway_id}
                    </TableCell>
                    <TableCell>{g.hostname ?? '—'}</TableCell>
                    <TableCell>
                      <Badge variant="outline">{g.mode ?? '—'}</Badge>
                    </TableCell>
                    <TableCell>
                      <Badge
                        className={
                          g.health?.status === 'healthy'
                            ? 'bg-green-500/10 text-green-600 border-green-500/20'
                            : 'bg-red-500/10 text-red-600 border-red-500/20'
                        }
                      >
                        {g.health?.status ?? 'unknown'}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-xs">
                      {g.bgp?.established_peers ?? 0}/
                      {g.bgp?.peer_count ?? 0} peers
                    </TableCell>
                    <TableCell className="text-xs">
                      {new Date(g.reported_at).toLocaleString()}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {selectedGateway && <GatewaySnapshotDetail snapshot={selectedGateway} />}

      <GatewaySnapshotsCard />

      {statusPending ? (
        <p data-testid="gateway-local-loading" className="text-sm text-muted-foreground py-4">
          <Loader2 className="inline-block h-4 w-4 animate-spin mr-2" />
          Loading the local gateway service…
        </p>
      ) : allUnavailable ? (
        <Card>
          <CardContent className="py-6">
            <p className="text-sm text-muted-foreground">
              This node does not run gatewayd, so there is no local
              gateway service to report on. The Reported Gateways table
              above is the fleet view; local status, BGP and IPAM cards
              appear on nodes running the gateway role.
            </p>
          </CardContent>
        </Card>
      ) : (
        <>
          {gatewaydAbsent && (
            <p data-testid="gatewayd-absent-partial" className="text-sm text-muted-foreground">
              This node does not run gatewayd, so it has no local gateway
              status or BGP. The cards below show what platformd still
              answers for this node.
            </p>
          )}
          {localError && (
            <Alert variant="destructive">
              <AlertCircle className="h-4 w-4" />
              <AlertTitle>Error loading local gateway service</AlertTitle>
              <AlertDescription>{localError.message}</AlertDescription>
            </Alert>
          )}

          <div className="grid gap-4 md:grid-cols-4">
          <div className="rounded-lg border border-border bg-card p-6">
            <div className="flex items-center gap-2 text-muted-foreground mb-2">
              <Activity className="h-4 w-4" />
              <span className="text-sm font-medium">Status</span>
            </div>
            <div className="text-2xl font-bold">
              {status?.healthy ? (
                <Badge className="bg-green-500/10 text-green-500 border-green-500/20">
                  Healthy
                </Badge>
              ) : (
                <Badge className="bg-red-500/10 text-red-500 border-red-500/20">
                  Unhealthy
                </Badge>
              )}
            </div>
          </div>
          <div className="rounded-lg border border-border bg-card p-6">
            <div className="text-sm font-medium text-muted-foreground">Uptime</div>
            <div className="text-3xl font-bold mt-2">
              {status?.uptimeSeconds ? Math.floor(status.uptimeSeconds / 3600) : 0}h
            </div>
          </div>
          <div className="rounded-lg border border-border bg-card p-6">
            <div className="text-sm font-medium text-muted-foreground">BGP Peers</div>
            <div className="text-3xl font-bold mt-2">
              {bgpStatus?.establishedPeers || 0} / {bgpStatus?.peerCount || 0}
            </div>
          </div>
          <div className="rounded-lg border border-border bg-card p-6">
            <div className="text-sm font-medium text-muted-foreground">IPAM Pools</div>
            <div className="text-3xl font-bold mt-2">{ipamPools.length}</div>
          </div>
        </div>

        {typeof status?.modes === 'number' && (
          // The key re-seeds the checkboxes when a refresh reports other modes.
          <GatewayModeCard key={status.modes} initialModes={maskToModes(status.modes)} />
        )}

        <div className="grid gap-6 md:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Activity className="h-5 w-5" />
                BGP Announced Prefixes
              </CardTitle>
            </CardHeader>
            <CardContent>
              {isLoading ? (
                <div className="flex items-center justify-center h-32">
                  <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
                </div>
              ) : announcedPrefixes.length === 0 ? (
                <p className="text-center text-muted-foreground py-8">
                  No announced prefixes
                </p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Prefix</TableHead>
                      <TableHead>Next Hop</TableHead>
                      <TableHead>Announced</TableHead>
                      <TableHead className="w-24" />
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {announcedPrefixes.map((prefix, index) => (
                      <TableRow key={index}>
                        <TableCell className="font-mono text-sm">
                          {prefix.prefix}
                        </TableCell>
                        <TableCell className="font-mono text-sm">
                          {prefix.nextHop}
                        </TableCell>
                        <TableCell className="text-sm">
                          {prefix.announcedAt ? new Date(prefix.announcedAt).toLocaleString() : '-'}
                        </TableCell>
                        <TableCell>
                          {!bgpNotConfigured && (
                            <Gated op={OP_WITHDRAW_PREFIX}>
                              <Button
                                variant="outline"
                                size="sm"
                                aria-label={`Withdraw ${prefix.prefix}`}
                                disabled={writing}
                                onClick={() => void withdrawPrefix(prefix.prefix)}
                              >
                                Withdraw
                              </Button>
                            </Gated>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
              {!bgpNotConfigured && (
              <form className="mt-4 grid gap-3 md:grid-cols-3 items-end" onSubmit={(e) => void announcePrefix(e)}>
                <div className="space-y-1">
                  <Label htmlFor="announce-prefix">Prefix (CIDR)</Label>
                  <Input
                    id="announce-prefix"
                    placeholder="203.0.113.0/24"
                    value={newPrefix}
                    onChange={(e) => setNewPrefix(e.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <Label htmlFor="announce-next-hop">Next hop (optional)</Label>
                  <Input
                    id="announce-next-hop"
                    placeholder="192.0.2.1"
                    value={newNextHop}
                    onChange={(e) => setNewNextHop(e.target.value)}
                  />
                </div>
                <Gated op={OP_ANNOUNCE_PREFIX}>
                  <Button type="submit" disabled={writing || newPrefix.trim() === ''}>
                    Announce prefix
                  </Button>
                </Gated>
              </form>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Lock className="h-5 w-5" />
                IPAM Pools
              </CardTitle>
            </CardHeader>
            <CardContent>
              {isLoading ? (
                <div className="flex items-center justify-center h-32">
                  <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
                </div>
              ) : ipamPools.length === 0 ? (
                <p className="text-center text-muted-foreground py-8">
                  No IPAM pools configured
                </p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Pool ID</TableHead>
                      <TableHead>CIDR</TableHead>
                      <TableHead>Available</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {ipamPools.slice(0, 5).map((pool) => (
                      <TableRow key={pool.id}>
                        <TableCell className="font-medium">{pool.id}</TableCell>
                        <TableCell className="font-mono text-sm">
                          {pool.cidr}
                        </TableCell>
                        <TableCell>
                          <Badge variant="secondary">
                            {pool.available || 0}
                          </Badge>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </div>

        {bgpStatus && (
          <Card>
            <CardHeader>
              <CardTitle>BGP Status</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid gap-4 md:grid-cols-3">
                <div className="space-y-2">
                  <div className="text-sm font-medium text-muted-foreground">Local ASN</div>
                  <div className="text-2xl font-bold">{bgpStatus.localAsn}</div>
                </div>
                <div className="space-y-2">
                  <div className="text-sm font-medium text-muted-foreground">Router ID</div>
                  <div className="text-xl font-mono">{bgpStatus.routerId}</div>
                </div>
                <div className="space-y-2">
                  <div className="text-sm font-medium text-muted-foreground">Prefixes Announced</div>
                  <div className="text-2xl font-bold">{bgpStatus.prefixesAnnounced}</div>
                </div>
              </div>
            </CardContent>
          </Card>
          )}

        <div className="grid gap-6 md:grid-cols-2">
          <Card data-testid="bgp-peers-card">
            <CardHeader>
              <CardTitle>BGP Peers</CardTitle>
              <CardDescription>Sessions the local BGP speaker holds.</CardDescription>
            </CardHeader>
            <CardContent>
              {capsLoading ? (
                <p className="text-sm text-muted-foreground">Checking what the server offers…</p>
              ) : !peersCap.enabled ? (
                <p className="text-sm text-muted-foreground" data-testid="bgp-peers-withheld">
                  BGP peers are withheld: {peersCap.reason}
                </p>
              ) : bgpNotConfigured ? (
                <p className="text-sm text-muted-foreground" data-testid="bgp-not-configured">
                  BGP speaker not configured on this platform; peers, announce and withdraw are unavailable.
                </p>
              ) : peersError ? (
                <p className="text-sm text-destructive" data-testid="bgp-peers-error">
                  {peersError.message}
                </p>
              ) : peersLoading ? (
                <p className="text-sm text-muted-foreground">Loading BGP peers…</p>
              ) : bgpPeers.length === 0 ? (
                <p className="text-sm text-muted-foreground" data-testid="bgp-peers-empty">
                  No BGP peers
                </p>
              ) : (
                <Table data-testid="bgp-peers-table">
                  <TableHeader>
                    <TableRow>
                      <TableHead>Address</TableHead>
                      <TableHead>ASN</TableHead>
                      <TableHead>State</TableHead>
                      <TableHead>Received / Sent</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {bgpPeers.map((peer) => (
                      <TableRow key={peer.address}>
                        <TableCell className="font-mono text-sm">{peer.address}</TableCell>
                        <TableCell>{peer.asn}</TableCell>
                        <TableCell>
                          <Badge variant={peer.state === 'Established' ? 'secondary' : 'outline'}>{peer.state}</Badge>
                        </TableCell>
                        <TableCell className="text-sm">
                          {peer.prefixesReceived ?? 0} / {peer.prefixesSent ?? 0}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>IP Allocations</CardTitle>
              <CardDescription>Addresses handed out from the picked IPAM pool.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <form className="grid gap-3 md:grid-cols-3 items-end" onSubmit={(e) => void allocateIP(e)}>
                <div className="space-y-1">
                  <Label htmlFor="allocation-pool">Pool</Label>
                  <select
                    id="allocation-pool"
                    className="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm"
                    value={poolId}
                    onChange={(e) => setPickedPoolId(e.target.value)}
                  >
                    {ipamPools.length === 0 && <option value="">No pools</option>}
                    {ipamPools.map((pool) => (
                      <option key={pool.id} value={pool.id}>
                        {pool.id} ({pool.cidr})
                      </option>
                    ))}
                  </select>
                </div>
                <div className="space-y-1">
                  <Label htmlFor="allocation-device">Device ID</Label>
                  <Input
                    id="allocation-device"
                    placeholder="device-1"
                    required
                    value={newDeviceId}
                    onChange={(e) => setNewDeviceId(e.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <Label htmlFor="allocation-hostname">Hostname (optional)</Label>
                  <Input
                    id="allocation-hostname"
                    placeholder="web-1"
                    value={newHostname}
                    onChange={(e) => setNewHostname(e.target.value)}
                  />
                </div>
                <Gated op={OP_ALLOCATE_IP}>
                  <Button type="submit" disabled={writing || poolId === '' || newDeviceId.trim() === ''}>
                    Allocate IP
                  </Button>
                </Gated>
              </form>
              {capsLoading ? (
                <p className="text-sm text-muted-foreground">Checking what the server offers…</p>
              ) : !allocationsCap.enabled ? (
                <p className="text-sm text-muted-foreground" data-testid="ip-allocations-withheld">
                  IP allocations are withheld: {allocationsCap.reason}
                </p>
              ) : poolId === '' ? (
                <p className="text-sm text-muted-foreground">No IPAM pool to list allocations from</p>
              ) : allocationsError ? (
                <p className="text-sm text-destructive" data-testid="ip-allocations-error">
                  {allocationsError.message}
                </p>
              ) : allocationsLoading ? (
                <p className="text-sm text-muted-foreground">Loading allocations…</p>
              ) : allocations.length === 0 ? (
                <p className="text-sm text-muted-foreground" data-testid="ip-allocations-empty">
                  No allocations in {poolId}
                </p>
              ) : (
                <Table data-testid="ip-allocations-table">
                  <TableHeader>
                    <TableRow>
                      <TableHead>IP</TableHead>
                      <TableHead>Hostname</TableHead>
                      <TableHead>Allocated</TableHead>
                      <TableHead className="w-24" />
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {allocations.map((allocation) => (
                      <TableRow key={allocation.ip}>
                        <TableCell className="font-mono text-sm">{allocation.ip}</TableCell>
                        <TableCell>{allocation.hostname || allocation.deviceId || '-'}</TableCell>
                        <TableCell className="text-sm">
                          {allocation.allocatedAt ? new Date(allocation.allocatedAt).toLocaleString() : '-'}
                        </TableCell>
                        <TableCell>
                          <Gated op={OP_RELEASE_IP}>
                            <Button
                              variant="outline"
                              size="sm"
                              aria-label={`Release ${allocation.ip}`}
                              disabled={writing}
                              onClick={() => void releaseIP(allocation.ip)}
                            >
                              Release
                            </Button>
                          </Gated>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </CardContent>
          </Card>
        </div>
        </>
      )}
    </div>
  );
}
