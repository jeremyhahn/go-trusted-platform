'use client';

import { useState } from 'react';
import { Loader2, RefreshCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import { useOptionalAuth, useOverlayVteps, useToast } from '@/hooks';
import type { TunnelInfo, VTEPInfo } from 'trusted-platform-sdk';
import { Gated } from '@/components/features/capabilities/gated';

interface PendingAction {
  title: string;
  description: string;
  confirmLabel: string;
  run: () => Promise<void>;
  success: string;
}

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : 'Unknown error';
}

/**
 * Overlay status, VTEPs, VNIs, tunnels and remote MACs (#1722, #2059).
 */
export default function OverlayVtepsPage() {
  const { toast } = useToast();
  const {
    status,
    statusError,
    vteps,
    vnis,
    tunnels,
    isLoading,
    vtepsError,
    vnisError,
    tunnelsError,
    macs,
    macsError,
    refetchAll,
    getVTEP,
    getTunnelStats,
    deleteVNI,
    forgetMAC,
  } = useOverlayVteps();
  // Every overlay route is mounted behind the admin role on the server.
  const auth = useOptionalAuth();
  const isAdmin = auth?.user?.roles.includes('admin') ?? false;

  const [vtepDetail, setVtepDetail] = useState<VTEPInfo | null>(null);
  const [tunnelStats, setTunnelStats] = useState<TunnelInfo | null>(null);
  const [pending, setPending] = useState<PendingAction | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [macAddress, setMacAddress] = useState('');
  const [macVni, setMacVni] = useState('');

  const listErrorText = (e: Error | null | undefined) =>
    e && !isLoading ? e.message || 'Failed to load overlay data' : null;
  const vtepsListError = listErrorText(vtepsError);
  const vnisListError = listErrorText(vnisError);
  const tunnelsListError = listErrorText(tunnelsError);
  const macsListError = listErrorText(macsError);
  const errorRow = (colSpan: number, text: string, testId: string) => (
    <TableRow>
      <TableCell
        colSpan={colSpan}
        className="text-center text-destructive"
        data-testid={testId}
      >
        {text}
      </TableCell>
    </TableRow>
  );

  const showVtep = async (nodeId: string) => {
    try {
      const v = await getVTEP(nodeId);
      if (v) setVtepDetail(v);
    } catch (err) {
      toast({ title: 'Failed to load VTEP', description: errorText(err), variant: 'destructive' });
    }
  };

  const showStats = async (t: TunnelInfo) => {
    try {
      const s = await getTunnelStats(t.remoteVtep, t.vni);
      if (s) setTunnelStats(s);
    } catch (err) {
      toast({ title: 'Failed to load tunnel stats', description: errorText(err), variant: 'destructive' });
    }
  };

  const askForgetMac = () => {
    if (!isAdmin) return;
    const raw = macVni.trim();
    const vni = Number(raw);
    if (!macAddress || raw === '' || !Number.isInteger(vni) || vni < 1 || vni > 16777215) {
      toast({ title: 'Enter a MAC address and a whole VNI from 1 to 16777215', variant: 'destructive' });
      return;
    }
    setPending({
      title: 'Forget MAC',
      description: `Forget MAC ${macAddress} on VNI ${vni}?`,
      confirmLabel: 'Forget',
      run: async () => {
        await forgetMAC(macAddress, vni);
        setMacAddress('');
        setMacVni('');
      },
      success: 'MAC forgotten',
    });
  };

  const confirmPending = async () => {
    if (!pending || !isAdmin) return;
    setSubmitting(true);
    try {
      await pending.run();
      toast({ title: pending.success, variant: 'success' });
      setPending(null);
    } catch (err) {
      toast({ title: `${pending.title} failed`, description: errorText(err), variant: 'destructive' });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">Overlay VTEPs</h1>
          <p className="text-muted-foreground mt-1">
            VXLAN tunnel endpoints, VNIs, tunnels and remote MAC entries
          </p>
        </div>
        <Button
          variant="outline"
          size="icon"
          aria-label="Refresh"
          onClick={refetchAll}
          disabled={isLoading}
        >
          <RefreshCw className={`h-4 w-4 ${isLoading ? 'animate-spin' : ''}`} />
        </Button>
      </div>

      {!isAdmin && (
        <p data-testid="overlay-admin-note" className="text-sm text-muted-foreground">
          Requires the admin role: deleting a VNI or forgetting a MAC changes the overlay for every tenant on it.
        </p>
      )}

      <section className="space-y-2" data-testid="overlay-status">
        <h2 className="text-xl font-semibold">Status</h2>
        {statusError ? (
          <p className="text-destructive" data-testid="overlay-status-error">
            {statusError.message || 'Failed to load overlay status'}
          </p>
        ) : status ? (
          <dl className="grid grid-cols-2 gap-2 text-sm md:grid-cols-4">
            <dt className="text-muted-foreground">Node</dt>
            <dd>{status.nodeId || '-'}</dd>
            <dt className="text-muted-foreground">VTEP IP</dt>
            <dd className="font-mono">{status.vtepIp || '-'}</dd>
            <dt className="text-muted-foreground">Health</dt>
            <dd>
              <Badge variant="outline">{status.healthy ? 'healthy' : 'unhealthy'}</Badge>
            </dd>
            <dt className="text-muted-foreground">VTEP count</dt>
            <dd>{status.vtepCount ?? 0}</dd>
            <dt className="text-muted-foreground">VNI count</dt>
            <dd>{status.vniCount ?? 0}</dd>
            <dt className="text-muted-foreground">Tunnel count</dt>
            <dd>{status.tunnelCount ?? 0}</dd>
            <dt className="text-muted-foreground">Remote MAC count</dt>
            <dd>{status.remoteMacCount ?? 0}</dd>
            <dt className="text-muted-foreground">VXLAN port</dt>
            <dd>{status.vxlanPort ?? '-'}</dd>
            <dt className="text-muted-foreground">Underlay MTU</dt>
            <dd>{status.underlayMtu ?? '-'}</dd>
          </dl>
        ) : null}
      </section>

      <section className="space-y-2" data-testid="overlay-vteps">
        <h2 className="text-xl font-semibold">VTEPs</h2>
        <div className="rounded-md border border-border">
          <Table data-testid="vteps-table">
            <TableHeader>
              <TableRow>
                <TableHead>Node</TableHead>
                <TableHead>IP</TableHead>
                <TableHead>Health</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {vtepsListError ? (
                errorRow(4, vtepsListError, 'vteps-list-error')
              ) : vteps.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={4} className="text-center text-muted-foreground">
                    No VTEPs found
                  </TableCell>
                </TableRow>
              ) : (
                vteps.map((v) => (
                  <TableRow key={v.nodeId}>
                    <TableCell className="font-medium">{v.nodeId}</TableCell>
                    <TableCell className="font-mono">{v.ip}</TableCell>
                    <TableCell>
                      <Badge variant="outline">{v.healthy ? 'healthy' : 'unhealthy'}</Badge>
                    </TableCell>
                    <TableCell className="text-right">
                      <Gated op="GET /api/v1/overlay/vteps/{nodeId}">
                        <Button
                          variant="ghost"
                          size="sm"
                          aria-label={`Details ${v.nodeId}`}
                          onClick={() => void showVtep(v.nodeId)}
                        >
                          Details
                        </Button>
                      </Gated>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </div>
      </section>

      <section className="space-y-2" data-testid="overlay-vnis">
        <h2 className="text-xl font-semibold">VNIs</h2>
        <div className="rounded-md border border-border">
          <Table data-testid="vnis-table">
            <TableHeader>
              <TableRow>
                <TableHead>VNI</TableHead>
                <TableHead>Name</TableHead>
                <TableHead>MACs</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {vnisListError ? (
                errorRow(4, vnisListError, 'vnis-list-error')
              ) : vnis.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={4} className="text-center text-muted-foreground">
                    No VNIs found
                  </TableCell>
                </TableRow>
              ) : (
                vnis.map((v) => (
                  <TableRow key={v.id || v.config.vni}>
                    <TableCell className="font-mono">{v.config.vni}</TableCell>
                    <TableCell>{v.config.name || '-'}</TableCell>
                    <TableCell>{v.macCount}</TableCell>
                    <TableCell className="text-right">
                      <Gated op="DELETE /api/v1/overlay/vnis/{vni:[0-9]+}">
                        <Button
                          variant="ghost"
                          size="sm"
                          aria-label={`Delete VNI ${v.config.vni}`}
                          disabled={!isAdmin}
                          onClick={() =>
                            setPending({
                              title: 'Delete VNI',
                              description: `Delete VNI ${v.config.vni}? Its tunnels and MAC entries go with it.`,
                              confirmLabel: 'Delete',
                              run: () => deleteVNI(v.config.vni),
                              success: 'VNI deleted',
                            })
                          }
                        >
                          Delete
                        </Button>
                      </Gated>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </div>
      </section>

      <section className="space-y-2" data-testid="overlay-tunnels">
        <h2 className="text-xl font-semibold">Tunnels</h2>
        <div className="rounded-md border border-border">
          <Table data-testid="tunnels-table">
            <TableHeader>
              <TableRow>
                <TableHead>Local VTEP</TableHead>
                <TableHead>Remote VTEP</TableHead>
                <TableHead>VNI</TableHead>
                <TableHead>State</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {tunnelsListError ? (
                errorRow(5, tunnelsListError, 'tunnels-list-error')
              ) : tunnels.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5} className="text-center text-muted-foreground">
                    No tunnels found
                  </TableCell>
                </TableRow>
              ) : (
                tunnels.map((t) => (
                  <TableRow key={`${t.remoteVtep}-${t.vni}`}>
                    <TableCell>{t.localVtep}</TableCell>
                    <TableCell>{t.remoteVtep}</TableCell>
                    <TableCell className="font-mono">{t.vni}</TableCell>
                    <TableCell>
                      <Badge variant="outline">{t.state}</Badge>
                    </TableCell>
                    <TableCell className="text-right">
                      <Gated op="GET /api/v1/overlay/tunnels/stats">
                        <Button
                          variant="ghost"
                          size="sm"
                          aria-label={`Stats ${t.remoteVtep} ${t.vni}`}
                          onClick={() => void showStats(t)}
                        >
                          Stats
                        </Button>
                      </Gated>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </div>
      </section>

      <section className="space-y-2" data-testid="overlay-macs">
        <h2 className="text-xl font-semibold">Remote MACs</h2>
        <div className="rounded-md border border-border">
          <Table data-testid="macs-table">
            <TableHeader>
              <TableRow>
                <TableHead>MAC</TableHead>
                <TableHead>VNI</TableHead>
                <TableHead>Remote VTEP</TableHead>
                <TableHead>Learned</TableHead>
                <TableHead className="text-right">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {macsListError ? (
                errorRow(5, macsListError, 'macs-list-error')
              ) : macs.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5} className="text-center text-muted-foreground">
                    No remote MACs learned
                  </TableCell>
                </TableRow>
              ) : (
                macs.map((m) => (
                  <TableRow key={`${m.mac}-${m.vni}`}>
                    <TableCell className="font-mono">{m.mac}</TableCell>
                    <TableCell className="font-mono">{m.vni}</TableCell>
                    <TableCell>{m.remoteVtep}</TableCell>
                    <TableCell>{m.learnedAt}</TableCell>
                    <TableCell className="text-right">
                      <Gated op="DELETE /api/v1/overlay/macs">
                        <Button
                          variant="destructive"
                          size="sm"
                          aria-label={`Forget ${m.mac} on VNI ${m.vni}`}
                          disabled={!isAdmin}
                          onClick={() =>
                            setPending({
                              title: 'Forget MAC',
                              description: `Forget MAC ${m.mac} on VNI ${m.vni}?`,
                              confirmLabel: 'Forget',
                              run: () => forgetMAC(m.mac, m.vni),
                              success: 'MAC forgotten',
                            })
                          }
                        >
                          Forget
                        </Button>
                      </Gated>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </div>
      </section>

      <section className="space-y-2" data-testid="overlay-forget-mac">
        <h2 className="text-xl font-semibold">Forget a remote MAC</h2>
        <div className="flex items-end gap-2">
          <div className="space-y-2">
            <Label htmlFor="forget-mac">MAC address</Label>
            <Input
              id="forget-mac"
              value={macAddress}
              onChange={(e) => setMacAddress(e.target.value)}
              placeholder="aa:bb:cc:dd:ee:ff"
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="forget-vni">VNI</Label>
            <Input
              id="forget-vni"
              type="number"
              min={1}
              max={16777215}
              step={1}
              value={macVni}
              onChange={(e) => setMacVni(e.target.value)}
              placeholder="10000"
            />
          </div>
          <Gated op="DELETE /api/v1/overlay/macs">
            <Button variant="destructive" disabled={!isAdmin} onClick={askForgetMac}>
              Forget MAC
            </Button>
          </Gated>
        </div>
      </section>

      <Dialog open={vtepDetail !== null} onOpenChange={(o) => !o && setVtepDetail(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>VTEP {vtepDetail?.nodeId}</DialogTitle>
            <DialogDescription>Tunnel endpoint details</DialogDescription>
          </DialogHeader>
          <dl className="grid grid-cols-2 gap-2 text-sm">
            <dt className="text-muted-foreground">IP</dt>
            <dd className="font-mono">{vtepDetail?.ip}</dd>
            <dt className="text-muted-foreground">Health</dt>
            <dd>{vtepDetail?.healthy ? 'healthy' : 'unhealthy'}</dd>
            <dt className="text-muted-foreground">Last seen</dt>
            <dd>{vtepDetail?.lastSeen}</dd>
          </dl>
        </DialogContent>
      </Dialog>

      <Dialog open={tunnelStats !== null} onOpenChange={(o) => !o && setTunnelStats(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Tunnel statistics</DialogTitle>
            <DialogDescription>
              {tunnelStats?.remoteVtep} on VNI {tunnelStats?.vni}
            </DialogDescription>
          </DialogHeader>
          <dl className="grid grid-cols-2 gap-2 text-sm">
            <dt className="text-muted-foreground">State</dt>
            <dd>{tunnelStats?.state}</dd>
            <dt className="text-muted-foreground">Bytes sent</dt>
            <dd className="font-mono">{tunnelStats?.bytesTx}</dd>
            <dt className="text-muted-foreground">Bytes received</dt>
            <dd className="font-mono">{tunnelStats?.bytesRx}</dd>
          </dl>
        </DialogContent>
      </Dialog>

      <Dialog open={pending !== null} onOpenChange={(o) => !o && setPending(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{pending?.title}</DialogTitle>
            <DialogDescription>{pending?.description}</DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setPending(null)}>
              Cancel
            </Button>
            <Button variant="destructive" disabled={submitting} onClick={() => void confirmPending()}>
              {submitting && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              {pending?.confirmLabel}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
