'use client';

/**
 * DNS Zones Page
 *
 * Displays all DNS zones with management capabilities.
 * Uses the trusted-platform-sdk for API interactions.
 * Add Zone and the dialog's Create are gated on the server's
 * POST /api/v1/dns/zones capability (#2033). The zone list and Refresh
 * are gated on GET /api/v1/dns/zones: when the server does not offer it the
 * page reads nothing and says DNS is not enabled on this server (#2033).
 */

import { useMemo, useState } from 'react';
import { Loader2, Plus, RefreshCw } from 'lucide-react';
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
import { DNSZoneTable } from '@/components/features/networking/dns-zone-table';
import { useDNS, useApi, useToast } from '@/hooks';
import type { DNSZone } from '@/types/infrastructure';
import { readZone } from '@/lib/dns-wire';
import { Gated } from '@/components/features/capabilities/gated';
import { useCapabilities } from '@/hooks/use-capabilities';
import type { ResolveRequest } from 'trusted-platform-sdk';

const RESOLVE_OP = 'GET /api/v1/dns/resolve';
const REGISTER_OP = 'POST /api/v1/dns/register';
const QUERY_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SRV', 'PTR'];

// A protojson Record carries its type and one typed body ({ a: {...} }, { mx: {...} }).
function wireRow(r: unknown): { type: string; name: string; value: string } {
  const rec = (r ?? {}) as Record<string, unknown>;
  const type = String(rec.type ?? '').replace(/^RECORD_TYPE_/, '');
  const body = Object.entries(rec).find(([k, v]) => k !== 'type' && v !== null && typeof v === 'object')?.[1] as
    | Record<string, unknown>
    | undefined;
  return { type, name: String(body?.name ?? ''), value: String(body?.value ?? '') };
}

export default function DNSZonesPage() {
  const { toast } = useToast();
  const dns = useDNS();
  const { loading: capsLoading, capability } = useCapabilities();
  const listCap = capability('GET /api/v1/dns/zones');
  const [createOpen, setCreateOpen] = useState(false);
  const [createName, setCreateName] = useState('');
  const [createTTL, setCreateTTL] = useState('3600');
  const [createInternal, setCreateInternal] = useState(true);
  const [createSubmitting, setCreateSubmitting] = useState(false);
  // #2060: resolve a name and register an FQDN, each behind its op.
  const [resolveName, setResolveName] = useState('');
  const [resolveType, setResolveType] = useState('A');
  const [resolving, setResolving] = useState(false);
  const [resolveError, setResolveError] = useState<string | undefined>();
  const [answers, setAnswers] = useState<{ type: string; name: string; value: string }[] | undefined>();
  const [registerFqdn, setRegisterFqdn] = useState('');
  const [registerIP, setRegisterIP] = useState('');
  const [registering, setRegistering] = useState(false);

  const handleResolve = async () => {
    setResolving(true);
    setResolveError(undefined);
    setAnswers(undefined);
    try {
      const res = await dns.resolve({ fqdn: resolveName, type: resolveType as ResolveRequest['type'] });
      if (res.error) {
        setResolveError(res.error.message);
        return;
      }
      setAnswers((res.data?.records ?? []).map(wireRow));
    } catch (err) {
      setResolveError(err instanceof Error ? err.message : 'Unknown error');
    } finally {
      setResolving(false);
    }
  };

  const handleRegister = async () => {
    setRegistering(true);
    try {
      const res = await dns.register({ fqdn: registerFqdn, ip: registerIP });
      if (res.error) {
        throw new Error(res.error.message);
      }
      toast({ title: 'Name registered', description: `${registerFqdn} → ${registerIP}`, variant: 'success' });
      setRegisterFqdn('');
      setRegisterIP('');
    } catch (err) {
      toast({
        title: 'Failed to register name',
        description: err instanceof Error ? err.message : 'Unknown error',
        variant: 'destructive',
      });
    } finally {
      setRegistering(false);
    }
  };

  // Fetch DNS zones using SDK
  const {
    data: zonesData,
    isLoading: loading,
    refetch: fetchZones,
  } = useApi(
    () => dns.listZones(),
    [],
    {
      enabled: !capsLoading && listCap.enabled,
      onError: (err) => {
        toast({
          title: 'Error',
          description: `Failed to fetch DNS zones: ${err.message}`,
          variant: 'destructive',
        });
      },
    }
  );

  // Each zone is the proto Zone in protojson (#445). It carries no
  // timestamps, so the table renders "—" for them; never fall back to
  // `new Date()` — that made every zone look freshly minted on every render.
  const zones: DNSZone[] = useMemo(() => (zonesData?.zones ?? []).map(readZone), [zonesData]);

  const stats = {
    total: zones.length,
    primary: zones.filter((z) => z.type === 'primary').length,
    secondary: zones.filter((z) => z.type === 'secondary').length,
    records: zones.reduce((sum, z) => sum + z.recordCount, 0),
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold">DNS Zones</h1>
          <p className="text-muted-foreground mt-1">
            Manage DNS zones and records
          </p>
        </div>
        <div className="flex gap-2">
          <Gated op="GET /api/v1/dns/zones">
            <Button variant="outline" size="icon" onClick={() => fetchZones()} disabled={loading}>
              <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
            </Button>
          </Gated>
          <Gated op="POST /api/v1/dns/zones">
            <Button onClick={() => setCreateOpen(true)}>
              <Plus className="mr-2 h-4 w-4" />
              Add Zone
            </Button>
          </Gated>
        </div>
      </div>

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Add DNS Zone</DialogTitle>
            <DialogDescription>
              Create a new authoritative DNS zone.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="zone-name">Zone Name *</Label>
              <Input
                id="zone-name"
                value={createName}
                onChange={(e) => setCreateName(e.target.value)}
                placeholder="example.com"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="zone-ttl">Default TTL (seconds)</Label>
              <Input
                id="zone-ttl"
                type="number"
                min={60}
                value={createTTL}
                onChange={(e) => setCreateTTL(e.target.value)}
              />
            </div>
            <div className="flex items-center gap-2">
              <input
                id="zone-internal"
                type="checkbox"
                checked={createInternal}
                onChange={(e) => setCreateInternal(e.target.checked)}
              />
              <Label htmlFor="zone-internal">Internal (split-horizon)</Label>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreateOpen(false)}>Cancel</Button>
            <Gated op="POST /api/v1/dns/zones">
              <Button
                disabled={!createName || createSubmitting}
                onClick={async () => {
                  setCreateSubmitting(true);
                  try {
                    await dns.createZone({
                      name: createName.endsWith('.') ? createName : `${createName}.`,
                      ttl: Number.parseInt(createTTL, 10) || 3600,
                      internal: createInternal,
                    });
                    toast({ title: 'Zone created', variant: 'success' });
                    setCreateOpen(false);
                    setCreateName('');
                    fetchZones();
                  } catch (err) {
                    toast({
                      title: 'Failed to create zone',
                      description: err instanceof Error ? err.message : 'Unknown error',
                      variant: 'destructive',
                    });
                  } finally {
                    setCreateSubmitting(false);
                  }
                }}
              >
                {createSubmitting && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                Create
              </Button>
            </Gated>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {!capsLoading && !listCap.enabled ? (
        <div data-testid="dns-not-enabled" className="rounded-lg border border-border bg-card p-6">
          <div className="font-medium">DNS is not enabled on this server</div>
          <p className="text-sm text-muted-foreground mt-1">{listCap.reason}</p>
        </div>
      ) : null}

      <div className="grid gap-4 md:grid-cols-4">
        <div className="rounded-lg border border-border bg-card p-6">
          <div className="text-sm font-medium text-muted-foreground">Total Zones</div>
          <div className="text-3xl font-bold mt-2">{stats.total}</div>
        </div>
        <div className="rounded-lg border border-border bg-card p-6">
          <div className="text-sm font-medium text-muted-foreground">Primary</div>
          <div className="text-3xl font-bold mt-2 text-blue-500">{stats.primary}</div>
        </div>
        <div className="rounded-lg border border-border bg-card p-6">
          <div className="text-sm font-medium text-muted-foreground">Secondary</div>
          <div className="text-3xl font-bold mt-2 text-gray-500">
            {stats.secondary}
          </div>
        </div>
        <div className="rounded-lg border border-border bg-card p-6">
          <div className="text-sm font-medium text-muted-foreground">Total Records</div>
          <div className="text-3xl font-bold mt-2">{stats.records}</div>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <div data-testid="dns-resolve-card" className="rounded-lg border border-border bg-card p-6 space-y-4">
          <div className="font-medium">Resolve</div>
          <div className="grid gap-2 md:grid-cols-3">
            <div className="space-y-2 md:col-span-2">
              <Label htmlFor="dns-resolve-name">Name to resolve</Label>
              <Input
                id="dns-resolve-name"
                value={resolveName}
                onChange={(e) => setResolveName(e.target.value)}
                placeholder="www.example.com"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="dns-resolve-type">Query type</Label>
              <Gated op={RESOLVE_OP}>
                <select
                  id="dns-resolve-type"
                  className="h-10 w-full rounded-md border border-border bg-background px-2 text-sm"
                  value={resolveType}
                  onChange={(e) => setResolveType(e.target.value)}
                >
                  {QUERY_TYPES.map((t) => (
                    <option key={t} value={t}>
                      {t}
                    </option>
                  ))}
                </select>
              </Gated>
            </div>
          </div>
          <Gated op={RESOLVE_OP}>
            <Button onClick={handleResolve} disabled={!resolveName || resolving}>
              {resolving && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              Resolve
            </Button>
          </Gated>
          {resolveError ? <p className="text-sm text-destructive">{resolveError}</p> : null}
          {answers ? (
            answers.length === 0 ? (
              <p className="text-sm text-muted-foreground">No answers</p>
            ) : (
              <div className="space-y-1">
                {answers.map((a, i) => (
                  <div
                    key={`${a.type}-${a.name}-${a.value}-${i}`}
                    data-testid="dns-resolve-answer"
                    className="grid grid-cols-3 gap-2 font-mono text-sm"
                  >
                    <span>{a.type}</span>
                    <span>{a.name}</span>
                    <span className="break-all">{a.value}</span>
                  </div>
                ))}
              </div>
            )
          ) : null}
        </div>

        <div data-testid="dns-register-card" className="rounded-lg border border-border bg-card p-6 space-y-4">
          <div className="font-medium">Register</div>
          <div className="grid gap-2 md:grid-cols-2">
            <div className="space-y-2">
              <Label htmlFor="dns-register-fqdn">FQDN</Label>
              <Input
                id="dns-register-fqdn"
                value={registerFqdn}
                onChange={(e) => setRegisterFqdn(e.target.value)}
                placeholder="host1.example.com"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="dns-register-ip">IP address</Label>
              <Input
                id="dns-register-ip"
                value={registerIP}
                onChange={(e) => setRegisterIP(e.target.value)}
                placeholder="192.0.2.20"
              />
            </div>
          </div>
          <Gated op={REGISTER_OP}>
            <Button onClick={handleRegister} disabled={!registerFqdn || !registerIP || registering}>
              {registering && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              Register
            </Button>
          </Gated>
        </div>
      </div>

      {loading ? (
        <div className="flex items-center justify-center h-64">
          <RefreshCw className="h-8 w-8 animate-spin text-muted-foreground" />
        </div>
      ) : (
        <DNSZoneTable zones={zones} onRefresh={() => fetchZones()} />
      )}
    </div>
  );
}
