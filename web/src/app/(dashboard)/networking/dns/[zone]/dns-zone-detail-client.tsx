'use client';

import { useState } from 'react';
import { useParams, usePathname, useRouter } from 'next/navigation';
import { resolveDynamicId } from '@/utils/dynamic-route';
import { ArrowLeft, Plus, RefreshCw, Download, Upload } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { DNSRecordTable } from '@/components/features/networking/dns-record-table';
import { DNSRecordForm } from '@/components/features/networking/dns-record-form';
import { useDNS, useApi, useToast } from '@/hooks';
import { DNSZoneEditDialog } from '@/components/features/networking/dns-zone-edit-dialog';
import type { DNSZoneDetail, DNSRecord } from '@/types/infrastructure';
import type {
  GetDNSSECStatusResponse,
  GetZoneResponse,
  ListRecordsRequest,
  ListRecordsResponse,
} from 'trusted-platform-sdk';
import { readWireRecord, readZoneDetail } from '@/lib/dns-wire';
import { Gated } from '@/components/features/capabilities/gated';
import { useCapabilities } from '@/hooks/use-capabilities';

const RECORDS_OP = 'GET /api/v1/dns/zones/{zone}/records';
const DNSSEC_OP = 'GET /api/v1/dns/zones/{zone}/dnssec';
const SIGN_OP = 'POST /api/v1/dns/zones/{zone}/sign';
const ADD_RECORD_OP = 'POST /api/v1/dns/zones/{zone}/records';
// Only types the SDK's RECORD_TYPE_PROTO_NAMES encodes (the proto RecordType enum).
const RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SRV', 'CAA', 'TLSA'];

export default function DNSZoneDetailPage() {
  const params = useParams();
  const pathname = usePathname();
  const router = useRouter();
  const [formOpen, setFormOpen] = useState(false);
  const [editingRecord, setEditingRecord] = useState<DNSRecord | undefined>();
  const { toast } = useToast();
  const dns = useDNS();

  const zoneName = resolveDynamicId(params, pathname, 'dns', 'zone');

  // Fetch zone data and transform to UI format
  const {
    data: zoneResponse,
    isLoading,
    refetch: fetchZone,
  } = useApi<GetZoneResponse>(() => dns.getZone(zoneName), [zoneName]);

  // Transform the SDK Zone to the UI DNSZoneDetail format. The api-client
  // unwraps the {payload} envelope, so `zoneResponse` is the protojson
  // GetZoneResponse and the zone is its `zone` field (#445).
  const zone: DNSZoneDetail | null = zoneResponse?.zone ? readZoneDetail(zoneResponse.zone) : null;

  // #2060: records with a type filter, DNSSEC status and Sign zone, each behind its op.
  const { loading: capsLoading, capability } = useCapabilities();
  const recordsCap = capability(RECORDS_OP);
  const dnssecCap = capability(DNSSEC_OP);
  const [recordType, setRecordType] = useState('');
  const [signing, setSigning] = useState(false);
  const {
    data: recordsData,
    error: recordsError,
    isLoading: recordsLoading,
    refetch: fetchRecords,
  } = useApi<ListRecordsResponse>(
    () =>
      dns.listRecords({
        zoneName,
        type: recordType ? (`RECORD_TYPE_${recordType}` as ListRecordsRequest['type']) : undefined,
      }),
    [zoneName, recordType],
    { enabled: !capsLoading && recordsCap.enabled && !!zoneName },
  );
  const {
    data: dnssecData,
    error: dnssecError,
    refetch: fetchDNSSEC,
  } = useApi<GetDNSSECStatusResponse>(() => dns.getDNSSECStatus(zoneName), [zoneName], {
    enabled: !capsLoading && dnssecCap.enabled && !!zoneName,
  });
  const recordRows = (recordsData?.records ?? []).map(readWireRecord);
  const dnssec = dnssecData?.status;

  // Refresh, the record table's refresh and a record save re-read the zone
  // and, when its op is on, the records list.
  const refreshAll = () => {
    fetchZone();
    if (!capsLoading && recordsCap.enabled) fetchRecords();
  };

  const handleSign = async () => {
    if (!window.confirm(`Sign zone ${zoneName}? This publishes DNSSEC keys and signatures.`)) {
      return;
    }
    setSigning(true);
    try {
      const res = await dns.signZone(zoneName);
      if (res.error) {
        throw new Error(res.error.message);
      }
      toast({ title: 'Zone signed', variant: 'success' });
      fetchDNSSEC();
    } catch (err) {
      toast({
        title: 'Failed to sign zone',
        description: err instanceof Error ? err.message : 'Unknown error',
        variant: 'destructive',
      });
    } finally {
      setSigning(false);
    }
  };

  const handleEdit = (record: DNSRecord) => {
    setEditingRecord(record);
    setFormOpen(true);
  };

  const handleFormClose = (open: boolean) => {
    setFormOpen(open);
    if (!open) {
      setEditingRecord(undefined);
    }
  };

  if (isLoading || !zone) {
    return (
      <div className="flex items-center justify-center h-64">
        <RefreshCw className="h-8 w-8 animate-spin text-muted-foreground" />
      </div>
    );
  }

  const recordsByType = zone.records.reduce(
    (acc, record) => {
      acc[record.type] = (acc[record.type] || 0) + 1;
      return acc;
    },
    {} as Record<string, number>
  );

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-4">
          <Button variant="ghost" size="icon" onClick={() => router.back()}>
            <ArrowLeft className="h-4 w-4" />
          </Button>
          <div>
            <h1 className="text-3xl font-bold font-mono">{zone.name}</h1>
            <p className="text-muted-foreground mt-1">DNS Zone Details</p>
          </div>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="icon" aria-label="Refresh" onClick={refreshAll} disabled={isLoading}>
            <RefreshCw className={`h-4 w-4 ${isLoading ? 'animate-spin' : ''}`} />
          </Button>
          <Button variant="outline">
            <Download className="mr-2 h-4 w-4" />
            Export
          </Button>
          <Button variant="outline">
            <Upload className="mr-2 h-4 w-4" />
            Import
          </Button>
          <DNSZoneEditDialog zoneName={zoneName} ttl={zone.ttl} onSaved={() => void fetchZone()} />
          <Gated op={ADD_RECORD_OP}>
            <Button onClick={() => setFormOpen(true)}>
              <Plus className="mr-2 h-4 w-4" />
              Add Record
            </Button>
          </Gated>
        </div>
      </div>

      <div className="grid gap-6 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Zone Information</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">Type</span>
              <Badge
                variant="outline"
                className={
                  zone.type === 'primary'
                    ? 'bg-blue-500/10 text-blue-500 border-blue-500/20'
                    : 'bg-gray-500/10 text-gray-500 border-gray-500/20'
                }
              >
                {zone.type}
              </Badge>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">Serial</span>
              <span className="font-mono">{zone.serial}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">Refresh</span>
              <span className="font-mono">{zone.refresh}s</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">Retry</span>
              <span className="font-mono">{zone.retry}s</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">Expire</span>
              <span className="font-mono">{zone.expire}s</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">TTL</span>
              <span className="font-mono">{zone.ttl}s</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">Admin Email</span>
              <span className="font-mono text-sm">{zone.adminEmail}</span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Record Statistics</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">Total Records</span>
              <span className="text-2xl font-bold">{zone.recordCount}</span>
            </div>
            <div className="space-y-2">
              {Object.entries(recordsByType).map(([type, count]) => (
                <div key={type} className="flex items-center justify-between">
                  <span className="text-sm font-medium">{type} Records</span>
                  <span className="font-medium">{count}</span>
                </div>
              ))}
            </div>
            <div className="pt-4 border-t border-border">
              <div className="text-sm text-muted-foreground">Nameservers</div>
              <div className="mt-2 space-y-1">
                {zone.nameservers.map((ns, index) => (
                  <div key={index} className="font-mono text-sm">
                    {ns}
                  </div>
                ))}
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>DNS Records</CardTitle>
        </CardHeader>
        <CardContent>
          <DNSRecordTable
            zoneName={zoneName}
            records={zone.records}
            onRefresh={refreshAll}
            onEdit={handleEdit}
          />
        </CardContent>
      </Card>

      <Card data-testid="dns-records-card">
        <CardHeader className="flex flex-row items-center justify-between space-y-0">
          <CardTitle>Records from the server</CardTitle>
          <div className="flex items-center gap-2">
            <label htmlFor="dns-record-type" className="text-sm text-muted-foreground">
              Record type
            </label>
            <Gated op={RECORDS_OP}>
              <select
                id="dns-record-type"
                className="rounded-md border border-border bg-background px-2 py-1 text-sm"
                value={recordType}
                onChange={(e) => setRecordType(e.target.value)}
              >
                <option value="">All</option>
                {RECORD_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </Gated>
          </div>
        </CardHeader>
        <CardContent>
          {!capsLoading && !recordsCap.enabled ? (
            <p className="text-sm text-muted-foreground">{recordsCap.reason}</p>
          ) : recordsError ? (
            <p className="text-sm text-destructive">{recordsError.message}</p>
          ) : recordsLoading ? (
            <RefreshCw className="h-4 w-4 animate-spin text-muted-foreground" />
          ) : recordRows.length === 0 ? (
            <p className="text-sm text-muted-foreground">No records</p>
          ) : (
            <div className="space-y-1">
              {recordRows.map((r, i) => (
                <div
                  key={`${r.type}-${r.name}-${r.value}-${i}`}
                  data-testid="dns-record-row"
                  className="grid grid-cols-4 gap-2 font-mono text-sm"
                >
                  <span>{r.type}</span>
                  <span>{r.name}</span>
                  <span className="col-span-1 break-all">{r.value}</span>
                  <span>{r.ttl !== undefined ? `${r.ttl}s` : ''}</span>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Card data-testid="dns-dnssec-card">
        <CardHeader className="flex flex-row items-center justify-between space-y-0">
          <CardTitle>DNSSEC</CardTitle>
          <Gated op={SIGN_OP}>
            <Button variant="outline" onClick={handleSign} disabled={signing}>
              Sign zone
            </Button>
          </Gated>
        </CardHeader>
        <CardContent className="space-y-2">
          {!capsLoading && !dnssecCap.enabled ? (
            <p className="text-sm text-muted-foreground">{dnssecCap.reason}</p>
          ) : dnssecError ? (
            <p className="text-sm text-destructive">{dnssecError.message}</p>
          ) : dnssec ? (
            <>
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">State</span>
                <Badge variant="outline">{dnssec.zoneSigned ? 'Signed' : 'Unsigned'}</Badge>
              </div>
              {dnssec.algorithm ? (
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground">Algorithm</span>
                  <span className="font-mono text-sm">{dnssec.algorithm}</span>
                </div>
              ) : null}
            </>
          ) : null}
        </CardContent>
      </Card>

      <DNSRecordForm
        zoneName={zoneName}
        open={formOpen}
        onOpenChange={handleFormClose}
        onSuccess={refreshAll}
        record={editingRecord}
      />
    </div>
  );
}
