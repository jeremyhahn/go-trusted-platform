'use client';

import { useCallback, useEffect, useState } from 'react';
import { useParams, usePathname, useRouter } from 'next/navigation';
import { ArrowLeft, RefreshCw, ShieldCheck, Terminal } from 'lucide-react';
import type { AttestContainerResponse, Container, ContainerMetrics, ExecContainerResponse } from 'trusted-platform-sdk';
import { isServiceNotConfigured } from 'trusted-platform-sdk';
import { resolveDynamicId } from '@/utils/dynamic-route';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Gated } from '@/components/features/capabilities/gated';
import { ServiceUnavailableState } from '@/components/features/platform';
import { useCompute, useToast } from '@/hooks';
import { useCapabilities } from '@/hooks/use-capabilities';
import { base64ToText } from '@/hooks/use-vtpm-runtime';
import { splitCommand } from '@/lib/command-argv';

const GET_OP = 'GET /api/v1/compute/containers/{id}';
const METRICS_OP = 'GET /api/v1/compute/containers/{id}/metrics';
const EXEC_OP = 'POST /api/v1/compute/containers/{id}/exec';
const ATTEST_OP = 'POST /api/v1/compute/containers/{id}/attest';

function errorText(err: unknown): string {
  if (typeof err === 'string') return err;
  if (err && typeof err === 'object' && 'message' in err && typeof err.message === 'string') {
    return err.message;
  }
  return 'the control plane refused the request';
}

// decodeOutput turns the base64 stdout/stderr of ExecContainer into UTF-8 text.
function decodeOutput(value?: string): string {
  if (!value) return '';
  try {
    return base64ToText(value);
  } catch {
    return value;
  }
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-4 text-sm">
      <span className="text-muted-foreground">{label}</span>
      <span className="font-medium break-all">{children}</span>
    </div>
  );
}

/**
 * ContainerDetailPage shows one container (GetContainer) and its metrics
 * (GetContainerMetrics), runs a command in it (ExecContainer) and asks for a
 * TPM quote of it (AttestContainer), each behind the server's capability
 * gate (#2045). A read whose op is off is never sent.
 */
export default function ContainerDetailPage() {
  const params = useParams();
  const pathname = usePathname();
  const router = useRouter();
  const containerId = resolveDynamicId(params, pathname, 'containers');
  const compute = useCompute();
  const { toast } = useToast();
  const { loading: capsLoading, capability } = useCapabilities();
  const getAnswer = capability(GET_OP);
  const metricsAnswer = capability(METRICS_OP);
  const canGet = !capsLoading && getAnswer.enabled;
  const canMetrics = !capsLoading && metricsAnswer.enabled;

  const [container, setContainer] = useState<Container | null>(null);
  const [metrics, setMetrics] = useState<ContainerMetrics | null>(null);
  const [metricsError, setMetricsError] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [unavailable, setUnavailable] = useState(false);
  const [command, setCommand] = useState('');
  const [workingDir, setWorkingDir] = useState('');
  const [execPending, setExecPending] = useState(false);
  const [execResult, setExecResult] = useState<ExecContainerResponse | null>(null);
  const [attestPending, setAttestPending] = useState(false);
  const [attestResult, setAttestResult] = useState<AttestContainerResponse | null>(null);

  const fail = useCallback(
    (title: string, err: unknown) => {
      toast({ title, description: errorText(err), variant: 'destructive' });
    },
    [toast],
  );

  // Refresh bumps reloadTick; the effect below re-reads on every change.
  const [reloadTick, setReloadTick] = useState(0);

  useEffect(() => {
    if (!containerId) {
      return;
    }
    let cancelled = false;
    const load = async () => {
    if (canGet) {
      try {
        const res = await compute.getContainer(containerId);
        if (cancelled) return;
        if (res.success === false && isServiceNotConfigured(res.error)) {
          setUnavailable(true);
          return;
        }
        if (res.success === false || !res.data?.container) {
          setLoadError(errorText(res.error ?? 'the control plane returned no container'));
        } else {
          setContainer(res.data.container);
          setLoadError(null);
        }
      } catch (err) {
        if (cancelled) return;
        if (isServiceNotConfigured(err)) {
          setUnavailable(true);
          return;
        }
        setLoadError(errorText(err));
      }
    }
    if (canMetrics) {
      try {
        const res = await compute.getContainerMetrics(containerId);
        if (cancelled) return;
        if (res.success === false || !res.data?.metrics) {
          setMetrics(null);
          setMetricsError(errorText(res.error ?? 'the control plane returned no metrics'));
        } else {
          setMetrics(res.data.metrics);
          setMetricsError(null);
        }
      } catch (err) {
        if (cancelled) return;
        // A failed read clears the old readings so stale numbers never show.
        setMetrics(null);
        setMetricsError(errorText(err));
      }
    }
    };
    void load();
    return () => {
      cancelled = true;
    };
  }, [compute, containerId, canGet, canMetrics, reloadTick]);

  const handleRun = async () => {
    let argv: string[];
    try {
      argv = splitCommand(command);
    } catch (err) {
      fail('Exec failed', err);
      return;
    }
    if (argv.length === 0) {
      fail('Exec failed', 'enter a command to run');
      return;
    }
    setExecPending(true);
    try {
      const res = await compute.execContainer({
        id: containerId,
        command: argv,
        workingDir: workingDir.trim() || undefined,
      });
      if (res.success === false || !res.data) {
        fail('Exec failed', res.error ?? 'the control plane returned no result');
        return;
      }
      setExecResult(res.data);
    } catch (err) {
      fail('Exec failed', err);
    } finally {
      setExecPending(false);
    }
  };

  const handleAttest = async () => {
    setAttestPending(true);
    try {
      const res = await compute.attestContainer({ id: containerId });
      if (res.success === false || !res.data) {
        fail('Attestation failed', res.error ?? 'the control plane returned no quote');
        return;
      }
      setAttestResult(res.data);
    } catch (err) {
      fail('Attestation failed', err);
    } finally {
      setAttestPending(false);
    }
  };

  const notConfigured =
    unavailable || (!capsLoading && !getAnswer.enabled && (getAnswer.reason ?? '').startsWith('not-configured'));
  const shownError = containerId ? loadError : 'No container ID in the address';
  const name = container?.config?.name || containerId;
  const attestStatus = attestResult?.status;

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-4">
          <Button variant="ghost" size="icon" onClick={() => router.back()} aria-label="Back">
            <ArrowLeft className="h-4 w-4" />
          </Button>
          <div>
            <h1 className="text-3xl font-bold">{name}</h1>
            <p className="text-muted-foreground mt-1">Container Details</p>
          </div>
        </div>
        <Gated op={GET_OP}>
          <Button variant="outline" onClick={() => setReloadTick((tick) => tick + 1)}>
            <RefreshCw className="mr-2 h-4 w-4" />
            Refresh
          </Button>
        </Gated>
      </div>

      {notConfigured ? (
        <ServiceUnavailableState
          service="Compute"
          description="The compute service is not configured on this node. In this topology, VMs and containers run on compute nodes; this node does not host workloads."
        />
      ) : null}

      <div className="grid gap-6 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Container Information</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4" data-testid="container-info">
            {shownError ? (
              <Alert variant="destructive" data-testid="container-detail-error">
                <AlertDescription>Could not load the container: {shownError}</AlertDescription>
              </Alert>
            ) : !capsLoading && !getAnswer.enabled ? (
              <p className="text-sm text-muted-foreground">{getAnswer.reason}</p>
            ) : !container ? (
              <p className="text-sm text-muted-foreground">Loading…</p>
            ) : (
              <>
                <Row label="Image">{container.config?.image || '-'}</Row>
                <Row label="State">{container.state || '-'}</Row>
                <Row label="Host">{container.hostId || '-'}</Row>
                <Row label="Created">{container.createdAt || '-'}</Row>
                {container.exitCode != null ? <Row label="Exit code">{container.exitCode}</Row> : null}
              </>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Metrics</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4" data-testid="container-metrics">
            {!capsLoading && !metricsAnswer.enabled ? (
              <p className="text-sm text-muted-foreground">{metricsAnswer.reason}</p>
            ) : metricsError ? (
              <p data-testid="container-metrics-error" className="text-sm text-destructive">
                Could not load metrics: {metricsError}
              </p>
            ) : !metrics ? (
              <p className="text-sm text-muted-foreground">No metrics</p>
            ) : (
              <>
                <Row label="CPU">{`${metrics.cpuUsagePercent}%`}</Row>
                <Row label="Memory">{`${metrics.memoryUsedMb} / ${metrics.memoryLimitMb} MB`}</Row>
                <Row label="Network RX / TX">{`${metrics.networkRxBytes} / ${metrics.networkTxBytes} B`}</Row>
                <Row label="Uptime">{`${metrics.uptimeSeconds} s`}</Row>
              </>
            )}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Terminal className="h-5 w-5" />
            Exec
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-4 md:grid-cols-[1fr_1fr_auto] md:items-end">
            <div className="space-y-1">
              <label htmlFor="container-exec-command" className="text-sm font-medium">
                Command
              </label>
              <input
                id="container-exec-command"
                className="w-full rounded-md border bg-background px-3 py-2 font-mono text-sm"
                value={command}
                onChange={(e) => setCommand(e.target.value)}
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="container-exec-workdir" className="text-sm font-medium">
                Working directory
              </label>
              <input
                id="container-exec-workdir"
                className="w-full rounded-md border bg-background px-3 py-2 font-mono text-sm"
                value={workingDir}
                onChange={(e) => setWorkingDir(e.target.value)}
              />
            </div>
            <Gated op={EXEC_OP}>
              <Button onClick={() => void handleRun()} disabled={execPending}>
                Run
              </Button>
            </Gated>
          </div>
          {execResult ? (
            <div className="space-y-2" data-testid="container-exec-output">
              <p className="text-sm text-muted-foreground">Exit code {execResult.exitCode ?? 0}</p>
              <pre className="whitespace-pre-wrap rounded-md bg-muted p-3 font-mono text-xs">
                {decodeOutput(execResult.stdout)}
                {decodeOutput(execResult.stderr)}
              </pre>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row items-center justify-between">
          <CardTitle className="flex items-center gap-2">
            <ShieldCheck className="h-5 w-5" />
            Attestation
          </CardTitle>
          <Gated op={ATTEST_OP}>
            <Button variant="outline" size="sm" onClick={() => void handleAttest()} disabled={attestPending}>
              Attest
            </Button>
          </Gated>
        </CardHeader>
        <CardContent>
          {!attestResult ? (
            <p className="text-sm text-muted-foreground">
              Request a TPM quote of this container. The server takes it from its own evidence; it is not bound to a
              nonce from this page.
            </p>
          ) : (
            <div className="space-y-2" data-testid="container-attest-result">
              <Row label="Status">
                {attestStatus ? attestStatus.message || (attestStatus.success ? 'success' : 'failed') : '-'}
              </Row>
              <Row label="Verified">{attestResult.verified ? 'yes' : 'no'}</Row>
              {(attestResult.pcrValues ?? []).map((pcr) => (
                <Row key={`${pcr.bank}-${pcr.index}`} label={`PCR ${pcr.index} (${pcr.bank})`}>
                  <span className="font-mono">{pcr.value}</span>
                </Row>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
