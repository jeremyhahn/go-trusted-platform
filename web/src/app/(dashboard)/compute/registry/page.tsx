"use client";

import * as React from "react";
import { RefreshCw, Trash2, Loader2, Search } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import { Button } from "@/components/ui/button";
import { Gated } from "@/components/features/capabilities/gated";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Badge } from "@/components/ui/badge";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { useRegistry, useToast } from "@/hooks";
import type { RegistryHealthCode, UseRegistryResult } from "@/hooks";
import { REGISTRY_IMAGE_PAGE, type RegistryInspection } from "@/hooks/use-registry";
import { useCapabilities } from "@/hooks/use-capabilities";

/** The server ops each registry control is gated on (#2063, #1665). */
const REGISTRY_OPS = {
  list: "GET /api/v1/compute/images",
  inspect: "GET /api/v1/compute/images/{repository:.+}",
  status: "GET /api/v1/compute/images/status",
  tags: "GET /v2/{name:.+}/tags/list",
  deleteManifest: "DELETE /v2/{name:.+}/manifests/{reference}",
} as const;

/** Images per page of the Images card. */
/** gateAttrs marks a non-control region (a card) the way <Gated> marks a control. */
function gateAttrs(op: string, answer: { enabled: boolean; reason?: string }) {
  return {
    "data-capability-op": op,
    "data-capability-enabled": answer.enabled ? "true" : "false",
    title: answer.enabled ? undefined : answer.reason,
  };
}

function ImageDetail({ inspection }: { inspection: RegistryInspection }) {
  const { detail, error, isLoading } = inspection;
  // The registry's Inspect may not report signatures at all: absent is
  // "unknown", not "none".
  const signatures = detail?.Signatures;
  const scan = detail?.ScanResult ?? null;
  return (
    <Card data-testid="registry-image-detail">
      <CardHeader>
        <CardTitle>
          {inspection.repository}:{inspection.tag}
        </CardTitle>
        <CardDescription>Signatures, scan result and tags.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        {isLoading ? (
          <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
        ) : error ? (
          <p className="text-destructive">Inspect failed: {error}</p>
        ) : detail ? (
          <>
            <div>
              <h3 className="font-medium mb-1">Tags</h3>
              <div className="flex flex-wrap gap-1">
                {(detail.Tags ?? []).map((t) => (
                  <Badge key={t} variant="secondary">
                    {t}
                  </Badge>
                ))}
              </div>
            </div>
            <div>
              <h3 className="font-medium mb-1">Signatures</h3>
              {signatures == null ? (
                <p className="text-muted-foreground" data-testid="registry-signatures-unavailable">
                  Signature information is not available from the registry.
                </p>
              ) : signatures.length === 0 ? (
                <p className="text-muted-foreground">No signatures.</p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Signer</TableHead>
                      <TableHead>Key</TableHead>
                      <TableHead>Algorithm</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {signatures.map((s, i) => (
                      <TableRow key={`${s.KeyID ?? ""}-${i}`}>
                        <TableCell>{s.Signer || "—"}</TableCell>
                        <TableCell className="font-mono">{s.KeyID || "—"}</TableCell>
                        <TableCell>{s.Algorithm || "—"}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </div>
            <div>
              <h3 className="font-medium mb-1">Scan result</h3>
              {scan ? (
                <dl className="grid grid-cols-2 gap-2 max-w-md">
                  <dt className="text-muted-foreground">Scanner</dt>
                  <dd>{scan.Scanner || "—"}</dd>
                  <dt className="text-muted-foreground">Critical</dt>
                  <dd data-testid="scan-critical">{scan.CriticalCount ?? 0}</dd>
                  <dt className="text-muted-foreground">High</dt>
                  <dd data-testid="scan-high">{scan.HighCount ?? 0}</dd>
                  <dt className="text-muted-foreground">Medium</dt>
                  <dd data-testid="scan-medium">{scan.MediumCount ?? 0}</dd>
                  <dt className="text-muted-foreground">Low</dt>
                  <dd data-testid="scan-low">{scan.LowCount ?? 0}</dd>
                </dl>
              ) : (
                <p className="text-muted-foreground">Not scanned.</p>
              )}
            </div>
          </>
        ) : null}
      </CardContent>
    </Card>
  );
}

type InspectDetail = Awaited<ReturnType<UseRegistryResult["inspect"]>>;

/** dash shows "-" for a missing field. */
function dash(v: string | number | undefined | null): string {
  return v === undefined || v === null || v === "" ? "-" : String(v);
}

const HEALTH_LABEL: Record<RegistryHealthCode, string> = {
  0: "Unknown",
  1: "Healthy",
  2: "Degraded",
  3: "Unhealthy",
};

function healthVariant(
  h: RegistryHealthCode,
): "default" | "secondary" | "destructive" {
  if (h === 1) return "default";
  if (h === 3) return "destructive";
  return "secondary";
}

/** InspectPanel shows one tag's image detail; missing fields show "-". */
function InspectPanel({
  name,
  tag,
  detail,
  onClose,
}: {
  name: string;
  tag: string;
  detail: InspectDetail;
  onClose: () => void;
}) {
  const artifact = detail.Artifact ?? null;
  const manifest = artifact?.Manifest ?? null;
  const scan = detail.ScanResult ?? null;
  const signatures = detail.Signatures ?? [];
  const platform =
    artifact?.OS || artifact?.Architecture
      ? `${artifact?.OS ?? "-"}/${artifact?.Architecture ?? "-"}`
      : "-";
  const size = artifact?.Size;
  return (
    <section
      data-testid="registry-inspect-panel"
      className="mt-4 rounded-md border p-4 space-y-2"
    >
      <div className="flex items-center justify-between">
        <h3 className="font-mono text-sm font-medium">
          {name}:{tag}
        </h3>
        <Button variant="outline" size="sm" onClick={onClose}>
          Close
        </Button>
      </div>
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
        <dt className="text-muted-foreground">Digest</dt>
        <dd data-testid="registry-inspect-digest" className="font-mono break-all">
          {dash(artifact?.Digest)}
        </dd>
        <dt className="text-muted-foreground">Media type</dt>
        <dd>{dash(manifest?.MediaType)}</dd>
        <dt className="text-muted-foreground">Size</dt>
        <dd>{size === undefined || size === null ? "-" : `${size} bytes`}</dd>
        <dt className="text-muted-foreground">Layers</dt>
        <dd data-testid="registry-inspect-layers">
          {manifest?.Layers?.length ?? 0}
        </dd>
        <dt className="text-muted-foreground">Platform</dt>
        <dd>{platform}</dd>
        <dt className="text-muted-foreground">Pushed</dt>
        <dd>{dash(artifact?.PushedAt)}</dd>
        <dt className="text-muted-foreground">Tags</dt>
        <dd>{detail.Tags?.length ? detail.Tags.join(", ") : "-"}</dd>
        <dt className="text-muted-foreground">Signatures</dt>
        <dd>
          {signatures.length}
          {signatures.length > 0
            ? ` (${signatures.map((s) => dash(s.Signer)).join(", ")})`
            : null}
        </dd>
        <dt className="text-muted-foreground">Vulnerabilities</dt>
        <dd>
          {scan
            ? `Critical ${scan.CriticalCount ?? 0}, High ${scan.HighCount ?? 0}, Medium ${scan.MediumCount ?? 0}, Low ${scan.LowCount ?? 0}`
            : "Not scanned"}
        </dd>
      </dl>
    </section>
  );
}

/**
 * Container registry page: registry status, the tags of a repository
 * (OCI tags/list), image inspection per tag (RegistryService.inspect) and
 * manifest deletion behind a confirm dialog.
 */
export default function RegistryPage() {
  const { toast } = useToast();
  const { capability } = useCapabilities();
  const statusCap = capability(REGISTRY_OPS.status);
  const listCap = capability(REGISTRY_OPS.list);
  const {
    status,
    statusError,
    isStatusLoading,
    refetchStatus,
    tags,
    tagsError,
    isTagsLoading,
    listTags,
    deleteManifest,
    inspect,
    images,
    imagesError,
    isImagesLoading,
    listImages,
    inspection,
    inspectImage,
  } = useRegistry({ statusEnabled: statusCap.enabled, imagesEnabled: listCap.enabled });
  // A manifest delete is offered only once the status read confirms the
  // registry is writable: pending, refused or gated-off status keeps it off.
  const writable =
    statusCap.enabled && !isStatusLoading && !statusError && status?.ReadOnly === false;
  const deleteTitle = writable
    ? "Delete manifest"
    : status?.ReadOnly === true
      ? "The registry is read-only"
      : "The registry status is not confirmed";
  const [filter, setFilter] = React.useState("");
  // The repository of the last submitted Filter; Previous/Next page with it,
  // never with the input draft the user has not submitted.
  const [appliedFilter, setAppliedFilter] = React.useState("");
  const [offset, setOffset] = React.useState(0);

  const showImages = (repo: string, nextOffset: number) => {
    setOffset(nextOffset);
    void listImages(repo, { limit: REGISTRY_IMAGE_PAGE, offset: nextOffset });
  };

  // The Previous/Next row; an empty page past the first keeps it so the user
  // can page back. Next stays off on a short page.
  const pagination = (count: number) => (
    <div className="flex gap-2 justify-end mt-2">
      <Gated op={REGISTRY_OPS.list}>
        <Button
          variant="outline"
          size="sm"
          disabled={offset === 0}
          onClick={() => showImages(appliedFilter, Math.max(0, offset - REGISTRY_IMAGE_PAGE))}
        >
          Previous
        </Button>
      </Gated>
      <Gated op={REGISTRY_OPS.list}>
        <Button
          variant="outline"
          size="sm"
          disabled={count < REGISTRY_IMAGE_PAGE}
          onClick={() => showImages(appliedFilter, offset + REGISTRY_IMAGE_PAGE)}
        >
          Next
        </Button>
      </Gated>
    </div>
  );

  const onFilter = (e: React.FormEvent) => {
    e.preventDefault();
    const value = filter.trim();
    setAppliedFilter(value);
    showImages(value, 0);
  };
  const [repository, setRepository] = React.useState("");
  const [pending, setPending] = React.useState<string | null>(null);
  const [isDeleting, setDeleting] = React.useState(false);
  const [inspected, setInspected] = React.useState<{
    name: string;
    tag: string;
    detail: InspectDetail;
  } | null>(null);
  const [inspectError, setInspectError] = React.useState<{
    name: string;
    tag: string;
    message: string;
  } | null>(null);
  const [inspecting, setInspecting] = React.useState<string | null>(null);
  // Bumped by a new list or a closed panel: an inspect reply started under an
  // older generation belongs to superseded inputs and is dropped.
  const inspectGeneration = React.useRef(0);

  const onList = (e: React.FormEvent) => {
    e.preventDefault();
    const name = repository.trim();
    inspectGeneration.current++;
    setInspected(null);
    setInspectError(null);
    setInspecting(null);
    if (name) void listTags(name);
  };

  const onCloseInspect = () => {
    inspectGeneration.current++;
    setInspected(null);
  };

  const onInspect = async (name: string, tag: string) => {
    const gen = ++inspectGeneration.current;
    setInspecting(tag);
    try {
      const detail = await inspect(name, tag);
      if (gen !== inspectGeneration.current) return;
      setInspected({ name, tag, detail });
      setInspectError(null);
    } catch (e: unknown) {
      if (gen !== inspectGeneration.current) return;
      setInspected(null);
      setInspectError({
        name,
        tag,
        message: e instanceof Error ? e.message : String(e),
      });
    } finally {
      if (gen === inspectGeneration.current) setInspecting(null);
    }
  };

  const onConfirmDelete = async () => {
    if (!tags || !pending || !writable) return;
    const ref = `${tags.name}:${pending}`;
    setDeleting(true);
    try {
      await deleteManifest(tags.name, pending);
      toast({ title: "Manifest deleted", description: ref });
    } catch (e: unknown) {
      toast({
        title: "Delete failed",
        description: e instanceof Error ? e.message : String(e),
        variant: "destructive",
      });
    } finally {
      setDeleting(false);
      setPending(null);
    }
  };

  return (
    <div className="container mx-auto py-6 space-y-6">
      <PageHeader
        title="Container Registry"
        description="Registry status, repository tags and manifests"
      >
        <Gated op={REGISTRY_OPS.status}>
          <Button
            variant="outline"
            size="sm"
            onClick={() => void refetchStatus()}
            disabled={isStatusLoading}
          >
            <RefreshCw className="h-4 w-4 mr-2" />
            Refresh
          </Button>
        </Gated>
      </PageHeader>

      <Card data-testid="registry-status" {...gateAttrs(REGISTRY_OPS.status, statusCap)}>
        <CardHeader>
          <CardTitle>Status</CardTitle>
        </CardHeader>
        <CardContent>
          {!statusCap.enabled ? (
            <p className="text-sm text-muted-foreground">
              Status is not available: {statusCap.reason}
            </p>
          ) : isStatusLoading ? (
            <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
          ) : statusError ? (
            <p className="text-sm text-destructive">
              Failed to load status: {statusError}
            </p>
          ) : status ? (
            <dl className="grid grid-cols-2 gap-2 text-sm max-w-md">
              <dt className="text-muted-foreground">Health</dt>
              <dd>
                <Badge variant={healthVariant(status.Health)}>
                  {HEALTH_LABEL[status.Health] ?? HEALTH_LABEL[0]}
                </Badge>
              </dd>
              <dt className="text-muted-foreground">Version</dt>
              <dd className="font-mono">{status.Version || "—"}</dd>
              <dt className="text-muted-foreground">Mode</dt>
              <dd>{status.ReadOnly ? "Read-only" : "Read-write"}</dd>
              <dt className="text-muted-foreground">Components</dt>
              <dd data-testid="registry-components">
                {status.Components && status.Components.length > 0 ? (
                  <ul className="space-y-1">
                    {status.Components.map((c, i) => {
                      const code = c.Status ?? 0;
                      return (
                        <li
                          key={c.Name ?? i}
                          className="flex flex-wrap items-center gap-2"
                        >
                          <span className="font-mono">{dash(c.Name)}</span>
                          <Badge variant={healthVariant(code)}>
                            {HEALTH_LABEL[code] ?? HEALTH_LABEL[0]}
                          </Badge>
                          <span className="text-muted-foreground">
                            {dash(c.Message)}
                          </span>
                        </li>
                      );
                    })}
                  </ul>
                ) : (
                  <span className="text-muted-foreground">
                    No components reported
                  </span>
                )}
              </dd>
              <dt className="text-muted-foreground">Last updated</dt>
              <dd className="font-mono">{dash(status.Timestamp)}</dd>
            </dl>
          ) : null}
        </CardContent>
      </Card>

      <Card data-testid="registry-images" {...gateAttrs(REGISTRY_OPS.list, listCap)}>
        <CardHeader>
          <CardTitle>Images</CardTitle>
          <CardDescription>
            Stored images; inspect one for its signatures, scan result and tags.
          </CardDescription>
          <form onSubmit={onFilter} className="flex gap-2 mt-2 max-w-md">
            <Input
              aria-label="Repository filter"
              placeholder="Filter by repository"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
            <Gated op={REGISTRY_OPS.list}>
              <Button type="submit" variant="outline" disabled={isImagesLoading}>
                <Search className="h-4 w-4 mr-2" />
                Filter
              </Button>
            </Gated>
          </form>
        </CardHeader>
        <CardContent>
          {!listCap.enabled ? (
            <p className="text-sm text-muted-foreground">
              The image list is not available: {listCap.reason}
            </p>
          ) : isImagesLoading ? (
            <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
          ) : imagesError ? (
            <p className="text-sm text-destructive">
              Failed to list images: {imagesError}
            </p>
          ) : images === null ? null : images.length === 0 ? (
            <>
              <p className="text-sm text-muted-foreground py-8 text-center">
                No images.
              </p>
              {offset > 0 ? pagination(0) : null}
            </>
          ) : (
            <>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Repository</TableHead>
                    <TableHead>Tag</TableHead>
                    <TableHead>Digest</TableHead>
                    <TableHead>Size</TableHead>
                    <TableHead className="w-24" />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {images.map((image) => {
                    const ref = `${image.repository}:${image.tag}`;
                    return (
                      <TableRow key={`${ref}@${image.digest ?? ""}`}>
                        <TableCell className="font-mono">{image.repository}</TableCell>
                        <TableCell>
                          <Badge variant="secondary">{image.tag}</Badge>
                        </TableCell>
                        <TableCell className="font-mono text-xs break-all">
                          {image.digest || "—"}
                        </TableCell>
                        <TableCell>{image.size} B</TableCell>
                        <TableCell>
                          <Gated op={REGISTRY_OPS.inspect}>
                            <Button
                              variant="outline"
                              size="sm"
                              aria-label={`Inspect ${ref}`}
                              onClick={() => void inspectImage(image.repository, image.tag)}
                            >
                              Inspect
                            </Button>
                          </Gated>
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
              {pagination(images.length)}
            </>
          )}
        </CardContent>
      </Card>

      {inspection ? <ImageDetail inspection={inspection} /> : null}

      <Card data-testid="registry-tags">
        <CardHeader>
          <CardTitle>Tags</CardTitle>
          <CardDescription>
            List the tags of a repository, then delete a manifest by tag.
          </CardDescription>
          <form onSubmit={onList} className="flex gap-2 mt-2 max-w-md">
            <Input
              aria-label="Repository"
              placeholder="Repository, for example team/app"
              value={repository}
              onChange={(e) => setRepository(e.target.value)}
            />
            <Gated op={REGISTRY_OPS.tags}>
              <Button type="submit" disabled={isTagsLoading || !repository.trim()}>
                <Search className="h-4 w-4 mr-2" />
                List tags
              </Button>
            </Gated>
          </form>
        </CardHeader>
        <CardContent>
          {isTagsLoading ? (
            <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
          ) : tagsError ? (
            <p className="text-sm text-destructive">
              Failed to list tags: {tagsError}
            </p>
          ) : tags === null ? null : tags.tags.length === 0 ? (
            <p className="text-sm text-muted-foreground py-8 text-center">
              {tags.name} has no tags.
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Repository</TableHead>
                  <TableHead>Tag</TableHead>
                  <TableHead className="w-24" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {tags.tags.map((tag) => (
                  <TableRow key={tag}>
                    <TableCell className="font-mono">{tags.name}</TableCell>
                    <TableCell>
                      <Badge variant="secondary">{tag}</Badge>
                    </TableCell>
                    <TableCell>
                      <Gated op={REGISTRY_OPS.inspect}>
                        <Button
                          variant="ghost"
                          size="icon"
                          onClick={() => void onInspect(tags.name, tag)}
                          disabled={inspecting !== null}
                          aria-label={`Inspect ${tag}`}
                          title="Inspect image"
                        >
                          <Search className="h-4 w-4" />
                        </Button>
                      </Gated>
                      <Gated op={REGISTRY_OPS.deleteManifest}>
                        <Button
                          variant="ghost"
                          size="icon"
                          onClick={() => setPending(tag)}
                          aria-label={`Delete ${tag}`}
                          disabled={!writable}
                          title={deleteTitle}
                        >
                          <Trash2 className="h-4 w-4" />
                        </Button>
                      </Gated>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
          {tags && inspectError ? (
            <p
              data-testid="registry-inspect-error"
              className="text-sm text-destructive mt-4"
            >
              Failed to inspect {inspectError.name}:{inspectError.tag}:{" "}
              {inspectError.message}
            </p>
          ) : null}
          {tags && inspected ? (
            <InspectPanel
              name={inspected.name}
              tag={inspected.tag}
              detail={inspected.detail}
              onClose={onCloseInspect}
            />
          ) : null}
        </CardContent>
      </Card>

      <Dialog
        open={pending !== null}
        onOpenChange={(open) => {
          if (!open && !isDeleting) setPending(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Delete manifest</DialogTitle>
            <DialogDescription>
              Delete {tags?.name}:{pending}? This cannot be undone.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => setPending(null)}
              disabled={isDeleting}
            >
              Cancel
            </Button>
            <Button
              variant="destructive"
              onClick={() => void onConfirmDelete()}
              disabled={isDeleting}
            >
              Delete
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
