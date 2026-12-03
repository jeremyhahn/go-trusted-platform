'use client';

/**
 * IAM Tenants Page (#2053)
 *
 * Lists, creates and deletes IAM tenants. Connects to:
 * - GET /api/v1/iam/tenants
 * - POST /api/v1/iam/tenants
 * - DELETE /api/v1/iam/tenants/{tenant}
 * Each control sits behind its op's capability gate; delete asks first.
 */

import React from 'react';
import { useIAM, useApi, useToast } from '@/hooks';
import { useCapabilities } from '@/hooks/use-capabilities';
import { Gated } from '@/components/features/capabilities/gated';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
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
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { AlertCircle, Building2, Loader2, Trash2 } from 'lucide-react';

const LIST_OP = 'GET /api/v1/iam/tenants';
const CREATE_OP = 'POST /api/v1/iam/tenants';
const DELETE_OP = 'DELETE /api/v1/iam/tenants/{tenant}';

const TENANT_PAGE_SIZE = 50;

type TenantList = NonNullable<
  Awaited<ReturnType<ReturnType<typeof useIAM>['listTenants']>>['data']
>['tenants'];

function failureMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (err !== null && typeof err === 'object' && typeof (err as { message?: unknown }).message === 'string') {
    return (err as { message: string }).message;
  }
  return 'Request failed';
}

/**
 * Tenants list page component
 */
export default function TenantsPage() {
  const iam = useIAM();
  const { toast } = useToast();
  const { loading: capsLoading, capability } = useCapabilities();
  const listCap = capability(LIST_OP);

  // The server pages with limit/offset (default limit 50): the page loads one
  // page at a time and Previous/Next move the offset, so a large tenant list
  // is never fetched whole.
  const [offset, setOffset] = React.useState(0);
  // Each page is kept with the offset that fetched it: useApi keeps the
  // previous page while the next one loads, so the range, the pager and the
  // row actions follow the rows on screen, never the requested offset.
  const { data, isLoading, isFetching, error, refetch } = useApi(
    async () => {
      const requested = offset;
      const res = await iam.listTenants({ pageSize: TENANT_PAGE_SIZE, offset: requested });
      return res.success && res.data ? { ...res, data: { ...res.data, requestedOffset: requested } } : res;
    },
    [offset],
    { enabled: !capsLoading && listCap.enabled }
  );
  const shownOffset = (data as { requestedOffset?: number } | undefined)?.requestedOffset ?? 0;
  // A page is in flight: paging and row actions hold until it arrives.
  const pageBusy = isFetching || shownOffset !== offset;

  const [newId, setNewId] = React.useState('');
  const [newName, setNewName] = React.useState('');
  const [creating, setCreating] = React.useState(false);
  const [toDelete, setToDelete] = React.useState<string | null>(null);
  const [deleting, setDeleting] = React.useState(false);

  const tenants: TenantList = data?.tenants || [];
  // A server without a total still pages: a full page means there may be more.
  // The SDK normalises the server's int64 total (a decimal string on the
  // wire) to a number.
  const total = typeof data?.total === 'number' ? Math.max(data.total, shownOffset + tenants.length) : undefined;
  const hasPrevious = shownOffset > 0;
  const hasNext =
    total !== undefined ? shownOffset + tenants.length < total : tenants.length === TENANT_PAGE_SIZE;

  const onCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    try {
      // The SDK returns error responses rather than throwing.
      const res = await iam.createTenant({ id: newId, name: newName });
      if (res.error) {
        toast({ title: 'Create tenant failed', description: failureMessage(res.error), variant: 'destructive' });
        return;
      }
      toast({ title: 'Tenant created', description: newId });
      setNewId('');
      setNewName('');
      refetch();
    } catch (err) {
      toast({ title: 'Create tenant failed', description: failureMessage(err), variant: 'destructive' });
    } finally {
      setCreating(false);
    }
  };

  const onConfirmDelete = async () => {
    if (!toDelete) return;
    setDeleting(true);
    try {
      const res = await iam.deleteTenant(toDelete);
      if (res.error) {
        toast({ title: 'Delete tenant failed', description: failureMessage(res.error), variant: 'destructive' });
        return;
      }
      toast({ title: 'Tenant deleted', description: toDelete });
      setToDelete(null);
      refetch();
    } catch (err) {
      toast({ title: 'Delete tenant failed', description: failureMessage(err), variant: 'destructive' });
    } finally {
      setDeleting(false);
    }
  };

  if (!capsLoading && !listCap.enabled) {
    return (
      <div className="container mx-auto py-6">
        <Card data-testid="iam-tenants-not-enabled">
          <CardHeader>
            <CardTitle>Tenants are not enabled on this server</CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-sm text-muted-foreground">{listCap.reason}</p>
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="container mx-auto py-6 space-y-6">
      <div className="space-y-1">
        <h1 className="text-3xl font-bold tracking-tight">Tenants</h1>
        <p className="text-muted-foreground">Create, list and delete IAM tenants</p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Create tenant</CardTitle>
        </CardHeader>
        <CardContent>
          <form onSubmit={onCreate} className="grid gap-4 md:grid-cols-3 items-end">
            <div className="space-y-1">
              <Label htmlFor="tenant-new-id">Tenant ID</Label>
              <Input id="tenant-new-id" value={newId} onChange={(e) => setNewId(e.target.value)} required />
            </div>
            <div className="space-y-1">
              <Label htmlFor="tenant-new-name">Name</Label>
              <Input id="tenant-new-name" value={newName} onChange={(e) => setNewName(e.target.value)} required />
            </div>
            <Gated op={CREATE_OP}>
              <Button type="submit" disabled={creating || !newId || !newName}>
                {creating && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                Create tenant
              </Button>
            </Gated>
          </form>
        </CardContent>
      </Card>

      {error ? (
        <Alert variant="destructive">
          <AlertCircle className="h-4 w-4" />
          <AlertTitle>Error Loading Tenants</AlertTitle>
          <AlertDescription>{failureMessage(error)}</AlertDescription>
        </Alert>
      ) : (
        <Card>
          <CardHeader>
            <CardTitle>Tenants ({total ?? tenants.length})</CardTitle>
          </CardHeader>
          <CardContent>
            {capsLoading || isLoading ? (
              <div className="flex items-center gap-2 text-muted-foreground">
                <Loader2 className="h-4 w-4 animate-spin" />
                <span>Loading tenants...</span>
              </div>
            ) : (
              <Table data-testid="iam-tenants-table">
                <TableHeader>
                  <TableRow>
                    <TableHead>Tenant ID</TableHead>
                    <TableHead>Name</TableHead>
                    <TableHead>Created</TableHead>
                    <TableHead className="w-16" />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {tenants.map((t) => (
                    <TableRow key={t.id}>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <Building2 className="h-4 w-4 text-muted-foreground" />
                          <span className="font-medium">{t.id}</span>
                        </div>
                      </TableCell>
                      <TableCell>{t.name || '-'}</TableCell>
                      <TableCell className="text-sm text-muted-foreground">
                        {t.createdAt ? new Date(t.createdAt).toLocaleString() : '-'}
                      </TableCell>
                      <TableCell>
                        <Gated op={DELETE_OP}>
                          <Button
                            variant="ghost"
                            size="icon"
                            aria-label={`Delete tenant ${t.id}`}
                            disabled={pageBusy}
                            onClick={() => setToDelete(t.id)}
                          >
                            <Trash2 className="h-4 w-4" />
                          </Button>
                        </Gated>
                      </TableCell>
                    </TableRow>
                  ))}
                  {tenants.length === 0 && (
                    <TableRow>
                      <TableCell colSpan={4} className="text-center text-muted-foreground">
                        No tenants
                      </TableCell>
                    </TableRow>
                  )}
                </TableBody>
              </Table>
            )}
            {(hasPrevious || hasNext) && (
              <div className="mt-4 flex items-center justify-between" data-testid="iam-tenants-pager">
                <span className="text-sm text-muted-foreground">
                  {tenants.length > 0 ? `${shownOffset + 1}–${shownOffset + tenants.length}` : `${shownOffset}`}
                  {total !== undefined ? ` of ${total}` : ''}
                </span>
                <div className="flex gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={!hasPrevious || isLoading || pageBusy}
                    onClick={() => setOffset(Math.max(0, shownOffset - TENANT_PAGE_SIZE))}
                  >
                    Previous
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={!hasNext || isLoading || pageBusy}
                    onClick={() => setOffset(shownOffset + TENANT_PAGE_SIZE)}
                  >
                    Next
                  </Button>
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      <Dialog open={toDelete !== null} onOpenChange={(open) => !open && setToDelete(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Delete tenant {toDelete}?</DialogTitle>
            <DialogDescription>
              This removes the tenant from IAM. It cannot be undone.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setToDelete(null)} disabled={deleting}>
              Cancel
            </Button>
            <Gated op={DELETE_OP}>
              <Button variant="destructive" onClick={onConfirmDelete} disabled={deleting}>
                {deleting && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                Delete
              </Button>
            </Gated>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
