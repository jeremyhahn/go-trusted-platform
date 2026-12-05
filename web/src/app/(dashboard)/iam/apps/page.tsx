'use client';

/**
 * Applications List Page
 *
 * Displays all OAuth applications in a searchable table with actions.
 * Uses the trusted-platform-sdk for API interactions.
 */

import React, { useMemo, useCallback, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import { ColumnDef } from '@tanstack/react-table';
import { useIAM, useApi, useMutation, useToast } from '@/hooks';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilities } from '@/hooks/use-capabilities';
import type { CapabilityAnswer } from '@/hooks/use-capabilities';
import { Gated } from '@/components/features/capabilities/gated';
import { DataTable, createSelectColumn } from '@/components/ui/data-table';
import { DataTableColumnHeader } from '@/components/ui/data-table-column-header';
import { DataTableRowActions } from '@/components/ui/data-table-row-actions';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Plus, AppWindow, AlertCircle, Loader2 } from 'lucide-react';

/**
 * UI representation of an application for display purposes
 */
interface DisplayApplication {
  clientId: string;
  name: string;
  redirectUriCount: number;
  grantTypes: string[];
  resourcePrefix?: string;
  createdAt?: string;
  updatedAt?: string;
}

// Row and bulk actions take the gate as disabled + title (#2033).
function gateProps(gate: CapabilityAnswer) {
  return {
    disabled: !gate.enabled,
    title: gate.enabled ? undefined : gate.reason,
  };
}

/**
 * Applications list page component
 */
/** The server's op the Rotate Secret action performs (#2054). */
const ROTATE_OP = 'POST /api/v1/iam/tenants/{tenant}/apps/{id}/rotate';

export default function AppsPage() {
  const router = useRouter();
  const { toast } = useToast();
  const { tenantId, isLoading: authLoading } = useAuth();
  const iam = useIAM();
  const { loading: capsLoading, capability } = useCapabilities();
  const rotate = capability(ROTATE_OP);
  const listCap = capability('GET /api/v1/iam/tenants/{tenant}/apps');
  const updateCap = capability('PUT /api/v1/iam/tenants/{tenant}/apps/{id}');
  const deleteCap = capability('DELETE /api/v1/iam/tenants/{tenant}/apps/{id}');

  // Fetch applications using SDK, once the server says it offers the list
  const {
    data: appsData,
    isLoading: appsLoading,
    error: appsError,
    refetch: refetchApps,
  } = useApi(
    () => tenantId && listCap.enabled ? iam.listApps({ tenantId }) : Promise.resolve({ success: true, data: null }),
    [tenantId, listCap.enabled],
    {
      enabled: !capsLoading && listCap.enabled,
      onError: (err) => {
        toast({
          title: 'Error loading applications',
          description: err.message,
          variant: 'destructive',
        });
      },
    }
  );

  // Transform SDK apps to DisplayApplication for UI compatibility. The
  // list reply is the proto ListIAMAppsResponse in protojson (#445):
  // camelCase fields, every list present.
  const apps: DisplayApplication[] = useMemo(() => {
    return (appsData?.apps ?? []).map((app) => {
      const clientId = app.clientId ?? '';
      return {
        clientId,
        name: app.name || clientId || 'unnamed',
        redirectUriCount: app.redirectUris?.length ?? 0,
        grantTypes: app.grantTypes ?? [],
        resourcePrefix: app.resourcePrefix,
        createdAt: app.createdAt,
        updatedAt: app.updatedAt,
      };
    });
  }, [appsData]);

  // Delete app mutation
  const deleteAppMutation = useMutation(
    async (clientId: string) => {
      if (!tenantId) {
        throw new Error('No tenant ID available');
      }
      return iam.deleteApp(tenantId, clientId);
    },
    {
      onSuccess: () => {
        toast({
          title: 'Application deleted',
          description: 'The application has been deleted successfully',
          variant: 'success',
        });
        refetchApps();
      },
      onError: (error) => {
        toast({
          title: 'Error deleting application',
          description: error.message,
          variant: 'destructive',
        });
      },
    }
  );

  // The rotated secret is shown once, until dismissed (#2054).
  const [rotatedSecret, setRotatedSecret] = useState<{ name: string; secret: string } | null>(null);

  // One rotation at a time: a second rotation would invalidate the secret
  // the first one shows (#2054). The ref guards the handler at once, the
  // state disables the action.
  const rotatingRef = useRef(false);
  const [rotating, setRotating] = useState(false);

  // Rotate secret mutation
  const rotateSecretMutation = useMutation(
    async (clientId: string) => {
      if (!tenantId) {
        throw new Error('No tenant ID available');
      }
      return iam.rotateAppSecret(tenantId, clientId);
    },
    {
      onSuccess: (data, clientId) => {
        // The REST handler writes snake_case client_secret; the SDK type
        // names it clientSecret.
        const secret =
          data?.clientSecret ?? (data as { client_secret?: string } | undefined)?.client_secret;
        rotatingRef.current = false;
        setRotating(false);
        if (!secret) {
          // The server invalidated the old secret but sent no new one: never
          // report success, and never leave an earlier secret on screen.
          setRotatedSecret(null);
          toast({
            title: 'Secret rotated, but no new secret was returned',
            description:
              'The old client secret no longer works. Rotate again to obtain a new secret.',
            variant: 'destructive',
          });
          return;
        }
        setRotatedSecret({ name: data?.name || clientId, secret });
        toast({
          title: 'Client secret rotated',
          variant: 'success',
        });
      },
      onError: (error) => {
        rotatingRef.current = false;
        setRotating(false);
        toast({
          title: 'Error rotating secret',
          description: error.message,
          variant: 'destructive',
        });
      },
    }
  );

  const handleRotateSecret = useCallback((app: DisplayApplication) => {
    if (rotatingRef.current) return;
    if (
      window.confirm(
        `Rotate the client secret of "${app.name}"? The old secret stops working at once.`
      )
    ) {
      rotatingRef.current = true;
      setRotating(true);
      // A rotation invalidates any secret shown earlier: clear it now.
      setRotatedSecret(null);
      rotateSecretMutation.mutate(app.clientId);
    }
  }, [rotateSecretMutation]);

  const handleView = useCallback((app: DisplayApplication) => {
    router.push(`/iam/apps/${app.clientId}`);
  }, [router]);

  const handleEdit = useCallback((app: DisplayApplication) => {
    router.push(`/iam/apps/${app.clientId}`);
  }, [router]);

  const handleDelete = useCallback((app: DisplayApplication) => {
    if (window.confirm(`Are you sure you want to delete "${app.name}"?`)) {
      deleteAppMutation.mutate(app.clientId);
    }
  }, [deleteAppMutation]);

  const handleBulkDelete = useCallback(async (appsToDelete: DisplayApplication[]) => {
    if (!tenantId) {
      toast({
        title: 'Error',
        description: 'No tenant ID available',
        variant: 'destructive',
      });
      return;
    }

    if (
      window.confirm(
        `Are you sure you want to delete ${appsToDelete.length} application(s)?`
      )
    ) {
      try {
        await Promise.all(
          appsToDelete.map((app) => iam.deleteApp(tenantId, app.clientId))
        );
        toast({
          title: 'Applications deleted',
          description: `${appsToDelete.length} application(s) have been deleted successfully`,
          variant: 'success',
        });
        refetchApps();
      } catch {
        toast({
          title: 'Error deleting applications',
          description: 'Some applications could not be deleted',
          variant: 'destructive',
        });
      }
    }
  }, [tenantId, iam, toast, refetchApps]);

  const columns: ColumnDef<DisplayApplication>[] = useMemo(() => [
    createSelectColumn<DisplayApplication>(),
    {
      accessorKey: 'name',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title="Application Name" />
      ),
      cell: ({ row }) => (
        <div className="flex items-center gap-2">
          <AppWindow className="h-4 w-4 text-muted-foreground" />
          <span className="font-medium">{row.original.name}</span>
        </div>
      ),
    },
    {
      accessorKey: 'clientId',
      header: 'Client ID',
      cell: ({ row }) => {
        const id = row.original.clientId || '';
        return (
          <code className="text-xs bg-muted px-2 py-1 rounded">
            {id.length > 16 ? id.slice(0, 16) + '...' : id || '—'}
          </code>
        );
      },
    },
    {
      accessorKey: 'grantTypes',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title="Grant Types" />
      ),
      cell: ({ row }) => {
        const grants = row.original.grantTypes || [];
        return (
          <div className="flex flex-wrap gap-1">
            {grants.slice(0, 2).map((grant) => (
              <Badge key={grant} variant="outline" className="text-xs">
                {grant.replace('_', ' ')}
              </Badge>
            ))}
            {grants.length > 2 && (
              <Badge variant="secondary" className="text-xs">
                +{grants.length - 2}
              </Badge>
            )}
            {grants.length === 0 && <span className="text-xs text-muted-foreground">—</span>}
          </div>
        );
      },
    },
    {
      accessorKey: 'redirectUriCount',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title="Redirect URIs" />
      ),
      cell: ({ row }) => (
        <span className="text-sm">{row.original.redirectUriCount}</span>
      ),
    },
    {
      id: 'actions',
      cell: ({ row }) => {
        const app = row.original;
        return (
          <DataTableRowActions
            row={app}
            actions={[
              {
                label: 'View',
                onClick: () => handleView(app),
              },
              {
                label: 'Edit',
                onClick: () => handleEdit(app),
                ...gateProps(updateCap),
              },
              {
                label: 'Rotate Secret',
                onClick: () => handleRotateSecret(app),
                separator: true,
                disabled: !rotate.enabled || rotating,
                title: rotate.enabled ? undefined : rotate.reason,
              },
              {
                label: 'Delete',
                onClick: () => handleDelete(app),
                variant: 'destructive',
                ...gateProps(deleteCap),
              },
            ]}
          />
        );
      },
    },
  ], [handleView, handleEdit, handleDelete, handleRotateSecret, updateCap, deleteCap, rotate.enabled, rotate.reason, rotating]);

  // Show auth loading state
  if (authLoading) {
    return (
      <div className="container mx-auto py-6">
        <Card>
          <CardContent className="py-6 flex items-center justify-center">
            <Loader2 className="h-6 w-6 animate-spin mr-2" />
            <span>Loading authentication...</span>
          </CardContent>
        </Card>
      </div>
    );
  }

  // Show tenant error
  if (!tenantId) {
    return (
      <div className="container mx-auto py-6">
        <Alert variant="destructive">
          <AlertCircle className="h-4 w-4" />
          <AlertTitle>Authentication Required</AlertTitle>
          <AlertDescription>
            No tenant ID available. Please log in again to access IAM management.
          </AlertDescription>
        </Alert>
      </div>
    );
  }

  if (!capsLoading && !listCap.enabled) {
    return (
      <div className="container mx-auto py-6 space-y-6">
        <div className="space-y-1">
          <h1 className="text-3xl font-bold tracking-tight">Applications</h1>
          <p className="text-muted-foreground">
            Manage OAuth client applications and their configurations
          </p>
        </div>
        <Card data-testid="apps-not-enabled">
          <CardHeader>
            <CardTitle>Applications are not enabled on this server</CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-sm text-muted-foreground">{listCap.reason}</p>
          </CardContent>
        </Card>
      </div>
    );
  }

  if (appsError) {
    return (
      <div className="container mx-auto py-6">
        <Alert variant="destructive">
          <AlertCircle className="h-4 w-4" />
          <AlertTitle>Error Loading Applications</AlertTitle>
          <AlertDescription>
            {appsError.message}
            <Button
              variant="outline"
              size="sm"
              className="ml-4"
              onClick={() => refetchApps()}
            >
              Retry
            </Button>
          </AlertDescription>
        </Alert>
      </div>
    );
  }

  return (
    <div className="container mx-auto py-6 space-y-6">
      {/* Page Header */}
      <div className="flex items-center justify-between">
        <div className="space-y-1">
          <h1 className="text-3xl font-bold tracking-tight">Applications</h1>
          <p className="text-muted-foreground">
            Manage OAuth client applications and their configurations
          </p>
        </div>
        <Gated op="POST /api/v1/iam/tenants/{tenant}/apps">
          <Button onClick={() => router.push('/iam/apps/new')}>
            <Plus className="mr-2 h-4 w-4" />
            Register Application
          </Button>
        </Gated>
      </div>

      {rotatedSecret && (
        <Alert>
          <AlertCircle className="h-4 w-4" />
          <AlertTitle>New client secret for {rotatedSecret.name}</AlertTitle>
          <AlertDescription>
            <p>
              Copy this secret now: it is shown only once and cannot be read back.
            </p>
            <code className="mt-2 block break-all rounded bg-muted px-2 py-1 text-xs">
              {rotatedSecret.secret}
            </code>
            <Button
              variant="outline"
              size="sm"
              className="mt-2"
              onClick={() => setRotatedSecret(null)}
            >
              Dismiss
            </Button>
          </AlertDescription>
        </Alert>
      )}

      {/* Stats Cards */}
      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Total Applications</CardTitle>
            <AppWindow className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">{apps?.length || 0}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">With Redirect URIs</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">
              {apps?.filter((a) => a.redirectUriCount > 0).length || 0}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Total Redirect URIs</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold">
              {apps?.reduce((sum, app) => sum + app.redirectUriCount, 0) || 0}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Applications Table */}
      <Card>
        <CardContent className="pt-6">
          <DataTable
            columns={columns}
            data={apps || []}
            searchKey="name"
            searchPlaceholder="Search applications..."
            loading={appsLoading}
            pagination
            pageSize={25}
            onRowClick={handleView}
            bulkActions={[
              {
                label: 'Delete selected',
                onClick: handleBulkDelete,
                variant: 'destructive',
                ...gateProps(deleteCap),
              },
            ]}
          />
        </CardContent>
      </Card>
    </div>
  );
}
