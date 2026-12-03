'use client';

/**
 * Permissions / Groups / Policies Page
 *
 * Displays groups and policies for permission management.
 * The backend uses groups for permission grouping and policies for access control.
 * Connects to:
 * - /api/v1/iam/tenants/{tenant}/groups
 * - /api/v1/iam/tenants/{tenant}/policies
 * - /api/v1/iam/tenants/{tenant}/roles (for extracting permission strings)
 * - POST /api/v1/iam/tenants/{tenant}/permissions/check (Check permission card)
 */

import React, { useMemo } from 'react';
import { ColumnDef } from '@tanstack/react-table';
import { useAuth } from '@/contexts/AuthContext';
import { useIAM, useApi } from '@/hooks';
import { useCapabilities } from '@/hooks/use-capabilities';
import type { Group, Policy, Permission } from '@/types/iam';
import { DataTable } from '@/components/ui/data-table';
import { DataTableColumnHeader } from '@/components/ui/data-table-column-header';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Gated } from '@/components/features/capabilities/gated';
import { backendUnavailableReason, errorMessage } from '@/lib/backend-unavailable';
import { Shield, Key, FileText, AlertCircle, Loader2, Users } from 'lucide-react';

const CHECK_OP = 'POST /api/v1/iam/tenants/{tenant}/permissions/check';

interface CheckResult {
  /** The request this verdict answers. */
  subject: string;
  resource: string;
  action: string;
  allowed: boolean;
  matchedPolicy?: string | undefined;
  reason?: string | undefined;
}

/**
 * Check permission card: asks the server whether a subject may take an action
 * on a resource (POST /api/v1/iam/tenants/{tenant}/permissions/check). Held
 * unavailable while the embedded IAM decision point is not configured.
 */
/** The subject's IAM record as GetUser answers it: its assigned roles and groups. */
interface SubjectWire {
  id?: string;
  attributes?: Record<string, string> | null;
  roles?: string[] | null;
  groups?: string[] | null;
}

function CheckPermissionCard({ tenantId }: { tenantId: string }) {
  const iam = useIAM();
  const [subject, setSubject] = React.useState('');
  const [resource, setResource] = React.useState('');
  const [action, setAction] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [result, setResult] = React.useState<CheckResult | null>(null);
  const [failure, setFailure] = React.useState<string | null>(null);
  // Set only when the server answers 501/503: the decision point is not
  // configured on this deployment (e.g. embedded without a PEP backend).
  const [unavailable, setUnavailable] = React.useState<string | undefined>(undefined);

  const onCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    if (unavailable) return;
    setBusy(true);
    setFailure(null);
    setResult(null);
    // The verdict is kept with the exact request it answers: it is shown
    // only while the form still holds these inputs.
    const asked = { subject, resource, action };
    try {
      // The decision point evaluates only the roles and groups the request
      // carries: resolve the subject's assigned ones first, so a user
      // granted the action through a role is not shown as Denied.
      const subjectRes = await iam.getUser(tenantId, asked.subject);
      if (subjectRes.success === false) throw subjectRes.error;
      // Only a record of the very subject asked for is evaluated: an empty
      // body, a null user or a record of another id is no subject at all.
      const raw = subjectRes.data as { user?: SubjectWire | null } | SubjectWire | null | undefined;
      const candidate: SubjectWire | null | undefined =
        raw && typeof raw === 'object' && 'user' in raw ? raw.user : (raw as SubjectWire | null | undefined);
      const subjectRecord =
        candidate && typeof candidate === 'object' && candidate.id === asked.subject ? candidate : undefined;
      if (!subjectRecord) {
        setFailure(`The server returned no record for subject ${asked.subject}`);
        return;
      }
      const res = await iam.checkPermission({
        tenantId,
        subjectId: asked.subject,
        roles: subjectRecord.roles ?? [],
        groups: subjectRecord.groups ?? [],
        ...(subjectRecord.attributes && Object.keys(subjectRecord.attributes).length > 0
          ? { attributes: subjectRecord.attributes }
          : {}),
        resource: asked.resource,
        action: asked.action,
      });
      if (res.success === false) throw res.error;
      if (!res.data) {
        setFailure('The server returned no answer');
        return;
      }
      setResult({
        ...asked,
        allowed: res.data.allowed,
        matchedPolicy: res.data.matchedPolicy,
        reason: res.data.reason,
      });
    } catch (err) {
      const reason = backendUnavailableReason(err);
      if (reason) setUnavailable(reason);
      else setFailure(errorMessage(err, 'Permission check failed'));
    } finally {
      setBusy(false);
    }
  };

  // A verdict for other inputs than the form now holds is never shown.
  const shownResult =
    result &&
    result.subject === subject &&
    result.resource === resource &&
    result.action === action
      ? result
      : null;

  return (
    <Card data-testid="iam-permission-check">
      <CardHeader>
        <CardTitle>Check permission</CardTitle>
        <p className="text-sm text-muted-foreground">
          Ask the server whether a subject may take an action on a resource
        </p>
        {unavailable && (
          <p data-testid="iam-permission-check-unavailable" className="text-sm text-muted-foreground">
            {unavailable}
          </p>
        )}
      </CardHeader>
      <CardContent>
        <form onSubmit={onCheck} className="grid gap-4 md:grid-cols-4 items-end">
          <div className="space-y-1">
            <Label htmlFor="perm-check-subject">Subject</Label>
            <Input
              id="perm-check-subject"
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
              required
              disabled={!!unavailable || busy}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="perm-check-resource">Resource</Label>
            <Input
              id="perm-check-resource"
              value={resource}
              onChange={(e) => setResource(e.target.value)}
              required
              disabled={!!unavailable || busy}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="perm-check-action">Action</Label>
            <Input
              id="perm-check-action"
              value={action}
              onChange={(e) => setAction(e.target.value)}
              required
              disabled={!!unavailable || busy}
            />
          </div>
          <Gated op={CHECK_OP} unavailableReason={unavailable}>
            <Button type="submit" disabled={busy || !subject || !resource || !action}>
              {busy && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              Check permission
            </Button>
          </Gated>
        </form>
        {shownResult && (
          <div data-testid="iam-permission-check-result" className="mt-4 flex items-center gap-2">
            <Badge variant={shownResult.allowed ? 'default' : 'destructive'}>
              {shownResult.allowed ? 'Allowed' : 'Denied'}
            </Badge>
            {shownResult.matchedPolicy && (
              <span className="text-sm">Policy: {shownResult.matchedPolicy}</span>
            )}
            {shownResult.reason && (
              <span className="text-sm text-muted-foreground">{shownResult.reason}</span>
            )}
          </div>
        )}
        {failure && (
          <Alert variant="destructive" className="mt-4">
            <AlertCircle className="h-4 w-4" />
            <AlertTitle>Permission check failed</AlertTitle>
            <AlertDescription>{failure}</AlertDescription>
          </Alert>
        )}
      </CardContent>
    </Card>
  );
}

/**
 * Permissions list page component
 */
/** Stands in for a table whose list request failed: unknown, not empty. */
function ListNotLoaded({ list }: { list: string }) {
  return (
    <p data-testid={`iam-permissions-${list}-not-loaded`} className="text-sm text-muted-foreground">
      The {list} list could not be loaded; see the error above.
    </p>
  );
}

export default function PermissionsPage() {
  const { tenantId, isLoading: authLoading } = useAuth();
  const iam = useIAM();
  const { loading: capsLoading, capability } = useCapabilities();
  const groupsCap = capability('GET /api/v1/iam/tenants/{tenant}/groups');
  const policiesCap = capability('GET /api/v1/iam/tenants/{tenant}/policies');
  const rolesCap = capability('GET /api/v1/iam/tenants/{tenant}/roles');

  // Fetch groups using SDK, once the server says it offers the list
  const { data: groupsData, isLoading: groupsLoading, error: groupsError } = useApi(
    () => {
      if (!tenantId) return Promise.reject(new Error('No tenant ID'));
      return iam.listGroups({ tenantId });
    },
    [tenantId],
    { enabled: !capsLoading && groupsCap.enabled }
  );

  // Fetch policies using SDK, once the server says it offers the list
  const { data: policiesData, isLoading: policiesLoading, error: policiesError } = useApi(
    () => {
      if (!tenantId) return Promise.reject(new Error('No tenant ID'));
      return iam.listPolicies({ tenantId });
    },
    [tenantId],
    { enabled: !capsLoading && policiesCap.enabled }
  );

  // Fetch roles using SDK, once the server says it offers the list
  const { data: rolesData, isLoading: rolesLoading, error: rolesError } = useApi(
    () => {
      if (!tenantId) return Promise.reject(new Error('No tenant ID'));
      return iam.listRoles({ tenantId });
    },
    [tenantId],
    { enabled: !capsLoading && rolesCap.enabled }
  );

  // Convert SDK types to legacy types. The list replies are the proto
  // ListIAMGroupsResponse and ListIAMPoliciesResponse in protojson (#445).
  const groups: Group[] = (groupsData?.groups || []).map((g) => ({
    id: g.id,
    name: g.name,
    description: g.description,
    members: g.members || [],
    tenant_id: g.tenantId,
    created_at: g.createdAt,
    updated_at: g.updatedAt
  }));

  const policies: Policy[] = (policiesData?.policies || []).map((p) => ({
    name: p.name,
    description: p.description,
    priority: p.priority || 0,
    labels: {},
    tenant_id: p.tenantId
  }));

  const roles = rolesData?.roles || [];
  const loading = capsLoading || groupsLoading || policiesLoading || rolesLoading;
  const error = groupsError || policiesError || rolesError;
  // A failed list is unknown, not empty: its counts and table say so rather
  // than showing 0 (Codex round 16). Permissions and resources come from roles.
  const failed = { groups: !!groupsError, policies: !!policiesError, permissions: !!rolesError };
  const count = (n: number, listFailed: boolean) => (listFailed ? '—' : String(n));

  // Extract unique permissions from roles — derived, not stored: a setState
  // inside useMemo re-renders on every recompute.
  const permissions = useMemo<Permission[]>(() => {
    const permissionSet = new Set<string>();
    for (const role of roles) {
      for (const p of role.permissions || []) {
        permissionSet.add(p);
      }
    }
    return Array.from(permissionSet).map((p) => ({
      id: p,
      name: p,
      resource: p.split(':')[0] || p,
      action: p.split(':')[1] || '*',
      description: `Permission: ${p}`,
    }));
  }, [roles]);

  // Group permissions by resource
  const groupedPermissions = useMemo(() => {
    const groups = new Map<string, Permission[]>();
    permissions.forEach((permission) => {
      const resource = permission.resource;
      if (!groups.has(resource)) {
        groups.set(resource, []);
      }
      groups.get(resource)!.push(permission);
    });
    return groups;
  }, [permissions]);

  // Groups table columns
  const groupColumns: ColumnDef<Group>[] = [
    {
      accessorKey: 'id',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title="Group ID" />
      ),
      cell: ({ row }) => (
        <div className="flex items-center gap-2">
          <Users className="h-4 w-4 text-muted-foreground" />
          <span className="font-medium">{row.original.id}</span>
        </div>
      ),
    },
    {
      accessorKey: 'name',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title="Name" />
      ),
      cell: ({ row }) => (
        <span className="font-medium">{row.original.name || row.original.id}</span>
      ),
    },
    {
      accessorKey: 'description',
      header: 'Description',
      cell: ({ row }) => (
        <span className="text-sm text-muted-foreground">
          {row.original.description || '-'}
        </span>
      ),
    },
    {
      accessorKey: 'members',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title="Members" />
      ),
      cell: ({ row }) => (
        <Badge variant="secondary">
          {row.original.members?.length || 0} members
        </Badge>
      ),
    },
  ];

  // Policies table columns
  const policyColumns: ColumnDef<Policy>[] = [
    {
      accessorKey: 'name',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title="Policy Name" />
      ),
      cell: ({ row }) => (
        <div className="flex items-center gap-2">
          <FileText className="h-4 w-4 text-muted-foreground" />
          <span className="font-medium">{row.original.name}</span>
        </div>
      ),
    },
    {
      accessorKey: 'description',
      header: 'Description',
      cell: ({ row }) => (
        <span className="text-sm text-muted-foreground">
          {row.original.description || '-'}
        </span>
      ),
    },
    {
      accessorKey: 'priority',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title="Priority" />
      ),
      cell: ({ row }) => (
        <Badge variant="outline">{row.original.priority}</Badge>
      ),
    },
    {
      accessorKey: 'labels',
      header: 'Labels',
      cell: ({ row }) => {
        const labels = row.original.labels || {};
        const labelEntries = Object.entries(labels);
        return (
          <div className="flex flex-wrap gap-1">
            {labelEntries.slice(0, 2).map(([key, value]) => (
              <Badge key={key} variant="secondary" className="text-xs">
                {key}: {value}
              </Badge>
            ))}
            {labelEntries.length > 2 && (
              <Badge variant="secondary" className="text-xs">
                +{labelEntries.length - 2}
              </Badge>
            )}
          </div>
        );
      },
    },
  ];

  // Permissions table columns
  const permissionColumns: ColumnDef<Permission>[] = [
    {
      accessorKey: 'resource',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title="Resource" />
      ),
      cell: ({ row }) => (
        <div className="flex items-center gap-2">
          <Shield className="h-4 w-4 text-muted-foreground" />
          <Badge variant="outline">{row.original.resource}</Badge>
        </div>
      ),
    },
    {
      accessorKey: 'action',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title="Action" />
      ),
      cell: ({ row }) => (
        <span className="font-mono text-sm">{row.original.action}</span>
      ),
    },
    {
      accessorKey: 'name',
      header: ({ column }) => (
        <DataTableColumnHeader column={column} title="Name" />
      ),
      cell: ({ row }) => (
        <span className="font-medium">{row.original.name}</span>
      ),
    },
    {
      accessorKey: 'description',
      header: 'Description',
      cell: ({ row }) => (
        <span className="text-sm text-muted-foreground">
          {row.original.description}
        </span>
      ),
    },
  ];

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

  if (!capsLoading && !groupsCap.enabled && !policiesCap.enabled && !rolesCap.enabled) {
    return (
      <div className="container mx-auto py-6">
        <Card data-testid="iam-permissions-not-enabled">
          <CardHeader>
            <CardTitle>Permissions are not enabled on this server</CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-sm text-muted-foreground">
              {groupsCap.reason || policiesCap.reason || rolesCap.reason}
            </p>
          </CardContent>
        </Card>
        {/* The check needs none of the lists: it follows its own capability. */}
        <div className="mt-6">
          <CheckPermissionCard tenantId={tenantId} />
        </div>
      </div>
    );
  }

  return (
    <div className="container mx-auto py-6 space-y-6">
      {/* Page Header */}
      <div className="space-y-1">
        <h1 className="text-3xl font-bold tracking-tight">Access Control</h1>
        <p className="text-muted-foreground">
          Manage groups, policies, and view available permissions
        </p>
      </div>

      {error && (
        <Alert variant="destructive">
          <AlertCircle className="h-4 w-4" />
          <AlertTitle>Error Loading Data</AlertTitle>
          <AlertDescription>
            {error instanceof Error ? error.message : 'Failed to load data'}
          </AlertDescription>
        </Alert>
      )}

      {/* Stats Cards */}
      <div className="grid gap-4 md:grid-cols-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Groups</CardTitle>
            <Users className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold" data-testid="iam-permissions-count-groups">{count(groups.length, failed.groups)}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Policies</CardTitle>
            <FileText className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold" data-testid="iam-permissions-count-policies">{count(policies.length, failed.policies)}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">
              Total Permissions
            </CardTitle>
            <Key className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold" data-testid="iam-permissions-count-permissions">{count(permissions.length, failed.permissions)}</div>
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
            <CardTitle className="text-sm font-medium">Resources</CardTitle>
            <Shield className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            <div className="text-2xl font-bold" data-testid="iam-permissions-count-resources">{count(groupedPermissions.size, failed.permissions)}</div>
          </CardContent>
        </Card>
      </div>

      <CheckPermissionCard tenantId={tenantId} />

      {/* Tabs for Groups, Policies, and Permissions */}
      <Tabs defaultValue="groups" className="space-y-4">
        <TabsList>
          <TabsTrigger value="groups">Groups ({count(groups.length, failed.groups)})</TabsTrigger>
          <TabsTrigger value="policies">Policies ({count(policies.length, failed.policies)})</TabsTrigger>
          <TabsTrigger value="permissions">Permissions ({count(permissions.length, failed.permissions)})</TabsTrigger>
        </TabsList>

        <TabsContent value="groups" className="space-y-4">
          {failed.groups ? (
            <ListNotLoaded list="groups" />
          ) : (
            <>
          <Card>
            <CardHeader>
              <CardTitle>Groups</CardTitle>
              <p className="text-sm text-muted-foreground">
                Groups organize users for permission management
              </p>
            </CardHeader>
            <CardContent>
              <DataTable
                columns={groupColumns}
                data={groups}
                searchKey="name"
                searchPlaceholder="Search groups..."
                loading={loading}
                pagination
                pageSize={25}
              />
            </CardContent>
          </Card>
            </>
          )}
        </TabsContent>

        <TabsContent value="policies" className="space-y-4">
          {failed.policies ? (
            <ListNotLoaded list="policies" />
          ) : (
            <>
          <Card>
            <CardHeader>
              <CardTitle>Policies</CardTitle>
              <p className="text-sm text-muted-foreground">
                Policies define access control rules
              </p>
            </CardHeader>
            <CardContent>
              <DataTable
                columns={policyColumns}
                data={policies}
                searchKey="name"
                searchPlaceholder="Search policies..."
                loading={loading}
                pagination
                pageSize={25}
              />
            </CardContent>
          </Card>
            </>
          )}
        </TabsContent>

        <TabsContent value="permissions" className="space-y-4">
          {failed.permissions ? (
            <ListNotLoaded list="permissions" />
          ) : (
            <>
          {/* Permissions by Resource */}
          <div className="space-y-4">
            <h2 className="text-xl font-semibold">Permissions by Resource</h2>
            {Array.from(groupedPermissions.entries()).map(
              ([resource, resourcePermissions]) => (
                <Card key={resource}>
                  <CardHeader>
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <Shield className="h-5 w-5 text-muted-foreground" />
                        <CardTitle>{resource}</CardTitle>
                        <Badge variant="secondary">
                          {resourcePermissions.length} permission
                          {resourcePermissions.length !== 1 ? 's' : ''}
                        </Badge>
                      </div>
                    </div>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-2">
                      {resourcePermissions.map((permission) => (
                        <div
                          key={permission.id}
                          className="flex items-start gap-3 p-3 border rounded-md"
                        >
                          <Key className="h-4 w-4 mt-1 text-muted-foreground" />
                          <div className="flex-1 space-y-1">
                            <div className="flex items-center gap-2">
                              <p className="font-medium">{permission.name}</p>
                              <Badge variant="outline" className="font-mono text-xs">
                                {permission.action}
                              </Badge>
                            </div>
                            <p className="text-sm text-muted-foreground">
                              {permission.description}
                            </p>
                          </div>
                        </div>
                      ))}
                    </div>
                  </CardContent>
                </Card>
              )
            )}
          </div>

          {/* All Permissions Table */}
          <Card>
            <CardHeader>
              <CardTitle>All Permissions</CardTitle>
            </CardHeader>
            <CardContent>
              <DataTable
                columns={permissionColumns}
                data={permissions}
                searchKey="name"
                searchPlaceholder="Search permissions..."
                filterableColumns={[
                  {
                    id: 'resource',
                    title: 'Resource',
                    options: Array.from(groupedPermissions.keys()).map(
                      (resource) => ({
                        label: resource,
                        value: resource,
                      })
                    ),
                  },
                ]}
                loading={loading}
                pagination
                pageSize={25}
              />
            </CardContent>
          </Card>
            </>
          )}
        </TabsContent>
      </Tabs>
    </div>
  );
}
