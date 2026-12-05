'use client';

import { useParams, usePathname, useRouter } from 'next/navigation';
import { ArrowLeft, Loader2, Trash2 } from 'lucide-react';
import { resolveDynamicId } from '@/utils/dynamic-route';
import { useAuth } from '@/contexts/AuthContext';
import { useIAM, useApi, useMutation, useToast } from '@/hooks';
import { Button } from '@/components/ui/button';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';

// Application record as the REST API sends it: camelCase or snake_case keys (#445).
import { AppRenameForm } from '@/components/features/iam/app-rename-form';

interface AppWire {
  name?: string;
  redirect_uris?: string[];
  redirectUris?: string[];
  grant_types?: string[];
  grantTypes?: string[];
  created_at?: string;
}

export default function AppDetailClient() {
  const params = useParams();
  const pathname = usePathname();
  const router = useRouter();
  const { tenantId } = useAuth();
  const iam = useIAM();
  const { toast } = useToast();

  // Apps use `clientId` not `id` as the path param.
  const clientId = resolveDynamicId(params, pathname, 'apps', 'clientId');

  const { data: app, isLoading, error, mutate: setApp } = useApi(
    () => {
      if (!tenantId) return Promise.reject(new Error('No tenant ID'));
      return iam.getApp(tenantId, clientId);
    },
    [tenantId, clientId],
  );

  const deleteMutation = useMutation(
    async () => {
      if (!tenantId) throw new Error('No tenant ID');
      return iam.deleteApp(tenantId, clientId);
    },
    {
      onSuccess: () => {
        toast({ title: 'Application deleted', variant: 'success' });
        router.push('/iam/apps');
      },
      onError: (err) => {
        toast({
          title: 'Failed to delete application',
          description: err instanceof Error ? err.message : 'Unknown error',
          variant: 'destructive',
        });
      },
    },
  );

  const updateMutation = useMutation(
    async (name: string) => {
      if (!tenantId) throw new Error('No tenant ID');
      // The PUT hands the server the whole record: keep the app's redirect
      // URIs and grant types rather than sending them empty with the name.
      const raw = app as unknown as (AppWire & { app?: AppWire }) | null | undefined;
      const current: AppWire = raw?.app ?? raw ?? {};
      const redirectUris = current.redirect_uris ?? current.redirectUris ?? [];
      const grantTypes = current.grant_types ?? current.grantTypes ?? [];
      const response = await iam.updateApp({
        tenantId,
        clientId,
        name,
        ...(redirectUris.length > 0 ? { redirectUris } : {}),
        ...(grantTypes.length > 0 ? { grantTypes } : {}),
      });
      // A PUT the server answers with an empty body is still a success:
      // without data the mutation would fail as an empty response and the
      // page would keep showing the old name.
      if (response.error === undefined && response.data === undefined) {
        return { ...response, data: {} as NonNullable<typeof response.data> };
      }
      return response;
    },
    {
      onSuccess: (updated, name) => {
        toast({ title: 'Application updated', variant: 'success' });
        // Show the app UpdateApp answered (the submitted name when the answer
        // carries none): a GetApp re-read can still return the old name.
        const raw = updated as unknown as (AppWire & { app?: AppWire }) | null | undefined;
        const returned: AppWire | null = raw?.app ?? raw ?? null;
        setApp((prev) => {
          const prevRaw = prev as unknown as (AppWire & { app?: AppWire }) | null | undefined;
          const current: AppWire = prevRaw?.app ?? prevRaw ?? {};
          const next: AppWire = { ...current, ...returned, name: returned?.name || name };
          return { app: next } as unknown as NonNullable<typeof prev>;
        });
      },
      onError: (err) => {
        toast({
          title: 'Failed to update application',
          description: err instanceof Error ? err.message : 'Unknown error',
          variant: 'destructive',
        });
      },
    },
  );

  if (isLoading) {
    return (
      <div className="container mx-auto py-6 flex items-center gap-2">
        <Loader2 className="h-5 w-5 animate-spin" />
        <span>Loading application…</span>
      </div>
    );
  }

  if (error) {
    return (
      <div className="container mx-auto py-6 space-y-4">
        <Button variant="ghost" size="sm" onClick={() => router.push('/iam/apps')}>
          <ArrowLeft className="h-4 w-4 mr-2" /> Back to Applications
        </Button>
        <Card>
          <CardContent className="py-6">
            <p className="text-destructive">
              Error loading application: {error.message}
            </p>
          </CardContent>
        </Card>
      </div>
    );
  }

  // Reads the REST wire shape, which differs from the SDK/proto declaration — #445; typed once that contract is decided.
  const rawApp = app as unknown as (AppWire & { app?: AppWire }) | null | undefined;
  const a: AppWire | null = rawApp?.app ?? rawApp ?? null;
  const redirectUris: string[] = a?.redirect_uris ?? a?.redirectUris ?? [];
  const grantTypes: string[] = a?.grant_types ?? a?.grantTypes ?? [];

  return (
    <div className="container mx-auto py-6 space-y-6">
      <div className="flex items-center justify-between">
        <Button variant="ghost" size="sm" onClick={() => router.push('/iam/apps')}>
          <ArrowLeft className="h-4 w-4 mr-2" /> Back to Applications
        </Button>
        <Button
          variant="destructive"
          disabled={deleteMutation.isLoading}
          onClick={() => {
            if (window.confirm(`Delete application "${a?.name || clientId}"?`)) {
              deleteMutation.mutate(undefined);
            }
          }}
        >
          <Trash2 className="h-4 w-4 mr-2" /> Delete
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{a?.name || clientId}</CardTitle>
          <CardDescription className="font-mono text-xs">{clientId}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div>
            <h3 className="text-sm font-medium mb-2">Grant Types</h3>
            <div className="flex flex-wrap gap-1">
              {grantTypes.length === 0 ? (
                <span className="text-sm text-muted-foreground">— none —</span>
              ) : (
                grantTypes.map((g) => (
                  <Badge key={g} variant="outline">
                    {g}
                  </Badge>
                ))
              )}
            </div>
          </div>
          <div>
            <h3 className="text-sm font-medium mb-2">Redirect URIs</h3>
            {redirectUris.length === 0 ? (
              <span className="text-sm text-muted-foreground">— none —</span>
            ) : (
              <ul className="text-sm space-y-1">
                {redirectUris.map((u) => (
                  <li key={u} className="font-mono text-xs">
                    {u}
                  </li>
                ))}
              </ul>
            )}
          </div>
          <AppRenameForm
            name={a?.name ?? ''}
            saving={updateMutation.isLoading}
            onSave={(name) => updateMutation.mutate(name)}
          />
          {a?.created_at && (
            <div className="text-xs text-muted-foreground">
              Created {new Date(a.created_at).toLocaleString()}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
