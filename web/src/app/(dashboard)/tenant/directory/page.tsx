'use client';

import { TenantDirectoryCard } from '@/components/features/tenant/tenant-directory-card';
import { PageHeader } from '@/components/layout/page-header';
import { useAuth } from '@/contexts/AuthContext';

export default function TenantDirectoryPage() {
  const { user, tenantId } = useAuth();
  return (
    <div className="space-y-6">
      <PageHeader
        title="Tenant directory"
        description="List, create, rename, suspend, resume, delete, find and sync tenants"
      />
      {/* Keyed by principal and tenant: a session change remounts the card,
          so no row or lookup read under the previous session stays shown. */}
      <TenantDirectoryCard key={`directory-${user?.id ?? ''}-${tenantId ?? ''}`} />
    </div>
  );
}
