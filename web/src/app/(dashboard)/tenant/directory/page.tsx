'use client';

import { TenantDirectoryCard } from '@/components/features/tenant/tenant-directory-card';
import { PageHeader } from '@/components/layout/page-header';
import { useAuth } from '@/contexts/AuthContext';

export default function TenantDirectoryPage() {
  // Keyed on the session, so a sign-in as another user or tenant remounts
  // the directory and drops the previous session's rows (F12).
  const { user } = useAuth();
  return (
    <div className="space-y-6">
      <PageHeader
        title="Tenant directory"
        description="List, create, rename, suspend, resume, delete, find and sync tenants"
      />
      <TenantDirectoryCard key={`${user?.id ?? ''}:${user?.tenantId ?? ''}`} />
    </div>
  );
}
