'use client';

// Policy test card (#2054): evaluates one access case against the named
// policy on the server and shows the decision. The Run test button is
// gated on the server's policy-test op.

import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Gated } from '@/components/features/capabilities/gated';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';

export interface PolicyTestCase {
  subjectId: string;
  action: string;
  resource: string;
  roles: string[];
}

export interface PolicyTestDecision {
  allowed: boolean;
  matchedPolicy?: string;
  matchedRule?: string;
}

export interface PolicyTestCardProps {
  policyName: string;
  test: (c: PolicyTestCase) => Promise<PolicyTestDecision>;
}

/** The server's op the Run test button performs (#2054). */
export const TEST_POLICY_OP = 'POST /api/v1/iam/tenants/{tenant}/policies/test';

const field = 'w-full rounded-md border bg-background p-2 text-sm';

export function PolicyTestCard({ policyName, test }: PolicyTestCardProps) {
  const [subjectId, setSubjectId] = useState('');
  const [action, setAction] = useState('');
  const [resource, setResource] = useState('');
  const [roles, setRoles] = useState('');
  const [pending, setPending] = useState(false);
  // The decision is kept with the case and policy it was given for and shown
  // only while the form still holds them: any change, even one made while
  // the request was pending, hides it.
  const [outcome, setOutcome] = useState<{
    key: string;
    decision?: PolicyTestDecision;
    error?: string;
  } | null>(null);

  const ready = subjectId.trim() !== '' && action.trim() !== '' && resource.trim() !== '';

  const testCase: PolicyTestCase = {
    subjectId: subjectId.trim(),
    action: action.trim(),
    resource: resource.trim(),
    roles: roles
      .split(',')
      .map((r) => r.trim())
      .filter((r) => r !== ''),
  };
  const caseKey = JSON.stringify([policyName, testCase]);

  const onRun = async () => {
    const key = caseKey;
    setPending(true);
    setOutcome(null);
    try {
      setOutcome({ key, decision: await test(testCase) });
    } catch (err) {
      setOutcome({ key, error: err instanceof Error ? err.message : 'Unknown error' });
    } finally {
      setPending(false);
    }
  };

  const current = outcome !== null && outcome.key === caseKey ? outcome : null;
  const decision = current?.decision ?? null;
  const error = current?.error ?? null;

  return (
    <Card>
      <CardHeader>
        <CardTitle>Test</CardTitle>
        <CardDescription>
          Evaluate an access request against policy {policyName} on the server.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-1">
            <label htmlFor="policy-test-subject" className="text-sm font-medium">Subject</label>
            <input id="policy-test-subject" className={field} value={subjectId}
              onChange={(e) => setSubjectId(e.target.value)} />
          </div>
          <div className="space-y-1">
            <label htmlFor="policy-test-roles" className="text-sm font-medium">Roles (comma separated)</label>
            <input id="policy-test-roles" className={field} value={roles}
              onChange={(e) => setRoles(e.target.value)} />
          </div>
          <div className="space-y-1">
            <label htmlFor="policy-test-action" className="text-sm font-medium">Action</label>
            <input id="policy-test-action" className={field} value={action}
              onChange={(e) => setAction(e.target.value)} />
          </div>
          <div className="space-y-1">
            <label htmlFor="policy-test-resource" className="text-sm font-medium">Resource</label>
            <input id="policy-test-resource" className={field} value={resource}
              onChange={(e) => setResource(e.target.value)} />
          </div>
        </div>
        <Gated op={TEST_POLICY_OP}>
          <Button onClick={onRun} disabled={!ready || pending}>
            {pending ? 'Running' : 'Run test'}
          </Button>
        </Gated>
        {decision && (
          <div className="space-y-1">
            <p role="status" className={decision.allowed ? 'text-sm' : 'text-sm text-destructive'}>
              {decision.allowed ? 'Allowed' : 'Denied'}
            </p>
            {decision.matchedRule && (
              <p className="text-xs text-muted-foreground">Matched rule: {decision.matchedRule}</p>
            )}
          </div>
        )}
        {error && (
          <p role="status" className="text-sm text-destructive">
            Test failed: {error}
          </p>
        )}
      </CardContent>
    </Card>
  );
}
