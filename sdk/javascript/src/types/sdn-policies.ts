/**
 * SDN policy wire types for the served `/api/v1/sdn/policies` routes.
 *
 * The handlers (pkg/webservice/v1/rest/sdn/handlers.go ApplyPolicy,
 * ListPolicies, GetPolicy) decode and encode protojson, so the field names are
 * the camelCase JSON names of the messages in pkg/api/grpc/proto/sdn.proto.
 * Enums are their proto names as strings (for example `POLICY_TYPE_ACL`);
 * 64-bit integers and timestamps are strings, as protojson writes them.
 */

/** The status block of a mutating response (sdn.proto Status). */
export interface PolicyOperationStatus {
  code?: number;
  message?: string;
  [key: string]: unknown;
}

/** Match criteria of a policy rule (sdn.proto PolicyRuleMatch). */
export interface PolicyRuleMatch {
  sourceIp?: string;
  destinationIp?: string;
  sourcePort?: number;
  destinationPort?: number;
  protocol?: string;
  vlanId?: number;
}

/**
 * Match fields the daemon's policy flows do not enforce. A rule naming one
 * would match more traffic than asked, so the SDK and the daemon refuse it.
 */
export const UNENFORCED_POLICY_MATCH_FIELDS = ['direction', 'interface', 'dscp', 'application'] as const;

/**
 * Returns `match.<field>` for the first rule of config naming a match field
 * no policy flow enforces, else undefined.
 */
export function unenforcedPolicyMatchField(config: PolicyConfig | undefined): string | undefined {
  for (const rule of config?.rules ?? []) {
    const match = (rule.match ?? {}) as Record<string, unknown>;
    for (const field of UNENFORCED_POLICY_MATCH_FIELDS) {
      const value = match[field];
      if (value !== undefined && value !== null && value !== '' && value !== 0) {
        return `match.${field}`;
      }
    }
  }
  return undefined;
}

/** Every sdn.proto PolicyRuleAction name, in enum order. */
export const POLICY_RULE_ACTIONS = [
  'POLICY_RULE_ACTION_UNSPECIFIED',
  'POLICY_RULE_ACTION_ALLOW',
  'POLICY_RULE_ACTION_DENY',
  'POLICY_RULE_ACTION_RATE_LIMIT',
  'POLICY_RULE_ACTION_REDIRECT',
  'POLICY_RULE_ACTION_MIRROR',
  'POLICY_RULE_ACTION_LOG',
] as const;

/** A sdn.proto PolicyRuleAction name, as protojson sends it. */
export type PolicyRuleAction = (typeof POLICY_RULE_ACTIONS)[number];

/**
 * The actions the server installs on an enabled policy. Any other action on
 * an enabled policy is refused with InvalidArgument; a disabled policy may
 * still carry one.
 */
export const SUPPORTED_POLICY_RULE_ACTIONS = [
  'POLICY_RULE_ACTION_ALLOW',
  'POLICY_RULE_ACTION_DENY',
  'POLICY_RULE_ACTION_REDIRECT',
  'POLICY_RULE_ACTION_LOG',
] as const satisfies readonly PolicyRuleAction[];

/** True when the server installs `action` on an enabled policy. */
export function isSupportedPolicyRuleAction(action: string | undefined): boolean {
  return (SUPPORTED_POLICY_RULE_ACTIONS as readonly string[]).includes(action ?? '');
}

/** A policy rule (sdn.proto PolicyRule); `action` is a PolicyRuleAction name. */
export interface PolicyRule {
  ruleId?: string;
  priority?: number;
  match?: PolicyRuleMatch;
  action?: PolicyRuleAction;
  actionValue?: string;
  log?: boolean;
  counter?: boolean;
}

/** A policy target (sdn.proto PolicyTarget); `type` is a PolicyTargetType name. */
export interface PolicyTarget {
  type?: string;
  id?: string;
  direction?: string;
  zone?: string;
}

/** A policy schedule (sdn.proto PolicySchedule). */
export interface PolicySchedule {
  startTime?: string;
  endTime?: string;
  days?: string[];
  timezone?: string;
  enabled?: boolean;
}

/** A policy configuration (sdn.proto PolicyConfig); `type` is a PolicyType name. */
export interface PolicyConfig {
  name?: string;
  description?: string;
  type?: string;
  priority?: number;
  enabled?: boolean;
  rules?: PolicyRule[];
  targets?: PolicyTarget[];
  schedule?: PolicySchedule;
}

/** A policy (sdn.proto Policy); `status` is a PolicyStatus name. */
export interface Policy {
  id?: string;
  config?: PolicyConfig;
  status?: string;
  hitCount?: string;
  byteCount?: string;
  createdAt?: string;
  updatedAt?: string;
}

/** The body of POST /api/v1/sdn/policies (sdn.proto ApplyPolicyRequest). */
export interface ApplyPolicyRequest {
  policyId: string;
  config?: PolicyConfig;
}

/** The answer of POST /api/v1/sdn/policies (sdn.proto ApplyPolicyResponse). */
export interface ApplyPolicyResponse {
  status?: PolicyOperationStatus;
  policy?: Policy;
}

/**
 * The body of POST /api/v1/sdn/policies/create (sdn.proto CreatePolicyRequest).
 * Unlike apply, create never replaces an existing policy: the server answers
 * 409 when the ID is taken.
 */
export interface CreatePolicyRequest {
  policyId: string;
  config?: PolicyConfig;
}

/** The answer of POST /api/v1/sdn/policies/create (sdn.proto CreatePolicyResponse). */
export interface CreatePolicyResponse {
  status?: PolicyOperationStatus;
  policy?: Policy;
}

/** The answer of GET /api/v1/sdn/policies/{id} (sdn.proto GetPolicyResponse). */
export interface GetPolicyResponse {
  policy?: Policy;
}

/** The filters of GET /api/v1/sdn/policies (sdn.proto ListPoliciesRequest). */
export interface ListPoliciesRequest {
  type?: string;
  targetId?: string;
}

/** The answer of GET /api/v1/sdn/policies (sdn.proto ListPoliciesResponse). */
export interface ListPoliciesResponse {
  policies: Policy[];
  pagination?: Record<string, unknown>;
}

/** DeletePolicyResponse is the answer of DELETE /api/v1/sdn/policies/{id}. */
export interface DeletePolicyResponse {
  status?: PolicyOperationStatus;
}
