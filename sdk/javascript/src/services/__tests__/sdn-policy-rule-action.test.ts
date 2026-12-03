/**
 * PolicyRule.action is a fixed PolicyRuleAction name (sdn.proto), not a free
 * string, and the SDK names the actions the server accepts on an enabled
 * policy (pkg/api/daemon policyRuleToFlowMod: allow, deny, redirect, log).
 */

import { describe, it, expect } from 'vitest';
import {
  POLICY_RULE_ACTIONS,
  SUPPORTED_POLICY_RULE_ACTIONS,
  isSupportedPolicyRuleAction,
} from '../../types/sdn-policies.js';
import type { PolicyRule, PolicyRuleAction } from '../../types/sdn-policies.js';

describe('PolicyRule action type', () => {
  it('accepts a PolicyRuleAction name and refuses a free string at compile time', () => {
    const ok: PolicyRule = { ruleId: 'r1', action: 'POLICY_RULE_ACTION_DENY' };
    // @ts-expect-error 'drop' is not a PolicyRuleAction name
    const bad: PolicyRule = { ruleId: 'r2', action: 'drop' };
    expect(ok.action).toBe('POLICY_RULE_ACTION_DENY');
    expect(bad.action).toBe('drop');
  });

  it('lists every sdn.proto PolicyRuleAction name', () => {
    expect([...POLICY_RULE_ACTIONS]).toEqual([
      'POLICY_RULE_ACTION_UNSPECIFIED',
      'POLICY_RULE_ACTION_ALLOW',
      'POLICY_RULE_ACTION_DENY',
      'POLICY_RULE_ACTION_RATE_LIMIT',
      'POLICY_RULE_ACTION_REDIRECT',
      'POLICY_RULE_ACTION_MIRROR',
      'POLICY_RULE_ACTION_LOG',
    ]);
  });

  it('names only the actions the server installs on an enabled policy', () => {
    expect([...SUPPORTED_POLICY_RULE_ACTIONS]).toEqual([
      'POLICY_RULE_ACTION_ALLOW',
      'POLICY_RULE_ACTION_DENY',
      'POLICY_RULE_ACTION_REDIRECT',
      'POLICY_RULE_ACTION_LOG',
    ]);
    const refused: PolicyRuleAction[] = [
      'POLICY_RULE_ACTION_UNSPECIFIED',
      'POLICY_RULE_ACTION_RATE_LIMIT',
      'POLICY_RULE_ACTION_MIRROR',
    ];
    for (const a of refused) {
      expect(isSupportedPolicyRuleAction(a)).toBe(false);
    }
    expect(isSupportedPolicyRuleAction('POLICY_RULE_ACTION_ALLOW')).toBe(true);
    expect(isSupportedPolicyRuleAction('drop')).toBe(false);
    expect(isSupportedPolicyRuleAction(undefined)).toBe(false);
  });
});
