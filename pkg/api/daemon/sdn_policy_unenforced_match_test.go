// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build iam && codec_msgpack && codec_cbor && codec_json

package daemon

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// unenforcedMatches are the policy match fields no flow encodes. A rule
// naming one was installed without it, so it matched more traffic than
// asked; each is refused instead.
var unenforcedMatches = map[string]*platformv1.PolicyRuleMatch{
	"match.direction":   {Direction: "ingress"},
	"match.interface":   {Interface: "eth0"},
	"match.dscp":        {Dscp: 46},
	"match.application": {Application: "ssh"},
}

func TestSDNService_PolicyRuleFlowMod_RefusesUnenforcedMatch(t *testing.T) {
	svc, _ := newEnforcePolicyFixture(t)
	for field, match := range unenforcedMatches {
		t.Run(field, func(t *testing.T) {
			rule := &platformv1.PolicyRule{
				RuleId: "r1",
				Action: platformv1.PolicyRuleAction_POLICY_RULE_ACTION_DENY,
				Match:  match,
			}
			mod, err := svc.policyRuleToFlowMod(rule, 100)
			assert.Nil(t, mod)
			var uerr ErrUnencodableFlow
			require.ErrorAs(t, err, &uerr)
			assert.Equal(t, field, uerr.Field)
		})
	}
}

func TestSDNService_CreatePolicy_RefusesUnenforcedMatch(t *testing.T) {
	svc, _ := newEnforcePolicyFixture(t)
	for field, match := range unenforcedMatches {
		t.Run(field, func(t *testing.T) {
			_, err := svc.CreatePolicy(context.Background(), &platformv1.CreatePolicyRequest{
				Config: &platformv1.PolicyConfig{
					Name: "p-" + field,
					Rules: []*platformv1.PolicyRule{{
						RuleId: "r1",
						Action: platformv1.PolicyRuleAction_POLICY_RULE_ACTION_DENY,
						Match:  match,
					}},
				},
			})
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.Contains(t, err.Error(), field)
		})
	}
}
