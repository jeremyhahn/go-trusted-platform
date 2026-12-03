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

package iam

import (
	"context"
	"errors"
	"testing"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/transport/embedded"
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// unknownMethodPolicies answers policy update the way the pinned embedded
// transport does for a verb it does not dispatch.
type unknownMethodPolicies struct {
	*cov964Policies
	err error
}

func (p *unknownMethodPolicies) Update(context.Context, string, string, *iamsdk.UpdatePolicyRequest) (*iamsdk.Policy, error) {
	if p.err != nil {
		return nil, p.err
	}
	return nil, embedded.NewUnknownMethodError("quicbaas.IAM.Policy", "Update")
}

type unknownMethodPolicyClient struct {
	*cov964Client
	policies *unknownMethodPolicies
}

func (c *unknownMethodPolicyClient) Policy() iamsdk.PolicyClient { return c.policies }

func TestUpdatePolicy_UpstreamUnknownMethodIsUnimplemented(t *testing.T) {
	t.Parallel()
	base := cov964NewClient()
	adapter := NewQuicBaaSIAMAdapter(&unknownMethodPolicyClient{
		cov964Client: base,
		policies:     &unknownMethodPolicies{cov964Policies: base.policies},
	})

	_, err := adapter.UpdatePolicy(context.Background(), "tenant-a", "read-only", &UpdatePolicyRequest{Description: "x"})
	assert.Equal(t, codes.Unimplemented, status.Code(err), "update: %v", err)

	// Any other upstream failure keeps its own error.
	_, err = NewQuicBaaSIAMAdapter(base).UpdatePolicy(context.Background(), "tenant-a", "read-only", &UpdatePolicyRequest{SpecYAML: "rules: []"})
	assert.NotEqual(t, codes.Unimplemented, status.Code(err))
}

// An upstream failure whose text merely contains "unimplemented" (a policy
// named that way) is not a missing verb: it keeps its own status.
func TestUpdatePolicy_UpstreamErrorTextIsNotUnimplemented(t *testing.T) {
	t.Parallel()
	base := cov964NewClient()
	for _, upstream := range []error{
		status.Error(codes.NotFound, `policy "unimplemented" not found`),
		errors.New("policy unknown method not implemented: not found"),
	} {
		adapter := NewQuicBaaSIAMAdapter(&unknownMethodPolicyClient{
			cov964Client: base,
			policies:     &unknownMethodPolicies{cov964Policies: base.policies, err: upstream},
		})
		_, err := adapter.UpdatePolicy(context.Background(), "tenant-a", "unimplemented", &UpdatePolicyRequest{Description: "x"})
		assert.NotEqual(t, codes.Unimplemented, status.Code(err), "update: %v", err)
		assert.ErrorIs(t, err, upstream)
	}
	// A typed Unimplemented status from the upstream is still a 501.
	adapter := NewQuicBaaSIAMAdapter(&unknownMethodPolicyClient{
		cov964Client: base,
		policies:     &unknownMethodPolicies{cov964Policies: base.policies, err: status.Error(codes.Unimplemented, "no")},
	})
	_, err := adapter.UpdatePolicy(context.Background(), "tenant-a", "read-only", &UpdatePolicyRequest{Description: "x"})
	assert.Equal(t, codes.Unimplemented, status.Code(err))
}
