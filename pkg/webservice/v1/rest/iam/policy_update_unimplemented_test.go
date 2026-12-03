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
	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// unknownMethodPolicies answers policy update the way the pinned embedded
// transport does for a verb it does not dispatch.
type unknownMethodPolicies struct {
	*cov964Policies
}

func (p *unknownMethodPolicies) Update(context.Context, string, string, *iamsdk.UpdatePolicyRequest) (*iamsdk.Policy, error) {
	return nil, errors.New("UNIMPLEMENTED: embedded: unknown method: quicbaas.IAM.Policy/Update")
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
