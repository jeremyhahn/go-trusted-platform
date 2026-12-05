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

package adminclaim

import (
	"context"
	"errors"
	"fmt"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A backend failure wrapped like a lookup error is not the SDK DAO
// not-found error, so FinishPasskey must not take the absent-user path.
// It needs no codec, so it runs in every build (the SDK DAO not-found
// cases are in sdk_notfound_test.go under the codec_json tag).
func TestFinishPasskey_WrappedBackendFailureIsNotNotFound(t *testing.T) {
	h := newHarness(t)
	token := h.claimTo(t)
	h.users.getErr = fmt.Errorf("lookup: %w", errors.New("kv backend unavailable"))

	_, err := h.svc.FinishPasskey(context.Background(), token,
		&quicbaassdk.FIDO2FinishRegistrationRequest{SessionID: "sess-1"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "kv backend unavailable")
	assert.Zero(t, h.ceremony.finishCalls.Load(),
		"enrolment must not commit when the admin record could not be read")

	// No admin record was created.
	h.users.getErr = nil
	_, err = h.users.Get(context.Background(), util.NewID([]byte(common.AdminUsername)))
	assert.True(t, isNotFoundError(err), "no user may be created on a backend failure, got %v", err)
}
