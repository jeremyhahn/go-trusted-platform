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

package quicbaas

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	quicbaasserver "github.com/jeremyhahn/go-quicbaas/pkg/server"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// RestoreActiveCA puts back the ceremony CA SetCA stored before a failed
// UpdateCA, without touching the server's CertificateService.
func TestEmbeddedServer_RestoreActiveCA(t *testing.T) {
	factory, err := NewFactory(TestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	es := factory.EmbeddedServer()
	require.NotNil(t, es)
	assert.Nil(t, es.ActiveCA())

	ca := &stubTrustedCA{}
	es.RestoreActiveCA(ca)
	assert.Same(t, ca, es.ActiveCA())

	es.RestoreActiveCA(nil)
	assert.Nil(t, es.ActiveCA())
}

func TestFactory_ActiveCA_EmbeddedPassesThrough(t *testing.T) {
	factory, err := NewFactory(TestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	assert.Nil(t, factory.ActiveCA())

	ca := &stubTrustedCA{}
	factory.RestoreCA(ca)
	assert.Same(t, ca, factory.ActiveCA())
	assert.Same(t, ca, factory.EmbeddedServer().ActiveCA())

	factory.RestoreCA(nil)
	assert.Nil(t, factory.ActiveCA())
	assert.Nil(t, factory.EmbeddedServer().ActiveCA())
}

func TestFactory_ActiveCA_RemoteModeIsNilAndRestoreNoOp(t *testing.T) {
	factory, err := NewFactory(RemoteConfig(TransportGRPC, "localhost:10443"), logging.DefaultLogger(), nil)
	require.NoError(t, err)

	assert.Nil(t, factory.ActiveCA())
	factory.RestoreCA(&stubTrustedCA{})
	assert.Nil(t, factory.ActiveCA())
}

func TestFactory_ActiveCA_ClosedIsNilAndRestoreNoOp(t *testing.T) {
	factory, err := NewFactory(TestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	factory.mu.Lock()
	factory.closed = true
	factory.mu.Unlock()

	factory.RestoreCA(&stubTrustedCA{})
	assert.Nil(t, factory.ActiveCA())
	assert.Nil(t, factory.EmbeddedServer().ActiveCA())
}

// SetCA on a started embedded server whose UpdateCA refuses the CA (TLS is
// disabled, the case SetCA's comment names) returns the refusal and leaves
// the ceremony on the CA it had: a refused CA never reaches a ceremony.
func TestEmbeddedServer_SetCA_UpdateCAFailureKeepsThePreviousCA(t *testing.T) {
	factory, err := NewFactory(TestConfig(t), logging.DefaultLogger(), nil)
	require.NoError(t, err)
	require.NotNil(t, factory.EmbeddedServer())
	factory.EmbeddedServer().adjustServerConfig = func(cfg *quicbaassdk.ServerFullConfig) {
		cfg.Security.TLSEnabled = false
	}
	require.NoError(t, factory.Start(context.Background()))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		assert.NoError(t, factory.Stop(ctx))
	})
	es := factory.EmbeddedServer()
	require.True(t, es.IsStarted())

	refused := &certStubCA{cert: &x509.Certificate{Subject: pkix.Name{CommonName: "refused"}}}

	t.Run("no earlier CA", func(t *testing.T) {
		es.RestoreActiveCA(nil)
		var notReady quicbaasserver.UpdateCANotReadyError
		require.ErrorAs(t, es.SetCA(refused), &notReady, "UpdateCA must refuse a CA on a TLS-less server")
		assert.Nil(t, es.ActiveCA(), "a refused CA must not become the ceremony CA")
		_, certErr := es.CeremonyCA().CACertificate()
		var notAvail ErrCeremonyCANotAvailable
		assert.ErrorAs(t, certErr, &notAvail, "the ceremony must not see the refused CA")
	})

	t.Run("earlier CA kept", func(t *testing.T) {
		prev := &certStubCA{cert: &x509.Certificate{Subject: pkix.Name{CommonName: "previous"}}}
		es.RestoreActiveCA(prev)
		require.Error(t, factory.SetCA(refused))
		assert.Same(t, prev, es.ActiveCA(), "the ceremony keeps the earlier CA")
		assert.Same(t, prev, factory.ActiveCA())
		cert, certErr := es.CeremonyCA().CACertificate()
		require.NoError(t, certErr)
		assert.Equal(t, "previous", cert.Subject.CommonName, "the ceremony serves the earlier CA")
	})
}

// certStubCA is a TrustedCA that answers CACertificate only.
type certStubCA struct {
	xkmssdk.TrustedCA
	cert *x509.Certificate
}

func (c *certStubCA) CACertificate() (*x509.Certificate, error) { return c.cert, nil }
