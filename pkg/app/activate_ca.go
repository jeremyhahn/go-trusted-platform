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

package app

import (
	"context"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"

	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// buildCAForActivate returns the CA ActivateCA hands to the embedded
// QuicBaaS: the published CA when there is one, otherwise a loaded or newly
// initialized candidate that is NOT yet published. Tests replace it to
// return a CA without a key store.
var buildCAForActivate = func(ctx context.Context, app *App) (quicbaasca.CACertificateAuthority, error) {
	return app.buildCA(ctx, nil)
}

// ActivateCA loads or initializes the CA, hands it to inject (the embedded
// QuicBaaS) and publishes it in App.CA only after inject succeeded. While
// inject runs no consumer (heartbeat, NTS renewal, the ceremony) can acquire
// the candidate through CurrentCA, so a refused activation leaves no
// certificate signed by it. When inject fails, App.CA is untouched, the
// embedded ceremony CA goes back to what it was before the call and the
// error is returned; a later call loads the stored CA and tries again.
func (app *App) ActivateCA(
	ctx context.Context,
	inject func(quicbaasca.CACertificateAuthority) error,
) (quicbaasca.CACertificateAuthority, error) {
	prevQB := app.quicBaaSActiveCA()
	ca, err := buildCAForActivate(ctx, app)
	if err != nil {
		return nil, err
	}
	if err := inject(ca); err != nil {
		app.restoreQuicBaaSCA(prevQB)
		return nil, err
	}
	app.publishCA(ca)
	return ca, nil
}

// quicBaaSActiveCA returns the embedded QuicBaaS ceremony CA, or nil when the
// App has no QuicBaaS factory.
func (app *App) quicBaaSActiveCA() xkmssdk.TrustedCA {
	factory, ok := app.daoFactory.(*quicbaas.Factory)
	if !ok || factory == nil {
		return nil
	}
	return factory.ActiveCA()
}

// restoreQuicBaaSCA puts prev back as the embedded QuicBaaS ceremony CA; a
// no-op when the App has no QuicBaaS factory.
func (app *App) restoreQuicBaaSCA(prev xkmssdk.TrustedCA) {
	factory, ok := app.daoFactory.(*quicbaas.Factory)
	if !ok || factory == nil {
		return
	}
	factory.RestoreCA(prev)
}
