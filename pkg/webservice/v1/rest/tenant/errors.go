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

package tenant

// ErrAuthorizationRequired is returned when NewTenantRouter is called without
// a guard it needs. Every route under /{id} takes its target tenant from the
// URL, so publishing this surface without the guards would let any caller
// holding the "admin" role act on any tenant by changing a path segment
// (#234). Failing construction is the only safe response: the caller then
// leaves the routes unregistered.
type ErrAuthorizationRequired struct {
	Guard string
}

// Error implements the error interface.
func (e ErrAuthorizationRequired) Error() string {
	return "tenant router: missing authorization guard: " + e.Guard
}

// ErrBarrierSecretBody is the 400 reason for a barrier init or unseal body
// that does not decode. protojson names the offending value in its error,
// and for these bodies that value is the passphrase or key, so the decode
// error is never passed on.
type ErrBarrierSecretBody struct {
	Field string
}

// Error implements error without the decoded value.
func (e ErrBarrierSecretBody) Error() string {
	return "invalid request body: " + e.Field + " must be a JSON string (unseal key: base64); the value is not echoed"
}
