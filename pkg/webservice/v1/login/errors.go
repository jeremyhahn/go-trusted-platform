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

package login

import (
	"errors"

	quicbaas "github.com/jeremyhahn/go-quicbaas/sdk/go"
)

// errLoginRefused is the only answer a caller gets when the backbone refuses
// a login ceremony. The backbone's own error is logged server-side; its text
// can name a factor or a credential and is never written to the response.
var errLoginRefused = errors.New("login refused")

// UnavailableError reports that no unified login client is wired. The
// driver fails closed with it rather than falling back to a locally
// minted credential: the platform is a consumer of the backbone's
// sessions, never an issuer of its own.
type UnavailableError struct{}

// Error implements error.
func (e *UnavailableError) Error() string {
	return "login: the unified login client is not configured"
}

// UnsupportedFactorError reports that no binder is registered for the
// requested factor type, so the driver cannot build the ceremony's
// requests. It is a wiring defect, not a client error.
type UnsupportedFactorError struct {
	// Type is the factor type that has no binder.
	Type quicbaas.FactorType
}

// Error implements error.
func (e *UnsupportedFactorError) Error() string {
	return "login: no binder is registered for factor type " + string(e.Type)
}

// NoBearerError reports that the ceremony completed without returning a
// bearer. An error-free response is not authentication: a nil response or
// an empty bearer proves nothing, so the driver refuses the login.
type NoBearerError struct{}

// Error implements error.
func (e *NoBearerError) Error() string {
	return "login: the ceremony returned no bearer"
}

// MissingSessionError reports that a challenge factor's finish request
// carried no ceremony session. A finish that cannot be correlated with a
// begin cannot be verified against its challenge.
type MissingSessionError struct{}

// Error implements error.
func (e *MissingSessionError) Error() string {
	return "login: the ceremony session is missing"
}

// MissingChallengeError reports that the backbone opened a challenge
// ceremony without returning the challenge material the client needs.
type MissingChallengeError struct {
	// Field is the challenge-metadata key that was absent.
	Field string
}

// Error implements error.
func (e *MissingChallengeError) Error() string {
	return "login: the challenge is missing " + e.Field
}

// InvalidProofError reports that a factor proof could not be read from
// the request: a malformed body, an oversized body, or a proof missing
// the credential identifier the lookup key is derived from.
type InvalidProofError struct {
	// Reason states what was wrong with the proof.
	Reason string
}

// Error implements error.
func (e *InvalidProofError) Error() string {
	return "login: invalid factor proof: " + e.Reason
}

// DriverConfigError reports a missing or invalid driver dependency. The
// driver refuses to construct rather than running with a nil collaborator
// it would only discover mid-ceremony.
type DriverConfigError struct {
	// Field is the dependency that was absent or invalid.
	Field string
}

// Error implements error.
func (e *DriverConfigError) Error() string {
	return "login: driver requires " + e.Field
}

// DuplicateBinderError reports two binders claiming the same factor type.
// Which one would win is unknowable to a reader, so construction fails
// rather than resolving it by map-insertion order.
type DuplicateBinderError struct {
	// Type is the contested factor type.
	Type quicbaas.FactorType
}

// Error implements error.
func (e *DuplicateBinderError) Error() string {
	return "login: more than one binder claims factor type " + string(e.Type)
}

// NoIdentityError reports that the ceremony issued a bearer without
// naming the principal it belongs to. A session credential cannot be
// minted for nobody, so the login is refused rather than answered with an
// anonymous one.
type NoIdentityError struct{}

// Error implements error.
func (e *NoIdentityError) Error() string {
	return "login: the ceremony resolved no identity"
}

// SessionIssueError reports that the platform could not mint the session
// credential for a principal the backbone HAD authenticated. The ceremony
// succeeded and the failure is entirely platform-side — a signing key
// that cannot be reached, an identity missing the claims the credential
// requires — so it is reported as a platform fault, never as a rejected
// login.
type SessionIssueError struct {
	// Cause is the underlying issuance failure.
	Cause error
}

// Error implements error.
func (e *SessionIssueError) Error() string {
	if e.Cause == nil {
		return "login: the platform session credential could not be issued"
	}
	return "login: the platform session credential could not be issued: " + e.Cause.Error()
}

// Unwrap exposes the underlying failure to errors.Is / errors.As.
func (e *SessionIssueError) Unwrap() error {
	return e.Cause
}

// NoWorkspaceError reports that the backbone authenticated a principal
// that has no workspace of its own to land the session in. The login is
// refused: falling back to the tenant the ceremony ran in would hand the
// principal the operating tenant's scope (#662).
type NoWorkspaceError struct {
	// Subject is the principal the backbone authenticated.
	Subject string

	// Cause is the resolver's failure, or nil when the resolver answered
	// with no workspace or with the operating tenant.
	Cause error
}

// Error implements error.
func (e *NoWorkspaceError) Error() string {
	message := "login: principal " + e.Subject + " has no workspace to sign in to"
	if e.Cause == nil {
		return message
	}
	return message + ": " + e.Cause.Error()
}

// Unwrap exposes the resolver's failure to errors.Is / errors.As.
func (e *NoWorkspaceError) Unwrap() error {
	return e.Cause
}

// InactiveAccountError reports that the principal authenticated but its
// account in the workspace its session lands in is suspended, locked,
// disabled or being deleted, so no session is issued there (#2150).
type InactiveAccountError struct {
	// TenantID is the workspace the session was to land in.
	TenantID string

	// Subject is the principal the backbone authenticated.
	Subject string

	// Lifecycle is the account lifecycle IAM reported.
	Lifecycle string
}

// Error implements error.
func (e *InactiveAccountError) Error() string {
	return "login: the account of " + e.Subject + " in workspace " + e.TenantID + " is " + e.Lifecycle
}

// WorkspaceRolesError reports that the roles of an authenticated principal
// in the workspace its session lands in could not be resolved. The session
// is refused rather than issued with the operating tenant's roles (#662).
type WorkspaceRolesError struct {
	// TenantID is the workspace the session was to land in.
	TenantID string

	// Subject is the principal the backbone authenticated.
	Subject string

	// Cause is the resolver's failure.
	Cause error
}

// Error implements error.
func (e *WorkspaceRolesError) Error() string {
	message := "login: the roles of " + e.Subject + " in workspace " + e.TenantID + " could not be resolved"
	if e.Cause == nil {
		return message
	}
	return message + ": " + e.Cause.Error()
}

// Unwrap exposes the resolver's failure to errors.Is / errors.As.
func (e *WorkspaceRolesError) Unwrap() error {
	return e.Cause
}

// FactorUnavailableError reports that a factor's ceremony cannot be run
// safely on this deployment, so the platform declines to open it at all.
//
// It is distinct from UnsupportedFactorError (no binder is registered — a
// wiring defect) and from UnavailableError (no backbone at all). This one
// says the binder exists and knows it cannot bind the caller's credential
// to the ceremony, which is a refusal to guess rather than a fault.
type FactorUnavailableError struct {
	// Type is the factor whose ceremony is declined.
	Type quicbaas.FactorType

	// Reason states why it cannot be run.
	Reason string
}

// Error implements error.
func (e *FactorUnavailableError) Error() string {
	return "login: the " + string(e.Type) + " factor is unavailable: " + e.Reason
}
