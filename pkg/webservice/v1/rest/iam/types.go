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
	"encoding/json"
	"time"
)

// PaginationParams contains common pagination parameters
type PaginationParams struct {
	Limit  int32 `json:"limit"`
	Offset int32 `json:"offset"`
}

// PaginatedResponse contains common pagination response fields
type PaginatedResponse struct {
	Total  int64 `json:"total"`
	Limit  int32 `json:"limit"`
	Offset int32 `json:"offset"`
}

// CreateUserRequest is the request body for creating a user
// BodyTenant is the tenant a request body names, in either spelling a client
// sends: the Go SDK's REST transport marshals its proto request (tenant_id),
// the JS SDK sends its request object (tenantId). Every IAM request body
// except the tenant records embeds it, so the handler decodes it with the
// rest of the body and refuses a body naming a tenant other than the one the
// route acts on (#401).
type BodyTenant struct {
	TenantID      string `json:"tenant_id,omitempty"`
	TenantIDCamel string `json:"tenantId,omitempty"`
}

// namesOtherThan reports whether the body names, in either spelling, a
// tenant other than tenant. A body naming no tenant names no other one.
func (b BodyTenant) namesOtherThan(tenant string) bool {
	return (b.TenantID != "" && b.TenantID != tenant) ||
		(b.TenantIDCamel != "" && b.TenantIDCamel != tenant)
}

type CreateUserRequest struct {
	BodyTenant

	// Username is the IAM identifier (required by QuicBaaS). The handler
	// derives a sensible default from Email when callers only supply an
	// email so the WebUI's name+email form keeps working.
	Username   string            `json:"username,omitempty"`
	Email      string            `json:"email"`
	Name       string            `json:"name,omitempty"`
	Roles      []string          `json:"roles,omitempty"`
	Groups     []string          `json:"groups,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// UpdateUserRequest is the request body for updating a user
type UpdateUserRequest struct {
	BodyTenant

	Email      string            `json:"email,omitempty"`
	Name       string            `json:"name,omitempty"`
	Roles      []string          `json:"roles,omitempty"`
	Groups     []string          `json:"groups,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// UserResponse is the response for user operations
type UserResponse struct {
	ID          string            `json:"id"`
	TenantID    string            `json:"tenant_id"`
	Email       string            `json:"email"`
	Name        string            `json:"name,omitempty"`
	Roles       []string          `json:"roles,omitempty"`
	Groups      []string          `json:"groups,omitempty"`
	Attributes  map[string]string `json:"attributes,omitempty"`
	MFAVerified bool              `json:"mfa_verified"`
	CreatedAt   *time.Time        `json:"created_at,omitempty"`
	UpdatedAt   *time.Time        `json:"updated_at,omitempty"`
	LastAuth    *time.Time        `json:"last_auth,omitempty"`
}

// CreateGroupRequest is the request body for creating a group
type CreateGroupRequest struct {
	BodyTenant

	ID          string `json:"id"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
}

// UpdateGroupRequest is the request body for updating a group
type UpdateGroupRequest struct {
	BodyTenant

	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
}

// GroupResponse is the response for group operations
type GroupResponse struct {
	ID          string   `json:"id"`
	TenantID    string   `json:"tenant_id"`
	Name        string   `json:"name,omitempty"`
	Description string   `json:"description,omitempty"`
	Members     []string `json:"members,omitempty"`
	// MembersUnavailable says why the members could not be listed; the
	// group's metadata is still answered.
	MembersUnavailable string     `json:"members_unavailable,omitempty"`
	CreatedAt          *time.Time `json:"created_at,omitempty"`
	UpdatedAt          *time.Time `json:"updated_at,omitempty"`
}

// CreateRoleRequest is the request body for creating a role
type CreateRoleRequest struct {
	BodyTenant

	ID          string   `json:"id"`
	Name        string   `json:"name,omitempty"`
	Description string   `json:"description,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
}

// UpdateRoleRequest is the request body for updating a role
type UpdateRoleRequest struct {
	BodyTenant

	Name        string   `json:"name,omitempty"`
	Description string   `json:"description,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
}

// RoleResponse is the response for role operations
type RoleResponse struct {
	ID          string     `json:"id"`
	TenantID    string     `json:"tenant_id"`
	Name        string     `json:"name,omitempty"`
	Description string     `json:"description,omitempty"`
	Permissions []string   `json:"permissions,omitempty"`
	CreatedAt   *time.Time `json:"created_at,omitempty"`
	UpdatedAt   *time.Time `json:"updated_at,omitempty"`
}

// TenantSettings contains tenant configuration settings
type TenantSettings struct {
	MaxUsers    int32 `json:"max_users,omitempty"`
	MFARequired bool  `json:"mfa_required"`
}

// CreateTenantRequest is the request body for creating a tenant
type CreateTenantRequest struct {
	ID       string          `json:"id"`
	Name     string          `json:"name,omitempty"`
	Settings *TenantSettings `json:"settings,omitempty"`
}

// UpdateTenantRequest is the request body for updating a tenant
type UpdateTenantRequest struct {
	Name     string          `json:"name,omitempty"`
	Settings *TenantSettings `json:"settings,omitempty"`
}

// TenantResponse is the response for tenant operations
type TenantResponse struct {
	ID        string          `json:"id"`
	Name      string          `json:"name,omitempty"`
	Settings  *TenantSettings `json:"settings,omitempty"`
	CreatedAt *time.Time      `json:"created_at,omitempty"`
	UpdatedAt *time.Time      `json:"updated_at,omitempty"`
}

// ListTenantsResponse is the response for listing tenants
type ListTenantsResponse struct {
	PaginatedResponse
	Tenants []TenantResponse `json:"tenants"`
}

// CreatePolicyRequest is the request body for creating a policy
type CreatePolicyRequest struct {
	BodyTenant

	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Priority    int32             `json:"priority,omitempty"`
	SpecYAML    string            `json:"spec_yaml"`
	Labels      map[string]string `json:"labels,omitempty"`
}

// UpdatePolicyRequest is the request body for updating a policy
type UpdatePolicyRequest struct {
	BodyTenant

	Description string            `json:"description,omitempty"`
	Priority    int32             `json:"priority,omitempty"`
	SpecYAML    string            `json:"spec_yaml,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`

	// descriptionSet and prioritySet record that the JSON body named the
	// field, so a partial update leaves an omitted one unchanged (and an
	// explicit zero still clears it).
	descriptionSet bool
	prioritySet    bool
}

// UnmarshalJSON decodes the body and records which of description and
// priority it carried.
func (r *UpdatePolicyRequest) UnmarshalJSON(data []byte) error {
	type plain UpdatePolicyRequest
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(data, &keys); err != nil {
		return err
	}
	*r = UpdatePolicyRequest(p)
	_, r.descriptionSet = keys["description"]
	_, r.prioritySet = keys["priority"]
	return nil
}

// updateFields returns the description and priority the update changes:
// a field the body named, or (for a request built in Go) a non-zero one.
// A nil pointer leaves the stored value alone.
func (r *UpdatePolicyRequest) updateFields() (*string, *int) {
	var desc *string
	var prio *int
	if r.descriptionSet || r.Description != "" {
		d := r.Description
		desc = &d
	}
	if r.prioritySet || r.Priority != 0 {
		p := int(r.Priority)
		prio = &p
	}
	return desc, prio
}

// PolicyResponse is the response for policy operations
type PolicyResponse struct {
	Name        string            `json:"name"`
	TenantID    string            `json:"tenant_id"`
	Description string            `json:"description,omitempty"`
	Priority    int32             `json:"priority"`
	SpecYAML    string            `json:"spec_yaml,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	CreatedAt   *time.Time        `json:"created_at,omitempty"`
	UpdatedAt   *time.Time        `json:"updated_at,omitempty"`
}

// ListPoliciesResponse is the response for listing policies
type ListPoliciesResponse struct {
	PaginatedResponse
	Policies []PolicyResponse `json:"policies"`
}

// ValidatePolicyRequest is the request body for validating a policy
type ValidatePolicyRequest struct {
	BodyTenant

	SpecYAML string `json:"spec_yaml"`
}

// ValidatePolicyResponse is the response for policy validation
type ValidatePolicyResponse struct {
	Valid  bool     `json:"valid"`
	Errors []string `json:"errors,omitempty"`
}

// TestPolicyRequest is the request body for testing a policy
type TestPolicyRequest struct {
	BodyTenant

	SubjectID  string            `json:"subject_id"`
	Roles      []string          `json:"roles,omitempty"`
	Groups     []string          `json:"groups,omitempty"`
	Action     string            `json:"action"`
	Resource   string            `json:"resource"`
	Context    map[string]string `json:"context,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// TestPolicyResponse is the response for policy testing
type TestPolicyResponse struct {
	Allowed          bool   `json:"allowed"`
	MatchedPolicy    string `json:"matched_policy,omitempty"`
	MatchedRule      string `json:"matched_rule,omitempty"`
	EvaluationTimeNs int64  `json:"evaluation_time_ns"`
}

// CheckPermissionRequest asks the policy enforcement point whether a subject
// may perform an action on a resource. Unlike TestPolicyRequest, which
// dry-runs the tenant's policy set, this is the live decision the PEP enforces.
type CheckPermissionRequest struct {
	BodyTenant

	SubjectID  string            `json:"subject_id"`
	Roles      []string          `json:"roles,omitempty"`
	Groups     []string          `json:"groups,omitempty"`
	Action     string            `json:"action"`
	Resource   string            `json:"resource"`
	Context    map[string]string `json:"context,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

// CheckPermissionResponse is the PEP's decision for a CheckPermissionRequest.
type CheckPermissionResponse struct {
	Allowed          bool   `json:"allowed"`
	MatchedPolicy    string `json:"matched_policy,omitempty"`
	MatchedRule      string `json:"matched_rule,omitempty"`
	EvaluationTimeNs int64  `json:"evaluation_time_ns"`
}

// TokenVerification is a TokenVerifier's answer for one token: whether it
// is valid, the reason when it is not, and its claims when it is.
type TokenVerification struct {
	Valid     bool
	Reason    string
	Subject   string
	TenantID  string
	Scopes    []string
	Roles     []string
	ExpiresAt time.Time
}

// VerifyTokenRequest is the request body for verifying a token.
type VerifyTokenRequest struct {
	BodyTenant
	Token string `json:"token"`
}

// VerifyTokenResponse is the verdict on a token. Claims are present only
// for a valid token of the caller's tenant; ExpiresAt is in unix seconds.
type VerifyTokenResponse struct {
	Valid     bool     `json:"valid"`
	Reason    string   `json:"reason,omitempty"`
	Subject   string   `json:"subject,omitempty"`
	TenantID  string   `json:"tenant_id,omitempty"`
	Scopes    []string `json:"scopes,omitempty"`
	Roles     []string `json:"roles,omitempty"`
	ExpiresAt int64    `json:"expires_at,omitempty"`
}

// RegisterAppRequest is the request body for registering an application.
// Accepts both snake_case (canonical REST) and camelCase (JS SDK) field
// names so the WebUI's `{grantTypes: [...]}` payload reaches the
// downstream SDK.
type RegisterAppRequest struct {
	BodyTenant

	Name                string   `json:"name"`
	RedirectURIs        []string `json:"redirect_uris,omitempty"`
	RedirectURIsCamel   []string `json:"redirectUris,omitempty"`
	GrantTypes          []string `json:"grant_types,omitempty"`
	GrantTypesCamel     []string `json:"grantTypes,omitempty"`
	ResponseTypes       []string `json:"response_types,omitempty"`
	ResponseTypesCamel  []string `json:"responseTypes,omitempty"`
	ResourcePrefix      string   `json:"resource_prefix,omitempty"`
	ResourcePrefixCamel string   `json:"resourcePrefix,omitempty"`
}

// Resolve normalises camelCase aliases into the canonical snake_case
// fields so handler code only needs to read one set.
func (r *RegisterAppRequest) Resolve() {
	if len(r.RedirectURIs) == 0 && len(r.RedirectURIsCamel) > 0 {
		r.RedirectURIs = r.RedirectURIsCamel
	}
	if len(r.GrantTypes) == 0 && len(r.GrantTypesCamel) > 0 {
		r.GrantTypes = r.GrantTypesCamel
	}
	if len(r.ResponseTypes) == 0 && len(r.ResponseTypesCamel) > 0 {
		r.ResponseTypes = r.ResponseTypesCamel
	}
	if r.ResourcePrefix == "" && r.ResourcePrefixCamel != "" {
		r.ResourcePrefix = r.ResourcePrefixCamel
	}
	if r.TenantID == "" && r.TenantIDCamel != "" {
		r.TenantID = r.TenantIDCamel
	}
}

// UpdateAppRequest is the request body for updating an application
type UpdateAppRequest struct {
	BodyTenant

	Name           string   `json:"name,omitempty"`
	RedirectURIs   []string `json:"redirect_uris,omitempty"`
	GrantTypes     []string `json:"grant_types,omitempty"`
	ResponseTypes  []string `json:"response_types,omitempty"`
	ResourcePrefix string   `json:"resource_prefix,omitempty"`
}

// AppResponse is the response for application operations
type AppResponse struct {
	ClientID       string     `json:"client_id"`
	ClientSecret   string     `json:"client_secret,omitempty" secret:"true"`
	TenantID       string     `json:"tenant_id"`
	Name           string     `json:"name"`
	RedirectURIs   []string   `json:"redirect_uris,omitempty"`
	GrantTypes     []string   `json:"grant_types,omitempty"`
	ResponseTypes  []string   `json:"response_types,omitempty"`
	ResourcePrefix string     `json:"resource_prefix,omitempty"`
	CreatedAt      *time.Time `json:"created_at,omitempty"`
	UpdatedAt      *time.Time `json:"updated_at,omitempty"`
}

// ListAppsResponse is the response for listing applications
type ListAppsResponse struct {
	PaginatedResponse
	Apps []AppResponse `json:"apps"`
}

// RotateSecretResponse is the response for rotating an application secret
type RotateSecretResponse struct {
	ClientID     string `json:"client_id"`
	Name         string `json:"name"`
	ClientSecret string `json:"client_secret" secret:"true"`
}

// AssignRoleRequest is the request body for assigning a role
type AssignRoleRequest struct {
	Role string `json:"role"`
}

// MembershipRequest is the request body for group membership operations
type MembershipRequest struct {
	UserID string `json:"user_id"`
}
