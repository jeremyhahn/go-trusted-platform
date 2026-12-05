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

package device

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/gorilla/mux"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/restwire"
)

// TemplateCRUDHandler provides REST handlers for device template and config delivery operations.
type TemplateCRUDHandler interface {
	// Template CRUD
	CreateTemplate(w http.ResponseWriter, r *http.Request)
	GetTemplate(w http.ResponseWriter, r *http.Request)
	UpdateTemplate(w http.ResponseWriter, r *http.Request)
	DeleteTemplate(w http.ResponseWriter, r *http.Request)
	ListTemplates(w http.ResponseWriter, r *http.Request)
	FindTemplateByName(w http.ResponseWriter, r *http.Request)

	// Template operations
	CreateProfileFromTemplate(w http.ResponseWriter, r *http.Request)

	// Config delivery
	FindConfigForDevice(w http.ResponseWriter, r *http.Request)
	AssignProfileToDevice(w http.ResponseWriter, r *http.Request)
	UnassignProfileFromDevice(w http.ResponseWriter, r *http.Request)
}

// TemplateHandler implements TemplateCRUDHandler.
type TemplateHandler struct {
	logger          *logging.Logger
	responseWriter  response.HttpWriter
	templateService device.DeviceTemplateService
	profileService  device.DeviceProfileService
	// deviceService resolves a registered device for assign-by-device_id;
	// nil disables that path with a 500, never a silent fall-through.
	deviceService device.DeviceService
	// updateMu serializes UpdateTemplate's Get-merge-Update (F16).
	updateMu sync.Mutex
}

// NewTemplateHandler creates a new TemplateHandler. deviceService may be nil
// when the deployment has no device service; the assign endpoint then
// rejects device_id bindings.
func NewTemplateHandler(
	logger *logging.Logger,
	responseWriter response.HttpWriter,
	templateService device.DeviceTemplateService,
	profileService device.DeviceProfileService,
	deviceService device.DeviceService,
) TemplateCRUDHandler {
	return &TemplateHandler{
		logger:          logger,
		responseWriter:  responseWriter,
		templateService: templateService,
		profileService:  profileService,
		deviceService:   deviceService,
	}
}

// CreateTemplate handles POST /api/v1/device/templates
func (h *TemplateHandler) CreateTemplate(w http.ResponseWriter, r *http.Request) {
	if h.templateService == nil {
		h.responseWriter.Error500(w, r, ErrTemplateServiceNotInitialized{})
		return
	}

	var req TemplateRequest
	if err := decodeJSONBody(r, &req); err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidRequestBody{Reason: err.Error()})
		return
	}

	templateEntity, err := h.createRequestToTemplate(&req)
	if err != nil {
		h.responseWriter.Error400(w, r, err)
		return
	}

	if err := h.templateService.Save(r.Context(), templateEntity); err != nil {
		h.logger.Errorf("failed to create template: %v", err)
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	h.logger.Infof("template created: id=%d name=%s", templateEntity.ID, templateEntity.Name)
	h.responseWriter.Success201(w, r, h.templateToResponse(templateEntity))
}

// GetTemplate handles GET /api/v1/device/templates/{id}
func (h *TemplateHandler) GetTemplate(w http.ResponseWriter, r *http.Request) {
	if h.templateService == nil {
		h.responseWriter.Error500(w, r, ErrTemplateServiceNotInitialized{})
		return
	}

	id, err := h.getTemplateID(r)
	if err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidTemplateID{})
		return
	}

	templateEntity, err := h.templateService.Get(r.Context(), id)
	if err != nil {
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	h.responseWriter.Success200(w, r, h.templateToResponse(templateEntity))
}

// UpdateTemplate handles PUT /api/v1/device/templates/{id}. A PUT replaces
// only the fields it carries: an empty tenant_id or config, or an absent
// match_rules, keeps the stored value, so a rename does not wipe them. The
// merge lives here, not in TemplateService.Update, which gRPC and MCP share.
func (h *TemplateHandler) UpdateTemplate(w http.ResponseWriter, r *http.Request) {
	if h.templateService == nil {
		h.responseWriter.Error500(w, r, ErrTemplateServiceNotInitialized{})
		return
	}

	id, err := h.getTemplateID(r)
	if err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidTemplateID{})
		return
	}

	// Decode the body once into its keys so the merge below overwrites a
	// stored field only when the request names it (F15); the JS SDK's
	// {template:{...}} envelope is promoted over the flat keys as on POST.
	var fields map[string]json.RawMessage
	if err := decodeJSONBody(r, &fields); err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidRequestBody{Reason: err.Error()})
		return
	}
	if inner, ok := fields["template"]; ok {
		var nested map[string]json.RawMessage
		if err := json.Unmarshal(inner, &nested); err != nil {
			h.responseWriter.Error400(w, r, ErrInvalidRequestBody{Reason: "template must be an object"})
			return
		}
		delete(fields, "template")
		for k, v := range nested {
			fields[k] = v
		}
	}
	merged, err := json.Marshal(fields)
	if err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidRequestBody{Reason: err.Error()})
		return
	}
	var req TemplateRequest
	if err := json.Unmarshal(merged, &req); err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidRequestBody{Reason: err.Error()})
		return
	}
	present := func(key string) bool { _, ok := fields[key]; return ok }

	var role entities.DeviceRole
	if present("role") {
		if req.Role == "" {
			h.responseWriter.Error400(w, r, ErrInvalidRequestBody{Reason: "role cannot be empty"})
			return
		}
		if role, err = entities.ParseDeviceRole(req.Role); err != nil {
			h.responseWriter.Error400(w, r, err)
			return
		}
	}
	var wantUpdatedAt time.Time
	if present("updated_at") {
		if wantUpdatedAt, err = time.Parse(time.RFC3339, req.UpdatedAt); err != nil {
			h.responseWriter.Error400(w, r, ErrInvalidRequestBody{Reason: "updated_at must be RFC3339"})
			return
		}
	}

	// Serialize the read-merge-write so two concurrent PUTs cannot lose
	// one another's update (F16).
	h.updateMu.Lock()
	defer h.updateMu.Unlock()

	stored, err := h.templateService.Get(r.Context(), uint64(id))
	if err != nil {
		h.logger.Errorf("failed to load template for update: id=%d error=%v", id, err)
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}
	if present("updated_at") && !wantUpdatedAt.Equal(stored.UpdatedAt) {
		h.responseWriter.Write(w, r, http.StatusConflict, restwire.WebServiceResponse{
			Code:    http.StatusConflict,
			Error:   fmt.Sprintf("template %d was updated at %s, not %s: reload and retry", id, stored.UpdatedAt.Format(time.RFC3339Nano), req.UpdatedAt),
			Success: false,
		})
		return
	}

	templateEntity := *stored
	templateEntity.ID = uint64(id)
	if present("name") {
		templateEntity.Name = req.Name
	}
	if present("description") {
		templateEntity.Description = req.Description
	}
	if present("role") {
		templateEntity.Role = role
	}
	if present("tenant_id") {
		templateEntity.TenantID = req.TenantID
	}
	if present("config") {
		templateEntity.Config = req.Config
	}
	if present("match_rules") {
		templateEntity.MatchRules = nil
		if req.MatchRules != nil {
			templateEntity.MatchRules = matchRulesRequestToEntity(req.MatchRules)
		}
	}
	// TemplateRequest carries no BMC field, so the stored config always stays.

	if err := h.templateService.Update(r.Context(), &templateEntity); err != nil {
		h.logger.Errorf("failed to update template: id=%d error=%v", id, err)
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	h.logger.Infof("template updated: id=%d", id)
	h.responseWriter.Success200(w, r, h.templateToResponse(&templateEntity))
}

// DeleteTemplate handles DELETE /api/v1/device/templates/{id}
func (h *TemplateHandler) DeleteTemplate(w http.ResponseWriter, r *http.Request) {
	if h.templateService == nil {
		h.responseWriter.Error500(w, r, ErrTemplateServiceNotInitialized{})
		return
	}

	id, err := h.getTemplateID(r)
	if err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidTemplateID{})
		return
	}

	templateEntity, err := h.templateService.Get(r.Context(), id)
	if err != nil {
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	if err := h.templateService.Delete(r.Context(), templateEntity); err != nil {
		h.logger.Errorf("failed to delete template: id=%d error=%v", id, err)
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	h.logger.Infof("template deleted: id=%d", id)
	w.WriteHeader(http.StatusNoContent)
}

// ListTemplates handles GET /api/v1/device/templates
func (h *TemplateHandler) ListTemplates(w http.ResponseWriter, r *http.Request) {
	if h.templateService == nil {
		h.responseWriter.Error500(w, r, ErrTemplateServiceNotInitialized{})
		return
	}

	query := parsePaginationQuery(r)

	result, err := h.templateService.Page(r.Context(), query)
	if err != nil {
		h.logger.Errorf("failed to list templates: %v", err)
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	templates := make([]TemplateResponse, 0, len(result.Entities))
	for _, t := range result.Entities {
		templates = append(templates, *h.templateToResponse(t))
	}

	resp := TemplateListResponse{
		Templates: templates,
		Pagination: PaginationResponse{
			Page:       result.Page,
			PageSize:   result.PageSize,
			Total:      result.Total,
			TotalPages: calculatePages(result.Total, result.PageSize),
			HasMore:    result.HasMore,
		},
	}

	h.responseWriter.Success200(w, r, resp)
}

// FindTemplateByName handles GET /api/v1/device/templates/name/{name}
func (h *TemplateHandler) FindTemplateByName(w http.ResponseWriter, r *http.Request) {
	if h.templateService == nil {
		h.responseWriter.Error500(w, r, ErrTemplateServiceNotInitialized{})
		return
	}

	name := mux.Vars(r)["name"]
	if name == "" {
		h.responseWriter.Error400(w, r, ErrMissingTemplateName{})
		return
	}

	tenantID := r.URL.Query().Get("tenant_id")

	templateEntity, err := h.templateService.FindByName(r.Context(), tenantID, name)
	if err != nil {
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	h.responseWriter.Success200(w, r, h.templateToResponse(templateEntity))
}

// CreateProfileFromTemplate handles POST /api/v1/device/templates/{id}/create-profile
func (h *TemplateHandler) CreateProfileFromTemplate(w http.ResponseWriter, r *http.Request) {
	if h.templateService == nil {
		h.responseWriter.Error500(w, r, ErrTemplateServiceNotInitialized{})
		return
	}
	if h.profileService == nil {
		h.responseWriter.Error500(w, r, ErrProfileServiceNotInitializedError{})
		return
	}

	templateID, err := h.getTemplateID(r)
	if err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidTemplateID{})
		return
	}

	// The body is optional, but one that does not decode is refused rather
	// than silently creating the profile without the caller's overrides.
	var overrides *entities.DeviceProfile
	var req CreateProfileFromTemplateRequest
	if err := decodeJSONBody(r, &req); err != nil && !errors.Is(err, io.EOF) {
		h.responseWriter.Error400(w, r, ErrInvalidRequestBody{Reason: err.Error()})
		return
	}
	if req.Overrides != nil {
		overrides, err = profileRequestToEntity(req.Overrides)
		if err != nil {
			h.responseWriter.Error400(w, r, err)
			return
		}
	}

	profile, err := device.CreateProfileFromTemplate(r.Context(), h.templateService, h.profileService, templateID, overrides)
	if err != nil {
		h.logger.Errorf("failed to create profile from template: template_id=%d error=%v", templateID, err)
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	h.logger.Infof("profile created from template: template_id=%d profile_id=%d", templateID, profile.ID)
	h.responseWriter.Success201(w, r, profileToResponse(profile))
}

// FindConfigForDevice handles GET /api/v1/device/profiles/find-config
func (h *TemplateHandler) FindConfigForDevice(w http.ResponseWriter, r *http.Request) {
	if h.profileService == nil {
		h.responseWriter.Error500(w, r, ErrProfileServiceNotInitializedError{})
		return
	}

	ekSerial := r.URL.Query().Get("ek_serial")
	mac := r.URL.Query().Get("mac")

	if ekSerial == "" && mac == "" {
		h.responseWriter.Error400(w, r, ErrMissingDeviceIdentity{})
		return
	}

	finder, ok := h.profileService.(device.ConfigForDeviceFinder)
	if !ok {
		h.responseWriter.Error500(w, r, ErrProfileServiceNotInitializedError{})
		return
	}

	profile, err := finder.FindConfigForDevice(r.Context(), ekSerial, mac)
	if err != nil {
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	h.responseWriter.Success200(w, r, profileToResponse(profile))
}

// AssignProfileToDevice handles POST /api/v1/device/profiles/{id}/assign
func (h *TemplateHandler) AssignProfileToDevice(w http.ResponseWriter, r *http.Request) {
	if h.profileService == nil {
		h.responseWriter.Error500(w, r, ErrProfileServiceNotInitializedError{})
		return
	}

	profileID, err := h.getProfileID(r)
	if err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidProfileID{})
		return
	}

	var req AssignProfileToDeviceRequest
	if err := decodeJSONBody(r, &req); err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidRequestBody{Reason: err.Error()})
		return
	}

	if req.DeviceID == 0 && req.EKSerial == "" && req.MACAddress == "" {
		h.responseWriter.Error400(w, r, ErrMissingDeviceIdentity{})
		return
	}

	// A prestaged EK certificate binds config delivery and remote UKI
	// signing to the hardware EK; an unparseable value can never match a
	// presented certificate, so reject it at the boundary.
	if err := entities.ValidateEKCertPEM(req.EKCert); err != nil {
		h.responseWriter.Error400(w, r, err)
		return
	}

	binding := device.DeviceBinding{EKSerial: req.EKSerial, MAC: req.MACAddress, EKCert: req.EKCert}
	if req.DeviceID != 0 {
		// Bind to a registered device: the EK serial and the prestaged
		// certificate derive from the device's stored EK certificate on the
		// server; explicit request values win (#463).
		if h.deviceService == nil {
			h.responseWriter.Error500(w, r, ErrDeviceServiceNotInitialized{})
			return
		}
		dev, err := h.deviceService.Get(r.Context(), uint64(req.DeviceID))
		if err != nil {
			handleServiceErr(h.responseWriter, w, r, err)
			return
		}
		binding, err = device.BindingFromDevice(dev, binding.EKSerial, binding.MAC, binding.EKCert)
		if err != nil {
			h.responseWriter.Error400(w, r, err)
			return
		}
	}

	if err := h.profileService.AssignToDeviceWithEK(r.Context(), profileID, binding.EKSerial, binding.MAC, binding.EKCert); err != nil {
		h.logger.Errorf("failed to assign profile to device: profile_id=%d error=%v", profileID, err)
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	profile, err := h.profileService.Get(r.Context(), profileID)
	if err != nil {
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	h.logger.Infof("profile assigned to device: profile_id=%d device_id=%d ek_serial=%s mac=%s ek_cert_prestaged=%t",
		profileID, uint64(req.DeviceID), binding.EKSerial, binding.MAC, binding.EKCert != "")
	h.responseWriter.Success200(w, r, profileToResponse(profile))
}

// UnassignProfileFromDevice handles POST /api/v1/device/profiles/{id}/unassign.
// It clears the profile's device binding: the EK serial, MAC address,
// prestaged EK certificate, and assignment state are all reset.
func (h *TemplateHandler) UnassignProfileFromDevice(w http.ResponseWriter, r *http.Request) {
	if h.profileService == nil {
		h.responseWriter.Error500(w, r, ErrProfileServiceNotInitializedError{})
		return
	}

	profileID, err := h.getProfileID(r)
	if err != nil {
		h.responseWriter.Error400(w, r, ErrInvalidProfileID{})
		return
	}

	if err := h.profileService.UnassignFromDevice(r.Context(), profileID); err != nil {
		h.logger.Errorf("failed to unassign profile from device: profile_id=%d error=%v", profileID, err)
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	profile, err := h.profileService.Get(r.Context(), profileID)
	if err != nil {
		handleServiceErr(h.responseWriter, w, r, err)
		return
	}

	h.logger.Infof("profile unassigned from device: profile_id=%d", profileID)
	h.responseWriter.Success200(w, r, profileToResponse(profile))
}

// Helper methods

func (h *TemplateHandler) getTemplateID(r *http.Request) (uint64, error) {
	idStr := mux.Vars(r)["id"]
	return strconv.ParseUint(idStr, 10, 64)
}

func (h *TemplateHandler) getProfileID(r *http.Request) (uint64, error) {
	idStr := mux.Vars(r)["id"]
	return strconv.ParseUint(idStr, 10, 64)
}

func calculatePages(total, pageSize int) int {
	if pageSize <= 0 {
		return 0
	}
	pages := total / pageSize
	if total%pageSize > 0 {
		pages++
	}
	return pages
}

// createRequestToTemplate maps a create request to its entity. The
// `{template: {...}}` envelope has its fields promoted to the flat request
// first; a request without an ID is minted one server-side so callers need
// not mint identifiers client-side.
func (h *TemplateHandler) createRequestToTemplate(req *TemplateRequest) (*entities.DeviceTemplate, error) {
	if req.Template != nil {
		promoteTemplateEnvelope(req, req.Template)
	}
	template, err := h.requestToTemplate(req)
	if err != nil {
		return nil, err
	}
	if template.ID == 0 {
		template.ID = device.NewID()
	}
	return template, nil
}

// promoteTemplateEnvelope copies the set fields of a `{template: {...}}`
// envelope onto the flat request so one entity mapper serves both shapes.
func promoteTemplateEnvelope(req *TemplateRequest, nested *TemplateRequestNested) {
	if nested.ID != 0 {
		req.ID = nested.ID
	}
	if nested.TenantID != "" {
		req.TenantID = nested.TenantID
	}
	if nested.Name != "" {
		req.Name = nested.Name
	}
	if nested.Description != "" {
		req.Description = nested.Description
	}
	if nested.Role != "" {
		req.Role = nested.Role
	}
	if len(nested.Config) > 0 {
		req.Config = nested.Config
	}
	if nested.MatchRules != nil {
		req.MatchRules = nested.MatchRules
	}
}

func (h *TemplateHandler) requestToTemplate(req *TemplateRequest) (*entities.DeviceTemplate, error) {
	role, err := entities.ParseDeviceRole(req.Role)
	if err != nil {
		return nil, err
	}
	template := &entities.DeviceTemplate{
		ID:          uint64(req.ID),
		TenantID:    req.TenantID,
		Name:        req.Name,
		Description: req.Description,
		Role:        role,
		Config:      req.Config,
	}

	if req.MatchRules != nil {
		template.MatchRules = matchRulesRequestToEntity(req.MatchRules)
	}

	return template, nil
}

func (h *TemplateHandler) templateToResponse(t *entities.DeviceTemplate) *TemplateResponse {
	if t == nil {
		return nil
	}

	resp := &TemplateResponse{
		ID:          ID(t.ID),
		TenantID:    t.TenantID,
		Name:        t.Name,
		Description: t.Description,
		Role:        string(t.Role),
		Config:      t.Config,
		CreatedAt:   t.CreatedAt,
		UpdatedAt:   t.UpdatedAt,
	}

	if t.MatchRules != nil {
		resp.MatchRules = matchRulesEntityToResponse(t.MatchRules)
	}

	return resp
}

// Compile-time interface check.
var _ TemplateCRUDHandler = (*TemplateHandler)(nil)
