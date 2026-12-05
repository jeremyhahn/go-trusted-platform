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

package sdn

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/gorilla/mux"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// FlushFlows serves POST /api/v1/sdn/bridges/{name}/flows/flush: it deletes
// every flow of the path bridge; a request naming a table is refused.
func (h *SDNHandlers) FlushFlows(w http.ResponseWriter, r *http.Request) {
	// The body is read here first: the shared decoder discards unknown enum
	// names, which would turn an unknown table into FLOW_TABLE_UNSPECIFIED,
	// the flush of every flow on the bridge.
	var body []byte
	if r.Body != nil {
		data, err := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if err != nil {
			h.respWriter.Error400(w, r, ErrInvalidRequestBody{Reason: err.Error()})
			return
		}
		body = data
		r.Body = io.NopCloser(bytes.NewReader(data))
	}
	req := &platformv1.FlushFlowsRequest{}
	if !h.decode(w, r, req) {
		return
	}
	if err := strictFlowTable(body, req.GetTable()); err != nil {
		h.respWriter.Error400(w, r, err)
		return
	}
	req.BridgeId = bridgeScope(r, req.GetBridgeId())
	resp, err := h.sdnService.FlushFlows(r.Context(), req)
	h.reply(w, r, resp, err)
}

// strictFlowTable refuses a flush body whose table selector is not one of
// FlowTable's values, by name or number. decoded is the table the protojson
// decode produced from the same body. An absent or null table is
// FLOW_TABLE_UNSPECIFIED.
func strictFlowTable(body []byte, decoded platformv1.FlowTable) error {
	if _, known := platformv1.FlowTable_name[int32(decoded)]; !known {
		return ErrInvalidRequestBody{Reason: fmt.Sprintf("unknown flow table %d", int32(decoded))}
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return ErrInvalidRequestBody{Reason: err.Error()}
	}
	raw, present := fields["table"]
	if !present || string(bytes.TrimSpace(raw)) == "null" {
		return nil
	}
	var name string
	if err := json.Unmarshal(raw, &name); err == nil {
		if _, known := platformv1.FlowTable_value[name]; !known {
			return ErrInvalidRequestBody{Reason: fmt.Sprintf("unknown flow table %q", name)}
		}
		return nil
	}
	var number int32
	if err := json.Unmarshal(raw, &number); err != nil {
		return ErrInvalidRequestBody{Reason: fmt.Sprintf("table must be a FlowTable name or number, got %s", raw)}
	}
	if _, known := platformv1.FlowTable_name[number]; !known {
		return ErrInvalidRequestBody{Reason: fmt.Sprintf("unknown flow table %d", number)}
	}
	return nil
}

// GetFlowStats serves GET /api/v1/sdn/bridges/{name}/flows/{flow}/stats: it
// reads the packet and byte counters of one flow on the path bridge.
func (h *SDNHandlers) GetFlowStats(w http.ResponseWriter, r *http.Request) {
	req := &platformv1.GetFlowStatsRequest{}
	if !h.decode(w, r, req) {
		return
	}
	req.BridgeId = bridgeScope(r, req.GetBridgeId())
	req.FlowId = mux.Vars(r)["flow"]
	resp, err := h.sdnService.GetFlowStats(r.Context(), req)
	h.reply(w, r, resp, err)
}
