package tpm

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
)

// sealMCPToolCall records one tools/call the MCP stand-in received.
type sealMCPToolCall struct {
	Name      string
	Arguments map[string]interface{}
}

// sealMCPStandIn serves the MCP JSON-RPC calls the SDK makes and answers
// each tool from results; the returned flags point a remote MCP context at it.
func sealMCPStandIn(t *testing.T, results map[string]interface{}, calls *[]sealMCPToolCall) *cli.CommonFlags {
	t.Helper()

	// Sealed data travels over https only, so the stand-in serves TLS and the
	// context trusts its certificate.
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req mcpwire.JSONRPCRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp := mcpwire.JSONRPCResponse{JSONRPC: "2.0", ID: req.ID}
		switch req.Method {
		case "initialize":
			resp.Result = map[string]interface{}{
				"protocolVersion": "2024-11-05",
				"serverInfo":      map[string]string{"name": "test", "version": "1.0"},
				"capabilities":    map[string]interface{}{},
			}
		case "tools/call":
			params, _ := req.Params.(map[string]interface{})
			name, _ := params["name"].(string)
			args, _ := params["arguments"].(map[string]interface{})
			*calls = append(*calls, sealMCPToolCall{Name: name, Arguments: args})
			result, err := mcpwire.NewCallToolResult(results[name])
			if err != nil {
				t.Errorf("encode %s output: %v", name, err)
			}
			resp.Result = result
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			t.Errorf("encode response: %v", err)
		}
	}))
	t.Cleanup(server.Close)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("write CA: %v", err)
	}

	return &cli.CommonFlags{
		OutputFormat: cli.OutputFormatJSON,
		NoColor:      true,
		GetContext: func() (*cli.Context, error) {
			return &cli.Context{
				Name:     "mcp-stand-in",
				Type:     cli.ContextTypeRemote,
				Protocol: "mcp",
				Remote:   &cli.RemoteContext{Server: server.URL, CACert: caFile},
			}, nil
		},
	}
}

var sealMCPResults = map[string]interface{}{
	"platform_tpm_seal":   map[string]interface{}{"sealed_data": base64.StdEncoding.EncodeToString([]byte("blob"))},
	"platform_tpm_unseal": map[string]interface{}{"data": base64.StdEncoding.EncodeToString([]byte("secret"))},
}

// TestSealUnsealCommands_OverMCP_DefaultFlags runs the real seal and unseal
// commands with flag defaults (no --parent) over the MCP transport: the
// 0x81000001 default must not go out as an explicit parent, which MCP refuses.
func TestSealUnsealCommands_OverMCP_DefaultFlags(t *testing.T) {
	var calls []sealMCPToolCall
	flags := sealMCPStandIn(t, sealMCPResults, &calls)
	getFlags := func() *cli.CommonFlags { return flags }

	seal := newSealCommand(getFlags)
	seal.SetArgs([]string{"--cn", "disk-key", "--data", "secret"})
	if err := seal.Execute(); err != nil {
		t.Fatalf("tpm seal with default flags over MCP: %v", err)
	}

	unseal := newUnsealCommand(getFlags)
	unseal.SetArgs([]string{"--cn", "disk-key"})
	if err := unseal.Execute(); err != nil {
		t.Fatalf("tpm unseal with default flags over MCP: %v", err)
	}

	if len(calls) != 2 || calls[0].Name != "platform_tpm_seal" || calls[1].Name != "platform_tpm_unseal" {
		t.Fatalf("calls = %+v, want platform_tpm_seal then platform_tpm_unseal", calls)
	}
	for _, c := range calls {
		if _, ok := c.Arguments["parent_handle"]; ok {
			t.Errorf("%s sent parent_handle: %+v", c.Name, c.Arguments)
		}
		if c.Arguments["cn"] != "disk-key" {
			t.Errorf("%s cn = %v, want disk-key", c.Name, c.Arguments["cn"])
		}
	}
}

// TestSealCommand_OverMCP_ExplicitParentRefused keeps the other side: an
// operator-chosen --parent still goes out and MCP refuses it before the wire.
func TestSealCommand_OverMCP_ExplicitParentRefused(t *testing.T) {
	var calls []sealMCPToolCall
	flags := sealMCPStandIn(t, sealMCPResults, &calls)

	seal := newSealCommand(func() *cli.CommonFlags { return flags })
	seal.SilenceUsage = true
	seal.SilenceErrors = true
	seal.SetArgs([]string{"--cn", "disk-key", "--data", "secret", "--parent", "2164260865"})
	err := seal.Execute()
	if err == nil || !strings.Contains(err.Error(), "parent_handle") {
		t.Fatalf("err = %v, want a parent_handle refusal", err)
	}
	if len(calls) != 0 {
		t.Errorf("calls = %+v, want none", calls)
	}
}
