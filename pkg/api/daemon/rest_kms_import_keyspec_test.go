package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	kmsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// importKMS records the import and generate requests the KMS router sends.
type importKMS struct {
	kmsclient.Client
	imported  *kmsclient.ImportKeyRequest
	generated *kmsclient.GenerateKeyRequest
}

func (f *importKMS) ImportKey(_ context.Context, req *kmsclient.ImportKeyRequest) (*kmsclient.ImportKeyResponse, error) {
	f.imported = req
	return &kmsclient.ImportKeyResponse{KeyID: req.Name, Version: 1, Algorithm: req.Algorithm}, nil
}

func (f *importKMS) GenerateKey(_ context.Context, req *kmsclient.GenerateKeyRequest) (*kmsclient.GenerateKeyResponse, error) {
	f.generated = req
	return &kmsclient.GenerateKeyResponse{KeyID: req.Name, Version: 1, Algorithm: req.Algorithm,
		Exportable: req.Exportable, DeletionProtection: req.DeletionProtection}, nil
}

// The daemon REST contract (docs/kms/api.md) puts the import's algorithm and
// usage under key_spec. The KMS router answers POST /api/v1/kms/keys/import
// ahead of the daemon's own handler, so it must read that object (Codex
// round 7): before, the algorithm came out empty and the request got 400.
func TestDaemonKMSImport_TheDocumentedKeySpecReachesTheKMS(t *testing.T) {
	fake := &importKMS{}
	h := DaemonRouteTableWithKMS(t, fake)

	body := `{"key_material":"AAECAw==","name":"imported","key_spec":{"algorithm":"ECDSA-P256","usage":["SIGN","VERIFY"]}}`
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/kms/keys/import", strings.NewReader(body)))
	require.Equal(t, http.StatusCreated, w.Code, "body %s", w.Body.String())

	require.NotNil(t, fake.imported, "the import reaches the KMS")
	assert.Equal(t, "imported", fake.imported.Name)
	assert.Equal(t, []byte{0, 1, 2, 3}, fake.imported.KeyMaterial)
	assert.Equal(t, kmsclient.AlgorithmECDSAP256, fake.imported.Algorithm)
	assert.Equal(t, []kmsclient.KeyUsage{kmsclient.KeyUsageSign, kmsclient.KeyUsageVerify}, fake.imported.Usage)

	var env struct {
		Payload struct {
			KeyID string `json:"key_id"`
		} `json:"payload"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &env))
	assert.Equal(t, "imported", env.Payload.KeyID)
}

// Generate reads the same documented key_spec, with exportable and
// deletion_protection inside it, and the WRAP_KEY alias.
func TestDaemonKMSGenerate_TheDocumentedKeySpecReachesTheKMS(t *testing.T) {
	fake := &importKMS{}
	h := DaemonRouteTableWithKMS(t, fake)

	body := `{"name":"generated","key_spec":{"algorithm":"AES-256-GCM","usage":["ENCRYPT","WRAP_KEY"],"exportable":true,"deletion_protection":true}}`
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/v1/kms/keys", strings.NewReader(body)))
	require.Less(t, w.Code, 300, "body %s", w.Body.String())

	require.NotNil(t, fake.generated, "the generate reaches the KMS")
	assert.Equal(t, kmsclient.AlgorithmAES256GCM, fake.generated.Algorithm)
	assert.Equal(t, []kmsclient.KeyUsage{kmsclient.KeyUsageEncrypt, kmsclient.KeyUsageWrap}, fake.generated.Usage)
	assert.True(t, fake.generated.Exportable)
	assert.True(t, fake.generated.DeletionProtection)
}
