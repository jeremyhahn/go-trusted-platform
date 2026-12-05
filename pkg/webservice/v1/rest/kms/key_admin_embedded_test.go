package kms

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/jeremyhahn/go-quicbaas/pkg/service"
	kmsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/transport"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// embeddedKMSTransport answers the key admin methods the way the pinned
// embedded go-quicbaas KMS handler does: it accepts only the pkg/service
// request types and answers with pkg/service response types. A request in
// the SDK's own kms types is refused, as the embedded handler refuses it.
type embeddedKMSTransport struct {
	importReq   *service.ImportKeyRequest
	statusReq   *service.UpdateKeyStatusRequest
	versionsKey string
}

func (e *embeddedKMSTransport) Request(_ context.Context, _, method string, req interface{}) (interface{}, error) {
	switch method {
	case "ImportKey":
		r, ok := req.(*service.ImportKeyRequest)
		if !ok {
			return nil, fmt.Errorf("embedded KMS: ImportKey: invalid request type %T", req)
		}
		e.importReq = r
		return &service.ImportKeyResponse{
			Key:      &service.KeyHandle{KeyID: r.Name, Version: 1, Algorithm: service.KeyAlgAES256GCM, Status: service.KeyStatusEnabled},
			Metadata: &service.KeyMetadata{KeyID: r.Name, Name: r.Name, Algorithm: service.KeyAlgAES256GCM},
		}, nil
	case "UpdateKeyStatus":
		r, ok := req.(*service.UpdateKeyStatusRequest)
		if !ok {
			return nil, fmt.Errorf("embedded KMS: UpdateKeyStatus: invalid request type %T", req)
		}
		e.statusReq = r
		return &service.UpdateKeyStatusResponse{KeyID: r.KeyID, Version: r.Version, NewStatus: r.Status, Status: r.Status}, nil
	case "ListKeyVersions":
		e.versionsKey = reflect.Indirect(reflect.ValueOf(req)).FieldByName("KeyID").String()
		disabled := keyAdminCreated.Add(time.Hour)
		return &service.ListKeyVersionsResponse{KeyID: e.versionsKey, Versions: []*service.KeyVersionInfo{
			{Version: 1, Status: service.KeyStatusDisabled, Algorithm: service.KeyAlgAES256GCM, CreatedAt: keyAdminCreated, DisabledAt: &disabled},
			{Version: 2, Status: service.KeyStatusEnabled, Algorithm: service.KeyAlgAES256GCM, CreatedAt: keyAdminCreated},
		}}, nil
	}
	return nil, fmt.Errorf("embedded KMS: method %s not served", method)
}

func (e *embeddedKMSTransport) RequestStream(context.Context, string, string, interface{}) (transport.Stream, error) {
	return nil, fmt.Errorf("embedded KMS: no streams")
}
func (e *embeddedKMSTransport) Conn() interface{} { return nil }
func (e *embeddedKMSTransport) Close() error      { return nil }
func (e *embeddedKMSTransport) Healthy() bool     { return true }

// embeddedKeyAdmin is the KMS client the webservice gets over the embedded
// transport.
func embeddedKeyAdmin(tr transport.Transport) kmsclient.Client {
	return WithServiceKeyAdmin(kmsclient.NewClient(tr), tr)
}

// TestSDKREST_EmbeddedImportKey: an SDK ImportKey reaches the embedded
// go-quicbaas handler as the pkg/service request it accepts.
func TestSDKREST_EmbeddedImportKey(t *testing.T) {
	tr := &embeddedKMSTransport{}
	client := kmsOverSDK(t, embeddedKeyAdmin(tr), nil)

	resp, err := client.ImportKey(context.Background(), &platformv1.ImportKeyRequest{
		Name: "kek",
		KeySpec: &platformv1.KMSKeySpec{
			Algorithm: platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256,
			Usage:     []platformv1.KeyUsage{platformv1.KeyUsage_KEY_USAGE_ENCRYPT, platformv1.KeyUsage_KEY_USAGE_DECRYPT},
		},
		KeyMaterial:   []byte("material"),
		WrappingKeyId: "wrap",
		Description:   "imported",
		Tags:          map[string]string{"team": "ops"},
	})
	if err != nil {
		t.Fatalf("ImportKey: %v", err)
	}
	got := tr.importReq
	wantUsage := []service.KeyUsage{service.KeyUsageEncrypt, service.KeyUsageDecrypt}
	if got == nil || got.Name != "kek" || string(got.KeyMaterial) != "material" || got.WrappingKeyID != "wrap" ||
		got.Description != "imported" || got.Tags["team"] != "ops" || !reflect.DeepEqual(got.Usage, wantUsage) {
		t.Fatalf("service request = %+v", got)
	}
	key := resp.GetKey()
	if key.GetKeyId() != "kek" || key.GetVersion() != 1 ||
		key.GetAlgorithm() != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256 {
		t.Fatalf("reply = %v", resp)
	}
}

// TestSDKREST_EmbeddedUpdateKeyStatus: an SDK UpdateKeyStatus reaches the
// embedded handler as the pkg/service request it accepts.
func TestSDKREST_EmbeddedUpdateKeyStatus(t *testing.T) {
	tr := &embeddedKMSTransport{}
	client := kmsOverSDK(t, embeddedKeyAdmin(tr), nil)

	resp, err := client.UpdateKeyStatus(context.Background(), &platformv1.UpdateKeyStatusRequest{
		KeyId: "kek", Version: 2, Status: platformv1.KeyStatus_KEY_STATUS_DISABLED})
	if err != nil {
		t.Fatalf("UpdateKeyStatus: %v", err)
	}
	got := tr.statusReq
	if got == nil || got.KeyID != "kek" || got.Version != 2 || got.Status != service.KeyStatusDisabled {
		t.Fatalf("service request = %+v", got)
	}
	if resp.GetKeyId() != "kek" || resp.GetVersion() != 2 {
		t.Fatalf("reply = %v", resp)
	}
}

// TestSDKREST_EmbeddedGetKeyVersions: the embedded handler's version list
// goes through the KMS client's conversion and DisabledAt survives it.
func TestSDKREST_EmbeddedGetKeyVersions(t *testing.T) {
	tr := &embeddedKMSTransport{}
	client := kmsOverSDK(t, embeddedKeyAdmin(tr), nil)

	resp, err := client.GetKeyVersions(context.Background(), &platformv1.GetKeyVersionsRequest{KeyId: "kek"})
	if err != nil {
		t.Fatalf("GetKeyVersions: %v", err)
	}
	if tr.versionsKey != "kek" {
		t.Fatalf("service key = %q", tr.versionsKey)
	}
	versions := resp.GetVersions()
	if len(versions) != 2 {
		t.Fatalf("reply = %v", resp)
	}
	if versions[0].GetDisabledAt() != keyAdminCreated.Add(time.Hour).Unix() || versions[0].GetCreatedAt() != keyAdminCreated.Unix() {
		t.Fatalf("first version = %v", versions[0])
	}
	if versions[1].GetDisabledAt() != 0 || versions[1].GetStatus() != platformv1.KeyStatus_KEY_STATUS_ENABLED {
		t.Fatalf("second version = %v", versions[1])
	}
}
