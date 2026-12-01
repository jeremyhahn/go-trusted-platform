package login

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// assertionWithRawID builds a WebAuthn assertion whose JSON carries the given
// "id" and "rawId" members verbatim.
func assertionWithRawID(id, rawID string) string {
	return `{"id":"` + id + `","rawId":"` + rawID + `","type":"public-key","response":{}}`
}

func finishRequest(body string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "/login/finish", strings.NewReader(body))
	request.Header.Set(SessionIDHeader, "sess-1")
	return request
}

func TestFIDO2BinderFinishRequiresTheAssertionIDToMatchRawID(t *testing.T) {
	binder, err := NewFIDO2Binder("tenant-a", newTestWorkspaces())
	if err != nil {
		t.Fatalf("NewFIDO2Binder: %v", err)
	}
	cases := []struct {
		name string
		body string
	}{
		// "Q1JFRC1JRA" and "T1RIRVItSUQ" are the base64url forms of two
		// different credential ids.
		{"id differs from rawId", assertionWithRawID("Q1JFRC1JRA", "T1RIRVItSUQ")},
		{"rawId missing", `{"id":"Q1JFRC1JRA","type":"public-key","response":{}}`},
		{"rawId empty", assertionWithRawID("Q1JFRC1JRA", "")},
		{"rawId not base64url", assertionWithRawID("Q1JFRC1JRA", "not base64url!")},
		{"rawId padded", assertionWithRawID("Q1JFRC1JRA", "Q1JFRC1JRA==")},
		{"id not the canonical encoding", assertionWithRawID("Q1JFRC1JRB", "Q1JFRC1JRA")},
		{"rawId not canonical base64url", assertionWithRawID("Q1JFRC1JRA", "Q1JFRC1JRB")},
		{"rawId with a line break", assertionWithRawID("Q1JFRC1JRA", `Q1JFRC1J\r\nRA`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := binder.Finish(finishRequest(tc.body), "")
			var invalid *InvalidProofError
			if !errors.As(err, &invalid) {
				t.Fatalf("expected InvalidProofError, got %v", err)
			}
			if req.SessionID != "" || len(req.LookupKey) != 0 || len(req.Signature) != 0 {
				t.Fatalf("expected no finish request, got %+v", req)
			}
		})
	}
}

func TestFIDO2BinderFinishRefusesAMalformedAssertion(t *testing.T) {
	binder, err := NewFIDO2Binder("tenant-a", newTestWorkspaces())
	if err != nil {
		t.Fatalf("NewFIDO2Binder: %v", err)
	}
	cases := []struct {
		name string
		body string
	}{
		{"id missing", `{"rawId":"Q1JFRC1JRA","type":"public-key","response":{}}`},
		{"id a number", `{"id":12345,"rawId":"Q1JFRC1JRA","type":"public-key","response":{}}`},
		{"id an object", `{"id":{"v":"Q1JFRC1JRA"},"rawId":"Q1JFRC1JRA","type":"public-key","response":{}}`},
		{"rawId a number", `{"id":"Q1JFRC1JRA","rawId":12345,"type":"public-key","response":{}}`},
		{"rawId an object", `{"id":"Q1JFRC1JRA","rawId":{"v":"Q1JFRC1JRA"},"type":"public-key","response":{}}`},
		// "-_8" and "+/8=" are the base64url and standard base64 forms of
		// the same bytes: rawId must be the unpadded base64url form.
		{"rawId standard base64 padded", assertionWithRawID("-_8", "+/8=")},
		{"rawId standard base64 unpadded", assertionWithRawID("-_8", "+/8")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := binder.Finish(finishRequest(tc.body), "")
			var invalid *InvalidProofError
			if !errors.As(err, &invalid) {
				t.Fatalf("expected InvalidProofError, got %v", err)
			}
			if req.SessionID != "" || len(req.LookupKey) != 0 || len(req.Signature) != 0 {
				t.Fatalf("expected no finish request, got %+v", req)
			}
		})
	}
}

func TestFIDO2BinderFinishDerivesTheLookupKeyFromRawID(t *testing.T) {
	binder, err := NewFIDO2Binder("tenant-a", newTestWorkspaces())
	if err != nil {
		t.Fatalf("NewFIDO2Binder: %v", err)
	}
	const credentialID = "Q1JFRC1JRA"
	req, err := binder.Finish(finishRequest(assertionWithRawID(credentialID, credentialID)), "")
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if got := string(req.LookupKey); got != credentialID {
		t.Fatalf("expected lookup key %q, got %q", credentialID, got)
	}
	if req.SessionID != "sess-1" {
		t.Fatalf("expected the echoed ceremony session, got %q", req.SessionID)
	}
}
