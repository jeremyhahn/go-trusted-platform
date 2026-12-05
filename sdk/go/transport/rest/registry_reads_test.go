// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.
package rest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// registryReadsCall is one request the capture server saw.
type registryReadsCall struct {
	method  string
	rawPath string
	query   string
}

// registryReadsAdapter connects an adapter to a TLS capture server that
// records every request and answers each with body.
func registryReadsAdapter(t *testing.T, body func(r *http.Request) string) (*Adapter, func() []registryReadsCall) {
	t.Helper()
	var mu sync.Mutex
	var calls []registryReadsCall
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			mu.Lock()
			calls = append(calls, registryReadsCall{method: r.Method, rawPath: r.URL.EscapedPath(), query: r.URL.RawQuery})
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body(r)))
	}))
	t.Cleanup(server.Close)

	a, err := Connect(context.Background(), platform.NewOptions(platform.WithRESTAddr(server.URL), trustServer(server)))
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a.(*Adapter), func() []registryReadsCall {
		mu.Lock()
		defer mu.Unlock()
		return append([]registryReadsCall(nil), calls...)
	}
}

func registryReadsEnvelope(payload string) string {
	return `{"code":200,"success":true,"payload":` + payload + `}`
}

func TestRegistryReads_ResolveToTheServedRoutes(t *testing.T) {
	a, seen := registryReadsAdapter(t, func(*http.Request) string { return registryReadsEnvelope(`{}`) })
	conn := a.Connection()
	ctx := context.Background()

	if err := conn.Invoke(ctx, platformv1.RegistryService_List_FullMethodName,
		&platformv1.ListArtifactsRequest{Repository: "team/app", Limit: 5, Offset: 10},
		&platformv1.ListArtifactsResponse{}); err != nil {
		t.Fatalf("List: %v", err)
	}
	if err := conn.Invoke(ctx, platformv1.RegistryService_Status_FullMethodName,
		&platformv1.RegistryStatusRequest{}, &platformv1.RegistryStatusResponse{}); err != nil {
		t.Fatalf("Status: %v", err)
	}
	if err := conn.Invoke(ctx, platformv1.RegistryService_Inspect_FullMethodName,
		&platformv1.InspectArtifactRequest{Repository: "team/app", Reference: "v1"},
		&platformv1.InspectArtifactResponse{}); err != nil {
		t.Fatalf("Inspect: %v", err)
	}

	want := []registryReadsCall{
		{method: http.MethodGet, rawPath: "/api/v1/compute/images", query: "limit=5&offset=10&repository=team%2Fapp"},
		{method: http.MethodGet, rawPath: "/api/v1/compute/images/status"},
		{method: http.MethodGet, rawPath: "/api/v1/compute/images/team%2Fapp:v1"},
	}
	got := seen()
	if len(got) != len(want) {
		t.Fatalf("calls = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("call %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestRegistryReads_EmptyRefNeverReachesTheWire(t *testing.T) {
	a, seen := registryReadsAdapter(t, func(*http.Request) string { return registryReadsEnvelope(`{}`) })
	conn := a.Connection()

	for name, req := range map[string]*platformv1.InspectArtifactRequest{
		"empty repository": {Reference: "v1"},
		"empty reference":  {Repository: "team/app"},
	} {
		err := conn.Invoke(context.Background(), platformv1.RegistryService_Inspect_FullMethodName,
			req, &platformv1.InspectArtifactResponse{})
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: code = %v (%v), want InvalidArgument", name, status.Code(err), err)
		}
	}
	if calls := seen(); len(calls) != 0 {
		t.Errorf("server saw %+v, want no request", calls)
	}
}

// TestRegistryReads_InspectRefusesPinnedDigest: the REST route resolves the
// reference only, while gRPC gives Digest precedence; a pinned digest is
// refused before the wire so REST never serves the artifact a moved tag
// points at instead.
func TestRegistryReads_InspectRefusesPinnedDigest(t *testing.T) {
	a, seen := registryReadsAdapter(t, func(*http.Request) string { return registryReadsEnvelope(`{}`) })
	err := a.Connection().Invoke(context.Background(), platformv1.RegistryService_Inspect_FullMethodName,
		&platformv1.InspectArtifactRequest{Repository: "team/app", Reference: "latest", Digest: "sha256:" + strings.Repeat("a", 64)},
		&platformv1.InspectArtifactResponse{})
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("code = %v (%v), want InvalidArgument", status.Code(err), err)
	}
	if calls := seen(); len(calls) != 0 {
		t.Errorf("server saw %+v, want no request", calls)
	}
}

// The REST Inspect route returns the artifact and its tags only, so a
// request asking for signatures or the scan result is refused rather than
// answered with that evidence silently absent.
func TestRegistryReads_InspectRefusesEvidenceOptions(t *testing.T) {
	for name, req := range map[string]*platformv1.InspectArtifactRequest{
		"include_signatures":  {Repository: "team/app", Reference: "latest", IncludeSignatures: true},
		"include_scan_result": {Repository: "team/app", Reference: "latest", IncludeScanResult: true},
	} {
		t.Run(name, func(t *testing.T) {
			a, seen := registryReadsAdapter(t, func(*http.Request) string { return registryReadsEnvelope(`{}`) })
			err := a.Connection().Invoke(context.Background(), platformv1.RegistryService_Inspect_FullMethodName,
				req, &platformv1.InspectArtifactResponse{})
			if status.Code(err) != codes.InvalidArgument {
				t.Errorf("code = %v (%v), want InvalidArgument", status.Code(err), err)
			}
			if err != nil && !strings.Contains(err.Error(), name) {
				t.Errorf("error %q does not name %s", err, name)
			}
			if calls := seen(); len(calls) != 0 {
				t.Errorf("server saw %+v, want no request", calls)
			}
		})
	}
}

// TestRegistryReads_ListRefusesUnsupportedOptions pins Codex round 14: the
// REST List route carries repository, limit and offset only, so a type,
// label selector, cursor or sort order is refused with InvalidArgument
// before any request instead of answering an unfiltered first page.
func TestRegistryReads_ListRefusesUnsupportedOptions(t *testing.T) {
	refused := []struct {
		name string
		req  *platformv1.ListArtifactsRequest
	}{
		{"type", &platformv1.ListArtifactsRequest{Type: platformv1.ArtifactType_ARTIFACT_TYPE_CONTAINER_IMAGE}},
		{"selector labels", &platformv1.ListArtifactsRequest{Selector: &platformv1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}}}},
		{"selector expressions", &platformv1.ListArtifactsRequest{Selector: &platformv1.LabelSelector{MatchExpressions: []string{"env in (prod)"}}}},
		{"cursor", &platformv1.ListArtifactsRequest{Cursor: "next-page"}},
		{"sort_by", &platformv1.ListArtifactsRequest{SortBy: "created_at"}},
		{"ascending", &platformv1.ListArtifactsRequest{Ascending: true}},
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			a, seen := registryReadsAdapter(t, func(*http.Request) string { return registryReadsEnvelope(`{"images":[],"total":0}`) })
			err := a.Connection().Invoke(context.Background(), platformv1.RegistryService_List_FullMethodName,
				tc.req, &platformv1.ListArtifactsResponse{})
			if status.Code(err) != codes.InvalidArgument {
				t.Errorf("code = %v (%v), want InvalidArgument", status.Code(err), err)
			}
			if calls := seen(); len(calls) != 0 {
				t.Errorf("server saw %+v, want no request", calls)
			}
		})
	}

	t.Run("repository limit offset", func(t *testing.T) {
		a, seen := registryReadsAdapter(t, func(*http.Request) string { return registryReadsEnvelope(`{"images":[],"total":0}`) })
		err := a.Connection().Invoke(context.Background(), platformv1.RegistryService_List_FullMethodName,
			&platformv1.ListArtifactsRequest{Repository: "team/app", Limit: 5, Offset: 10, Selector: &platformv1.LabelSelector{}},
			&platformv1.ListArtifactsResponse{})
		if err != nil {
			t.Fatalf("Invoke: %v", err)
		}
		calls := seen()
		if len(calls) != 1 {
			t.Fatalf("server saw %+v, want one request", calls)
		}
		if calls[0].method != http.MethodGet || calls[0].rawPath != "/api/v1/compute/images" {
			t.Errorf("request = %s %s, want GET /api/v1/compute/images", calls[0].method, calls[0].rawPath)
		}
		q, perr := url.ParseQuery(calls[0].query)
		if perr != nil {
			t.Fatalf("query %q: %v", calls[0].query, perr)
		}
		want := url.Values{"repository": {"team/app"}, "limit": {"5"}, "offset": {"10"}}
		for k, v := range want {
			if got := q.Get(k); got != v[0] {
				t.Errorf("query %s = %q, want %q (query %q)", k, got, v[0], calls[0].query)
			}
		}
	})
}

func TestRegistryReads_DecodeTheServedReplies(t *testing.T) {
	const listBody = `{"images":[{"repository":"team/app","tag":"v1","digest":"sha256:aa","media_type":"m","size":42,"layers":2,` +
		`"annotations":{"k":"v"},"created_at":"2025-01-02T03:04:05Z","updated_at":"2025-01-03T03:04:05Z"}],"total":7}`
	const statusBody = `{"Health":2,"Version":"1.2.3","Storage":{"TotalBytes":100,"UsedBytes":40,"AvailableBytes":60,` +
		`"ArtifactCount":3,"LayerCount":4,"RepositoryCount":1},"ReadOnly":true,"Components":[{"Name":"store","Status":1,` +
		`"Message":"ok","LastCheck":"2025-01-02T03:04:05Z","Details":{"a":"b"}}],` +
		`"StartedAt":"2025-01-01T00:00:00Z","Timestamp":"2025-01-02T00:00:00Z"}`
	const inspectBody = `{"Artifact":{"ID":"id1","Repository":"team/app","Tag":"v1","Digest":"sha256:bb","Type":1,"State":2,` +
		`"Size":9,"Manifest":null,"Labels":{"l":"1"},"Annotations":null,"OS":"linux","Architecture":"amd64","Author":"me",` +
		`"CreatedAt":"2025-01-02T03:04:05Z","UpdatedAt":"0001-01-01T00:00:00Z","PushedAt":"0001-01-01T00:00:00Z",` +
		`"LastPulledAt":"0001-01-01T00:00:00Z","PullCount":3},"Signatures":null,"ScanResult":null,"Tags":["v1","latest"]}`

	a, _ := registryReadsAdapter(t, func(r *http.Request) string {
		switch r.URL.Path {
		case "/api/v1/compute/images":
			return registryReadsEnvelope(listBody)
		case "/api/v1/compute/images/status":
			return registryReadsEnvelope(statusBody)
		default:
			return registryReadsEnvelope(inspectBody)
		}
	})
	conn := a.Connection()
	ctx := context.Background()

	list := &platformv1.ListArtifactsResponse{}
	if err := conn.Invoke(ctx, platformv1.RegistryService_List_FullMethodName, &platformv1.ListArtifactsRequest{}, list); err != nil {
		t.Fatalf("List: %v", err)
	}
	if list.GetTotal() != 7 || len(list.GetArtifacts()) != 1 {
		t.Fatalf("list = %v", list)
	}
	art := list.GetArtifacts()[0]
	if art.GetRepository() != "team/app" || art.GetTag() != "v1" || art.GetDigest() != "sha256:aa" ||
		art.GetSize() != 42 || art.GetAnnotations()["k"] != "v" {
		t.Errorf("list artifact = %v", art)
	}
	if !art.GetCreatedAt().AsTime().Equal(time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Errorf("created_at = %v", art.GetCreatedAt())
	}

	st := &platformv1.RegistryStatusResponse{}
	if err := conn.Invoke(ctx, platformv1.RegistryService_Status_FullMethodName, &platformv1.RegistryStatusRequest{}, st); err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.GetHealth() != platformv1.HealthStatus_HEALTH_STATUS_DEGRADED || st.GetVersion() != "1.2.3" || !st.GetReadOnly() {
		t.Errorf("status = %v", st)
	}
	if st.GetStorage().GetUsedBytes() != 40 || st.GetStorage().GetRepositoryCount() != 1 {
		t.Errorf("storage = %v", st.GetStorage())
	}
	if len(st.GetComponents()) != 1 || st.GetComponents()[0].GetStatus() != platformv1.HealthStatus_HEALTH_STATUS_HEALTHY ||
		st.GetComponents()[0].GetName() != "store" {
		t.Errorf("components = %v", st.GetComponents())
	}
	if !st.GetStartedAt().AsTime().Equal(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("started_at = %v", st.GetStartedAt())
	}

	in := &platformv1.InspectArtifactResponse{}
	if err := conn.Invoke(ctx, platformv1.RegistryService_Inspect_FullMethodName,
		&platformv1.InspectArtifactRequest{Repository: "team/app", Reference: "v1"}, in); err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	da := in.GetDetail().GetArtifact()
	if da.GetDigest() != "sha256:bb" || da.GetId() != "id1" || da.GetOs() != "linux" || da.GetPullCount() != 3 ||
		da.GetType() != platformv1.ArtifactType(1) || da.GetState() != platformv1.ArtifactState(2) {
		t.Errorf("inspect artifact = %v", da)
	}
	if da.GetUpdatedAt() != nil {
		t.Errorf("zero updated_at decoded as %v, want unset", da.GetUpdatedAt())
	}
	if tags := in.GetDetail().GetTags(); len(tags) != 2 || tags[1] != "latest" {
		t.Errorf("tags = %v", tags)
	}
}

// TestRegistryReads_InspectDecodesArtifactAndTagsOnly pins the agreed
// Inspect contract: the artifact and its tags decode, and signatures and
// scan results in the reply are left out (reserved for a later row).
func TestRegistryReads_InspectDecodesArtifactAndTagsOnly(t *testing.T) {
	const inspectBody = `{"Artifact":{"ID":"id1","Repository":"team/app","Tag":"v1","Digest":"sha256:bb","Type":1,"State":2,` +
		`"Size":9,"Manifest":null,"Labels":{"l":"1"},"Annotations":null,"OS":"linux","Architecture":"amd64","Author":"me",` +
		`"CreatedAt":"2025-01-02T03:04:05Z","UpdatedAt":"0001-01-01T00:00:00Z","PushedAt":"0001-01-01T00:00:00Z",` +
		`"LastPulledAt":"0001-01-01T00:00:00Z","PullCount":3},` +
		`"Signatures":[{"KeyID":"k1","Algorithm":"ES256","Signature":"c2ln","SignedAt":"2025-01-02T03:04:05Z","Signer":"me"}],` +
		`"ScanResult":{"Scanner":"s","ScannedAt":"2025-01-02T03:04:05Z","Vulnerabilities":[{"ID":"CVE-1"}],"HighCount":1},` +
		`"Tags":["v1","latest"]}`

	a, _ := registryReadsAdapter(t, func(r *http.Request) string {
		return registryReadsEnvelope(inspectBody)
	})
	in := &platformv1.InspectArtifactResponse{}
	if err := a.Connection().Invoke(context.Background(), platformv1.RegistryService_Inspect_FullMethodName,
		&platformv1.InspectArtifactRequest{Repository: "team/app", Reference: "v1"}, in); err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if d := in.GetDetail().GetArtifact().GetDigest(); d != "sha256:bb" {
		t.Errorf("digest = %q, want sha256:bb", d)
	}
	if tags := in.GetDetail().GetTags(); len(tags) != 2 || tags[0] != "v1" || tags[1] != "latest" {
		t.Errorf("tags = %v", tags)
	}
	if sigs := in.GetDetail().GetSignatures(); len(sigs) != 0 {
		t.Errorf("signatures = %v, want none (out of scope)", sigs)
	}
	if sr := in.GetDetail().GetScanResult(); sr != nil {
		t.Errorf("scan result = %v, want nil (out of scope)", sr)
	}
}
