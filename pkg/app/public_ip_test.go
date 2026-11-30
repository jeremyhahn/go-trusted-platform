package app

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestParsePublicIPsBoundedWhenUnreachable checks that the public IP lookup
// gives up within its total deadline when the lookup service never answers,
// so platformd startup is not held on the network (main CI run 46351504105).
func TestParsePublicIPsBoundedWhenUnreachable(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	// Unblock the handler before Close so Close does not wait on it.
	defer srv.Close()
	defer close(release)

	oldV4, oldV6, oldTimeout := publicIPv4URL, publicIPv6URL, publicIPLookupTimeout
	publicIPv4URL = srv.URL + "/v4"
	publicIPv6URL = srv.URL + "/v6"
	publicIPLookupTimeout = 500 * time.Millisecond
	defer func() {
		publicIPv4URL, publicIPv6URL, publicIPLookupTimeout = oldV4, oldV6, oldTimeout
	}()

	start := time.Now()
	v4, v6, err := parsePublicIPs(Environment(""))
	elapsed := time.Since(start)

	if err == nil {
		t.Fatalf("parsePublicIPs returned no error against a server that never answers (v4=%v v6=%v)", v4, v6)
	}
	if v4 != nil || v6 != nil {
		t.Fatalf("parsePublicIPs returned addresses on error: v4=%v v6=%v", v4, v6)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("parsePublicIPs took %v, want it bounded by its lookup deadline", elapsed)
	}
}

// TestParsePublicIPsReadsBothAddresses checks the lookup still parses the
// IPv4 and IPv6 answers when the service responds.
func TestParsePublicIPsReadsBothAddresses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v4":
			_, _ = w.Write([]byte(`{"ip":"192.0.2.10"}`))
		default:
			_, _ = w.Write([]byte(`{"ip":"2001:db8::10"}`))
		}
	}))
	defer srv.Close()

	oldV4, oldV6 := publicIPv4URL, publicIPv6URL
	publicIPv4URL = srv.URL + "/v4"
	publicIPv6URL = srv.URL + "/v6"
	defer func() { publicIPv4URL, publicIPv6URL = oldV4, oldV6 }()

	v4, v6, err := parsePublicIPs(Environment(""))
	if err != nil {
		t.Fatalf("parsePublicIPs: %v", err)
	}
	if v4.String() != "192.0.2.10" {
		t.Fatalf("v4 = %v, want 192.0.2.10", v4)
	}
	if v6.String() != "2001:db8::10" {
		t.Fatalf("v6 = %v, want 2001:db8::10", v6)
	}
}
