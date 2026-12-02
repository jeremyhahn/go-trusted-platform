package app

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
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
	v4, v6, err := parsePublicIPs(true, true)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatalf("parsePublicIPs returned no error against a server that never answers (v4=%v v6=%v)", v4, v6)
	}
	if v4 != nil || v6 != nil {
		t.Fatalf("parsePublicIPs returned addresses on error: v4=%v v6=%v", v4, v6)
	}
	if limit := publicIPLookupTimeout + publicIPTestTolerance; elapsed > limit {
		t.Fatalf("parsePublicIPs took %v, want it bounded by its lookup deadline (%v)", elapsed, limit)
	}
}

// publicIPTestTolerance is the slack allowed past publicIPLookupTimeout.
const publicIPTestTolerance = 150 * time.Millisecond

// TestParsePublicIPsSharesOneDeadline checks the IPv6 request runs under the
// deadline the IPv4 request already used, not a fresh one: IPv4 answers after
// 60% of the deadline and IPv6 never answers, so the whole lookup must end
// at the deadline (a fresh per-request deadline would take about 160% of it).
func TestParsePublicIPsSharesOneDeadline(t *testing.T) {
	const timeout = 500 * time.Millisecond
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v4":
			select {
			case <-time.After(timeout * 6 / 10):
			case <-r.Context().Done():
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ip":"192.0.2.10"}`))
		default:
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
	}))
	defer srv.Close()
	defer close(release)

	oldV4, oldV6, oldTimeout := publicIPv4URL, publicIPv6URL, publicIPLookupTimeout
	publicIPv4URL = srv.URL + "/v4"
	publicIPv6URL = srv.URL + "/v6"
	publicIPLookupTimeout = timeout
	defer func() {
		publicIPv4URL, publicIPv6URL, publicIPLookupTimeout = oldV4, oldV6, oldTimeout
	}()

	start := time.Now()
	v4, v6, err := parsePublicIPs(true, true)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatalf("parsePublicIPs returned no error when IPv6 never answers (v4=%v v6=%v)", v4, v6)
	}
	if limit := timeout + publicIPTestTolerance; elapsed > limit {
		t.Fatalf("parsePublicIPs took %v, want both lookups under one %v deadline (limit %v)", elapsed, timeout, limit)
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

	v4, v6, err := parsePublicIPs(true, true)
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

// countingLookupServer serves the public address lookup on /v4 and /v6,
// counts the requests per family, and points publicIPv4URL/publicIPv6URL at
// itself until the test ends.
func countingLookupServer(t *testing.T, v4Answer, v6Answer string) (*httptest.Server, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	v4Hits, v6Hits := &atomic.Int32{}, &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		answer := v6Answer
		if r.URL.Path == "/v4" {
			v4Hits.Add(1)
			answer = v4Answer
		} else {
			v6Hits.Add(1)
		}
		_, _ = w.Write([]byte(`{"ip":"` + answer + `"}`))
	}))
	oldV4, oldV6 := publicIPv4URL, publicIPv6URL
	publicIPv4URL = srv.URL + "/v4"
	publicIPv6URL = srv.URL + "/v6"
	t.Cleanup(func() {
		publicIPv4URL, publicIPv6URL = oldV4, oldV6
		srv.Close()
	})
	return srv, v4Hits, v6Hits
}

// publicIPTestApp returns an App with nothing configured and a silent logger.
func publicIPTestApp() *App {
	return &App{Logger: logging.NewLoggerWithFormat(slog.LevelDebug, logging.FormatJSON, io.Discard)}
}

// TestDefaultStartMakesNoPublicIPLookup checks ruling 378 (a): with no
// configuration, startup sends no request to the outside lookup service and
// leaves the public addresses unset (#2572).
func TestDefaultStartMakesNoPublicIPLookup(t *testing.T) {
	_, v4Hits, v6Hits := countingLookupServer(t, "198.51.100.1", "2001:db8::20")
	app := publicIPTestApp()
	if err := app.parsePrivateAndPublicIPs(); err != nil {
		t.Fatalf("parsePrivateAndPublicIPs: %v", err)
	}
	if n4, n6 := v4Hits.Load(), v6Hits.Load(); n4 != 0 || n6 != 0 {
		t.Fatalf("lookup requests v4=%d v6=%d, want none", n4, n6)
	}
	if app.PublicIPv4 != nil || app.PublicIPv6 != nil {
		t.Fatalf("public addresses = %v / %v, want unset", app.PublicIPv4, app.PublicIPv6)
	}
}

// TestConfiguredPublicIPsUsed checks that configured public addresses are
// used as they are, and that no lookup runs when both are set, even with the
// lookup opted in.
func TestConfiguredPublicIPsUsed(t *testing.T) {
	_, v4Hits, v6Hits := countingLookupServer(t, "198.51.100.1", "2001:db8::20")
	app := publicIPTestApp()
	app.ConfiguredPublicIPv4 = "192.0.2.10"
	app.ConfiguredPublicIPv6 = "2001:db8::10"
	app.PublicIPLookup = true
	if err := app.parsePrivateAndPublicIPs(); err != nil {
		t.Fatalf("parsePrivateAndPublicIPs: %v", err)
	}
	if got := app.PublicIPv4.String(); got != "192.0.2.10" {
		t.Fatalf("PublicIPv4 = %s, want 192.0.2.10", got)
	}
	if got := app.PublicIPv6.String(); got != "2001:db8::10" {
		t.Fatalf("PublicIPv6 = %s, want 2001:db8::10", got)
	}
	if n4, n6 := v4Hits.Load(), v6Hits.Load(); n4 != 0 || n6 != 0 {
		t.Fatalf("lookup requests v4=%d v6=%d, want none", n4, n6)
	}
}

// TestPublicIPLookupOptInOnlyUnconfiguredFamily checks that the opt-in
// lookup asks only for the family left unconfigured.
func TestPublicIPLookupOptInOnlyUnconfiguredFamily(t *testing.T) {
	_, v4Hits, v6Hits := countingLookupServer(t, "198.51.100.1", "2001:db8::20")
	app := publicIPTestApp()
	app.ConfiguredPublicIPv4 = "192.0.2.10"
	app.PublicIPLookup = true
	if err := app.parsePrivateAndPublicIPs(); err != nil {
		t.Fatalf("parsePrivateAndPublicIPs: %v", err)
	}
	if got := app.PublicIPv4.String(); got != "192.0.2.10" {
		t.Fatalf("PublicIPv4 = %s, want 192.0.2.10", got)
	}
	if got := app.PublicIPv6.String(); got != "2001:db8::20" {
		t.Fatalf("PublicIPv6 = %s, want 2001:db8::20", got)
	}
	if n4, n6 := v4Hits.Load(), v6Hits.Load(); n4 != 0 || n6 != 1 {
		t.Fatalf("lookup requests v4=%d v6=%d, want v4=0 v6=1", n4, n6)
	}
}

// TestPublicIPLookupOptInKeepsDeadline checks that the opt-in lookup keeps
// its one shared deadline and stays fail-soft when the service never answers.
func TestPublicIPLookupOptInKeepsDeadline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()

	oldV4, oldV6, oldTimeout := publicIPv4URL, publicIPv6URL, publicIPLookupTimeout
	publicIPv4URL = srv.URL + "/v4"
	publicIPv6URL = srv.URL + "/v6"
	publicIPLookupTimeout = 500 * time.Millisecond
	defer func() {
		publicIPv4URL, publicIPv6URL, publicIPLookupTimeout = oldV4, oldV6, oldTimeout
	}()

	app := publicIPTestApp()
	app.PublicIPLookup = true
	start := time.Now()
	if err := app.parsePrivateAndPublicIPs(); err != nil {
		t.Fatalf("parsePrivateAndPublicIPs: %v, want nil (fail-soft)", err)
	}
	elapsed := time.Since(start)
	if app.PublicIPv4 != nil || app.PublicIPv6 != nil {
		t.Fatalf("public addresses = %v / %v, want unset", app.PublicIPv4, app.PublicIPv6)
	}
	if limit := publicIPLookupTimeout + publicIPTestTolerance; elapsed > limit {
		t.Fatalf("lookup took %v, want <= %v", elapsed, limit)
	}
}

// TestConfiguredPublicIPRefusesBadValue checks that a configured public
// address that is not an address of its family stops startup with an error
// naming the key, before any lookup request.
func TestConfiguredPublicIPRefusesBadValue(t *testing.T) {
	cases := []struct {
		name    string
		v4, v6  string
		wantKey string
	}{
		{name: "v4 not an address", v4: "not-an-ip", wantKey: "public-ipv4"},
		{name: "v4 holds an IPv6", v4: "2001:db8::1", wantKey: "public-ipv4"},
		{name: "v6 holds an IPv4", v6: "192.0.2.1", wantKey: "public-ipv6"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, v4Hits, v6Hits := countingLookupServer(t, "198.51.100.1", "2001:db8::20")
			app := publicIPTestApp()
			app.ConfiguredPublicIPv4 = tc.v4
			app.ConfiguredPublicIPv6 = tc.v6
			app.PublicIPLookup = true
			err := app.parsePrivateAndPublicIPs()
			if err == nil {
				t.Fatalf("parsePrivateAndPublicIPs = nil, want an error naming %s", tc.wantKey)
			}
			if !strings.Contains(err.Error(), tc.wantKey) {
				t.Fatalf("error %q does not name %s", err, tc.wantKey)
			}
			if n4, n6 := v4Hits.Load(), v6Hits.Load(); n4 != 0 || n6 != 0 {
				t.Fatalf("lookup requests v4=%d v6=%d, want none", n4, n6)
			}
		})
	}
}
