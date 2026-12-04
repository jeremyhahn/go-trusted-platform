package ovs

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// An absent OVSDB endpoint must fail a call at once, not wait out the
// default call deadline: the SDN REST surface on a host without Open
// vSwitch answers 503 rather than hanging the request (#2043).
func TestListBridges_AbsentSocketFailsFast(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "db.sock")

	// A stale socket file with no listener refuses the dial.
	stalePath := filepath.Join(t.TempDir(), "stale.sock")
	l, err := net.Listen("unix", stalePath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if ul, ok := l.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	l.Close()
	if _, err := os.Stat(stalePath); err != nil {
		t.Fatalf("stale socket file not kept: %v", err)
	}

	for name, path := range map[string]string{"missing": missing, "stale": stalePath} {
		t.Run(name, func(t *testing.T) {
			client, err := NewClient(path)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			defer client.Close()

			start := time.Now()
			_, err = client.ListBridges(context.Background())
			elapsed := time.Since(start)
			if err == nil {
				t.Fatal("ListBridges on an absent endpoint returned no error")
			}
			if !errors.Is(err, ErrConnectionFailed) {
				t.Fatalf("error %v does not wrap ErrConnectionFailed", err)
			}
			if elapsed > time.Second {
				t.Fatalf("ListBridges took %v on an absent endpoint, want well under 1s", elapsed)
			}
		})
	}
}
