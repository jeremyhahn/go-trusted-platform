package daemon

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil/socktest"
)

// stubChmodSocket replaces chmodSocket for one test.
func stubChmodSocket(t *testing.T, fn func(string, os.FileMode) error) {
	t.Helper()
	orig := chmodSocket
	chmodSocket = fn
	t.Cleanup(func() { chmodSocket = orig })
}

func TestListenUnixSocket_CreatesTheSocketAtItsMode(t *testing.T) {
	// With chmod a no-op, the mode can only come from the creation umask.
	stubChmodSocket(t, func(string, os.FileMode) error { return nil })
	path := filepath.Join(socktest.Dir(t), "d.sock")

	ln, err := listenUnixSocket(path, 0o600)
	if err != nil {
		t.Fatalf("listenUnixSocket: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("socket mode = %#o, want 0600", perm)
	}
}

func TestListenUnixSocket_ChmodFailureIsFatal(t *testing.T) {
	cause := errors.New("chmod refused")
	stubChmodSocket(t, func(string, os.FileMode) error { return cause })
	path := filepath.Join(socktest.Dir(t), "d.sock")

	ln, err := listenUnixSocket(path, 0o600)
	if ln != nil {
		_ = ln.Close()
		t.Fatal("listener returned on a chmod failure, want nil")
	}
	var modeErr *ErrUnixSocketMode
	if !errors.As(err, &modeErr) {
		t.Fatalf("err = %v, want *ErrUnixSocketMode", err)
	}
	if modeErr.Path != path || !errors.Is(err, cause) {
		t.Fatalf("err = %#v, want path %q wrapping the chmod error", modeErr, path)
	}
	if conn, dialErr := net.Dial("unix", path); dialErr == nil {
		_ = conn.Close()
		t.Fatal("a listener still accepts on the socket path")
	}
}
