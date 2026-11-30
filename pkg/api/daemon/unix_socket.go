package daemon

import (
	"net"
	"os"
	"sync"
	"syscall"
)

// umaskMu serialises the process-wide umask change in listenUnixSocket.
var umaskMu sync.Mutex

// chmodSocket sets the socket's mode after the bind; a package variable so
// tests can stub it.
var chmodSocket = os.Chmod

// listenUnixSocket binds a Unix socket at path with mode. The socket is
// created under a umask that leaves no more than mode's permission bits, so
// it never exists with a wider mode, and then set to mode exactly. A chmod
// failure closes the listener and returns *ErrUnixSocketMode.
func listenUnixSocket(path string, mode os.FileMode) (net.Listener, error) {
	ln, err := listenUnderUmask(path, mode)
	if err != nil {
		return nil, err
	}
	if err := chmodSocket(path, mode); err != nil {
		_ = ln.Close()
		return nil, &ErrUnixSocketMode{Path: path, Cause: err}
	}
	return ln, nil
}

// listenUnderUmask holds umaskMu and restores the previous umask as soon as
// the bind returns.
func listenUnderUmask(path string, mode os.FileMode) (net.Listener, error) {
	umaskMu.Lock()
	defer umaskMu.Unlock()
	old := syscall.Umask(0o777 &^ int(mode.Perm()))
	defer syscall.Umask(old)
	return net.Listen("unix", path)
}
