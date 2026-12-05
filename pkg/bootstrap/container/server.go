// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package container

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap/nbd"
	"github.com/jeremyhahn/go-trusted-platform/pkg/disklessroot"
	"github.com/jeremyhahn/go-trusted-platform/pkg/ipxe"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/uki"
)

const (
	// shutdownTimeout is the maximum time to wait for graceful HTTP shutdown.
	shutdownTimeout = 5 * time.Second

	// deviceScriptRoute serves a node's iPXE script, by MAC.
	deviceScriptRoute  = "/boot/device/"
	deviceScriptSuffix = ".ipxe"

	// installedUKIRoute serves a diskless-nbd node's installed UKI, by MAC.
	installedUKIRoute  = "/boot/uki/"
	installedUKISuffix = ".efi"

	// installedUKIDir is where in the NBD metadata area the installer writes
	// the UKI, under its removable-media boot file name.
	installedUKIDir = "EFI/BOOT/"
)

// Server wraps pkg/ipxe.Server with manifest-based boot script generation.
type Server struct {
	ipxeServer *ipxe.Server
	manifest   *Manifest
	config     *ServerConfig
	logger     *slog.Logger
	httpServer *http.Server
	running    atomic.Bool
	mu         sync.Mutex

	// sets are the media sets served, by name; defaults the set each
	// architecture's unknown machines boot.
	sets      map[string]MediaSet
	defaults  map[string]MediaSet
	scriptGen *ipxe.ScriptGenerator

	// nbdServer exports the diskless-nbd nodes' roots; nil when the
	// manifest has none.
	nbdServer *nbd.Server
	// listenNBD binds the NBD export server's listener: net.Listen, which
	// a test replaces to observe that listener's Close (#1124).
	listenNBD func(network, address string) (net.Listener, error)
}

// alpineRepoBranch derives the Alpine repository branch path component
// (e.g. "v3.22") from a full version like "3.22.2". It mirrors the URL
// layout Alpine mirrors use (<base>/v3.22/main). An empty version yields an
// empty branch; callers default AlpineVersion before reaching here, so in
// practice the branch is always populated.
func alpineRepoBranch(version string) string {
	parts := strings.Split(version, ".")
	if len(parts) >= 2 {
		return "v" + parts[0] + "." + parts[1]
	}
	if version == "" {
		return ""
	}
	return "v" + version
}

// NewServer creates a new bootstrap container server.
func NewServer(config *ServerConfig, logger *slog.Logger) (*Server, error) {
	if config == nil {
		return nil, ErrInvalidServerConfig{Field: "config", Reason: "must not be nil"}
	}
	if logger == nil {
		return nil, ErrInvalidServerConfig{Field: "logger", Reason: "must not be nil"}
	}

	config.ApplyDefaults()

	if err := config.Validate(); err != nil {
		return nil, err
	}

	manifest, err := LoadManifest(config.ManifestPath)
	if err != nil {
		return nil, err
	}

	sets, err := mediaSets(config)
	if err != nil {
		return nil, err
	}
	byName := make(map[string]MediaSet, len(sets))
	defaults := make(map[string]MediaSet)
	var entries []ipxe.BootEntry
	for _, set := range sets {
		byName[set.Name] = set
		if set.Default {
			defaults[set.Architecture] = set
			entries = append(entries, set.bootEntry(config))
		}
	}
	if err := manifest.checkMediaSets(byName, defaults); err != nil {
		return nil, err
	}
	nbdServer, err := newNBDServer(config, manifest, logger)
	if err != nil {
		return nil, err
	}

	// Build the underlying ipxe.ServerConfig for the iPXE server.
	ipxeConfig := &ipxe.ServerConfig{
		Interface:        config.Interface,
		BindHost:         config.BindHost,
		HTTPPort:         config.HTTPPort,
		TFTPPort:         config.TFTPPort,
		FirmwareDir:      config.FirmwareDir,
		FirmwareUpstream: config.FirmwareUpstream,
		FirmwareOffline:  config.FirmwareOffline,
		LocalFilesDir:    config.ConfigDir,
		// Install-log uploads land in /data/installs/{hostname}/ inside the
		// container — same volume mount as the SMB share, so /data persists
		// across container restarts and is browseable both via SMB and via
		// HTTP at /installs/.
		InstallsDir: filepath.Join(config.DataDir, "installs"),
		// /data is the bind-mounted host directory inside the container.
		// Exposing it under HTTP /data/ serves the media sets the boot
		// scripts' kernel / initrd / modloop= URLs name (/data/media/<set>/…).
		DataDir:           config.DataDir,
		EnableDHCP:        true,
		DHCPRangeStart:    config.DHCPConfig.RangeStart,
		DHCPRangeEnd:      config.DHCPConfig.RangeEnd,
		DHCPSubnetMask:    config.DHCPConfig.SubnetMask,
		DHCPGateway:       config.DHCPConfig.Gateway,
		DHCPDNS:           config.DHCPConfig.DNS,
		DHCPLeaseTime:     config.DHCPConfig.LeaseTime,
		DHCPServerIP:      config.DHCPConfig.ServerIP,
		DHCPPort:          config.DHCPConfig.Port,
		DHCPRespondToAll:  true, // Bootstrap mode: respond to all DHCP clients, not just PXE
		BootFilename:      "ipxe.efi",
		BootEntries:       entries,
		TFTPDir:           config.TFTPDir,
		FirmwareOverrides: config.FirmwareOverrides,
		DHCPProxyOnly:     config.DHCPProxyOnly,
		// The deploy orchestrator stages per-MAC values with an
		// unauthenticated PUT /config/mac/... (docs/ipxe/architecture.md
		// gap 6); platformd's PXE listener never opts in.
		UnauthenticatedConfigWrites: true,
	}
	loggingLogger := logging.DefaultLogger()
	ipxeServer, err := ipxe.NewServer(ipxeConfig, loggingLogger)
	if err != nil {
		return nil, ErrServerStartFailed{Cause: err}
	}

	server := &Server{
		ipxeServer: ipxeServer,
		manifest:   manifest,
		config:     config,
		logger:     logger,
		sets:       byName,
		defaults:   defaults,
		scriptGen:  ipxe.NewScriptGenerator(serverBaseURL(config), logger),
		nbdServer:  nbdServer,
		listenNBD:  net.Listen,
	}
	// /boot.ipxe chains the per-device route first: a node in the
	// manifest boots its media set, with its role and hostname.
	ipxeServer.HTTPServer().SetDeviceLookup(server.deviceBootInfo, server.scriptGen)
	return server, nil
}

// Start starts the bootstrap server, including DHCP, TFTP, HTTP, and
// deviceScriptAddr returns the listen address of the per-device boot
// script server.
//
// Split out of Start so the address can be asserted without binding a
// socket: the whole point of making the port configurable is that the
// bind is what fails on a busy deployer, so a test that has to bind in
// order to check the address cannot cover the case that matters.
//
// DeviceScriptPort is honoured verbatim; a zero value derives
// HTTPPort+DeviceScriptPortOffset so a Server built without
// ApplyDefaults still lands where it always did.
func (s *Server) deviceScriptAddr() string {
	port := s.config.DeviceScriptPort
	if port == 0 {
		port = s.config.HTTPPort + DeviceScriptPortOffset
	}
	return net.JoinHostPort(s.config.DHCPConfig.ServerIP, strconv.Itoa(port))
}

// deviceScriptMux routes the device-script listener: each node's iPXE script
// and, for an installed diskless-nbd node, the UKI that script boots.
func (s *Server) deviceScriptMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc(deviceScriptRoute, s.HandleDeviceBootScript)
	mux.HandleFunc(installedUKIRoute, s.HandleInstalledUKI)
	return mux
}

// the per-device boot script endpoint.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.running.Load() {
		s.mu.Unlock()
		return ErrServerStartFailed{Cause: &MessageError{Msg: "server is already running"}}
	}

	addr := s.deviceScriptAddr()
	s.httpServer = &http.Server{
		Addr:    addr,
		Handler: s.deviceScriptMux(),
	}
	s.running.Store(true)
	s.mu.Unlock()

	// One slot per goroutine that can fail: iPXE, the device-script
	// server and the NBD export server each send at most once.
	errCh := make(chan error, 3)

	// An internal context, cancelled on every return path. Without it
	// the device-script goroutine parks on Ready() — which deliberately
	// never closes when a listener fails — and outlives a Start that
	// returned an error, holding the goroutine until whoever owns the
	// caller's context happens to cancel it.
	runCtx, cancelRun := context.WithCancel(ctx)
	var running sync.WaitGroup
	defer func() {
		cancelRun()
		running.Wait()
	}()

	running.Add(1)
	go func() {
		defer running.Done()
		if err := s.ipxeServer.Start(runCtx); err != nil && runCtx.Err() == nil {
			errCh <- ErrServerStartFailed{Cause: err}
		}
	}()

	running.Add(1)
	go func() {
		defer running.Done()
		// Bind LAST, once the iPXE server reports every one of its
		// listeners up. That ordering is what makes this port a
		// complete readiness signal: the deploy gate probes it, and if
		// it answers, HTTP, TFTP and DHCP have all bound too. Probing
		// an HTTP port that comes up first would pass while a TFTP or
		// DHCP bind failure was still in flight, and the node would
		// then PXE-boot into nothing.
		select {
		case <-s.ipxeServer.Ready():
		case <-runCtx.Done():
			return
		}

		// The NBD export server binds before the device-script port for
		// the same reason: a diskless-nbd node's root must be reachable
		// before the gate reports the container ready.
		if s.nbdServer != nil {
			nbdLn, err := s.listenNBD("tcp", s.config.NBD.ListenAddr)
			if err != nil {
				errCh <- ErrServerStartFailed{Cause: err}
				return
			}
			running.Go(func() {
				if err := s.nbdServer.Serve(runCtx, nbdLn); err != nil {
					errCh <- ErrServerStartFailed{Cause: err}
				}
			})
		}

		ln, err := net.Listen("tcp", addr)
		if err != nil {
			errCh <- ErrServerStartFailed{Cause: err}
			return
		}
		s.logger.Info("starting bootstrap device script server", slog.String("addr", addr))
		if err := s.httpServer.Serve(ln); err != nil && err != http.ErrServerClosed {
			errCh <- ErrServerStartFailed{Cause: err}
		}
	}()

	select {
	case err := <-errCh:
		s.Stop()
		return err
	case <-ctx.Done():
		return s.Stop()
	}
}

// Stop gracefully stops the bootstrap server.
func (s *Server) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.running.Load() {
		return nil
	}
	s.running.Store(false)

	s.logger.Info("stopping bootstrap server")

	var firstErr error

	if s.httpServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := s.httpServer.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	if err := s.ipxeServer.Stop(); err != nil && firstErr == nil {
		firstErr = err
	}

	if s.nbdServer != nil {
		if err := s.nbdServer.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	return firstErr
}

// deviceBootInfo is the per-device assignment for a MAC: the manifest
// entry's media set (or its architecture's default) with the node's role
// and hostname. A MAC not in the manifest is ipxe.ErrDeviceNotFound, so
// the client falls through to its architecture's default entry.
func (s *Server) deviceBootInfo(mac string) (*ipxe.DeviceBootInfo, error) {
	entry, found := s.manifest.LookupMAC(mac)
	if !found {
		return nil, ErrMACNotInManifest{MAC: mac}
	}
	set, err := s.setFor(entry)
	if err != nil {
		return nil, err
	}
	args, err := nodeBootArgs(entry, set, s.config)
	if err != nil {
		return nil, err
	}
	base := serverBaseURL(s.config)
	info := &ipxe.DeviceBootInfo{
		MAC:             mac,
		Role:            entry.Role,
		Hostname:        entry.Hostname,
		Architecture:    set.Architecture,
		KernelURL:       set.url(base, set.Kernel),
		InitrdURL:       set.url(base, set.Initrd),
		ExtraKernelArgs: []string{args},
	}
	if entry.BootModel == nbd.BootModel {
		// A diskless-nbd node installs once; from then on it boots the
		// signed UKI its export holds instead of the installer.
		installed, err := s.nbdInstalled(entry, set)
		if err != nil {
			return nil, err
		}
		if installed {
			// Served beside this script, on the device-script listener.
			info.BootImageURL = "http://" + s.deviceScriptAddr() + installedUKIRoute + mac + installedUKISuffix
		}
	}
	return info, nil
}

// nodeBootArgs are the set's kernel arguments for one node. A diskless node
// also gets the boot model, which tells its installer to build a diskless UKI
// from the set's signed manifest; the root itself — URLs, hash, salt, sizes —
// is never on this command line, which nothing signs. A diskless-nbd node gets
// its boot model as well, and platform_nbd_server, the export server's
// address; its root is its NBD export, so the set needs no diskless root. The
// export's identity is not on this line either: the server picks it from the
// node's verified IDevID. A disk node, or a node the manifest does not know, gets the
// set's arguments alone.
func nodeBootArgs(entry *ManifestEntry, set MediaSet, config *ServerConfig) (string, error) {
	args := set.bootArgs(config)
	switch entry.BootModel {
	case disklessroot.BootModel:
		if !set.Diskless {
			return "", ErrDisklessUnavailable{MAC: entry.MAC, MediaSet: set.Name}
		}
		return args + " " + disklessroot.ParamBootModel + "=" + disklessroot.BootModel, nil
	case nbd.BootModel:
		server, err := nbdServerAddr(config)
		if err != nil {
			return "", err
		}
		return args + " " + disklessroot.ParamBootModel + "=" + nbd.BootModel + " " + server.Arg(), nil
	default:
		return args, nil
	}
}

// setFor resolves the media set a manifest entry boots.
func (s *Server) setFor(entry *ManifestEntry) (MediaSet, error) {
	if entry.MediaSet != "" {
		set, ok := s.sets[entry.MediaSet]
		if !ok {
			return MediaSet{}, ErrUnknownMediaSet{MAC: entry.MAC, MediaSet: entry.MediaSet}
		}
		return set, nil
	}
	arch := entry.Architecture
	if arch == "" {
		arch = ipxe.ArchitectureX86_64
	}
	set, ok := s.defaults[arch]
	if !ok {
		return MediaSet{}, ErrUnknownMediaSet{MAC: entry.MAC, Architecture: arch}
	}
	return set, nil
}

// HandleDeviceBootScript serves /boot/device/{mac}.ipxe on the device-script
// listener, which the deploy gate probes as its readiness signal. A node
// in the manifest gets exactly the script the iPXE server's own route
// renders; any other MAC gets a script that chains /boot.ipxe, where the
// client's architecture picks its default — never a kernel chosen without
// knowing the architecture.
func (s *Server) HandleDeviceBootScript(w http.ResponseWriter, r *http.Request) {
	mac := extractMACFromPath(r.URL.Path, deviceScriptRoute, deviceScriptSuffix)
	if mac == "" {
		http.Error(w, "missing or malformed MAC address in path", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	info, err := s.deviceBootInfo(mac)
	var script string
	switch {
	case errors.Is(err, ipxe.ErrDeviceNotFound):
		s.logger.Info("serving the default chain for an unknown device", slog.String("mac", mac))
		script = "#!ipxe\nchain " + serverBaseURL(s.config) + "/boot.ipxe\n"
	case err != nil:
		s.logger.Error("device boot script", slog.String("mac", mac), slog.String("error", err.Error()))
		http.Error(w, "device lookup failed", http.StatusInternalServerError)
		return
	default:
		s.logger.Info("serving device boot script", slog.String("mac", mac), slog.String("hostname", info.Hostname))
		script = s.scriptGen.GenerateScript(info)
	}
	// #nosec G705 -- not an HTML sink. The body is an iPXE script served as
	// text/plain with nosniff, so no browser renders it as a document. The
	// only request-derived input is the MAC, which extractMACFromPath accepts
	// solely as a parsed 48-bit address in canonical form; the script itself
	// is rendered from the manifest entry that MAC selects.
	if _, err := w.Write([]byte(script)); err != nil {
		s.logger.Warn("writing device boot script", slog.String("error", err.Error()))
	}
}

// HandleInstalledUKI serves /boot/uki/<mac>.efi: the UKI a diskless-nbd
// install left in the node's export, at EFI/BOOT/<boot file> in its metadata
// area. That one file is all it serves; the sealed key material beside it in
// tpm2/ never leaves the export. A MAC that names no installed diskless-nbd
// node is 404, and a volume that is partitioned but unreadable is 500.
func (s *Server) HandleInstalledUKI(w http.ResponseWriter, r *http.Request) {
	mac := extractMACFromPath(r.URL.Path, installedUKIRoute, installedUKISuffix)
	if mac == "" {
		http.Error(w, "missing or malformed MAC address in path", http.StatusBadRequest)
		return
	}
	entry, set, err := s.disklessNBDNode(mac)
	if err != nil {
		s.serveInstalledUKIError(w, mac, err)
		return
	}
	file, err := s.openInstalledUKI(entry, set)
	if err != nil {
		s.serveInstalledUKIError(w, mac, err)
		return
	}
	defer s.closeInstalledUKI(mac, file)

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.FormatInt(file.Size, 10))
	s.logger.Info("serving installed UKI", slog.String("mac", mac), slog.String("hostname", entry.Hostname))
	if _, err := io.Copy(w, file); err != nil {
		s.logger.Warn("writing installed UKI", slog.String("mac", mac), slog.String("error", err.Error()))
	}
}

// serveInstalledUKIError answers a UKI request that found no file to serve.
func (s *Server) serveInstalledUKIError(w http.ResponseWriter, mac string, err error) {
	var notInManifest ErrMACNotInManifest
	var notNBD ErrNotDisklessNBD
	var notInstalled nbd.ErrNotInstalled
	if errors.As(err, &notInManifest) || errors.As(err, &notNBD) || errors.As(err, &notInstalled) {
		http.Error(w, "no installed UKI for this device", http.StatusNotFound)
		return
	}
	s.logger.Error("installed UKI", slog.String("mac", mac), slog.String("error", err.Error()))
	http.Error(w, "installed UKI lookup failed", http.StatusInternalServerError)
}

func (s *Server) closeInstalledUKI(mac string, file *nbd.MetadataFile) {
	if err := file.Close(); err != nil {
		s.logger.Warn("closing installed UKI", slog.String("mac", mac), slog.String("error", err.Error()))
	}
}

// disklessNBDNode is the manifest entry and media set of the diskless-nbd
// node mac names.
func (s *Server) disklessNBDNode(mac string) (*ManifestEntry, MediaSet, error) {
	entry, found := s.manifest.LookupMAC(mac)
	if !found {
		return nil, MediaSet{}, ErrMACNotInManifest{MAC: mac}
	}
	if entry.BootModel != nbd.BootModel {
		return nil, MediaSet{}, ErrNotDisklessNBD{MAC: mac, BootModel: entry.BootModel}
	}
	set, err := s.setFor(entry)
	if err != nil {
		return nil, MediaSet{}, err
	}
	return entry, set, nil
}

// openInstalledUKI opens the UKI in entry's export: the removable-media boot
// file for the set's architecture, which the installer writes into the
// metadata area (docs/installer/engineering.md, "The NBD metadata area").
// An export with no install is nbd.ErrNotInstalled.
func (s *Server) openInstalledUKI(entry *ManifestEntry, set MediaSet) (*nbd.MetadataFile, error) {
	arch, err := uki.ParseArchitecture(set.Architecture)
	if err != nil {
		return nil, err
	}
	bootFile, err := uki.BootFileName(arch)
	if err != nil {
		return nil, err
	}
	volumes, err := nbdVolumes(s.config)
	if err != nil {
		return nil, err
	}
	return nbd.OpenMetadataFile(volumes, entry.Hostname, installedUKIDir+bootFile)
}

// nbdInstalled reports whether entry's export holds an install whose UKI the
// node can boot. An export never installed is false; one partitioned but
// unreadable is an error, never a reinstall over it.
func (s *Server) nbdInstalled(entry *ManifestEntry, set MediaSet) (bool, error) {
	file, err := s.openInstalledUKI(entry, set)
	var notInstalled nbd.ErrNotInstalled
	if errors.As(err, &notInstalled) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := file.Close(); err != nil {
		return false, err
	}
	return true, nil
}

// extractMACFromPath extracts the MAC address from a URL path like
// /boot/device/aa:bb:cc:dd:ee:ff.ipxe or /boot/device/aa-bb-cc-dd-ee-ff.ipxe,
// given its route and suffix, and returns it in canonical lower-case colon
// form. Anything that is not a
// 48-bit MAC returns "", so no request-supplied text reaches a lookup, a log
// line or the served script.
func extractMACFromPath(path, route, suffix string) string {
	path = strings.TrimSuffix(strings.TrimPrefix(path, route), suffix)
	hw, err := net.ParseMAC(path)
	if err != nil || len(hw) != 6 {
		return ""
	}
	return hw.String()
}
