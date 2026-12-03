package vtpm

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/swtpm"
)

// seededStateSize is the size of the fake TPM state: an 8-byte seed for the
// go-tpm-tools simulator, so the EK depends only on the state file.
const seededStateSize = 8

// seededEKCertFile is where seededSWTPM.Stop persists the EK certificate
// written to the simulator's NV index, beside tpm2-00.permall.
const seededEKCertFile = "ek-cert.der"

// seededSWTPM is a fake swtpm for the clone path. Initialize is a fresh
// manufacture (new random seed in the state file); Start serves a simulator
// seeded from that state file on a unix socket.
type seededSWTPM struct {
	t        *testing.T
	stateDir string

	socketPath  string
	listener    net.Listener
	sim         *simulator.Simulator
	connections sync.WaitGroup
	stopOnce    sync.Once
	stopErr     error
}

func (f *seededSWTPM) permallPath() string {
	return filepath.Join(f.stateDir, "tpm2-00.permall")
}

func (f *seededSWTPM) Initialize(context.Context) error {
	seed := make([]byte, seededStateSize)
	if _, err := rand.Read(seed); err != nil {
		return err
	}
	if err := os.MkdirAll(f.stateDir, 0700); err != nil {
		return err
	}
	return os.WriteFile(f.permallPath(), seed, 0600)
}

func (f *seededSWTPM) Start(context.Context) error {
	state, err := os.ReadFile(f.permallPath())
	if err != nil {
		return err
	}
	if len(state) != seededStateSize {
		return fmt.Errorf("fake swtpm: state is %d bytes, want %d", len(state), seededStateSize)
	}
	sim, err := simulator.GetWithFixedSeedInsecure(int64(binary.LittleEndian.Uint64(state)))
	if err != nil {
		return err
	}
	f.socketPath = filepath.Join(shortSocketDir(f.t), "swtpm.sock")
	listener, err := net.Listen("unix", f.socketPath)
	if err != nil {
		_ = sim.Close()
		return err
	}
	f.sim = sim
	f.listener = listener

	tpm := transport.FromReadWriter(sim)
	var mu sync.Mutex
	f.connections.Add(1)
	go func() {
		defer f.connections.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			f.connections.Add(1)
			go func() {
				defer f.connections.Done()
				defer conn.Close()
				for {
					command, err := readTPMCommand(conn)
					if err != nil {
						return
					}
					mu.Lock()
					response, err := tpm.Send(command)
					mu.Unlock()
					if err != nil {
						f.t.Errorf("simulator: %v", err)
						return
					}
					if _, err := conn.Write(response); err != nil {
						return
					}
				}
			}()
		}
	}()
	return nil
}

func (f *seededSWTPM) Stop() error {
	f.stopOnce.Do(func() {
		if f.listener == nil {
			return
		}
		_ = f.listener.Close()
		f.connections.Wait()
		persistErr := f.persistEKCertificate()
		closeErr := f.sim.Close()
		f.stopErr = errors.Join(persistErr, closeErr)
	})
	return f.stopErr
}

// persistEKCertificate reads the RSA EK certificate NV index back from the
// simulator and writes it beside tpm2-00.permall, as swtpm persists its NV
// writes in its state. A simulator with no certificate written persists
// nothing.
func (f *seededSWTPM) persistEKCertificate() error {
	tpm := transport.FromReadWriter(f.sim)
	nvIndex := tpm2.TPMHandle(EKAlgorithmRSA.NVIndex())
	if _, err := (tpm2.NVReadPublic{NVIndex: nvIndex}).Execute(tpm); err != nil {
		if isNVUndefinedError(err) {
			return nil
		}
		return err
	}
	cert, err := NewEKCertInjector("", nil).readCertificate(tpm, EKAlgorithmRSA.NVIndex())
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(f.stateDir, seededEKCertFile), cert.Raw, 0600)
}

func (f *seededSWTPM) WaitForSocket(time.Duration) error { return nil }

func (f *seededSWTPM) SendStartup() error { return nil }

func (f *seededSWTPM) SocketPath() string { return f.socketPath }

// useSeededSWTPM makes the service's clone path use seededSWTPM.
func useSeededSWTPM(t *testing.T, s *Service) {
	t.Helper()
	s.newCloneSWTPM = func(config *swtpm.Config, _ *logging.Logger) (cloneSWTPM, error) {
		return &seededSWTPM{t: t, stateDir: config.StateDir}, nil
	}
}

// caCall is one IssueEKCertificate call seen by recordingCA.
type caCall struct {
	hostname  string
	publicKey crypto.PublicKey
}

// recordingCA records every EK it is asked to certify. With err set it
// fails every call with err.
type recordingCA struct {
	err error

	mu    sync.Mutex
	calls []caCall
}

func (c *recordingCA) IssueEKCertificate(_ context.Context, publicKey crypto.PublicKey, hostname string) (*x509.Certificate, error) {
	c.mu.Lock()
	c.calls = append(c.calls, caCall{hostname: hostname, publicKey: publicKey})
	c.mu.Unlock()
	if c.err != nil {
		return nil, c.err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: hostname},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func (c *recordingCA) recorded() []caCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]caCall(nil), c.calls...)
}

// writeSeededTemplate writes an RSA-EK template whose TPM state is a valid
// seededSWTPM state.
func writeSeededTemplate(t *testing.T, config *Config, templateID string) {
	t.Helper()

	templatePath := config.TemplatePath(templateID)
	require.NoError(t, os.MkdirAll(filepath.Join(templatePath, "tpm"), 0700))
	require.NoError(t, os.MkdirAll(filepath.Join(templatePath, "ovmf"), 0700))
	seed := make([]byte, seededStateSize)
	_, err := rand.Read(seed)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(templatePath, "tpm", "tpm2-00.permall"), seed, 0600))
	require.NoError(t, os.WriteFile(filepath.Join(templatePath, "ovmf", "OVMF_VARS.fd"), []byte("ovmf-vars"), 0600))

	manifest := &Manifest{
		Version:     ManifestVersion,
		ID:          templateID,
		Mode:        BundleModeTemplate,
		CreatedAt:   time.Now(),
		EKAlgorithm: EKAlgorithmRSA,
	}
	manifestData, err := json.Marshal(manifest)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(templatePath, "manifest.json"), manifestData, 0600))
}

// Every clone of one template gets its own endorsement seed, so the CA never
// certifies one EK under two hostnames (docs/SPEC.md vtpm row; #2570 Codex
// round 4).
func TestService_CloneTemplate_ClonesHaveDistinctEKs(t *testing.T) {
	config := createTestConfig(t)
	ca := &recordingCA{}
	service, err := NewService(config, nil, ca)
	require.NoError(t, err)
	useSeededSWTPM(t, service)

	const templateID = "identity-template"
	writeSeededTemplate(t, config, templateID)

	var stateDirs []string
	for _, hostname := range []string{"vm-a.example.test", "vm-b.example.test"} {
		bundle, err := service.CloneTemplate(context.Background(), &CloneOptions{
			TemplateID: templateID,
			Hostname:   hostname,
		})
		require.NoError(t, err, hostname)
		require.NotNil(t, bundle.Manifest.EKCertificate, hostname)
		stateDirs = append(stateDirs, bundle.TPMState.StateDir)
	}

	calls := ca.recorded()
	require.Len(t, calls, 2)
	require.Equal(t, "vm-a.example.test", calls[0].hostname)
	require.Equal(t, "vm-b.example.test", calls[1].hostname)
	first, ok := calls[0].publicKey.(*rsa.PublicKey)
	require.True(t, ok, "EK public key is %T, want *rsa.PublicKey", calls[0].publicKey)
	second, ok := calls[1].publicKey.(*rsa.PublicKey)
	require.True(t, ok, "EK public key is %T, want *rsa.PublicKey", calls[1].publicKey)
	require.False(t, first.Equal(second), "two clones of one template share an EK")

	// The identity the CA certified is the one each clone keeps: reopen
	// every clone's persisted state, read its EK back and match it against
	// the persisted certificate and the key the CA saw (#2570 Codex round 7).
	var persisted []*rsa.PublicKey
	for i, stateDir := range stateDirs {
		ek := persistedSeededEK(t, stateDir, calls[i].hostname)
		require.True(t, ek.Equal(calls[i].publicKey), "%s: persisted EK is not the key the CA certified", calls[i].hostname)

		der, err := os.ReadFile(filepath.Join(stateDir, seededEKCertFile))
		require.NoError(t, err, "%s: the clone state keeps no EK certificate", calls[i].hostname)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		require.Equal(t, calls[i].hostname, cert.Subject.CommonName)
		require.True(t, ek.Equal(cert.PublicKey), "%s: persisted EK certificate does not certify the persisted EK", calls[i].hostname)
		persisted = append(persisted, ek)
	}
	require.False(t, persisted[0].Equal(persisted[1]), "two clones persist one EK")
}

// TestService_CloneTemplate_RealSWTPMKeepsCertifiedEK runs the clone's
// manufacture-and-certify path on a real swtpm (no seeded stand-in): a
// template made by CreateTemplate is cloned, then the clone's persisted TPM
// state is reopened in a new swtpm process, and its EK and the EK
// certificate in NV RAM must be the key the CA certified for the hostname
// (#2570 Codex round 12).
func TestService_CloneTemplate_RealSWTPMKeepsCertifiedEK(t *testing.T) {
	for _, bin := range []string{"swtpm", "swtpm_setup"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s is not on PATH", bin)
		}
	}
	ctx := context.Background()

	config := createTestConfig(t)
	ca := &recordingCA{}
	service, err := NewService(config, nil, ca)
	require.NoError(t, err)

	const templateID = "real-swtpm-template"
	_, err = service.CreateTemplate(ctx, &CreateTemplateOptions{
		ID:          templateID,
		Description: "real swtpm clone",
		EKAlgorithm: EKAlgorithmRSA,
	})
	require.NoError(t, err)

	const hostname = "vm-real.example.test"
	bundle, err := service.CloneTemplate(ctx, &CloneOptions{TemplateID: templateID, Hostname: hostname})
	require.NoError(t, err)
	require.Equal(t, hostname, bundle.Manifest.Hostname)
	require.Equal(t, templateID, bundle.ClonedFrom)
	require.NotNil(t, bundle.Manifest.EKCertificate, "a clone with a CA carries an EK certificate")

	calls := ca.recorded()
	require.Len(t, calls, 1)
	require.Equal(t, hostname, calls[0].hostname)
	certified, ok := calls[0].publicKey.(interface{ Equal(crypto.PublicKey) bool })
	require.True(t, ok, "EK public key is %T", calls[0].publicKey)

	// Reopen the persisted state in a new swtpm process.
	sw, err := swtpm.NewSWTPM(&swtpm.Config{StateDir: bundle.TPMState.StateDir, PCRBanks: config.PCRBanks}, nil)
	require.NoError(t, err)
	require.True(t, sw.IsInitialized(), "the clone's TPM state must be persisted")
	require.NoError(t, sw.Start(ctx))
	t.Cleanup(func() { _ = sw.Stop() })
	require.NoError(t, sw.WaitForSocket(10*time.Second))
	require.NoError(t, sw.SendStartup())

	exists, cert, err := NewEKCertInjector(sw.SocketPath(), nil).CheckEKCertificateExists(ctx, EKAlgorithmRSA)
	require.NoError(t, err)
	require.True(t, exists, "the reopened TPM keeps no EK certificate")
	require.Equal(t, hostname, cert.Subject.CommonName)
	require.True(t, certified.Equal(cert.PublicKey), "the persisted EK certificate does not certify the key the CA saw")

	ops, err := NewTPMOperations(sw.SocketPath(), t.TempDir(), EKAlgorithmRSA, hostname, nil)
	require.NoError(t, err)
	defer ops.Close()
	ek, err := ops.GetEKPublicKey()
	require.NoError(t, err)
	require.True(t, certified.Equal(ek), "the reopened TPM's EK is not the key the CA certified")
}

// persistedSeededEK starts a seededSWTPM on a clone's persisted state (no
// Initialize) and reads the EK that state's seed yields.
func persistedSeededEK(t *testing.T, stateDir, hostname string) *rsa.PublicKey {
	t.Helper()
	sw := &seededSWTPM{t: t, stateDir: stateDir}
	require.NoError(t, sw.Start(context.Background()))
	defer func() { require.NoError(t, sw.Stop()) }()

	ops, err := NewTPMOperations(sw.SocketPath(), t.TempDir(), EKAlgorithmRSA, hostname, nil)
	require.NoError(t, err)
	defer ops.Close()
	require.NoError(t, ops.Provision(""))
	ek, err := ops.GetEKPublicKey()
	require.NoError(t, err)
	rsaEK, ok := ek.(*rsa.PublicKey)
	require.True(t, ok, "EK public key is %T, want *rsa.PublicKey", ek)
	return rsaEK
}
