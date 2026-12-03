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

package daemon

import (
	"context"
	"crypto"
	"crypto/fips140"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"testing"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// simulatedPCR is the PCR the simulator tests extend; the platform PCR of
// the simulated TPM's config.
const simulatedPCR = 16

// newSimulatedTPM provisions the EK, SSRK and IAK on an in-memory TPM 2.0
// simulator, so the TPM service methods run against real TPM commands.
func newSimulatedTPM(t *testing.T) xkmssdk.TrustedPlatformModule {
	t.Helper()
	tpm, _ := newSimulatedTPMWithSim(t)
	return tpm
}

// newSimulatedTPMWithSim is newSimulatedTPM that also returns the simulator,
// so a test can open a second TPM over the same state with openSimulatedTPM.
func newSimulatedTPMWithSim(t *testing.T) (xkmssdk.TrustedPlatformModule, io.ReadWriter) {
	t.Helper()

	sim, err := simulator.GetWithFixedSeedInsecure(1234567890)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, sim.Close()) })

	tpm, err := openSimulatedTPM(sim)
	if err == xkmssdk.ErrTPMNotInitialized {
		require.NoError(t, tpm.Provision(nil))
	} else {
		require.NoError(t, err)
	}
	t.Cleanup(func() { require.NoError(t, tpm.Close()) })
	return tpm, sim
}

// openSimulatedTPM opens an xkms TPM over rw with the simulator's
// configuration. It does not provision.
func openSimulatedTPM(rw io.ReadWriter) (xkmssdk.TrustedPlatformModule, error) {
	rsa2048 := func() *xkmssdk.RSAConfig { return &xkmssdk.RSAConfig{KeySize: 2048} }
	return xkmssdk.NewTPM2(&xkmssdk.TPMParams{
		Config: &xkmssdk.TPMConfig{
			Hash: "SHA-256",
			EK: &xkmssdk.EKConfig{
				CertHandle:    0x01C00002,
				Handle:        0x81010001,
				HierarchyAuth: xkmssdk.DEFAULT_PASSWORD,
				RSAConfig:     rsa2048(),
			},
			IAK: &xkmssdk.IAKConfig{
				CN:                 "simulated-iak",
				Hash:               crypto.SHA256.String(),
				Handle:             0x81010002,
				KeyAlgorithm:       x509.RSA.String(),
				RSAConfig:          rsa2048(),
				SignatureAlgorithm: x509.SHA256WithRSA.String(),
			},
			PlatformPCR:     simulatedPCR,
			PlatformPCRBank: "sha256",
			SSRK: &xkmssdk.SRKConfig{
				Handle:        0x81000001,
				HierarchyAuth: xkmssdk.DEFAULT_PASSWORD,
				KeyAlgorithm:  x509.RSA.String(),
				RSAConfig:     rsa2048(),
			},
		},
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Transport: transport.FromReadWriter(rw),
	})
}

// simulatedPCRValue reads the SHA-256 bank of simulatedPCR through GetPCRs.
func simulatedPCRValue(t *testing.T, svc *TPMGRPCService) []byte {
	t.Helper()
	resp, err := svc.GetPCRs(context.Background(), &platformv1.GetPCRsRequest{
		Indices: []uint32{simulatedPCR},
		Bank:    platformv1.PCRBank_PCR_BANK_SHA256,
	})
	require.NoError(t, err)
	for _, value := range resp.GetPcrValues() {
		if value.GetIndex() == simulatedPCR {
			return value.GetValue()
		}
	}
	require.FailNow(t, "GetPCRs did not return the PCR", "PCR %d", simulatedPCR)
	return nil
}

// simulatedAKName is the TPM2B name of a key this TPM does not hold: a
// SHA-256 name algorithm followed by the digest of label.
func simulatedAKName(label string) []byte {
	digest := sha256.Sum256([]byte(label))
	return append([]byte{0x00, 0x0B}, digest[:]...)
}

// TestTPMSimulator_Attrs: the capability, platform-attribute, PCR-extend and
// credential methods of the gRPC service (behind gRPC, Unix, daemon REST and
// embedded) and of the MCP provider read and drive a real TPM the same way.
func TestTPMSimulator_Attrs(t *testing.T) {
	tpm := newSimulatedTPM(t)
	svc := newTPMGRPCServiceWith(tpm)
	mcp := newMCPProviderWithTPM(tpm)
	ctx := context.Background()

	t.Run("Capabilities", func(t *testing.T) {
		got, err := svc.GetCapabilities(ctx, &platformv1.TPMCapabilitiesRequest{})
		require.NoError(t, err)
		mcpGot, err := mcp.TPMCapabilities(ctx)
		require.NoError(t, err)

		assert.NotEmpty(t, got.GetAlgorithms(), "a TPM implements at least one algorithm")
		assert.NotEmpty(t, got.GetCommands(), "a TPM implements at least one command")
		assert.Equal(t, map[string]interface{}{
			"algorithms": got.GetAlgorithms(),
			"commands":   got.GetCommands(),
			"ecc_curves": got.GetEccCurves(),
		}, mcpGot, "every transport reads the same capability lists")
	})

	t.Run("PlatformAttributes", func(t *testing.T) {
		got, err := svc.GetPlatformAttributes(ctx, &platformv1.TPMPlatformAttributesRequest{})
		require.NoError(t, err)
		mcpGot, err := mcp.TPMPlatform(ctx)
		require.NoError(t, err)

		assert.NotEmpty(t, got.GetManufacturer(), "the TPM reports its manufacturer")
		require.NotNil(t, got.GetEk(), "the provisioned EK is described")
		require.NotNil(t, got.GetSrk(), "the provisioned SRK is described")
		attrs, ok := mcpGot.(map[string]interface{})
		require.True(t, ok, "the MCP result is a map, got %T", mcpGot)
		assert.Equal(t, got.GetManufacturer(), attrs["manufacturer"], "every transport describes the same TPM")
		assert.Equal(t, got.GetEk().GetHandle(), attrs["ek_handle"])
		assert.Equal(t, got.GetSrk().GetHandle(), attrs["srk_handle"])
	})

	t.Run("ExtendPCRChangesTheValue", func(t *testing.T) {
		for name, extend := range map[string]func() error{
			"gRPC": func() error {
				_, err := svc.ExtendPCR(ctx, &platformv1.ExtendPCRRequest{Index: simulatedPCR, HashAlg: "sha256", Data: []byte("attrs-grpc")})
				return err
			},
			"MCP": func() error {
				_, err := mcp.TPMExtendPCR(ctx, simulatedPCR, "sha256", []byte("attrs-mcp"))
				return err
			},
		} {
			before := simulatedPCRValue(t, svc)
			require.NoError(t, extend(), name)
			assert.NotEqual(t, before, simulatedPCRValue(t, svc), "%s: the extend must change PCR %d", name, simulatedPCR)
		}
	})

	t.Run("ExtendPCRRefusesAnIndexPast23", func(t *testing.T) {
		_, err := svc.ExtendPCR(ctx, &platformv1.ExtendPCRRequest{Index: 24, HashAlg: "sha256", Data: []byte("out-of-range")})
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "PCR 24 does not exist")
		_, err = mcp.TPMExtendPCR(ctx, 24, "sha256", []byte("out-of-range"))
		assert.Error(t, err, "PCR 24 does not exist")
	})

	t.Run("ExtendPCRRefusesEmptyData", func(t *testing.T) {
		before := simulatedPCRValue(t, svc)

		_, grpcErr := svc.ExtendPCR(ctx, &platformv1.ExtendPCRRequest{Index: simulatedPCR, HashAlg: "sha256"})
		_, mcpErr := mcp.TPMExtendPCR(ctx, simulatedPCR, "sha256", nil)

		assert.Equal(t, codes.InvalidArgument, status.Code(grpcErr), "an extend needs data")
		assert.Error(t, mcpErr, "an extend needs data")
		assert.Equal(t, before, simulatedPCRValue(t, svc), "a refused extend must leave the PCR alone")
	})

	t.Run("MakeCredentialWrapsTheSecret", func(t *testing.T) {
		secret := sha256.Sum256([]byte("credential-secret"))

		got, err := svc.MakeCredential(ctx, &platformv1.MakeCredentialRequest{AkName: simulatedAKName("make"), Secret: secret[:]})
		require.NoError(t, err)
		mcpGot, err := mcp.TPMMakeCredential(ctx, simulatedAKName("make"), secret[:], nil, nil)
		require.NoError(t, err)

		assert.NotEmpty(t, got.GetCredentialBlob())
		assert.NotEmpty(t, got.GetEncryptedSecret())
		assert.Equal(t, secret[:], got.GetSecret(), "the challenge carries the caller's secret")
		assert.NotContains(t, string(got.GetCredentialBlob()), string(secret[:]),
			"the blob must not carry the secret in the clear")
		challenge, ok := mcpGot.(map[string]interface{})
		require.True(t, ok, "the MCP result is a map, got %T", mcpGot)
		assert.Equal(t, base64.StdEncoding.EncodeToString(secret[:]), challenge["secret"])
		assert.NotEmpty(t, challenge["credential_blob"])
		assert.NotEmpty(t, challenge["encrypted_secret"])
	})

	t.Run("ActivateCredentialRefusesAMissingBlob", func(t *testing.T) {
		_, err := svc.ActivateCredential(ctx, &platformv1.TPMActivateCredentialRequest{EncryptedSecret: []byte("encrypted-secret")})
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "an activation needs a credential blob")
		_, err = mcp.TPMActivateCredential(ctx, nil, []byte("encrypted-secret"))
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "an activation needs a credential blob over MCP")
		assert.ErrorContains(t, err, ErrActivateCredentialFieldRequired{Field: "credential_blob"}.Error(),
			"the refusal comes before the TPM call")
	})

	t.Run("ActivateCredentialRefusesAMissingSecret", func(t *testing.T) {
		_, err := svc.ActivateCredential(ctx, &platformv1.TPMActivateCredentialRequest{CredentialBlob: []byte("credential-blob")})
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "an activation needs an encrypted secret")
		_, err = mcp.TPMActivateCredential(ctx, []byte("credential-blob"), nil)
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "an activation needs an encrypted secret over MCP")
		assert.ErrorContains(t, err, ErrActivateCredentialFieldRequired{Field: "encrypted_secret"}.Error(),
			"the refusal comes before the TPM call")
	})
}

// After a Clear the EK, SRK and IAK are gone from the TPM, so no read
// reports them, though the SDK still caches their attributes.
func TestTPMSimulator_ClearDropsErasedKeys(t *testing.T) {
	tpm := newSimulatedTPM(t)
	svc := newTPMGRPCServiceWith(tpm)
	mcp := newMCPProviderWithTPM(tpm)
	ctx := context.Background()

	before, err := svc.GetPlatformAttributes(ctx, &platformv1.TPMPlatformAttributesRequest{})
	require.NoError(t, err)
	require.NotNil(t, before.GetEk(), "the provisioned EK is described")
	require.NotNil(t, before.GetSrk(), "the provisioned SRK is described")
	require.NotNil(t, before.GetIak(), "the provisioned IAK is described")
	_, err = svc.GetAK(ctx, &platformv1.GetAKRequest{})
	require.NoError(t, err, "the provisioned IAK answers")

	_, err = svc.Clear(ctx, &platformv1.TPMClearRequest{Confirm: true})
	require.NoError(t, err)

	after, err := svc.GetPlatformAttributes(ctx, &platformv1.TPMPlatformAttributesRequest{})
	require.NoError(t, err)
	assert.Nil(t, after.GetEk(), "Clear erased the EK")
	assert.Nil(t, after.GetSrk(), "Clear erased the SRK")
	assert.Nil(t, after.GetIak(), "Clear erased the IAK")
	_, err = svc.GetAK(ctx, &platformv1.GetAKRequest{})
	assert.Equal(t, codes.NotFound, status.Code(err), "Clear erased the IAK")
	_, err = svc.GetEK(ctx, &platformv1.GetEKRequest{})
	assert.Equal(t, codes.NotFound, status.Code(err), "Clear erased the EK")

	mcpGot, err := mcp.TPMPlatform(ctx)
	require.NoError(t, err)
	attrs, ok := mcpGot.(map[string]interface{})
	require.True(t, ok, "the MCP result is a map, got %T", mcpGot)
	assert.NotContains(t, attrs, "ek_handle", "Clear erased the EK")
	assert.NotContains(t, attrs, "srk_handle", "Clear erased the SRK")
}

// skipIfFIPSOnlyXKMSSession skips a simulator test under GODEBUG=fips140=only.
// go-xkms opens an unsalted, unbound policy session in ActivateCredential, so
// the session HMAC key is zero bytes and crypto/hmac panics in FIPS-only mode
// (#1979). The upstream go-xkms fix (plan slice 2) drops this skip.
func skipIfFIPSOnlyXKMSSession(t *testing.T) {
	t.Helper()
	if fips140.Enforced() {
		t.Skip("#1979: go-xkms ActivateCredential uses an unsalted policy session (zero-length HMAC key), which panics under fips140=only")
	}
}

// TestTPMSimulator_ActivateCredentialRefusesAForeignCredential is a
// top-level test, not a TestTPMSimulator_Attrs subtest: a well-formed pair
// reaches go-tpm, whose policy session HMAC panics under
// GODEBUG=fips140=only (go-quicbaas#1389), and the FIPS foreign-failure
// baseline can only list, and rerun around, a top-level test.

// TestTPMSimulator_ConcurrentReads is what the browser's /tpm/admin page does
// on load: GET /api/v1/tpm/capabilities, /tpm/platform and /tpm/ak at the same
// moment. The TPM has one command transport, so the service must serialize
// them; every call must answer without error (and without a data race).
func TestTPMSimulator_ConcurrentReads(t *testing.T) {
	svc := newTPMGRPCServiceWith(newSimulatedTPM(t))
	ctx := context.Background()

	const perRead = 8
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		errs  []error
		start = make(chan struct{})
	)
	record := func(name string, err error) {
		if err == nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		errs = append(errs, fmt.Errorf("%s: %w", name, err))
	}
	reads := map[string]func() error{
		"GetCapabilities": func() error {
			_, err := svc.GetCapabilities(ctx, &platformv1.TPMCapabilitiesRequest{})
			return err
		},
		"GetPlatformAttributes": func() error {
			_, err := svc.GetPlatformAttributes(ctx, &platformv1.TPMPlatformAttributesRequest{})
			return err
		},
		"GetAK": func() error {
			_, err := svc.GetAK(ctx, &platformv1.GetAKRequest{})
			return err
		},
	}
	for name, read := range reads {
		for i := 0; i < perRead; i++ {
			wg.Add(1)
			go func(name string, read func() error) {
				defer wg.Done()
				<-start
				record(name, read())
			}(name, read)
		}
	}
	close(start)
	wg.Wait()

	require.Empty(t, errs, "every concurrent TPM read must answer")
}

func TestTPMSimulator_ActivateCredentialRefusesAForeignCredential(t *testing.T) {
	skipIfFIPSOnlyXKMSSession(t)
	tpm := newSimulatedTPM(t)
	svc := newTPMGRPCServiceWith(tpm)
	mcp := newMCPProviderWithTPM(tpm)
	ctx := context.Background()

	secret := sha256.Sum256([]byte("foreign-secret"))
	challenge, err := svc.MakeCredential(ctx, &platformv1.MakeCredentialRequest{AkName: simulatedAKName("foreign"), Secret: secret[:]})
	require.NoError(t, err)

	recovered, grpcErr := svc.ActivateCredential(ctx, &platformv1.TPMActivateCredentialRequest{
		CredentialBlob:  challenge.GetCredentialBlob(),
		EncryptedSecret: challenge.GetEncryptedSecret(),
	})
	assert.Error(t, grpcErr, "a credential made for another key's name must not activate")
	assert.NotEqual(t, secret[:], recovered.GetSecret(), "the secret must not be released")

	mcpRecovered, err := mcp.TPMActivateCredential(ctx, challenge.GetCredentialBlob(), challenge.GetEncryptedSecret())
	assert.Error(t, err, "a credential made for another key's name must not activate over MCP")
	assert.Nil(t, mcpRecovered, "the secret must not be released over MCP")
	assert.NotErrorAs(t, err, new(ErrActivateCredentialFieldRequired),
		"a well-formed pair reaches the TPM, which makes the refusal")

	// The transports map errors to gRPC status and drop their type, so the
	// TPM's refusal is pinned by its exact status: the TPM's own message,
	// never the guard's field-name refusal.
	tpmRefusal := xkmssdk.ErrTPMInvalidActivationCredential.Error()
	for name, transportErr := range map[string]error{"gRPC": grpcErr, "MCP": err} {
		st, ok := status.FromError(transportErr)
		require.True(t, ok, "%s returns a gRPC status", name)
		assert.Equal(t, codes.InvalidArgument, st.Code(), "%s status code", name)
		assert.Equal(t, tpmRefusal, st.Message(), "%s carries the TPM's refusal", name)
		assert.NotContains(t, st.Message(), "credential_blob", "%s is not the guard's refusal", name)
		assert.NotContains(t, st.Message(), "encrypted_secret", "%s is not the guard's refusal", name)
	}

	// The shared helper, before any transport maps it: the TPM sentinel,
	// not the guard's typed error.
	helperSecret, helperErr := activateCredential(tpm, challenge.GetCredentialBlob(), challenge.GetEncryptedSecret())
	assert.Nil(t, helperSecret, "the helper must not release the secret")
	assert.NotErrorAs(t, helperErr, new(ErrActivateCredentialFieldRequired),
		"the guard must pass a well-formed pair through to the TPM")
	assert.ErrorIs(t, helperErr, xkmssdk.ErrTPMInvalidActivationCredential,
		"the TPM refuses a credential made for another key's name")
}

// TestTPMSimulator_GetAKWithoutIAK drives the real missing-handle path
// (#2188 Codex): with the IAK evicted from the simulated TPM, IAKAttributes
// returns the ReadPublic TPM_RC_HANDLE error, and GetAK on gRPC (REST 404)
// and TPMGetIAK on MCP must answer NotFound, so the quote page offers
// Create AK instead of an error.
func TestTPMSimulator_GetAKWithoutIAK(t *testing.T) {
	provisioned, sim := newSimulatedTPMWithSim(t)
	ctx := context.Background()

	attrs, err := provisioned.IAKAttributes()
	require.NoError(t, err)
	require.NoError(t, provisioned.DeleteKey(attrs, nil))

	// The provisioning instance keeps the IAK attributes it created in
	// memory; a daemon that starts on a TPM with no IAK has no such cache.
	// Open a fresh instance over the same simulator, as the daemon would.
	// The wrapper hides the simulator's Close from this instance, which
	// newSimulatedTPMWithSim already closes.
	tpm, err := openSimulatedTPM(struct{ io.ReadWriter }{sim})
	if err != nil {
		require.ErrorIs(t, err, xkmssdk.ErrTPMNotInitialized)
	}
	require.NotNil(t, tpm)
	_, _, err = tpm.ReadHandle(xkmssdk.TPMHandle(attrs.TPMAttributes.Handle))
	require.Error(t, err, "the IAK handle is evicted")

	_, grpcErr := newTPMGRPCServiceWith(tpm).GetAK(ctx, &platformv1.GetAKRequest{})
	_, mcpErr := newMCPProviderWithTPM(tpm).TPMGetIAK(ctx)
	assert.Equal(t, codes.NotFound, status.Code(grpcErr), "gRPC GetAK: %v", grpcErr)
	assert.Equal(t, codes.NotFound, status.Code(mcpErr), "MCP TPMGetIAK: %v", mcpErr)
}

// TestTPMSimulator_ActivateCredentialZeroKeySessionPanicsUnderFIPSOnly pins
// the cause of the #1979 skips: under GODEBUG=fips140=only a well-formed
// MakeCredential/ActivateCredential pair panics in crypto/hmac, because
// go-xkms opens an unsalted, unbound policy session whose HMAC key is zero
// bytes. It runs only in FIPS-only mode. When go-xkms ships a salted session
// the pair stops panicking and this test fails, telling the reader to drop
// both #1979 skips (here and in pkg/vpn/agent) and this test.
func TestTPMSimulator_ActivateCredentialZeroKeySessionPanicsUnderFIPSOnly(t *testing.T) {
	if !fips140.Enforced() {
		t.Skip("#1979: the zero-length session HMAC key panics only under GODEBUG=fips140=only")
	}
	tpm := newSimulatedTPM(t)
	svc := newTPMGRPCServiceWith(tpm)
	ctx := context.Background()

	recovered := func() (r any) {
		defer func() { r = recover() }()
		secret := sha256.Sum256([]byte("zero-key-secret"))
		challenge, err := svc.MakeCredential(ctx, &platformv1.MakeCredentialRequest{AkName: simulatedAKName("foreign"), Secret: secret[:]})
		require.NoError(t, err)
		_, _ = activateCredential(tpm, challenge.GetCredentialBlob(), challenge.GetEncryptedSecret())
		return nil
	}()

	if recovered == nil {
		t.Fatal("#1979: ActivateCredential no longer panics under fips140=only; go-xkms now salts its policy session, " +
			"so drop skipIfFIPSOnlyXKMSSession here, the #1979 skip in pkg/vpn/agent, and this test")
	}
	assert.Contains(t, fmt.Sprint(recovered), "shorter than 112 bits",
		"the panic is crypto/hmac refusing the zero-length session key")
}

// TestTPMSimulator_IAKCSRRefusesMissingIDevIDConfig pins the daemon-side
// guard: with no IDevID configuration the TPM library's TCG CSR builder
// dereferences it, so CreateIAKCSR must refuse before calling the library.
func TestTPMSimulator_IAKCSRRefusesMissingIDevIDConfig(t *testing.T) {
	tpm := newSimulatedTPM(t)
	svc := NewIDevIDGRPCService(logging.DefaultLogger())
	svc.SetTPM2Service(tpm)

	var err error
	require.NotPanics(t, func() {
		_, err = svc.CreateIAKCSR(context.Background(), &platformv1.CreateIAKCSRRequest{})
	})
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.FailedPrecondition, st.Code())
}
