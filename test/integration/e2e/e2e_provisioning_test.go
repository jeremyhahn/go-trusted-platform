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

//go:build integration
// +build integration

// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package e2e_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/qemu"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testenv"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestE2EDeviceProvisioning tests the complete device provisioning flow with
// network transitions from provisioning VLAN to production VLAN.
//
// Test Flow:
//  1. Setup isolated network with two OVS bridges (provisioning and production VLANs)
//  2. Boot server VM on provisioning network with platform services (CA, ACME, DNS)
//  3. Boot client VM on provisioning network
//  4. Client performs TPM attestation and ACME enrollment
//  5. Server validates attestation and issues certificate with network policy
//  6. Server transitions client port from provisioning to production VLAN
//  7. Verify client is on production network with correct ACLs
//
// This test runs inside the devcontainer which provides:
//   - Privileged container with CAP_NET_ADMIN for OVS bridge creation
//   - QEMU and OVMF for VM emulation
//   - Open vSwitch for SDN networking
//   - swtpm for TPM emulation
//
// Run with: make integration-test-e2e
// For full test with ISOs: set INTEGRATION_TEST_SERVER_ISO and INTEGRATION_TEST_CLIENT_ISO
// Boot and enrollment budgets for the full-ISO phases.
//
// These are BUDGETS, not measurements: nothing polls a condition, so each phase
// spends its whole budget every run and then reports success regardless of what
// happened. They are named rather than inline so the values are visible and so
// nobody mistakes them for tuned figures -- with no marker to poll for, any
// shorter value would be an equally arbitrary guess (#372).
const (
	// serverBootBudget is how long Phase 2 waits for the server boot marker
	// (INTEGRATION_TEST_SERVER_BOOT_MARKER) in the server's serial log.
	serverBootBudget = 2 * time.Minute

	// clientEnrollBudget is how long Phase 3 waits for the client enrollment
	// marker (INTEGRATION_TEST_CLIENT_ENROLL_MARKER) in the client's serial log.
	clientEnrollBudget = 3 * time.Minute
)

func TestE2EDeviceProvisioning(t *testing.T) {
	// Check QEMU availability
	if _, err := exec.LookPath("qemu-system-x86_64"); err != nil {
		t.Fatalf("qemu-system-x86_64 not on PATH: %v; run in the devcontainer, which installs qemu-system-x86", err)
	}

	// Check OVS availability
	if _, err := exec.LookPath("ovs-vsctl"); err != nil {
		t.Fatalf("ovs-vsctl not on PATH: %v; run in the devcontainer, which installs openvswitch-switch", err)
	}

	// Check for pre-built ISOs
	serverISO := os.Getenv("INTEGRATION_TEST_SERVER_ISO")
	clientISO := os.Getenv("INTEGRATION_TEST_CLIENT_ISO")
	fullIntegrationMode := serverISO != "" && clientISO != ""

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()

	// Create test configuration
	config := DefaultTestConfig()
	config.ServerISO = serverISO
	config.ClientISO = clientISO
	if fullIntegrationMode {
		// Phases 2 and 3 assert on these markers; without them the run
		// would verify nothing it reports (#374), so refuse it up front.
		serverMarker, clientMarker, err := provisioningMarkersFromEnv()
		if err != nil {
			t.Fatalf("full provisioning run needs both serial-log markers: %v", err)
		}
		config.ServerBootMarker = serverMarker
		config.ClientEnrollMarker = clientMarker
	}

	// Setup infrastructure
	infra, err := SetupTestInfrastructure(ctx, t, config)
	require.NoError(t, err, "Failed to setup test infrastructure")
	defer Cleanup(t, infra)
	defer CleanupOnFailure(t, infra)

	infra.Logger.Info("Starting E2E device provisioning test",
		"full_integration", fullIntegrationMode,
		"provisioning_vlan", config.ProvisioningNetwork.VLAN,
		"production_vlan", config.ProductionNetwork.VLAN)

	// Phase 1: Infrastructure Validation
	if !t.Run("Phase1_InfrastructureValidation", func(t *testing.T) {
		testInfrastructureValidation(ctx, t, infra)
	}) {
		t.Fatalf("infrastructure validation failed; provisioning needs the validated VMs")
	}

	// If no pre-built ISOs, stop here
	if !fullIntegrationMode {
		infra.Logger.Info("Infrastructure validation completed successfully")
		infra.Logger.Info("Skipping full provisioning test (no pre-built ISOs)")
		infra.Logger.Info("To run full test, set environment variables:",
			"INTEGRATION_TEST_SERVER_ISO", "<path/to/server.iso>",
			"INTEGRATION_TEST_CLIENT_ISO", "<path/to/client.iso>")
		return
	}

	// Phases 2 to 5 each depend on the one before: a server boot or client
	// enrollment marker that is not seen stops the run before Phase 4 moves
	// the client onto the production bridge and VLAN.
	failed := runDependentPhases(t.Run, []provisioningPhase{
		{name: "Phase2_ServerProvisioning", run: func(t *testing.T) { testServerProvisioning(ctx, t, infra) }},
		{name: "Phase3_ClientProvisioning", run: func(t *testing.T) { testClientProvisioning(ctx, t, infra) }},
		{name: "Phase4_NetworkTransition", run: func(t *testing.T) { testNetworkTransition(ctx, t, infra) }},
		{name: "Phase5_Verification", run: func(t *testing.T) { testVerification(ctx, t, infra) }},
	})
	if failed != "" {
		t.Fatalf("%s failed; the phases after it depend on it and did not run", failed)
	}

	infra.Logger.Info("E2E device provisioning test completed successfully")
}

// provisioningPhase is one phase of the provisioning run that the phases
// after it depend on.
type provisioningPhase struct {
	name string
	run  func(t *testing.T)
}

// runDependentPhases runs phases in order through run (t.Run in the test)
// and stops at the first one that fails, so no later phase acts on a state
// that was never verified. It returns the failed phase's name, or "" when
// every phase passed.
func runDependentPhases(run func(name string, f func(t *testing.T)) bool, phases []provisioningPhase) string {
	for _, p := range phases {
		if !run(p.name, p.run) {
			return p.name
		}
	}
	return ""
}

// testInfrastructureValidation validates the test infrastructure
func testInfrastructureValidation(ctx context.Context, t *testing.T, infra *TestInfrastructure) {
	t.Helper()

	infra.Logger.Info("Phase 1: Infrastructure Validation")

	// Verify OVS bridges exist
	t.Run("VerifyBridges", func(t *testing.T) {
		// Check provisioning bridge
		cmd := exec.Command("ovs-vsctl", "br-exists", infra.Config.ProvisioningNetwork.Bridge)
		require.NoError(t, cmd.Run(), "Provisioning bridge should exist")

		// Check production bridge
		cmd = exec.Command("ovs-vsctl", "br-exists", infra.Config.ProductionNetwork.Bridge)
		require.NoError(t, cmd.Run(), "Production bridge should exist")

		infra.Logger.Info("OVS bridges validated",
			"provisioning", infra.Config.ProvisioningNetwork.Bridge,
			"production", infra.Config.ProductionNetwork.Bridge)
	})

	// Verify OVMF firmware
	t.Run("VerifyOVMF", func(t *testing.T) {
		ovmfCode := findOVMFCode()
		ovmfVars := findOVMFVars()

		require.NotEmpty(t, ovmfCode, "OVMF_CODE.fd not found")
		require.NotEmpty(t, ovmfVars, "OVMF_VARS.fd not found")

		infra.Logger.Info("OVMF firmware found",
			"code", ovmfCode,
			"vars", ovmfVars)
	})

	// Setup and verify server VM can be created. Every later step drives the
	// VMs, so a failed setup ends the phase instead of running on nil VMs.
	setupServer := t.Run("SetupServerVM", func(t *testing.T) {
		err := infra.SetupServerVM(ctx, t)
		require.NoError(t, err, "Failed to setup server VM")

		assert.NotNil(t, infra.ServerVM, "Server VM should be created")
		assert.NotNil(t, infra.ServerTPM, "Server TPM should be created")
		assert.NotEmpty(t, infra.ServerTapName, "Server TAP should be created")

		infra.Logger.Info("Server VM setup validated",
			"tap", infra.ServerTapName,
			"disk", infra.Config.ServerDiskPath)
	})
	if !setupServer {
		t.Fatalf("server VM setup failed; the remaining infrastructure steps need it")
	}

	// Setup and verify client VM can be created
	setupClient := t.Run("SetupClientVM", func(t *testing.T) {
		err := infra.SetupClientVM(ctx, t)
		require.NoError(t, err, "Failed to setup client VM")

		assert.NotNil(t, infra.ClientVM, "Client VM should be created")
		assert.NotNil(t, infra.ClientTPM, "Client TPM should be created")
		assert.NotEmpty(t, infra.ClientTapName, "Client TAP should be created")

		infra.Logger.Info("Client VM setup validated",
			"tap", infra.ClientTapName,
			"disk", infra.Config.ClientDiskPath)
	})
	if !setupClient {
		t.Fatalf("client VM setup failed; the remaining infrastructure steps need it")
	}

	// Verify policy engine
	t.Run("VerifyPolicyEngine", func(t *testing.T) {
		require.NotNil(t, infra.PolicyEngine, "Policy engine should be initialized")

		// Set initial port state for client
		err := infra.PolicyEngine.SetPortState(infra.ClientTapName, policy.PortStateProvisioning)
		require.NoError(t, err, "Failed to set initial port state")

		state, err := infra.PolicyEngine.GetPortState(infra.ClientTapName)
		require.NoError(t, err, "Failed to get port state")
		assert.Equal(t, policy.PortStateProvisioning, state)

		infra.Logger.Info("Policy engine validated",
			"client_port", infra.ClientTapName,
			"initial_state", state)
	})

	infra.Logger.Info("Phase 1 complete: Infrastructure validated")
}

// testServerProvisioning boots and provisions the server VM
func testServerProvisioning(ctx context.Context, t *testing.T, infra *TestInfrastructure) {
	t.Helper()

	infra.Logger.Info("Phase 2: Server Provisioning")

	// Determine boot mode
	bootMode := qemu.BootModeBoot
	if infra.Config.ServerISO != "" {
		bootMode = qemu.BootModeInstall
		infra.Logger.Info("Server will install from ISO", "iso", infra.Config.ServerISO)
	}

	// Start server VM on a fresh serial log: a marker an earlier boot wrote
	// must not verify this one.
	serverLog := filepath.Join(infra.Config.ServerWorkDir, "serial.log")
	require.NoError(t, discardStaleSerialLog(serverLog))
	infra.Logger.Info("Starting server VM", "mode", bootMode)
	err := infra.ServerVM.Start(ctx, string(bootMode))
	require.NoError(t, err, "Failed to start server VM")

	// Wait for server to boot and initialize services
	infra.Logger.Info("Waiting for server to boot and initialize services")

	// The phase passes only on evidence (#374): the server ISO's boot marker
	// in the server's serial log within the budget. A budget that merely
	// elapses verifies nothing, so a missing marker fails the phase.
	err = waitForSerialMarker(ctx, serverLog, infra.Config.ServerBootMarker,
		serverBootBudget, serialMarkerPollInterval)
	require.NoError(t, err, "server boot not verified")

	infra.Logger.Info("Phase 2 complete: server boot marker seen in serial log",
		"marker", infra.Config.ServerBootMarker,
		"serial_log", serverLog)
}

// testClientProvisioning boots the client and performs ACME enrollment
func testClientProvisioning(ctx context.Context, t *testing.T, infra *TestInfrastructure) {
	t.Helper()

	infra.Logger.Info("Phase 3: Client Provisioning and Enrollment")

	// Ensure client port is in provisioning state
	err := infra.PolicyEngine.SetPortState(infra.ClientTapName, policy.PortStateProvisioning)
	require.NoError(t, err, "Failed to set client port to provisioning state")

	// The port stays in provisioning, on the provisioning bridge, until the
	// enrollment marker is seen. Applying a policy here would authorize the
	// port (Engine.ApplyPolicy ends in authorized), and authorized cannot
	// move to enrolled; the production policy is applied in phase 4.
	infra.Logger.Info("Client port held in provisioning until enrollment",
		"bridge", infra.Config.ProvisioningNetwork.Bridge,
		"vlan", infra.Config.ProvisioningNetwork.VLAN)

	// Determine boot mode
	bootMode := qemu.BootModeBoot
	if infra.Config.ClientISO != "" {
		bootMode = qemu.BootModeInstall
		infra.Logger.Info("Client will install from ISO", "iso", infra.Config.ClientISO)
	}

	// Start client VM on a fresh serial log: a marker an earlier boot wrote
	// must not verify this enrollment.
	clientLog := filepath.Join(infra.Config.ClientWorkDir, "serial.log")
	require.NoError(t, discardStaleSerialLog(clientLog))
	infra.Logger.Info("Starting client VM", "mode", bootMode)
	err = infra.ClientVM.Start(ctx, string(bootMode))
	require.NoError(t, err, "Failed to start client VM")

	// Wait for client to boot and complete enrollment
	infra.Logger.Info("Waiting for client to boot and complete ACME enrollment")

	// The phase passes only on evidence (#374): the client ISO's enrollment
	// marker in the client's serial log within the budget. The port moves to
	// enrolled only after the marker is seen, never on an elapsed budget.
	err = waitForSerialMarker(ctx, clientLog, infra.Config.ClientEnrollMarker,
		clientEnrollBudget, serialMarkerPollInterval)
	require.NoError(t, err, "client enrollment not verified")

	err = infra.PolicyEngine.SetPortState(infra.ClientTapName, policy.PortStateEnrolled)
	require.NoError(t, err, "Failed to transition to enrolled state")

	infra.Logger.Info("Phase 3 complete: client enrollment marker seen; port moved to enrolled",
		"marker", infra.Config.ClientEnrollMarker,
		"serial_log", clientLog)
}

// testNetworkTransition transitions the client from provisioning to production network
func testNetworkTransition(ctx context.Context, t *testing.T, infra *TestInfrastructure) {
	t.Helper()

	infra.Logger.Info("Phase 4: Network Transition (Provisioning -> Production)")

	// Remove client from provisioning bridge
	infra.Logger.Info("Removing client port from provisioning bridge",
		"bridge", infra.Config.ProvisioningNetwork.Bridge,
		"port", infra.ClientTapName)

	err := infra.OVSClient.DeletePort(ctx, infra.Config.ProvisioningNetwork.Bridge, infra.ClientTapName)
	require.NoError(t, err, "Failed to remove client port from provisioning bridge")

	// Add client to production bridge
	infra.Logger.Info("Adding client port to production bridge",
		"bridge", infra.Config.ProductionNetwork.Bridge,
		"port", infra.ClientTapName,
		"vlan", infra.Config.ProductionNetwork.VLAN)

	_, err = infra.OVSClient.AddPort(ctx, infra.Config.ProductionNetwork.Bridge, infra.ClientTapName)
	require.NoError(t, err, "Failed to add client port to production bridge")

	// Apply production network policy
	prodPolicy := &policy.PortPolicy{
		TenantID: "test-tenant",
		VLAN:     infra.Config.ProductionNetwork.VLAN,
		ACLs: []policy.ACLRule{
			{
				Priority: 100,
				Match: policy.FlowMatch{
					IPv4Src: infra.Config.ProductionNetwork.Subnet,
				},
				Action: policy.FlowAction{
					Type: policy.FlowActionAllow,
				},
				Description: "Allow production network traffic",
			},
		},
		IssuedAt:  time.Now(),
		ExpiresAt: time.Now().Add(24 * time.Hour),
	}

	err = infra.PolicyEngine.ApplyPolicy(infra.ClientTapName, prodPolicy)
	require.NoError(t, err, "Failed to apply production policy")

	infra.Logger.Info("Production policy applied",
		"vlan", infra.Config.ProductionNetwork.VLAN,
		"acls", len(prodPolicy.ACLs))

	// Verify state transition
	state, err := infra.PolicyEngine.GetPortState(infra.ClientTapName)
	require.NoError(t, err, "Failed to get port state")
	assert.Equal(t, policy.PortStateAuthorized, state, "Port should be in authorized state")

	// Wait for network transition to settle. Nothing observable marks the end
	// (the flows go to a mock controller), so this is elapsed time.
	infra.Logger.Info("Waiting for network transition to complete")
	require.NoError(t, testenv.Elapse(ctx, NetworkTransitionWait))

	infra.Logger.Info("Phase 4 complete: Network transition successful",
		"from_vlan", infra.Config.ProvisioningNetwork.VLAN,
		"to_vlan", infra.Config.ProductionNetwork.VLAN)
}

// testVerification verifies the final state after provisioning
func testVerification(ctx context.Context, t *testing.T, infra *TestInfrastructure) {
	t.Helper()

	infra.Logger.Info("Phase 5: Verification")

	// Verify client port state
	t.Run("VerifyPortState", func(t *testing.T) {
		state, err := infra.PolicyEngine.GetPortState(infra.ClientTapName)
		require.NoError(t, err, "Failed to get port state")
		assert.Equal(t, policy.PortStateAuthorized, state,
			"Client port should be in authorized state")

		infra.Logger.Info("Port state verified",
			"port", infra.ClientTapName,
			"state", state)
	})

	// Verify applied policy
	t.Run("VerifyPolicy", func(t *testing.T) {
		appliedPolicy, err := infra.PolicyEngine.GetPolicy(infra.ClientTapName)
		require.NoError(t, err, "Failed to get applied policy")
		assert.NotNil(t, appliedPolicy, "Applied policy should exist")
		assert.Equal(t, infra.Config.ProductionNetwork.VLAN, appliedPolicy.VLAN,
			"Client should be on production VLAN")

		infra.Logger.Info("Policy verified",
			"vlan", appliedPolicy.VLAN,
			"acls", len(appliedPolicy.ACLs))
	})

	// Verify port is on production bridge
	t.Run("VerifyBridgeMembership", func(t *testing.T) {
		// List ports on production bridge
		ports, err := infra.OVSClient.ListPorts(ctx, infra.Config.ProductionNetwork.Bridge)
		require.NoError(t, err, "Failed to list production bridge ports")

		// Check if client port is in the list
		found := false
		for _, port := range ports {
			if port.Name == infra.ClientTapName {
				found = true
				break
			}
		}

		assert.True(t, found, "Client port should be on production bridge")

		infra.Logger.Info("Bridge membership verified",
			"bridge", infra.Config.ProductionNetwork.Bridge,
			"port", infra.ClientTapName)
	})

	// Verify VMs are still running
	t.Run("VerifyVMsRunning", func(t *testing.T) {
		assert.True(t, infra.ServerVM.IsRunning(), "Server VM should be running")
		assert.True(t, infra.ClientVM.IsRunning(), "Client VM should be running")

		infra.Logger.Info("VMs running",
			"server_pid", infra.ServerVM.GetPID(),
			"client_pid", infra.ClientVM.GetPID())
	})

	// In a real test with actual ISOs, we would also verify:
	// - Client certificate contains correct policy metadata
	// - DNS resolution works on production network
	// - Network connectivity from client to production services
	// - ACL rules are properly enforced

	infra.Logger.Info("Phase 5 complete: All verifications passed")
}

// Helper function to parse and verify certificate attributes
func verifyCertificateAttributes(t *testing.T, certPath string) (*x509.Certificate, error) {
	t.Helper()

	// Read certificate file
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read certificate: %w", err)
	}

	// Parse PEM
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM")
	}

	// Parse certificate
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	return cert, nil
}

// Helper function to check if a string contains a substring
func containsCertExtension(cert *x509.Certificate, oid string) bool {
	for _, ext := range cert.Extensions {
		if ext.Id.String() == oid {
			return true
		}
	}
	return false
}

// Helper function to read serial console log
func readSerialLog(logPath string) (string, error) {
	data, err := os.ReadFile(logPath)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// Helper function to search for pattern in serial log
func searchSerialLog(logPath, pattern string) (bool, error) {
	content, err := readSerialLog(logPath)
	if err != nil {
		return false, err
	}
	return strings.Contains(content, pattern), nil
}

const (
	// envServerBootMarker names the text the server ISO prints on its serial
	// console once its platform services are up; Phase 2 waits for it.
	envServerBootMarker = "INTEGRATION_TEST_SERVER_BOOT_MARKER"
	// envClientEnrollMarker names the text the client ISO prints on its
	// serial console once ACME enrollment has completed; Phase 3 waits for it.
	envClientEnrollMarker = "INTEGRATION_TEST_CLIENT_ENROLL_MARKER"

	serialMarkerPollInterval = 5 * time.Second
)

var (
	// errSerialMarkerUnset is a phase asked to verify against no marker.
	errSerialMarkerUnset = errors.New("serial-log marker not set")
	// errSerialMarkerNotSeen is a marker absent from the serial log when the
	// budget ran out.
	errSerialMarkerNotSeen = errors.New("serial-log marker not seen")
)

// provisioningMarkersFromEnv reads the server boot and client enrollment
// markers. Both are required: a full run without them would assert nothing.
func provisioningMarkersFromEnv() (server, client string, err error) {
	server = os.Getenv(envServerBootMarker)
	client = os.Getenv(envClientEnrollMarker)
	var missing []string
	if server == "" {
		missing = append(missing, envServerBootMarker)
	}
	if client == "" {
		missing = append(missing, envClientEnrollMarker)
	}
	if len(missing) > 0 {
		return "", "", fmt.Errorf("%w: set %s", errSerialMarkerUnset, strings.Join(missing, ", "))
	}
	return server, client, nil
}

// waitForSerialMarker polls logPath until it contains marker, and fails with
// errSerialMarkerNotSeen when budget runs out first. A log not yet written
// counts as not seen.
func waitForSerialMarker(ctx context.Context, logPath, marker string, budget, interval time.Duration) error {
	if marker == "" {
		return errSerialMarkerUnset
	}
	var lastErr error
	err := testenv.WaitUntilEvery(ctx, budget, interval, "serial log shows "+marker, func() bool {
		found, err := searchSerialLog(logPath, marker)
		lastErr = err
		return found
	})
	if err == nil {
		return nil
	}
	if lastErr != nil && !errors.Is(lastErr, os.ErrNotExist) {
		return fmt.Errorf("%w: %q in %s after %s: %v", errSerialMarkerNotSeen, marker, logPath, budget, lastErr)
	}
	return fmt.Errorf("%w: %q in %s after %s", errSerialMarkerNotSeen, marker, logPath, budget)
}

// discardStaleSerialLog removes the serial log an earlier boot left behind, so
// waitForSerialMarker only sees what the VM about to start writes. A missing
// log is not an error.
func discardStaleSerialLog(logPath string) error {
	if err := os.Remove(logPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("discard stale serial log %s: %w", logPath, err)
	}
	return nil
}

// Helper function to verify network connectivity (for use with real VMs)
func verifyNetworkConnectivity(ctx context.Context, vmWorkDir, targetIP string, port int) error {
	// This would use a helper script injected into the VM to test connectivity
	// For example, using QEMU guest agent or a custom test script

	// Placeholder implementation
	return fmt.Errorf("not implemented - requires VM guest agent integration")
}

// Helper function to extract TPM attestation data from certificate
func extractTPMAttestationData(cert *x509.Certificate) (map[string]interface{}, error) {
	data := make(map[string]interface{})

	for _, ext := range cert.Extensions {
		switch ext.Id.String() {
		case OIDTPMManufacturer:
			data["manufacturer"] = string(ext.Value)
		case OIDTPMModel:
			data["model"] = string(ext.Value)
		case OIDTPMVersion:
			data["version"] = string(ext.Value)
		case OIDTPMAttestationData:
			data["attestation"] = ext.Value
		}
	}

	if len(data) == 0 {
		return nil, fmt.Errorf("no TPM attestation data found in certificate")
	}

	return data, nil
}
