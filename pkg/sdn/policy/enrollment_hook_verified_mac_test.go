package policy

import (
	"bytes"
	"context"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// TestSDNEnrollmentHook_OnEnrollmentComplete_UsesVerifiedMAC proves the hook
// acts on the profile MAC verified against the enrolling EK when the event
// carries one, never on the ARP guess for the client IP, so the SDN move and
// the PXE recorder name the same device (#2590 Codex item 4).
func TestSDNEnrollmentHook_OnEnrollmentComplete_UsesVerifiedMAC(t *testing.T) {
	const verified = "52:54:00:0b:0b:0b"
	mockEngine := &MockPolicyEngine{}
	mockDAO := &MockDeviceProfileDAO{}

	var logBuf bytes.Buffer
	hook, err := NewSDNEnrollmentHook(SDNEnrollmentHookConfig{
		Logger:       slog.New(slog.NewTextHandler(&logBuf, nil)),
		PolicyEngine: mockEngine,
		ProfileDAO:   mockDAO,
	})
	require.NoError(t, err)
	// The ARP table names another machine (or none at all).
	hook.macExtractor = testMACExtractor("52:54:00:aa:bb:cc")

	profile := createTestDeviceProfile(1, "Server Profile", "", "SRV-", 100)
	mockDAO.On("ForEachPage", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			fn := args.Get(2).(datastore.PagerFunc[*entities.DeviceProfile])
			_ = fn(datastore.PageResult[*entities.DeviceProfile]{Entities: []*entities.DeviceProfile{profile}})
		}).
		Return(&MessageError{Msg: "found"}).Once()

	event := &EnrollmentEvent{
		Context:       context.Background(),
		Certificate:   createEnrollmentCertificate(t, "TestOrg"),
		ClientIP:      "192.168.100.50",
		IsTCGCSR:      true,
		ProductSerial: "SRV-99999",
		VerifiedMAC:   verified,
	}
	require.NoError(t, hook.OnEnrollmentComplete(event))

	pending, ok := hook.PeekPendingActivation("SRV-99999")
	require.True(t, ok)
	assert.Equal(t, verified, pending.MAC, "the verified profile MAC, not the ARP guess")

	hook.macExtractor = testMACExtractor("")
	mockDAO.On("ForEachPage", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			fn := args.Get(2).(datastore.PagerFunc[*entities.DeviceProfile])
			_ = fn(datastore.PageResult[*entities.DeviceProfile]{Entities: []*entities.DeviceProfile{profile}})
		}).
		Return(&MessageError{Msg: "found"}).Once()
	require.NoError(t, hook.OnEnrollmentComplete(event), "no ARP entry is needed with a verified MAC")
}

// TestSDNEnrollmentHook_OnEnrollmentComplete_EKBoundProfileWins proves the
// hook applies the profile the EK binding verified, not another profile
// whose serial rule the CSR's ProductSerial also matches: the port it moves
// is the verified profile's, so the policy must be that profile's too.
func TestSDNEnrollmentHook_OnEnrollmentComplete_EKBoundProfileWins(t *testing.T) {
	const verified = "52:54:00:0a:0a:0a"
	mockEngine := &MockPolicyEngine{}
	mockDAO := &MockDeviceProfileDAO{}

	hook, err := NewSDNEnrollmentHook(SDNEnrollmentHookConfig{
		Logger:       slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)),
		PolicyEngine: mockEngine,
		ProfileDAO:   mockDAO,
	})
	require.NoError(t, err)
	hook.macExtractor = testMACExtractor("")

	// Profile A: bound to the enrolling EK, matched by MAC.
	bound := createTestDeviceProfile(1, "EK-bound Profile", "52:54:00:0a", "", 100)
	// Profile B: its serial rule matches the CSR's ProductSerial.
	other := createTestDeviceProfile(2, "Serial Profile", "", "SRV-", 200)
	mockDAO.On("ForEachPage", mock.Anything, mock.Anything, mock.Anything).
		Run(func(args mock.Arguments) {
			fn := args.Get(2).(datastore.PagerFunc[*entities.DeviceProfile])
			_ = fn(datastore.PageResult[*entities.DeviceProfile]{Entities: []*entities.DeviceProfile{other, bound}})
		}).
		Return(&MessageError{Msg: "found"}).Maybe()
	mockDAO.On("Get", mock.Anything, uint64(1)).Return(bound, nil).Maybe()

	event := &EnrollmentEvent{
		Context:           context.Background(),
		Certificate:       createEnrollmentCertificate(t, "TestOrg"),
		ClientIP:          "192.168.100.51",
		IsTCGCSR:          true,
		ProductSerial:     "SRV-12345",
		VerifiedMAC:       verified,
		VerifiedProfileID: 1,
	}
	require.NoError(t, hook.OnEnrollmentComplete(event))

	pending, ok := hook.PeekPendingActivation("SRV-12345")
	require.True(t, ok)
	assert.Equal(t, verified, pending.MAC)
	require.NotNil(t, pending.Profile)
	assert.Equal(t, uint64(1), pending.Profile.ID, "the EK-bound profile, not the serial-rule match")

	// A verified profile that is gone fails closed: no fallback to the
	// serial rule of another profile.
	mockDAO.On("Get", mock.Anything, uint64(9)).Return(nil, &MessageError{Msg: "not found"}).Once()
	event.VerifiedProfileID = 9
	require.Error(t, hook.OnEnrollmentComplete(event))
}
