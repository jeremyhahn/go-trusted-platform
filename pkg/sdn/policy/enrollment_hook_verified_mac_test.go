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
