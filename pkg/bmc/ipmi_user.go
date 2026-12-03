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

package bmc

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/memguard"
)

// IPMI 2.0 user management commands (NetFn 0x06 = App).
//
// References: IPMI Specification 2.0 Rev 1.1, Section 22 "IPMI Messaging
// Support Commands". Command codes 0x43-0x47 are user-management.
const (
	cmdSetUserAccess   = 0x43
	cmdGetUserAccess   = 0x44
	cmdSetUserName     = 0x45
	cmdGetUserName     = 0x46
	cmdSetUserPassword = 0x47
)

// IPMI Set User Password operations (Table 22-19).
const (
	pwdOpDisable = 0x00
	pwdOpEnable  = 0x01
	pwdOpSet     = 0x02
	pwdOpTest    = 0x03
)

// IPMI user limits.
const (
	ipmiMaxUsernameLen = 16
	ipmiMaxPasswordLen = 20
	ipmiPwdLenShort    = 16
	ipmiPwdLenLong     = 20

	// defaultIPMIChannel is the IPMI channel used for user management.
	// Channel 1 is the primary LAN channel on virtually all BMCs we
	// target (Supermicro X10/X11, Dell iDRAC, HPE iLO).
	defaultIPMIChannel uint8 = 1

	// ipmiMaxUserSlot is the largest user ID representable in the 6-bit
	// User ID field of NetFn 0x06 commands.
	ipmiMaxUserSlot uint8 = 0x3F
	// ipmiAnonymousUserSlot is IPMI user ID 1, the built-in null (anonymous)
	// user: its name is fixed and Get User Name reports it empty, so it is
	// never free for a created account.
	ipmiAnonymousUserSlot uint8 = 1
)

// Set User Access change bits (Table 22-22 byte 1).
const (
	suaChangeBits     byte = 0x80
	suaCallbackOnly   byte = 0x40
	suaLinkAuthEnable byte = 0x20
	suaIPMIMsgEnable  byte = 0x10
)

// Get User Access response byte 3 bit layout.
const (
	guaPrivilegeMask    byte = 0x0F
	guaIPMIMsgEnable    byte = 0x10
	guaLinkAuthEnable   byte = 0x20
	guaCallbackOnly     byte = 0x40
	guaUserCountMask    byte = 0x3F
	guaEnabledStateMask byte = 0xC0
	guaEnabledStateOn   byte = 0x40
)

// ipmiSender is the minimal command surface needed to issue IPMI requests.
// It mirrors *rmcpSession.Send and exists so ipmiUserManager can be unit
// tested without a real RMCP+ session.
type ipmiSender interface {
	Send(netFn, cmd byte, data []byte) ([]byte, error)
}

// ManagedUserManager is a UserManager that owns lifecycle resources.
// Production constructors return ManagedUserManager so callers can
// release the underlying IPMI session via Close.
type ManagedUserManager interface {
	UserManager
	io.Closer
}

// ipmiUserManager implements UserManager via IPMI 2.0 NetFn 0x06 commands.
//
// The implementation is intentionally stateless beyond its sender and
// channel — slot enumeration and privilege state always come from the BMC.
type ipmiUserManager struct {
	sender  ipmiSender
	channel uint8
	logger  *slog.Logger
	closer  io.Closer // nil for caller-managed sender; non-nil for owned session
}

// Compile-time interface check.
var _ UserManager = (*ipmiUserManager)(nil)

// NewIPMIUserManager builds a UserManager around an existing IPMI command
// channel. The channel parameter is the IPMI logical channel (typically 1
// for the primary LAN); pass 0 to use the package default.
//
// The returned manager does not own sender; callers retain responsibility
// for its lifecycle.
func NewIPMIUserManager(sender ipmiSender, channel uint8, logger *slog.Logger) UserManager {
	if channel == 0 {
		channel = defaultIPMIChannel
	}
	return &ipmiUserManager{sender: sender, channel: channel, logger: logger}
}

// NewUserManager returns a ManagedUserManager for cfg. Redfish profiles
// (cfg.Protocol == ProtocolRedfish) get the Redfish AccountService manager;
// every other profile gets a fresh IPMI 2.0 RMCP+ session that the returned
// manager owns. Callers must Close the returned manager when finished to
// release its resources.
func NewUserManager(ctx context.Context, cfg *Config, logger *slog.Logger) (ManagedUserManager, error) {
	if cfg == nil {
		return nil, ErrNilConfig{}
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Protocol == ProtocolRedfish {
		mgr, err := NewRedfishUserManager(cfg, logger)
		if err != nil {
			return nil, err
		}
		return mgr, nil
	}
	session := newRMCPSession(cfg, logger)
	if err := session.Open(ctx); err != nil {
		return nil, ErrConnectionFailed{Address: cfg.Endpoint(), Cause: err}
	}
	return &ipmiUserManager{
		sender:  session,
		channel: defaultIPMIChannel,
		logger:  logger,
		closer:  session,
	}, nil
}

// Close releases the owned IPMI session, if any.
func (m *ipmiUserManager) Close() error {
	if m.closer == nil {
		return nil
	}
	return m.closer.Close()
}

// MaxUsers returns the largest user slot the BMC supports.
//
// IPMI Get User Access (0x44) returns the max user count in its first
// response byte; we query slot 1 and read this field.
func (m *ipmiUserManager) MaxUsers(_ context.Context) (uint8, error) {
	resp, err := m.getUserAccess(1)
	if err != nil {
		return 0, err
	}
	return resp.maxUsers, nil
}

// ListUsers enumerates all populated user slots on the BMC.
//
// The implementation queries Get User Access on slot 1 to discover the
// max user count, then iterates through each slot fetching name + access.
// Slots with empty usernames are omitted from the result.
func (m *ipmiUserManager) ListUsers(_ context.Context) ([]User, error) {
	first, err := m.getUserAccess(1)
	if err != nil {
		return nil, err
	}
	users := make([]User, 0, first.maxUsers)
	for slot := uint8(1); slot <= first.maxUsers; slot++ {
		access := first
		if slot != 1 {
			access, err = m.getUserAccess(slot)
			if err != nil {
				return nil, err
			}
		}
		name, err := m.getUserName(slot)
		if err != nil {
			return nil, err
		}
		if name == "" {
			continue
		}
		users = append(users, User{
			Slot:      slot,
			Username:  name,
			Enabled:   access.enabled,
			Privilege: access.privilege,
			Channel:   m.channel,
		})
	}
	return users, nil
}

// CreateUser writes a new user into the requested slot.
//
// The sequence follows the IPMI-recommended order: Set User Name, then
// Set User Password (set), then Set User Access. Most BMCs reject access
// changes on a slot with no name, so name first is required.
//
// An Enabled user needs a password; a name-only entry (nil or empty
// password) must be created with Enabled false. A disabled user is
// explicitly disabled, because DeleteUser leaves a slot's global enable
// flag set.
//
// When any write fails, CreateUser writes nothing more, because IPMI cannot
// prove the slot holds this call's account (another caller may have written
// the same username). It re-reads the slot name and returns the failure
// joined with ErrSlotOccupied when the slot shows a name (the operator
// inspects it with ListUsers and removes a leftover with DeleteUser), or
// with the re-read error.
//
// It first reads the slot's name and refuses a populated slot with
// ErrSlotOccupied, writing nothing, so a create never touches an
// existing account.
//
// It refuses slot 1, the built-in anonymous user, with ErrInvalidConfig
// before any command: its empty name does not mean the slot is free, and a
// create there would overwrite the anonymous user's name and access.
//
// It checks ctx before every write and stops when ctx has ended: before the
// name write it returns ctx.Err() with nothing written; after it, the stop
// follows the failure path above.
func (m *ipmiUserManager) CreateUser(ctx context.Context, u User, password *memguard.MemoryEnclave) error {
	if err := validateSlot(u.Slot); err != nil {
		return err
	}
	if u.Slot == ipmiAnonymousUserSlot {
		return ErrInvalidConfig{Field: "slot", Reason: "slot 1 is the built-in anonymous user; its name is fixed and it cannot hold a created account"}
	}
	if err := validateUsername(u.Username); err != nil {
		return err
	}
	// getUserName decodes an empty or NUL-led name as an empty slot, so such
	// an account would be hidden from ListUsers and open to a later create.
	// Refuse both here, before the first write; DeleteUser still writes an
	// empty name through validateUsername.
	if u.Username == "" {
		return ErrInvalidConfig{Field: "username", Reason: "a username may not be empty"}
	}
	if strings.IndexByte(u.Username, 0) >= 0 {
		return ErrInvalidConfig{Field: "username", Reason: "a username may not contain a NUL byte"}
	}
	if !u.Privilege.IsValid() {
		return ErrInvalidConfig{Field: "privilege", Reason: "unrecognized privilege level"}
	}
	// Refuse an oversized password before the first write, so a refusal
	// leaves the slot untouched.
	if password != nil && password.Size() > ipmiMaxPasswordLen {
		return ErrInvalidConfig{Field: "password", Reason: "password exceeds 20 bytes"}
	}
	// IPMI keeps a slot's old password state (DeleteUser does not clear
	// it), so enabling a slot with no password set could activate it with
	// an old or blank one. Refuse before the first write.
	if u.Enabled && (password == nil || password.Size() == 0) {
		return ErrInvalidConfig{Field: "password", Reason: "an enabled user needs a password"}
	}
	// IPMI zero-pads the password field, so a NUL byte would store a
	// truncated secret, and an all-NUL one a blank secret on an enabled user.
	if password != nil {
		if err := refuseNULPassword(password); err != nil {
			return err
		}
	}
	// Probe the slot before the first write: a slot that already holds an
	// account is refused here, so a create only ever writes a slot it found
	// empty. Callers that skip Service.CreateUser (the CLI) get the same
	// check. A short answer is an error, not an empty slot.
	name, err := m.getUserName(u.Slot)
	if err != nil {
		return err
	}
	if name != "" {
		return ErrSlotOccupied{Slot: u.Slot}
	}
	// Nothing is written yet, so a context that has ended returns as is.
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.setUserName(u.Slot, u.Username); err != nil {
		// The BMC may have applied the name and lost only the response, and
		// a name cannot show whose write it was, so the slot is left as it is.
		return errors.Join(err, m.leaveFailedCreate(u))
	}
	if err := m.finishCreate(ctx, u, password); err != nil {
		// A failed step may still have been applied on the BMC (an enable
		// whose UDP response is lost), but nothing proves the slot is this
		// call's, so it is not rolled back: the failure is returned with
		// ErrSlotOccupied joined when the slot shows a name.
		return errors.Join(err, m.leaveFailedCreate(u))
	}
	return nil
}

// finishCreate sets the password, the channel access and the IPMI enable
// flag (set for an Enabled user, cleared otherwise) of a slot whose name
// CreateUser has written. It stops before any write once ctx has ended.
func (m *ipmiUserManager) finishCreate(ctx context.Context, u User, password *memguard.MemoryEnclave) error {
	if password != nil && password.Size() > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := m.setUserPassword(u.Slot, pwdOpSet, password); err != nil {
			return err
		}
	}
	channel := u.Channel
	if channel == 0 {
		channel = m.channel
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.setUserAccess(u.Slot, channel, u.Privilege, u.Enabled); err != nil {
		return err
	}
	// Set User Password operation 01b enables the user and 00b disables it;
	// neither carries password data. The global enable flag survives
	// DeleteUser, so a disabled create on a reused slot must clear it
	// explicitly, and an enabled one must set it.
	op := byte(pwdOpDisable)
	if u.Enabled {
		op = pwdOpEnable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := m.sender.Send(netFnApp, cmdSetUserPassword, []byte{u.Slot & ipmiMaxUserSlot, op})
	return err
}

// leaveFailedCreate decides what a failed CreateUser reports and writes
// nothing. IPMI has no compare-and-set or owner field on a user slot, so a
// name read cannot prove this call wrote the slot: another manager (another
// profile, daemon or CLI) may have created the same username there. The slot
// is never rolled back and is left for the operator. A slot that shows any
// name returns ErrSlotOccupied, an empty slot returns nil, and a failed
// re-read returns its error.
func (m *ipmiUserManager) leaveFailedCreate(u User) error {
	name, err := m.getUserName(u.Slot)
	if err != nil {
		return err
	}
	if name != "" {
		return ErrSlotOccupied{Slot: u.Slot}
	}
	return nil
}

// SetUserPassword writes the password of an existing slot only (Set User
// Password, set password). It leaves the slot's IPMI global enable flag and
// its channel access as they are, so a disabled account stays disabled.
//
// It refuses a nil, empty, oversized or NUL-containing password with
// ErrInvalidConfig before any write: IPMI zero-pads the password field, so a
// NUL byte would store a truncated secret, and an all-NUL one a blank secret.
//
// Empty passwords are rejected since they are interpreted as "disable" by
// some BMCs and "no change" by others; callers wanting to disable should call
// SetUserPrivilege with PrivilegeNoAccess.
func (m *ipmiUserManager) SetUserPassword(_ context.Context, slot uint8, password *memguard.MemoryEnclave) error {
	if err := validateSlot(slot); err != nil {
		return err
	}
	if password == nil || password.Size() == 0 {
		return ErrInvalidConfig{Field: "password", Reason: "password is required"}
	}
	if err := refuseNULPassword(password); err != nil {
		return err
	}
	return m.setUserPassword(slot, pwdOpSet, password)
}

// SetUserEnabled sends Set User Password with op 01b (enable user) or 00b
// (disable user) and no password bytes, so the slot's password, privilege
// and channel access are left as they were.
func (m *ipmiUserManager) SetUserEnabled(ctx context.Context, slot uint8, enabled bool) error {
	if err := validateSlot(slot); err != nil {
		return err
	}
	op := byte(pwdOpDisable)
	if enabled {
		op = pwdOpEnable
	}
	// A caller that has already timed out (the connection-account lookup
	// can spend the deadline) must not have the state changed after it.
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := m.sender.Send(netFnApp, cmdSetUserPassword, []byte{slot & ipmiMaxUserSlot, op})
	return err
}

// refuseNULPassword returns ErrInvalidConfig when password contains a NUL
// byte, which IPMI's zero-padded password field cannot carry.
func refuseNULPassword(password *memguard.MemoryEnclave) error {
	hasNUL := false
	if err := password.Open(func(pw []byte) error {
		hasNUL = bytes.IndexByte(pw, 0) >= 0
		return nil
	}); err != nil {
		return err
	}
	if hasNUL {
		return ErrInvalidConfig{Field: "password", Reason: "a password may not contain a NUL byte"}
	}
	return nil
}

// SetUserPrivilege updates the channel privilege of an existing slot and
// enables IPMI messaging unless priv == PrivilegeNoAccess.
func (m *ipmiUserManager) SetUserPrivilege(_ context.Context, slot, channel uint8, priv Privilege) error {
	if err := validateSlot(slot); err != nil {
		return err
	}
	if !priv.IsValid() {
		return ErrInvalidConfig{Field: "privilege", Reason: "unrecognized privilege level"}
	}
	if channel == 0 {
		channel = m.channel
	}
	return m.setUserAccess(slot, channel, priv, priv != PrivilegeNoAccess)
}

// DeleteUser clears the username and revokes channel access for the slot.
//
// IPMI has no dedicated "delete" command — the standards-compliant form is
// to write an empty name + set privilege to NoAccess + disable IPMI msg.
func (m *ipmiUserManager) DeleteUser(_ context.Context, slot uint8) error {
	if err := validateSlot(slot); err != nil {
		return err
	}
	if err := m.setUserName(slot, ""); err != nil {
		return err
	}
	return m.setUserAccess(slot, m.channel, PrivilegeNoAccess, false)
}

// userAccessResponse decomposes the Get User Access (0x44) response.
type userAccessResponse struct {
	maxUsers  uint8
	enabled   bool
	privilege Privilege
}

// getUserAccess issues IPMI Get User Access for the given slot on the
// configured channel.
func (m *ipmiUserManager) getUserAccess(slot uint8) (userAccessResponse, error) {
	req := []byte{m.channel & 0x0F, slot & ipmiMaxUserSlot}
	resp, err := m.sender.Send(netFnApp, cmdGetUserAccess, req)
	if err != nil {
		return userAccessResponse{}, err
	}
	if len(resp) < 4 {
		return userAccessResponse{}, ErrIPMIShortResponse{Command: "Get User Access", Got: len(resp), Want: 4}
	}
	return userAccessResponse{
		maxUsers:  resp[0] & guaUserCountMask,
		enabled:   (resp[1] & guaEnabledStateMask) == guaEnabledStateOn,
		privilege: Privilege(resp[3] & guaPrivilegeMask),
	}, nil
}

// setUserAccess issues IPMI Set User Access for the given slot.
func (m *ipmiUserManager) setUserAccess(slot, channel uint8, priv Privilege, enabled bool) error {
	flags := suaChangeBits | (channel & 0x0F)
	if enabled {
		flags |= suaIPMIMsgEnable | suaLinkAuthEnable
	}
	req := []byte{
		flags,
		slot & ipmiMaxUserSlot,
		byte(priv) & guaPrivilegeMask,
		0x00, // session limit (unlimited)
	}
	_, err := m.sender.Send(netFnApp, cmdSetUserAccess, req)
	return err
}

// getUserName issues IPMI Get User Name for the given slot. The answer must
// carry the full 16-byte name field; a shorter answer (a BMC may complete
// successfully with no data) is ErrIPMIShortResponse, so callers never read
// it as an empty slot.
func (m *ipmiUserManager) getUserName(slot uint8) (string, error) {
	resp, err := m.sender.Send(netFnApp, cmdGetUserName, []byte{slot & ipmiMaxUserSlot})
	if err != nil {
		return "", err
	}
	if len(resp) < ipmiMaxUsernameLen {
		return "", ErrIPMIShortResponse{Command: "Get User Name", Got: len(resp), Want: ipmiMaxUsernameLen}
	}
	return trimNullPadded(resp[:ipmiMaxUsernameLen]), nil
}

// setUserName issues IPMI Set User Name for the given slot. The name is
// null-padded to 16 bytes.
func (m *ipmiUserManager) setUserName(slot uint8, name string) error {
	req := make([]byte, 1+ipmiMaxUsernameLen)
	req[0] = slot & ipmiMaxUserSlot
	copy(req[1:], name)
	_, err := m.sender.Send(netFnApp, cmdSetUserName, req)
	return err
}

// setUserPassword issues IPMI Set User Password.
//
// The password byte slice in req is built and immediately sent; we wipe
// it on return as a defense in depth, even though copies will exist
// inside the RMCP+ encryption path.
func (m *ipmiUserManager) setUserPassword(slot uint8, op byte, password *memguard.MemoryEnclave) error {
	if password.Size() > ipmiMaxPasswordLen {
		return ErrInvalidConfig{Field: "password", Reason: "password exceeds 20 bytes"}
	}
	pwdLen := ipmiPwdLenShort
	slotByte := slot & ipmiMaxUserSlot
	if password.Size() > ipmiPwdLenShort {
		pwdLen = ipmiPwdLenLong
		slotByte |= 0x80 // bit 7 = 20-byte password
	}
	req := make([]byte, 2+pwdLen)
	req[0] = slotByte
	req[1] = op & 0x03
	err := password.Open(func(pw []byte) error {
		copy(req[2:], pw)
		return nil
	})
	if err != nil {
		zero(req)
		return err
	}
	_, sendErr := m.sender.Send(netFnApp, cmdSetUserPassword, req)
	zero(req)
	return sendErr
}

// trimNullPadded converts a null-padded byte slice to a Go string.
func trimNullPadded(b []byte) string {
	end := len(b)
	for i, c := range b {
		if c == 0 {
			end = i
			break
		}
	}
	return string(b[:end])
}

// zero overwrites b with zeros. Best-effort; the compiler may eliminate
// this if the buffer is otherwise unreachable, but the buffer is only
// allocated for the IPMI request and not retained, so wiping shrinks the
// window during which the password is recoverable from the heap.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// validateSlot rejects slot 0 and slots above the IPMI 6-bit max.
func validateSlot(slot uint8) error {
	if slot == 0 || slot > ipmiMaxUserSlot {
		return ErrInvalidConfig{Field: "slot", Reason: "slot must be in 1..63"}
	}
	return nil
}

// validateUsername rejects names longer than 16 bytes; an empty username
// is permitted (used by DeleteUser).
func validateUsername(name string) error {
	if len(name) > ipmiMaxUsernameLen {
		return ErrInvalidConfig{Field: "username", Reason: "username exceeds 16 bytes"}
	}
	return nil
}
