package openflow

import (
	"context"
	"fmt"
	"net"
)

const (
	// OFPPCPortDown is the port config bit that administratively takes a
	// port down (OFPPC_PORT_DOWN): the switch stops forwarding on it.
	OFPPCPortDown uint32 = 1 << 0

	// portModLength is the length of OFPT_PORT_MOD in OpenFlow 1.3: the
	// header, port_no, pad, hw_addr, pad, config, mask, advertise and pad.
	portModLength = HeaderSize + 32
)

// PortMod is an OFPT_PORT_MOD message. Only the bits set in Mask change
// in the port's config; HWAddr must be the port's own address, which the
// switch checks against the port before applying the change.
type PortMod struct {
	Header    Header
	PortNo    uint32
	HWAddr    net.HardwareAddr
	Config    uint32
	Mask      uint32
	Advertise uint32
}

// NewPortMod creates an OFPT_PORT_MOD that sets the port's OFPPC_PORT_DOWN
// bit when down is true and clears it otherwise, leaving every other config
// bit and the advertised features as they are.
func NewPortMod(xid uint32, portNo uint32, hwAddr net.HardwareAddr, down bool) *PortMod {
	config := uint32(0)
	if down {
		config = OFPPCPortDown
	}
	return &PortMod{
		Header: *NewHeader(OFPTPortMod, portModLength, xid),
		PortNo: portNo,
		HWAddr: hwAddr,
		Config: config,
		Mask:   OFPPCPortDown,
	}
}

// MarshalBinary encodes the port mod.
func (m *PortMod) MarshalBinary() ([]byte, error) {
	if len(m.HWAddr) != 6 {
		return nil, fmt.Errorf("%w: port mod hw_addr must be 6 bytes, got %d", ErrInvalidMessage, len(m.HWAddr))
	}
	m.Header.Length = portModLength
	header, err := m.Header.MarshalBinary()
	if err != nil {
		return nil, err
	}
	data := make([]byte, portModLength)
	copy(data, header)
	body := data[HeaderSize:]
	ByteOrder.PutUint32(body[0:4], m.PortNo)
	copy(body[8:14], m.HWAddr)
	ByteOrder.PutUint32(body[16:20], m.Config)
	ByteOrder.PutUint32(body[20:24], m.Mask)
	ByteOrder.PutUint32(body[24:28], m.Advertise)
	return data, nil
}

// UnmarshalBinary decodes a port mod message, header included.
func (m *PortMod) UnmarshalBinary(data []byte) error {
	if len(data) < portModLength {
		return ErrMessageTooShort
	}
	if err := m.Header.UnmarshalBinary(data); err != nil {
		return err
	}
	body := data[HeaderSize:]
	m.PortNo = ByteOrder.Uint32(body[0:4])
	m.HWAddr = append(net.HardwareAddr(nil), body[8:14]...)
	m.Config = ByteOrder.Uint32(body[16:20])
	m.Mask = ByteOrder.Uint32(body[20:24])
	m.Advertise = ByteOrder.Uint32(body[24:28])
	return nil
}

// SetPortDown sets or clears OFPPC_PORT_DOWN on an OpenFlow port and waits
// for a barrier, so a port the switch refused (OFPET_PORT_MOD_FAILED, for
// a wrong port number or hardware address) is reported as an error and a
// nil return means the switch applied the change to the datapath.
func (c *Client) SetPortDown(ctx context.Context, portNo uint32, hwAddr net.HardwareAddr, down bool) error {
	if !c.connected.Load() {
		return ErrNotConnected
	}
	mod := NewPortMod(c.nextXid(), portNo, hwAddr, down)
	data, err := mod.MarshalBinary()
	if err != nil {
		return err
	}
	return c.sendConfirmed(ctx, mod.Header.Xid, data)
}
