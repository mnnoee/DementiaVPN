package dtl

import (
	"net/netip"

	"dementia/conn"
)

// Carrier is the raw transport under DTL. It moves opaque datagrams; all
// protocol logic (epochs, header encryption, padding, FSM) lives above it.
//
// UDPCarrier is the only implementation today. A TCP/TLS carrier is planned
// for networks where UDP is blocked entirely (see PLAN.md, phase 7).
type Carrier interface {
	// Open binds the carrier on port (zero picks an ephemeral port) and
	// returns the actual port.
	Open(port uint16) (uint16, error)
	Close() error
	SetMark(mark uint32) error
	// Receive reads at least one datagram into bufs and fills sizes and eps.
	Receive(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error)
	// SendTo sends one datagram.
	SendTo(pkt []byte, addr netip.AddrPort) error
	// Rotate switches to a fresh local port where the carrier supports it.
	// It is a no-op for carriers without port rotation.
	Rotate() error
	// Prepare pre-warms the next port without switching to it.
	Prepare() error
	// Activate switches to the pre-warmed port (or rotates synchronously).
	Activate() error
	// BatchSize is the maximum number of datagrams per Receive/Send.
	BatchSize() int
}
