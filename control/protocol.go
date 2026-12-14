// Package control implements the small control channel that runs inside the
// primary Dementia tunnel. It lets a client request a temporary WireGuard key
// and address from the server, and release it again on disconnect.
package control

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"time"
)

// ProtocolVersion is bumped on incompatible message changes.
const ProtocolVersion = 1

// MessageType identifies a control message.
type MessageType string

const (
	TypeRequestEphemeral MessageType = "request_ephemeral"
	TypeEphemeralGranted MessageType = "ephemeral_granted"
	TypeRelease          MessageType = "release"
	TypeReleased         MessageType = "released"
	TypeError            MessageType = "error"
)

// Message is the JSON envelope of the control channel.
type Message struct {
	Type        MessageType `json:"type"`
	Version     int         `json:"version"`
	PublicKey   string      `json:"public_key,omitempty"`
	Address     string      `json:"address,omitempty"`
	PrivateKey  string      `json:"private_key,omitempty"`
	ExpiresUnix int64       `json:"expires_unix,omitempty"`
	Error       string      `json:"error,omitempty"`
}

// Grant is one ephemeral session handed to a client.
type Grant struct {
	// PublicKey identifies the peer entry on the server.
	PublicKey string
	Address   netip.Addr
	// PrivateKey is the client's temporary private key. Treat it as a secret.
	PrivateKey string
	Expires    time.Time
}

// Allocator hands out and reclaims ephemeral sessions.
type Allocator interface {
	Allocate() (Grant, error)
	Release(publicKey string) error
}

func (m Message) validate() error {
	if m.Version != ProtocolVersion {
		return fmt.Errorf("control: unsupported protocol version %d", m.Version)
	}
	return nil
}

func encode(m Message) ([]byte, error) {
	return json.Marshal(m)
}

func decode(data []byte) (Message, error) {
	var m Message
	if err := json.Unmarshal(data, &m); err != nil {
		return Message{}, err
	}
	return m, m.validate()
}
