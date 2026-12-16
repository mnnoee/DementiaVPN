package dtl

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/poly1305"
)

const (
	// HeaderSize is the size of the encrypted DTL header:
	// EpochOffset(1) + Flags(1) + RealPayloadLen(2) + NonceSeq(8) + AuthTag(4).
	HeaderSize = 16
	// headerPlainSize is the encrypted part; the remaining 4 bytes are the tag.
	headerPlainSize = 12
	// AuthTagSize is the truncated Poly1305 tag.
	AuthTagSize = 4
)

// Packet flags carried in the encrypted DTL header.
const (
	FlagData     uint8 = 0x01 // ordinary WireGuard payload
	FlagDecoy    uint8 = 0x02 // idle decoy packet
	FlagSwitch   uint8 = 0x03 // request to change the mimic personality
	FlagFragment uint8 = 0x06 // authenticated fragment of a larger payload
)

// HeaderFields is the plaintext content of the DTL header.
type HeaderFields struct {
	// EpochOffset is a hint in [-1, 1] telling the receiver which epoch of
	// its window to try first.
	EpochOffset int8
	Flags       uint8
	// RealPayloadLen is the length of the WireGuard payload before padding.
	RealPayloadLen uint16
	// NonceSeq is a monotonic per-sender counter used for replay protection.
	NonceSeq uint64
}

func (f HeaderFields) plaintext() [headerPlainSize]byte {
	var p [headerPlainSize]byte
	p[0] = byte(f.EpochOffset)
	p[1] = f.Flags
	binary.BigEndian.PutUint16(p[2:4], f.RealPayloadLen)
	binary.BigEndian.PutUint64(p[4:12], f.NonceSeq)
	return p
}

func (f *HeaderFields) fromPlaintext(p [headerPlainSize]byte) {
	f.EpochOffset = int8(p[0])
	f.Flags = p[1]
	f.RealPayloadLen = binary.BigEndian.Uint16(p[2:4])
	f.NonceSeq = binary.BigEndian.Uint64(p[4:12])
}

// Valid reports whether the decrypted fields are in range.
func (f HeaderFields) Valid() bool {
	if f.EpochOffset < -1 || f.EpochOffset > 1 {
		return false
	}
	switch f.Flags {
	case FlagData, FlagDecoy, FlagSwitch, FlagTimeSyncReq, FlagTimeSyncResp, FlagFragment:
		return true
	default:
		return false
	}
}

// headerNonce derives the 12-byte ChaCha20 nonce from the outer mimic header.
// Hashing preserves the entropy of every mutable byte regardless of where the
// template places it.
func headerNonce(outer []byte) [chacha20.NonceSize]byte {
	sum := sha256.Sum256(outer)
	var n [chacha20.NonceSize]byte
	copy(n[:], sum[:chacha20.NonceSize])
	return n
}

// chachaPolyKey starts a ChaCha20 stream on nonce, consumes block zero to
// derive the one-time Poly1305 key and leaves the cipher positioned at
// counter one, ready for encryption.
func chachaPolyKey(key *[32]byte, nonce [chacha20.NonceSize]byte) (*chacha20.Cipher, [32]byte) {
	c, err := chacha20.NewUnauthenticatedCipher(key[:], nonce[:])
	if err != nil {
		panic("dtl: invalid ChaCha20 key or nonce: " + err.Error())
	}
	var block0 [64]byte
	c.XORKeyStream(block0[:], block0[:])
	var polyKey [32]byte
	copy(polyKey[:], block0[:32])
	return c, polyKey
}

// poly1305Tag computes the Poly1305 tag over the AEAD construction
// aad || pad16 || ciphertext || pad16 || le64(len(aad)) || le64(len(ct)).
func poly1305Tag(polyKey *[32]byte, aad, ciphertext []byte) [16]byte {
	mac := poly1305.New(polyKey)
	mac.Write(aad)
	if pad := (16 - len(aad)%16) % 16; pad != 0 {
		mac.Write(make([]byte, pad))
	}
	mac.Write(ciphertext)
	if pad := (16 - len(ciphertext)%16) % 16; pad != 0 {
		mac.Write(make([]byte, pad))
	}
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(ciphertext)))
	mac.Write(lens[:])
	var tag [16]byte
	copy(tag[:], mac.Sum(nil))
	return tag
}

// SealHeader encrypts the DTL header with the epoch HeaderKey. The outer
// mimic header is authenticated as associated data and seeds the nonce.
func SealHeader(key *[32]byte, outer []byte, fields HeaderFields) [HeaderSize]byte {
	var hdr [HeaderSize]byte
	nonce := headerNonce(outer)
	c, polyKey := chachaPolyKey(key, nonce)
	plain := fields.plaintext()
	c.XORKeyStream(hdr[0:headerPlainSize], plain[:])
	tag := poly1305Tag(&polyKey, outer, hdr[0:headerPlainSize])
	copy(hdr[headerPlainSize:], tag[:AuthTagSize])
	return hdr
}

// OpenHeader authenticates and decrypts a DTL header. It returns false on any
// authentication failure; callers must treat that as an untrusted packet.
func OpenHeader(key *[32]byte, outer, hdr []byte) (HeaderFields, bool) {
	var fields HeaderFields
	if len(hdr) < HeaderSize {
		return fields, false
	}
	nonce := headerNonce(outer)
	c, polyKey := chachaPolyKey(key, nonce)
	tag := poly1305Tag(&polyKey, outer, hdr[0:headerPlainSize])
	if subtle.ConstantTimeCompare(tag[:AuthTagSize], hdr[headerPlainSize:HeaderSize]) != 1 {
		return fields, false
	}
	var plain [headerPlainSize]byte
	c.XORKeyStream(plain[:], hdr[0:headerPlainSize])
	fields.fromPlaintext(plain)
	if !fields.Valid() {
		return HeaderFields{}, false
	}
	return fields, true
}
