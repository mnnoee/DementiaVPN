package dtl

import (
	"encoding/binary"
	"net/netip"
	"sort"
	"time"
)

const (
	// DefaultFragmentPacketSize is the default outer DTL/UDP payload cap.
	// Benign QUIC's 1200-byte UDP datagrams become 1242-byte CICFlowMeter
	// packet lengths on the lab capture point (+14 Ethernet +20 IPv4 +8 UDP);
	// a 1242-byte DTL payload was observed as 1282, so the cap is 1200.
	DefaultFragmentPacketSize = 1200
	// FragmentHeaderSize is the authenticated sub-header prepended to every
	// FlagFragment payload: MsgID(8) + OrigLen(2) + Offset(2) + Index(1) + Total(1).
	FragmentHeaderSize = 14

	fragmentTimeout     = 5 * time.Second
	maxFragmentGroups   = 128
	maxFragmentCount    = 255
	maxFragmentOrigSize = 0xffff
)

// fragmentHeader describes one slice of a fragmented WireGuard datagram.
// It is encrypted inside the DTL payload, so an observer only sees normal
// disguised packets.
type fragmentHeader struct {
	MsgID   uint64
	OrigLen uint16
	Offset  uint16
	Index   uint8
	Total   uint8
}

func encodeFragmentHeader(h fragmentHeader) []byte {
	b := make([]byte, FragmentHeaderSize)
	binary.BigEndian.PutUint64(b[0:8], h.MsgID)
	binary.BigEndian.PutUint16(b[8:10], h.OrigLen)
	binary.BigEndian.PutUint16(b[10:12], h.Offset)
	b[12] = h.Index
	b[13] = h.Total
	return b
}

// decodeFragmentHeader parses and bounds-checks the fragment sub-header.
func decodeFragmentHeader(b []byte) (fragmentHeader, bool) {
	var h fragmentHeader
	if len(b) < FragmentHeaderSize {
		return h, false
	}
	h.MsgID = binary.BigEndian.Uint64(b[0:8])
	h.OrigLen = binary.BigEndian.Uint16(b[8:10])
	h.Offset = binary.BigEndian.Uint16(b[10:12])
	h.Index = b[12]
	h.Total = b[13]
	if h.OrigLen == 0 || h.Total < 2 || h.Index >= h.Total {
		return h, false
	}
	chunkLen := len(b) - FragmentHeaderSize
	if chunkLen == 0 {
		return h, false
	}
	if int(h.Offset)+chunkLen > int(h.OrigLen) {
		return h, false
	}
	return h, true
}

type fragmentKey struct {
	addr  netip.AddrPort
	msgID uint64
}

type fragmentPiece struct {
	offset int
	data   []byte
}

type fragmentGroup struct {
	origLen int
	total   uint8
	got     int
	pieces  map[uint8]fragmentPiece
	created time.Time
}

// reassembleFragment stores one authenticated fragment and returns the full
// WireGuard payload once every fragment of the message has arrived. Invalid
// or incomplete fragments return nil; memory is bounded by maxFragmentGroups
// and fragmentTimeout.
func (b *Bind) reassembleFragment(addr netip.AddrPort, payload []byte) []byte {
	h, ok := decodeFragmentHeader(payload)
	if !ok {
		return nil
	}
	chunk := payload[FragmentHeaderSize:]
	now := time.Now()

	b.fragMu.Lock()
	defer b.fragMu.Unlock()
	if b.frags == nil {
		b.frags = make(map[fragmentKey]*fragmentGroup)
	}
	for k, g := range b.frags {
		if now.Sub(g.created) > fragmentTimeout {
			delete(b.frags, k)
		}
	}
	key := fragmentKey{addr: addr, msgID: h.MsgID}
	g := b.frags[key]
	if g == nil {
		if len(b.frags) >= maxFragmentGroups {
			// Evict the oldest reassembly group to keep memory bounded.
			var oldestKey fragmentKey
			var oldest time.Time
			first := true
			for k, grp := range b.frags {
				if first || grp.created.Before(oldest) {
					oldestKey, oldest, first = k, grp.created, false
				}
			}
			delete(b.frags, oldestKey)
		}
		g = &fragmentGroup{
			origLen: int(h.OrigLen),
			total:   h.Total,
			pieces:  make(map[uint8]fragmentPiece),
			created: now,
		}
		b.frags[key] = g
	} else if g.origLen != int(h.OrigLen) || g.total != h.Total {
		// Conflicting metadata for the same message id: drop the group.
		delete(b.frags, key)
		return nil
	}
	if _, dup := g.pieces[h.Index]; dup {
		return nil
	}
	piece := fragmentPiece{offset: int(h.Offset), data: append([]byte(nil), chunk...)}
	g.pieces[h.Index] = piece
	g.got++
	if g.got < int(g.total) {
		return nil
	}

	// Verify exact coverage from offset 0 to origLen with no gaps/overlaps.
	list := make([]fragmentPiece, 0, len(g.pieces))
	for _, p := range g.pieces {
		list = append(list, p)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].offset < list[j].offset })
	cursor := 0
	out := make([]byte, g.origLen)
	for _, p := range list {
		if p.offset != cursor {
			delete(b.frags, key)
			return nil
		}
		copy(out[cursor:], p.data)
		cursor += len(p.data)
	}
	if cursor != g.origLen {
		delete(b.frags, key)
		return nil
	}
	delete(b.frags, key)
	return out
}

// resetFragments discards pending reassembly state (Close/Wipe).
func (b *Bind) resetFragments() {
	b.fragMu.Lock()
	clear(b.frags)
	b.fragMu.Unlock()
}
