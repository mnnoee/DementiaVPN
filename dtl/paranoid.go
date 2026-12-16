package dtl

import (
	cryptorand "crypto/rand"
	"encoding/binary"
	"time"
)

// ParanoidConfig configures the constant-profile UDP shaper.
//
// In paranoid mode every interval produces exactly one outer DTL datagram of
// PacketSize bytes: when payload data is queued it carries authenticated
// fragments (or one full WG packet if it fits); when idle it carries a
// FlagDecoy. Real throughput is bounded by PacketSize/Interval and extra
// latency appears because payloads wait for scheduled slots.
type ParanoidConfig struct {
	Enabled    bool
	Interval   time.Duration
	Jitter     time.Duration // per-tick uniform jitter +/- Jitter (0 disables)
	PacketSize int
	MaxQueue   int // max queued WG payloads (default 512)
	MaxQueueB  int // max queued bytes (default 1 MiB)
}

const (
	defaultParanoidIntervalMS = 20
	defaultParanoidPacketSize = 172
	defaultParanoidQueue      = 512
	defaultParanoidQueueBytes = 1 << 20
)

func (c *ParanoidConfig) normalize(maxPacket, fragmentCap int) {
	if !c.Enabled {
		return
	}
	if c.Interval <= 0 {
		c.Interval = defaultParanoidIntervalMS * time.Millisecond
	}
	if c.PacketSize <= 0 {
		c.PacketSize = defaultParanoidPacketSize
	}
	if c.PacketSize < 64 {
		c.PacketSize = 64
	}
	if c.PacketSize > maxPacket {
		c.PacketSize = maxPacket
	}
	if fragmentCap > 0 && c.PacketSize > fragmentCap {
		c.PacketSize = fragmentCap
	}
	if c.MaxQueue <= 0 {
		c.MaxQueue = defaultParanoidQueue
	}
	if c.MaxQueueB <= 0 {
		c.MaxQueueB = defaultParanoidQueueBytes
	}
	if c.Jitter < 0 {
		c.Jitter = 0
	}
	if c.Jitter > c.Interval/2 {
		c.Jitter = c.Interval / 2
	}
}

// paranoidNextInterval returns the delay to the next scheduled slot. With
// Jitter > 0 each interval is uniformly perturbed by +/-Jitter so the outer
// cadence has realistic timer jitter instead of an exact 20.000 ms grid.
func (b *Bind) paranoidNextInterval() time.Duration {
	iv := b.cfg.Paranoid.Interval
	j := b.cfg.Paranoid.Jitter
	if j <= 0 {
		return iv
	}
	var buf [4]byte
	if _, err := cryptorand.Read(buf[:]); err != nil {
		return iv
	}
	span := uint64(2*j) + 1
	off := time.Duration(binary.BigEndian.Uint32(buf[:])%uint32(span)) - j
	if iv+off < time.Millisecond {
		return time.Millisecond
	}
	return iv + off
}

type paranoidPending struct {
	data      []byte
	msgID     uint64
	chunkSize int
	total     uint8
	offset    int
	index     int
}

func (b *Bind) resetParanoid() {
	b.slotMu.Lock()
	b.paranoidQueue = nil
	b.paranoidQueuedBytes = 0
	b.paranoidPending = nil
	b.slotMu.Unlock()
}

// paranoidEnqueueLocked copies a WireGuard payload into the bounded shaping
// queue. It is called with slotMu held. Oldest queued payloads are dropped
// first if the queue is full so latency and memory stay bounded.
func (b *Bind) paranoidEnqueueLocked(payload []byte) {
	if len(payload) == 0 {
		return
	}
	cfg := b.cfg.Paranoid
	if len(payload) > cfg.MaxQueueB {
		return
	}
	for len(b.paranoidQueue) > 0 &&
		(len(b.paranoidQueue) >= cfg.MaxQueue || b.paranoidQueuedBytes+len(payload) > cfg.MaxQueueB) {
		old := b.paranoidQueue[0]
		b.paranoidQueue = b.paranoidQueue[1:]
		b.paranoidQueuedBytes -= len(old)
	}
	cp := append([]byte(nil), payload...)
	b.paranoidQueue = append(b.paranoidQueue, cp)
	b.paranoidQueuedBytes += len(cp)
}

func (b *Bind) paranoidPopLocked() []byte {
	if len(b.paranoidQueue) == 0 {
		return nil
	}
	p := b.paranoidQueue[0]
	b.paranoidQueue[0] = nil
	b.paranoidQueue = b.paranoidQueue[1:]
	b.paranoidQueuedBytes -= len(p)
	return p
}

// paranoidChunkCap returns the largest payload slice that fits one fragment
// frame across every disguise in the pool (so a message never changes its
// fragment count when the epoch rotates personality).
func (b *Bind) paranoidChunkCap(target int) int {
	maxHeader := 0
	for _, d := range b.disguises {
		if h := d.HeaderLen(false); h > maxHeader {
			maxHeader = h
		}
	}
	chunk := target - maxHeader - HeaderSize - FragmentHeaderSize - 4
	if chunk < 1 {
		return 0
	}
	return chunk
}

// paranoidTickLocked emits one constant-size packet. It is called with slotMu
// held, either from the background ticker or from tests.
func (b *Bind) paranoidTickLocked() {
	if !b.cfg.Paranoid.Enabled {
		return
	}
	var e *Endpoint
	if b.isServerRole() {
		e = b.lastRxEndpoint.Load()
		if e == nil {
			e = b.lastPeer.Load()
		}
	} else {
		e = b.lastPeer.Load()
		if e == nil {
			e = b.lastRxEndpoint.Load()
		}
	}
	if e == nil || !e.AddrPort.IsValid() {
		return
	}
	now := b.now()
	keys := b.cache.currentKeys(now)
	seq := b.seq.Add(1) - 1
	target := b.cfg.Paranoid.PacketSize
	if target <= 0 {
		return
	}
	d := b.currentDisguise()
	maxOuter := target
	if m := maxDisguisePacket(d); m > 0 && maxOuter > m {
		maxOuter = m
	}
	if maxOuter < d.HeaderLen(false)+HeaderSize {
		return
	}

	// A fresh 5-tuple starts with the session-init packet; keep it on the
	// same constant-size schedule instead of emitting it out of band.
	if b.initPending.Load() {
		pkt, err := b.sealPacket(keys, seq, FlagDecoy, nil, true, maxOuter, maxOuter, false)
		if err != nil {
			return
		}
		b.initPending.Store(false)
		b.sendParanoidPacketLocked(pkt, e, keys, now)
		return
	}

	chunkCap := b.paranoidChunkCap(maxOuter)
	var flags uint8 = FlagDecoy
	var payload []byte
	var completePending bool
	var popPending bool
	var startPending *paranoidPending

	if p := b.paranoidPending; p != nil {
		off := p.offset
		end := off + p.chunkSize
		if end > len(p.data) {
			end = len(p.data)
		}
		if off >= len(p.data) {
			b.paranoidPending = nil
		} else {
			hdr := encodeFragmentHeader(fragmentHeader{
				MsgID:   p.msgID,
				OrigLen: uint16(len(p.data)),
				Offset:  uint16(off),
				Index:   uint8(p.index),
				Total:   p.total,
			})
			payload = make([]byte, FragmentHeaderSize+end-off)
			copy(payload, hdr)
			copy(payload[FragmentHeaderSize:], p.data[off:end])
			flags = FlagFragment
		}
	}
	if flags == FlagDecoy && len(b.paranoidQueue) > 0 && chunkCap > 0 {
		data := b.paranoidQueue[0]
		if len(data) <= chunkCap {
			payload = data
			flags = FlagData
			popPending = true
		} else if len(data) <= maxFragmentOrigSize {
			total := (len(data) + chunkCap - 1) / chunkCap
			if total >= 2 && total <= maxFragmentCount {
				msgID := b.fragID.Add(1)
				hdr := encodeFragmentHeader(fragmentHeader{
					MsgID:   msgID,
					OrigLen: uint16(len(data)),
					Offset:  0,
					Index:   0,
					Total:   uint8(total),
				})
				end := chunkCap
				if end > len(data) {
					end = len(data)
				}
				payload = make([]byte, FragmentHeaderSize+end)
				copy(payload, hdr)
				copy(payload[FragmentHeaderSize:], data[:end])
				flags = FlagFragment
				startPending = &paranoidPending{
					data:      data,
					msgID:     msgID,
					chunkSize: chunkCap,
					total:     uint8(total),
					offset:    end,
					index:     1,
				}
			}
		}
	}

	pkt, err := b.sealPacket(keys, seq, flags, payload, false, maxOuter, maxOuter, true)
	if err != nil {
		return
	}
	// Commit queue state only after sealing succeeded.
	if flags == FlagFragment {
		if startPending != nil {
			b.paranoidPopLocked()
			if startPending.offset >= len(startPending.data) {
				b.paranoidPending = nil
			} else {
				b.paranoidPending = startPending
			}
		} else if p := b.paranoidPending; p != nil {
			off := p.offset
			end := off + p.chunkSize
			if end > len(p.data) {
				end = len(p.data)
			}
			p.offset = end
			p.index++
			if p.offset >= len(p.data) {
				completePending = true
			}
		}
	} else if popPending {
		b.paranoidPopLocked()
	}
	if completePending {
		b.paranoidPending = nil
	}
	b.sendParanoidPacketLocked(pkt, e, keys, now)
}

func (b *Bind) sendParanoidPacketLocked(pkt []byte, e *Endpoint, keys EpochKeys, now time.Time) {
	dst := b.sendDestination(e.AddrPort, keys)
	if err := b.getCarrier().SendTo(pkt, dst); err != nil {
		return
	}
	b.bytesOnPair.Add(uint64(len(pkt)))
	b.lastSend.Store(now.UnixNano())
}
