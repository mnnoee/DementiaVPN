package dtl

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"time"

	"golang.org/x/crypto/hkdf"
)

const (
	// MinEpochDuration and MaxEpochDuration bound the floating epoch length.
	MinEpochDuration = 30 * time.Second
	MaxEpochDuration = 90 * time.Second
)

// EpochConfig controls the deterministic epoch schedule and key derivation.
// Both peers must use identical values.
type EpochConfig struct {
	// MinDuration and MaxDuration bound the floating epoch length.
	// Zero values fall back to MinEpochDuration / MaxEpochDuration.
	MinDuration time.Duration
	MaxDuration time.Duration
	// DriftOffset compensates a known clock offset between peers.
	DriftOffset time.Duration
	// BasePort and PortSpan define the destination port pool used by hopping.
	BasePort uint16
	PortSpan uint16
	// ProfileCount is the number of mimic templates in the profile database.
	ProfileCount int
}

func (c *EpochConfig) normalize() {
	if c.MinDuration <= 0 {
		c.MinDuration = MinEpochDuration
	}
	if c.MaxDuration < c.MinDuration {
		c.MaxDuration = MaxEpochDuration
	}
	if c.MaxDuration < c.MinDuration {
		c.MaxDuration = c.MinDuration
	}
	if c.ProfileCount > 255 {
		c.ProfileCount = 255
	}
}

// EpochKeys is the per-epoch key material derived from the MasterSecret.
type EpochKeys struct {
	EpochID        uint64
	Duration       time.Duration
	HeaderKey      [32]byte
	ActivePort     uint16
	MimicProfileID uint8
	PadSeed        [32]byte
}

// EpochEngine deterministically maps wall-clock time to epoch identifiers
// and derives per-epoch keys from a shared MasterSecret.
//
// The schedule is block based: a block lasts MaxDuration and contains at most
// ceil(MaxDuration/MinDuration) epoch slots. The duration of every epoch in a
// block is a deterministic function of the block number, so the mapping is
// monotonic in time, identical on both peers and computable in O(1). Epoch
// identifiers are global: block*slotsPerBlock + slot.
type EpochEngine struct {
	secret      []byte
	secretBlock *lockedBlock
	cfg         EpochConfig
}

// NewEpochEngine creates an engine. The secret must be identical on both peers.
// On Linux the master secret is copied into an off-heap mmap'ed page that is
// mlocked (when permitted) and marked MADV_DONTDUMP instead of the Go heap.
func NewEpochEngine(masterSecret []byte, cfg EpochConfig) *EpochEngine {
	cfg.normalize()
	e := &EpochEngine{cfg: cfg}
	if block := newLockedBlock(len(masterSecret), masterSecret); block != nil {
		e.secretBlock = block
		e.secret = block.slice(len(masterSecret))
	} else {
		e.secret = append([]byte(nil), masterSecret...)
	}
	return e
}

// SecretLocked reports whether the master secret lives in a locked off-heap
// page (Linux mlock succeeded).
func (e *EpochEngine) SecretLocked() bool {
	return e.secretBlock != nil && e.secretBlock.isLocked()
}

// Wipe zeroes and releases the master secret. After Wipe the engine must not
// be used again; Bind.Wipe calls it on final shutdown.
func (e *EpochEngine) Wipe() {
	if e == nil {
		return
	}
	if e.secretBlock != nil {
		e.secretBlock.close()
		e.secretBlock = nil
		e.secret = nil
		return
	}
	for i := range e.secret {
		e.secret[i] = 0
	}
	e.secret = nil
}

func (e *EpochEngine) slotsPerBlock() uint64 {
	maxSec := uint64(e.cfg.MaxDuration / time.Second)
	minSec := uint64(e.cfg.MinDuration / time.Second)
	return (maxSec + minSec - 1) / minSec
}

// blockDuration returns the duration shared by all epochs of a block.
func (e *EpochEngine) blockDuration(block uint64) time.Duration {
	mac := hmac.New(sha256.New, e.secret)
	mac.Write([]byte("dementia-v1 duration"))
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], block)
	mac.Write(buf[:])
	sum := mac.Sum(nil)

	minSec := uint64(e.cfg.MinDuration / time.Second)
	maxSec := uint64(e.cfg.MaxDuration / time.Second)
	span := maxSec - minSec
	if span == 0 {
		return e.cfg.MinDuration
	}
	off := binary.BigEndian.Uint64(sum[:8]) % (span + 1)
	return time.Duration(minSec+off) * time.Second
}

// durationFor returns the nominal duration of an epoch identifier.
func (e *EpochEngine) durationFor(id uint64) time.Duration {
	return e.blockDuration(id / e.slotsPerBlock())
}

// EpochAt returns the epoch containing t.
func (e *EpochEngine) EpochAt(t time.Time) uint64 {
	unix := t.Unix() + int64(e.cfg.DriftOffset/time.Second)
	if unix <= 0 {
		return 0
	}
	secs := uint64(unix)
	maxSec := uint64(e.cfg.MaxDuration / time.Second)
	block := secs / maxSec
	blockStart := block * maxSec
	dur := uint64(e.blockDuration(block) / time.Second)
	if dur == 0 {
		return block * e.slotsPerBlock()
	}
	slot := (secs - blockStart) / dur
	return block*e.slotsPerBlock() + slot
}

// Window returns the three epoch identifiers the receiver must accept:
// previous, current and next. At epoch zero the previous identifier is
// clamped and the duplicate must be ignored by the caller.
func (e *EpochEngine) Window(id uint64) [3]uint64 {
	if id == 0 {
		return [3]uint64{0, 0, 1}
	}
	return [3]uint64{id - 1, id, id + 1}
}

// Keys derives all per-epoch material from the MasterSecret and the epoch
// identifier using HKDF-SHA256.
func (e *EpochEngine) Keys(id uint64) EpochKeys {
	info := make([]byte, 0, 32)
	info = append(info, "dementia-v1 epoch"...)
	var idb [8]byte
	binary.BigEndian.PutUint64(idb[:], id)
	info = append(info, idb[:]...)

	r := hkdf.New(sha256.New, e.secret, nil, info)
	var out [67]byte
	if _, err := io.ReadFull(r, out[:]); err != nil {
		panic("dtl: HKDF expansion failed: " + err.Error())
	}

	k := EpochKeys{
		EpochID:  id,
		Duration: e.durationFor(id),
	}
	copy(k.HeaderKey[:], out[0:32])
	portRand := binary.BigEndian.Uint16(out[32:34])
	if e.cfg.PortSpan == 0 {
		k.ActivePort = e.cfg.BasePort
	} else {
		k.ActivePort = e.cfg.BasePort + portRand%e.cfg.PortSpan
	}
	if e.cfg.ProfileCount > 0 {
		k.MimicProfileID = out[34] % uint8(e.cfg.ProfileCount)
	}
	copy(k.PadSeed[:], out[35:67])
	return k
}

// Config exposes the normalized configuration.
func (e *EpochEngine) Config() EpochConfig {
	return e.cfg
}
