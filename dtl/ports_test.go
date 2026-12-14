package dtl

import (
	"testing"
	"time"
)

func TestParsePortSpec(t *testing.T) {
	spec, err := ParsePortSpec("443,1024-1026,20000-30000")
	if err != nil {
		t.Fatal(err)
	}
	if got := spec.Count(); got != 1+3+10001 {
		t.Fatalf("count = %d", got)
	}
	cases := map[int]uint16{0: 443, 1: 1024, 3: 1026, 4: 20000, 10004: 30000}
	for idx, want := range cases {
		if got := spec.At(idx); got != want {
			t.Fatalf("At(%d) = %d, want %d", idx, got, want)
		}
	}
	if spec.At(spec.Count()) != 443 {
		t.Fatal("At did not wrap")
	}
	for _, port := range []uint16{443, 1025, 20000, 30000} {
		if !spec.Contains(port) {
			t.Fatalf("Contains(%d) = false", port)
		}
	}
	for _, port := range []uint16{1, 444, 1027, 19999, 30001} {
		if spec.Contains(port) {
			t.Fatalf("Contains(%d) = true", port)
		}
	}
	round, err := ParsePortSpec(spec.String())
	if err != nil || round.Count() != spec.Count() {
		t.Fatalf("round trip failed: %v %v", round, err)
	}
	for i := 0; i < 100; i++ {
		p := spec.Random()
		if !spec.Contains(p) {
			t.Fatalf("Random returned out-of-pool port %d", p)
		}
	}
}

func TestParsePortSpecErrors(t *testing.T) {
	for _, bad := range []string{"", " ", "0", "1-0", "abc", "-5", "70000", "1,,x"} {
		if _, err := ParsePortSpec(bad); err == nil {
			t.Fatalf("spec %q accepted", bad)
		}
	}
}

func TestHoppingSchedule(t *testing.T) {
	start := time.Unix(1000, 0)

	fixed, err := ParseHoppingSchedule("fixed", "round_robin", "10s", "", "", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	p := &rotationPlanner{sched: fixed}
	p.reset(start, 0)
	if p.due(start.Add(9*time.Second), 0) {
		t.Fatal("fixed schedule fired early")
	}
	if !p.due(start.Add(10*time.Second), 0) {
		t.Fatal("fixed schedule did not fire")
	}

	byBytes, err := ParseHoppingSchedule("bytes", "random", "", "", "", 100, 100)
	if err != nil {
		t.Fatal(err)
	}
	p = &rotationPlanner{sched: byBytes}
	p.reset(start, 0)
	if p.due(start, 99) {
		t.Fatal("bytes schedule fired early")
	}
	if !p.due(start, 100) {
		t.Fatal("bytes schedule did not fire")
	}

	hybrid, err := ParseHoppingSchedule("hybrid", "", "", "", "", 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	p = &rotationPlanner{sched: hybrid}
	p.reset(start, 0)
	if !p.due(start, 1000) {
		t.Fatal("hybrid schedule did not fire on bytes")
	}

	off, err := ParseHoppingSchedule("off", "", "", "", "", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	p = &rotationPlanner{sched: off}
	p.reset(start, 0)
	if p.due(start.Add(time.Hour), 1<<30) {
		t.Fatal("off schedule fired")
	}

	epoch, err := ParseHoppingSchedule("epoch", "", "", "", "", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	p = &rotationPlanner{sched: epoch}
	p.reset(start, 0)
	if p.due(start.Add(time.Hour), 1<<30) {
		t.Fatal("epoch schedule fired outside an epoch change")
	}

	if _, err := ParseHoppingSchedule("nope", "", "", "", "", 0, 0); err == nil {
		t.Fatal("invalid mode accepted")
	}
	if _, err := ParseHoppingSchedule("fixed", "nope", "", "", "", 0, 0); err == nil {
		t.Fatal("invalid selection accepted")
	}
	if _, err := ParseHoppingSchedule("fixed", "", "not-a-duration", "", "", 0, 0); err == nil {
		t.Fatal("invalid duration accepted")
	}
}

func TestEpochDeterministicSelection(t *testing.T) {
	b := NewBind(testSecret(), BindConfig{
		Epoch:       testEpochConfig(),
		PortHopping: true,
		Ports:       mustPortSpec(t, "20443,20444"),
		Hopping:     HoppingSchedule{Mode: HoppingEpoch, Selection: SelectEpochDeterministic},
	})
	var keys EpochKeys
	keys.EpochID = 100
	if got := b.pickPort(keys); got != 20443 {
		t.Fatalf("epoch 100 picked %d, want 20443", got)
	}
	keys.EpochID = 101
	if got := b.pickPort(keys); got != 20444 {
		t.Fatalf("epoch 101 picked %d, want 20444", got)
	}
}

func mustPortSpec(t *testing.T, s string) *PortSpec {
	t.Helper()
	spec, err := ParsePortSpec(s)
	if err != nil {
		t.Fatal(err)
	}
	return spec
}
