package dtl

import (
	"bytes"
	"testing"
)

func TestDefaultTemplatesValid(t *testing.T) {
	templates := DefaultTemplates()
	if len(templates) == 0 {
		t.Fatal("no default templates")
	}
	for i := range templates {
		tmpl := &templates[i]
		if err := tmpl.Validate(); err != nil {
			t.Fatalf("template %q invalid: %v", tmpl.Name, err)
		}
		randomBytes := 0
		for _, r := range tmpl.Mutable {
			randomBytes += r.Length
		}
		if randomBytes < 12 {
			t.Fatalf("template %q has only %d mutable bytes, nonce entropy too low", tmpl.Name, randomBytes)
		}
	}
}

func TestTemplateBuild(t *testing.T) {
	tmpl := stunTemplate()
	fill := bytes.Repeat([]byte{0xAB}, 64)
	h1, err := tmpl.Build(bytes.NewReader(fill))
	if err != nil {
		t.Fatal(err)
	}
	h2, err := tmpl.Build(bytes.NewReader(bytes.Repeat([]byte{0xCD}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	if len(h1) != len(tmpl.Header) {
		t.Fatalf("built header length %d, want %d", len(h1), len(tmpl.Header))
	}
	// Fixed bytes must survive, mutable bytes must differ between builds.
	mutable := make(map[int]bool)
	for _, r := range tmpl.Mutable {
		for i := r.Offset; i < r.Offset+r.Length; i++ {
			mutable[i] = true
		}
	}
	for i := range h1 {
		if !mutable[i] && h1[i] != tmpl.Header[i] {
			t.Fatalf("fixed byte %d changed", i)
		}
		if mutable[i] && h1[i] == h2[i] {
			t.Fatalf("mutable byte %d did not change between builds", i)
		}
	}
}

func TestProbeReplyEchoesIDs(t *testing.T) {
	stun := stunTemplate()
	probe, err := stun.Build(bytes.NewReader(bytes.Repeat([]byte{0x42}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	reply := stun.BuildProbeReply(probe)
	if !bytes.Equal(reply[8:20], probe[8:20]) {
		t.Fatal("STUN reply did not echo the transaction ID")
	}

	dns := dnsTemplate()
	probe, err = dns.Build(bytes.NewReader(bytes.Repeat([]byte{0x24}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	reply = dns.BuildProbeReply(probe)
	if !bytes.Equal(reply[0:2], probe[0:2]) {
		t.Fatal("DNS reply did not echo the transaction ID")
	}
}

func TestTemplateRejectsBadRegion(t *testing.T) {
	tmpl := MimicTemplate{
		Name:    "bad",
		Header:  make([]byte, 12),
		Mutable: []Region{{Offset: 10, Length: 10}},
	}
	if err := tmpl.Validate(); err == nil {
		t.Fatal("invalid mutable region accepted")
	}
}

func TestRandomOuterHeader(t *testing.T) {
	templates := DefaultTemplates()
	h, err := RandomOuterHeader(templates, bytes.NewReader(bytes.Repeat([]byte{0x07}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	if len(h) < MinOuterHeader || len(h) > MaxOuterHeader {
		t.Fatalf("outer header length %d outside bounds", len(h))
	}
	if _, err := RandomOuterHeader(nil, bytes.NewReader(nil)); err == nil {
		t.Fatal("empty template list accepted")
	}
}
