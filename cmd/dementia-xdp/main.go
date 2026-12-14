// Command dementia-xdp attaches the XDP port multiplexer to an interface.
//
// The XDP program rewrites the UDP destination port of packets in the port
// hopping pool to the local daemon port, in the driver path and without
// conntrack entries. It stays attached while this process runs; killing it
// detaches the program.
package main

import (
	"bytes"
	_ "embed"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

//go:embed xdp_redirect.o
var object []byte

type config struct {
	Start     uint32
	End       uint32
	Target    uint32
	Canonical [8]uint32
	RatePPS   uint32
	RateBurst uint32
}

func parseCanonical(spec string) ([8]uint32, error) {
	var ports [8]uint32
	if spec == "" {
		return ports, nil
	}
	for i, part := range strings.Split(spec, ",") {
		if i >= len(ports) {
			return ports, fmt.Errorf("at most %d canonical ports", len(ports))
		}
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		v, err := strconv.ParseUint(part, 10, 16)
		if err != nil || v == 0 {
			return ports, fmt.Errorf("invalid port %q", part)
		}
		ports[i] = uint32(v)
	}
	return ports, nil
}

func main() {
	iface := flag.String("iface", "", "network interface to attach to")
	start := flag.Uint("start", 20000, "first port of the hopping pool")
	end := flag.Uint("end", 22000, "one past the last port of the hopping pool")
	target := flag.Uint("target", 51820, "local daemon UDP port")
	canonical := flag.String("canonical", "53,123,161,443,5060,5683", "comma-separated canonical UDP ports to redirect")
	ratePPS := flag.Uint("rate-pps", 50000, "per-source packet budget in packets/s (0 disables)")
	rateBurst := flag.Uint("rate-burst", 100000, "per-source token bucket burst")
	flag.Parse()
	if *iface == "" {
		fmt.Fprintln(os.Stderr, "dementia-xdp: -iface is required")
		os.Exit(1)
	}
	if *start >= *end || *end > 65535 || *target == 0 || *target > 65535 {
		fmt.Fprintln(os.Stderr, "dementia-xdp: invalid port configuration")
		os.Exit(1)
	}
	ports, err := parseCanonical(*canonical)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dementia-xdp: canonical ports: %v\n", err)
		os.Exit(1)
	}
	ifi, err := net.InterfaceByName(*iface)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dementia-xdp: %v\n", err)
		os.Exit(1)
	}

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
	if err != nil {
		fmt.Fprintf(os.Stderr, "dementia-xdp: load spec: %v\n", err)
		os.Exit(1)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dementia-xdp: %v\n", err)
		os.Exit(1)
	}
	defer coll.Close()

	key := uint32(0)
	value := config{
		Start: uint32(*start), End: uint32(*end), Target: uint32(*target), Canonical: ports,
		RatePPS: uint32(*ratePPS), RateBurst: uint32(*rateBurst),
	}
	if err := coll.Maps["cfg"].Update(&key, &value, ebpf.UpdateAny); err != nil {
		fmt.Fprintf(os.Stderr, "dementia-xdp: update cfg: %v\n", err)
		os.Exit(1)
	}

	prog := coll.Programs["xdp_dementia_redirect"]
	lnk, err := link.AttachXDP(link.XDPOptions{Program: prog, Interface: ifi.Index})
	if err != nil {
		// veth and some drivers only support generic (SKB) mode.
		lnk, err = link.AttachXDP(link.XDPOptions{
			Program:   prog,
			Interface: ifi.Index,
			Flags:     link.XDPGenericMode,
		})
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "dementia-xdp: attach xdp: %v\n", err)
		os.Exit(1)
	}
	defer lnk.Close()

	// TC egress rewrites the reply source port back to the port the client
	// targeted, so the reverse NAT mapping still matches.
	tcProg := coll.Programs["tc_dementia_reply"]
	tcLink, err := link.AttachTCX(link.TCXOptions{
		Program:   tcProg,
		Interface: ifi.Index,
		Attach:    ebpf.AttachTCXEgress,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "dementia-xdp: attach tc egress: %v\n", err)
		os.Exit(1)
	}
	defer tcLink.Close()

	fmt.Printf("dementia-xdp: attached xdp+tc to %s, pool %d-%d -> %d (canonical %v, rate %d pps burst %d)\n", *iface, *start, *end, *target, ports, *ratePPS, *rateBurst)
	// Wait for a signal instead of select{}: an empty select makes the Go
	// runtime declare a deadlock and exit, detaching the programs.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	<-sigs
}
