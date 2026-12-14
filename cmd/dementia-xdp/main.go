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

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

//go:embed xdp_redirect.o
var object []byte

type config struct {
	Start  uint32
	End    uint32
	Target uint32
}

func main() {
	iface := flag.String("iface", "", "network interface to attach to")
	start := flag.Uint("start", 20000, "first port of the hopping pool")
	end := flag.Uint("end", 22000, "one past the last port of the hopping pool")
	target := flag.Uint("target", 51820, "local daemon UDP port")
	flag.Parse()
	if *iface == "" {
		fmt.Fprintln(os.Stderr, "dementia-xdp: -iface is required")
		os.Exit(1)
	}
	if *start >= *end || *end > 65535 || *target == 0 || *target > 65535 {
		fmt.Fprintln(os.Stderr, "dementia-xdp: invalid port configuration")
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
	value := config{Start: uint32(*start), End: uint32(*end), Target: uint32(*target)}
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

	fmt.Printf("dementia-xdp: attached xdp+tc to %s, pool %d-%d -> %d\n", *iface, *start, *end, *target)
	select {}
}
