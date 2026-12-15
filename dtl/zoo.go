package dtl

import "encoding/binary"

// Zoo returns every built-in disguise. Dedicated implementations with real
// structural builders come first (QUIC, STUN, DNS); the rest are fixed-prefix
// templates that carry enough random bytes for the header nonce.
func Zoo() []Disguise {
	return []Disguise{
		quicDisguise{},
		stunDisguise{},
		dtlsDisguise{},
		dnsDisguise{},
		ntpDisguise(),
		rtpDisguise("rtp", 111),
		rtpDisguise("discord-voice", 120),
		sipDisguise(),
		coapDisguise(),
		radiusDisguise(),
		tftpDisguise(),
		vxlanDisguise(),
		geneveDisguise(),
		snmpDisguise{},
		syslogDisguise(),
		utpDisguise(),
		raknetDisguise(),
		srtDisguise(),
	}
}

// DefaultPools maps pool names to curated disguise sets.
func DefaultPools() map[string][]Disguise {
	all := Zoo()
	byName := make(map[string]Disguise, len(all))
	for _, d := range all {
		byName[d.Name()] = d
	}
	pick := func(names ...string) []Disguise {
		out := make([]Disguise, 0, len(names))
		for _, n := range names {
			if d, ok := byName[n]; ok {
				out = append(out, d)
			}
		}
		return out
	}
	return map[string][]Disguise{
		// For networks with hard UDP allowlists.
		"strict": pick("quic", "stun", "dns", "ntp"),
		// Media, VoIP and gaming traffic.
		"gaming_media": pick("stun", "dtls", "rtp", "discord-voice", "raknet", "srt", "sip", "quic"),
		// Infrastructure and IoT (often forgotten by filters).
		"infra_iot": pick("snmp", "coap", "dns", "ntp", "syslog", "tftp", "radius", "vxlan", "geneve"),
		// Everything, including infrastructure protocols.
		"full_chaos": all,
	}
}

// PoolByName resolves a protocol pool, falling back to "strict".
func PoolByName(name string) []Disguise {
	pools := DefaultPools()
	if p, ok := pools[name]; ok && len(p) > 0 {
		return p
	}
	return pools["strict"]
}

// --- template disguises -----------------------------------------------------

func ntpDisguise() *templateDisguise {
	// Full 48-byte NTPv4 client packet (mode 3).
	h := make([]byte, 48)
	h[0] = 0x23 // LI 0, version 4, mode 3 (client)
	h[2] = 0x06
	h[3] = 0xec
	copy(h[12:16], "LOCL")
	reply := make([]byte, 48)
	reply[0] = 0x24 // version 4, mode 4 (server)
	reply[1] = 2    // stratum 2
	reply[2] = 0x06
	reply[3] = 0xec
	copy(reply[12:16], "GPS")
	return &templateDisguise{
		name:       "ntp",
		header:     h,
		mutable:    []Region{{Offset: 16, Length: 32}},
		probeReply: reply,
		portLo:     123,
		portHi:     123,
		portMode:   PortModeCanonical,
		maxPacket:  68,
	}
}

func rtpDisguise(name string, payloadType byte) *templateDisguise {
	h := make([]byte, 12)
	h[0] = 0x80
	h[1] = payloadType
	reply := append([]byte(nil), h...)
	reply[0] = 0x80
	return &templateDisguise{
		name:       name,
		header:     h,
		mutable:    []Region{{Offset: 2, Length: 10}},
		probeReply: reply,
		portLo:     16384,
		portHi:     32767,
	}
}

func sipDisguise() *templateDisguise {
	h := make([]byte, 40)
	copy(h, "OPTIONS sip:")
	copy(h[28:], " SIP/2.0\r\n\r\n")
	reply := []byte("SIP/2.0 400 Bad Request\r\n\r\n")
	return &templateDisguise{
		name:       "sip",
		header:     h,
		mutable:    []Region{{Offset: 12, Length: 16}},
		probeReply: reply,
		portLo:     5060,
		portHi:     5060,
	}
}

func coapDisguise() *templateDisguise {
	h := make([]byte, 15)
	h[0] = 0x48  // version 1, CON, token length 8
	h[1] = 0x01  // GET
	h[12] = 0xb1 // Uri-Path option, length 1
	h[13] = 'x'
	h[14] = 0xff // payload marker; the DTL payload follows
	reply := make([]byte, 20)
	reply[0] = 0x68 // version 1, ACK, token length 8
	reply[1] = 0x45 // 2.05 Content
	reply[12] = 0xff
	return &templateDisguise{
		name:       "coap",
		header:     h,
		mutable:    []Region{{Offset: 2, Length: 10}},
		probeReply: reply,
		portLo:     5683,
		portHi:     5683,
		portMode:   PortModeCanonical,
		maxPacket:  1152,
	}
}

func radiusDisguise() *templateDisguise {
	h := make([]byte, 20)
	h[0] = 1 // Access-Request
	reply := append([]byte(nil), h...)
	reply[0] = 2 // Access-Accept
	return &templateDisguise{
		name:       "radius",
		header:     h,
		mutable:    []Region{{Offset: 1, Length: 1}, {Offset: 4, Length: 16}},
		length:     &lengthField{offset: 2, size: 2, base: 0},
		probeReply: reply,
		portLo:     1812,
		portHi:     1812,
		portMode:   PortModeCanonical,
	}
}

func tftpDisguise() *templateDisguise {
	h := make([]byte, 17)
	binary.BigEndian.PutUint16(h[0:2], 1) // RRQ
	copy(h[10:], "octet\x00")
	reply := []byte{0x00, 0x05, 0x00, 0x01, 'e', 'r', 'r', 0}
	return &templateDisguise{
		name:       "tftp",
		header:     h,
		mutable:    []Region{{Offset: 2, Length: 8}},
		probeReply: reply,
		portLo:     69,
		portHi:     69,
		portMode:   PortModeCanonical,
	}
}

func vxlanDisguise() *templateDisguise {
	h := make([]byte, 22)
	h[0] = 0x08               // VXLAN flag: I
	h[8] = 0x02               // inner dst MAC: locally administered, unicast
	h[14] = 0x02              // inner src MAC: locally administered, unicast
	h[20], h[21] = 0x08, 0x00 // inner EtherType: IPv4
	return &templateDisguise{
		name:       "vxlan",
		header:     h,
		mutable:    []Region{{Offset: 4, Length: 3}, {Offset: 9, Length: 5}, {Offset: 15, Length: 5}},
		probeReply: append([]byte(nil), h...),
		portLo:     4789,
		portHi:     4789,
		portMode:   PortModeCanonical,
	}
}

func geneveDisguise() *templateDisguise {
	h := make([]byte, 22)
	binary.BigEndian.PutUint16(h[2:4], 0x6558) // transparent Ethernet bridging
	h[8] = 0x02                                // inner dst MAC: locally administered, unicast
	h[14] = 0x02                               // inner src MAC: locally administered, unicast
	h[20], h[21] = 0x08, 0x00                  // inner EtherType: IPv4
	return &templateDisguise{
		name:       "geneve",
		header:     h,
		mutable:    []Region{{Offset: 4, Length: 3}, {Offset: 9, Length: 5}, {Offset: 15, Length: 5}},
		probeReply: append([]byte(nil), h...),
		portLo:     6081,
		portHi:     6081,
	}
}

func syslogDisguise() *templateDisguise {
	h := make([]byte, 40)
	copy(h, "<134>1 - ")
	copy(h[25:], " - - -")
	for i := 31; i < 40; i++ {
		h[i] = ' '
	}
	return &templateDisguise{
		name:       "syslog",
		header:     h,
		mutable:    []Region{{Offset: 9, Length: 16}},
		probeReply: append([]byte(nil), h...),
		portLo:     514,
		portHi:     514,
		portMode:   PortModeCanonical,
	}
}

func utpDisguise() *templateDisguise {
	h := make([]byte, 20)
	h[0] = 0x10 // version 1, ST_DATA
	return &templateDisguise{
		name:       "utp",
		header:     h,
		mutable:    []Region{{Offset: 2, Length: 18}},
		probeReply: append([]byte(nil), h...),
		portLo:     6881,
		portHi:     6881,
	}
}

func raknetDisguise() *templateDisguise {
	// Open Connection Request 1: id 0x05, 16-byte magic, protocol version.
	// nDPI's raknet.c requires payload[0] == 0x05, length >= 18 and
	// payload[17] <= 10.
	h := make([]byte, 18)
	h[0] = 0x05
	copy(h[1:], []byte{0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78})
	h[17] = 0x0a // protocol version 10
	return &templateDisguise{
		name:       "raknet",
		header:     h,
		mutable:    []Region{{Offset: 9, Length: 8}},
		probeReply: append([]byte(nil), h...),
		portLo:     19132,
		portHi:     19133,
	}
}

func srtDisguise() *templateDisguise {
	h := make([]byte, 16)
	binary.BigEndian.PutUint16(h[0:2], 0x8000) // control packet
	binary.BigEndian.PutUint16(h[2:4], 0x0007) // handshake
	return &templateDisguise{
		name:       "srt",
		header:     h,
		mutable:    []Region{{Offset: 4, Length: 12}},
		probeReply: append([]byte(nil), h...),
		portLo:     1024,
		portHi:     65535,
	}
}
