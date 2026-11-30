package probe

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func tcpICMPTestKey(ipv6 bool) tcpICMPProbeKey {
	if ipv6 {
		return tcpICMPProbeKey{netip.MustParseAddr("2001:db8:1::2"), netip.MustParseAddr("2001:db8:2::80"), 49153, 443}
	}
	return tcpICMPProbeKey{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("203.0.113.80"), 49153, 443}
}

func tcpICMPTestQuote4(key tcpICMPProbeKey, options int) []byte {
	headerLen := 20 + options
	quote := make([]byte, headerLen+8)
	quote[0], quote[8], quote[9] = 0x40|byte(headerLen/4), 1, 6
	// Only eight TCP bytes are quoted, but the original SYN had a full
	// twenty-byte TCP header. Requiring originalLen bytes would lose this hop.
	binary.BigEndian.PutUint16(quote[2:4], uint16(headerLen+20))
	copy(quote[12:16], key.Local.AsSlice())
	copy(quote[16:20], key.Target.AsSlice())
	binary.BigEndian.PutUint16(quote[headerLen:headerLen+2], key.LocalPort)
	binary.BigEndian.PutUint16(quote[headerLen+2:headerLen+4], key.TargetPort)
	binary.BigEndian.PutUint32(quote[headerLen+4:headerLen+8], 0x12345678)
	return quote
}

func tcpICMPTestQuote6(key tcpICMPProbeKey, next byte, extensions []byte) []byte {
	quote := make([]byte, 40+len(extensions)+8)
	quote[0], quote[6], quote[7] = 0x60, next, 1
	binary.BigEndian.PutUint16(quote[4:6], uint16(len(extensions)+20))
	copy(quote[8:24], key.Local.AsSlice())
	copy(quote[24:40], key.Target.AsSlice())
	copy(quote[40:], extensions)
	offset := 40 + len(extensions)
	binary.BigEndian.PutUint16(quote[offset:offset+2], key.LocalPort)
	binary.BigEndian.PutUint16(quote[offset+2:offset+4], key.TargetPort)
	binary.BigEndian.PutUint32(quote[offset+4:offset+8], 0x12345678)
	return quote
}

func tcpICMPTestPacket4(quote []byte, source, local netip.Addr, options int, typ, code byte) []byte {
	headerLen := 20 + options
	packet := make([]byte, headerLen+8+len(quote))
	packet[0], packet[8], packet[9] = 0x40|byte(headerLen/4), 64, 1
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	copy(packet[12:16], source.AsSlice())
	copy(packet[16:20], local.AsSlice())
	packet[headerLen], packet[headerLen+1] = typ, code
	copy(packet[headerLen+8:], quote)
	binary.BigEndian.PutUint16(packet[headerLen+2:headerLen+4], tcpICMPTestChecksum(packet[headerLen:]))
	binary.BigEndian.PutUint16(packet[10:12], tcpICMPTestChecksum(packet[:headerLen]))
	return packet
}

func tcpICMPTestPacket6(quote []byte, source netip.Addr, typ, code byte) []byte {
	packet := make([]byte, 8+len(quote))
	packet[0], packet[1] = typ, code
	copy(packet[8:], quote)
	var pseudo [40]byte
	copy(pseudo[:16], source.AsSlice())
	copy(pseudo[16:32], quote[8:24])
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(packet)))
	pseudo[39] = 58
	check := append(pseudo[:], packet...)
	binary.BigEndian.PutUint16(packet[2:4], tcpICMPTestChecksum(check))
	return packet
}

// Generate wire checksums independently of the implementation under test,
// accumulating alternating bytes in a wide sum instead of folding each word.
func tcpICMPTestChecksum(data []byte) uint16 {
	var sum uint64
	for i, b := range data {
		if i%2 == 0 {
			sum += uint64(b) << 8
		} else {
			sum += uint64(b)
		}
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func TestTCPICMPPacketMinimalEightByteQuote(t *testing.T) {
	key4, key6 := tcpICMPTestKey(false), tcpICMPTestKey(true)
	router4, router6 := netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("fe80::1%12")
	for _, tc := range []struct {
		name   string
		data   []byte
		router netip.Addr
		key    tcpICMPProbeKey
		ipv6   bool
		typ    byte
	}{
		{"ipv4", tcpICMPTestPacket4(tcpICMPTestQuote4(key4, 0), router4, key4.Local, 0, 11, 0), router4, key4, false, 11},
		{"ipv4_options", tcpICMPTestPacket4(tcpICMPTestQuote4(key4, 12), router4, key4.Local, 8, 11, 0), router4, key4, false, 11},
		{"ipv6", tcpICMPTestPacket6(tcpICMPTestQuote6(key6, 6, nil), router6, 3, 0), router6, key6, true, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseTCPICMPPacket(tc.data, tc.router, tc.ipv6)
			if !ok || got.Key != tc.key || got.Router != tc.router || got.Type != tc.typ || got.Code != 0 || got.Sequence != 0x12345678 {
				t.Fatalf("minimal TCP quote lost its socket/router: ok=%t got=%+v", ok, got)
			}
			for n := range tc.data {
				if _, ok := parseTCPICMPPacket(tc.data[:n], tc.router, tc.ipv6); ok {
					t.Fatalf("truncated datagram accepted at %d/%d bytes", n, len(tc.data))
				}
			}
			// No slice in the parsed result may alias the raw receiver buffer.
			clear(tc.data)
			if got.Key != tc.key || got.Router != tc.router || got.Sequence != 0x12345678 {
				t.Fatal("parsed quote changed when receive buffer was reused")
			}
		})
	}
}

func TestTCPICMPPacketIPv6ExtensionHeaders(t *testing.T) {
	key := tcpICMPTestKey(true)
	router := netip.MustParseAddr("2001:db8::1")
	// Hop-by-Hop -> Routing -> Destination Options -> Fragment -> AH -> TCP.
	extensions := make([]byte, 8+8+8+8+16)
	extensions[0], extensions[8], extensions[16], extensions[24] = 43, 60, 44, 51
	extensions[32], extensions[33] = 6, 2
	packet := tcpICMPTestPacket6(tcpICMPTestQuote6(key, 0, extensions), router, 3, 0)
	got, ok := parseTCPICMPPacket(packet, router, true)
	if !ok || got.Key != key || got.Sequence != 0x12345678 {
		t.Fatalf("IPv6 extension chain was not resolved: ok=%t got=%+v", ok, got)
	}
	for n := range packet {
		if _, ok := parseTCPICMPPacket(packet[:n], router, true); ok {
			t.Fatalf("truncated IPv6 extension quote accepted at %d", n)
		}
	}
	for _, count := range []int{maxTCPICMPIPv6Extensions, maxTCPICMPIPv6Extensions + 1} {
		extensions := make([]byte, count*8)
		for i := 0; i < count; i++ {
			extensions[i*8] = 60
		}
		extensions[(count-1)*8] = 6
		packet := tcpICMPTestPacket6(tcpICMPTestQuote6(key, 60, extensions), router, 3, 0)
		_, ok := parseTCPICMPPacket(packet, router, true)
		if ok != (count == maxTCPICMPIPv6Extensions) {
			t.Fatalf("IPv6 extension bound not enforced at count %d: accepted=%t", count, ok)
		}
	}
}

func TestTCPICMPPacketRejectsMalformedIPv4AndUnrelatedHeaders(t *testing.T) {
	key := tcpICMPTestKey(false)
	router := netip.MustParseAddr("198.51.100.1")
	valid := tcpICMPTestPacket4(tcpICMPTestQuote4(key, 0), router, key.Local, 0, 11, 0)
	for _, tc := range []struct {
		name   string
		mutate func([]byte)
	}{
		{"outer_version", func(b []byte) { b[0] = 0x65 }},
		{"outer_ihl_short", func(b []byte) { b[0] = 0x44 }},
		{"outer_ihl_long", func(b []byte) { b[0] = 0x4f }},
		{"outer_length_short", func(b []byte) { binary.BigEndian.PutUint16(b[2:4], 27) }},
		{"outer_length_long", func(b []byte) { binary.BigEndian.PutUint16(b[2:4], uint16(len(b)+1)) }},
		{"outer_non_icmp", func(b []byte) { b[9] = 6 }},
		{"outer_fragment", func(b []byte) { b[7] = 1 }},
		{"outer_more_fragments", func(b []byte) { b[6] = 0x20 }},
		{"peer_mismatch", func(b []byte) { b[15]++ }},
		{"outer_local_mismatch", func(b []byte) { b[19]++ }},
		{"quoted_version", func(b []byte) { b[28] = 0x65 }},
		{"quoted_ihl_short", func(b []byte) { b[28] = 0x44 }},
		{"quoted_ihl_long", func(b []byte) { b[28] = 0x4f }},
		{"quoted_non_tcp", func(b []byte) { b[37] = 17 }},
		{"quoted_fragment", func(b []byte) { b[35] = 1 }},
		{"original_tcp_too_short", func(b []byte) { binary.BigEndian.PutUint16(b[30:32], 28) }},
		{"local_unspecified", func(b []byte) { clear(b[16:20]); clear(b[40:44]) }},
		{"target_multicast", func(b []byte) { b[44] = 224 }},
		{"target_broadcast", func(b []byte) { copy(b[44:48], []byte{255, 255, 255, 255}) }},
		{"source_port_zero", func(b []byte) { clear(b[48:50]) }},
		{"target_port_zero", func(b []byte) { clear(b[50:52]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := append([]byte(nil), valid...)
			tc.mutate(bad)
			// Keep the outer ICMP checksum valid, so structural rejection is
			// exercised independently of checksum rejection.
			clear(bad[22:24])
			binary.BigEndian.PutUint16(bad[22:24], tcpICMPTestChecksum(bad[20:]))
			if got, ok := parseTCPICMPPacket(bad, router, false); ok {
				t.Fatalf("malformed/unrelated packet accepted: %+v", got)
			}
		})
	}
	for _, source := range []netip.Addr{{}, netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("224.0.0.1"), netip.MustParseAddr("2001:db8::1")} {
		if _, ok := parseTCPICMPPacket(valid, source, false); ok {
			t.Fatalf("invalid peer %s accepted", source)
		}
	}
}

func TestTCPICMPPacketRejectsMalformedIPv6Quotes(t *testing.T) {
	key := tcpICMPTestKey(true)
	router := netip.MustParseAddr("2001:db8::1")
	for _, tc := range []struct {
		name   string
		quote  []byte
		mutate func([]byte)
	}{
		{"wrong_version", tcpICMPTestQuote6(key, 6, nil), func(q []byte) { q[0] = 0x40 }},
		{"non_tcp", tcpICMPTestQuote6(key, 17, nil), func([]byte) {}},
		{"encrypted", tcpICMPTestQuote6(key, 50, nil), func([]byte) {}},
		{"no_next_header", tcpICMPTestQuote6(key, 59, nil), func([]byte) {}},
		{"payload_too_short", tcpICMPTestQuote6(key, 6, nil), func(q []byte) { binary.BigEndian.PutUint16(q[4:6], 8) }},
		{"jumbogram", tcpICMPTestQuote6(key, 6, nil), func(q []byte) { clear(q[4:6]) }},
		{"source_unspecified", tcpICMPTestQuote6(key, 6, nil), func(q []byte) { clear(q[8:24]) }},
		{"target_multicast", tcpICMPTestQuote6(key, 6, nil), func(q []byte) { q[24] = 0xff }},
		{"mapped_source", tcpICMPTestQuote6(key, 6, nil), func(q []byte) { a := netip.MustParseAddr("::ffff:192.0.2.2").As16(); copy(q[8:24], a[:]) }},
		{"source_port_zero", tcpICMPTestQuote6(key, 6, nil), func(q []byte) { clear(q[40:42]) }},
		{"target_port_zero", tcpICMPTestQuote6(key, 6, nil), func(q []byte) { clear(q[42:44]) }},
		{"later_fragment", tcpICMPTestQuote6(key, 44, []byte{6, 0, 0, 8, 0, 0, 0, 1}), func([]byte) {}},
		{"truncated_extension", tcpICMPTestQuote6(key, 60, []byte{6, 2, 0, 0, 0, 0, 0, 0}), func([]byte) {}},
		{"short_ah", tcpICMPTestQuote6(key, 51, []byte{6, 0, 0, 0, 0, 0, 0, 0}), func([]byte) {}},
		{"misplaced_hop_by_hop", tcpICMPTestQuote6(key, 60, []byte{0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0}), func([]byte) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.mutate(tc.quote)
			if got, ok := parseTCPICMPPacket(tcpICMPTestPacket6(tc.quote, router, 3, 0), router, true); ok {
				t.Fatalf("malformed quote accepted: %+v", got)
			}
		})
	}
	valid := tcpICMPTestPacket6(tcpICMPTestQuote6(key, 6, nil), router, 3, 0)
	for _, source := range []netip.Addr{{}, netip.MustParseAddr("::"), netip.MustParseAddr("::%12"), netip.MustParseAddr("ff02::1%12"), netip.MustParseAddr("198.51.100.1")} {
		if _, ok := parseTCPICMPPacket(valid, source, true); ok {
			t.Fatalf("invalid IPv6 peer %s accepted", source)
		}
	}
}

func TestTCPICMPPacketOnlyAcceptsErrorMessages(t *testing.T) {
	for _, tc := range []struct {
		ipv6 bool
		typ  byte
		code byte
		want bool
	}{
		{false, 11, 0, true}, {false, 11, 1, true}, {false, 3, 13, true}, {false, 12, 0, true},
		{false, 0, 0, false}, {false, 8, 0, false}, {false, 5, 0, false}, {false, 4, 0, false}, {false, 11, 2, false},
		{true, 3, 0, true}, {true, 3, 1, true}, {true, 1, 1, true}, {true, 2, 0, true}, {true, 4, 0, true},
		{true, 128, 0, false}, {true, 129, 0, false}, {true, 136, 0, false}, {true, 137, 0, false}, {true, 3, 2, false},
	} {
		key := tcpICMPTestKey(tc.ipv6)
		router := netip.MustParseAddr("198.51.100.1")
		data := tcpICMPTestPacket4(tcpICMPTestQuote4(tcpICMPTestKey(false), 0), router, tcpICMPTestKey(false).Local, 0, tc.typ, tc.code)
		if tc.ipv6 {
			router = netip.MustParseAddr("2001:db8::1")
			data = tcpICMPTestPacket6(tcpICMPTestQuote6(key, 6, nil), router, tc.typ, tc.code)
		}
		got, ok := parseTCPICMPPacket(data, router, tc.ipv6)
		if ok != tc.want || ok && (got.Type != tc.typ || got.Code != tc.code || got.Key != key) {
			t.Fatalf("ipv6=%t type=%d code=%d: accepted=%t want=%t packet=%+v", tc.ipv6, tc.typ, tc.code, ok, tc.want, got)
		}
	}
}

func TestTCPICMPPacketKeysSeparateSocketsAndAddressFamilies(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		key := tcpICMPTestKey(ipv6)
		alternatives := []tcpICMPProbeKey{key, key, key, key}
		alternatives[0].Local = alternatives[0].Local.Next()
		alternatives[1].Target = alternatives[1].Target.Next()
		alternatives[2].LocalPort++
		alternatives[3].TargetPort++
		pending := map[tcpICMPProbeKey]bool{key: true}
		for _, other := range alternatives {
			router := netip.MustParseAddr("198.51.100.1")
			var data []byte
			if ipv6 {
				router = netip.MustParseAddr("2001:db8::1")
				data = tcpICMPTestPacket6(tcpICMPTestQuote6(other, 6, nil), router, 3, 0)
			} else {
				data = tcpICMPTestPacket4(tcpICMPTestQuote4(other, 0), router, other.Local, 0, 11, 0)
			}
			got, ok := parseTCPICMPPacket(data, router, ipv6)
			if !ok || got.Key != other || pending[got.Key] {
				t.Fatalf("different socket matched pending probe: ipv6=%t got=%+v expected=%+v", ipv6, got, other)
			}
			if _, ok := parseTCPICMPPacket(data, router, !ipv6); ok {
				t.Fatalf("packet accepted on wrong receiver family: ipv6=%t", ipv6)
			}
		}
	}
}

func TestTCPICMPPacketChecksums(t *testing.T) {
	// RFC 1071 section 3 gives a one's-complement sum of 0xddf2.
	if got := tcpICMPChecksum([]byte{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7}, 0); got != 0x220d {
		t.Fatalf("RFC 1071 checksum vector: got=%04x want=220d", got)
	}
	for _, ipv6 := range []bool{false, true} {
		key := tcpICMPTestKey(ipv6)
		router := netip.MustParseAddr("198.51.100.1")
		var data []byte
		icmpOffset := 20
		if ipv6 {
			router = netip.MustParseAddr("fe80::1%12")
			// An odd-length quote exercises checksum zero-padding without
			// demanding the missing part of the original TCP header.
			quote := append(tcpICMPTestQuote6(key, 6, nil), 0x5a)
			data = tcpICMPTestPacket6(quote, router, 3, 0)
			icmpOffset = 0
		} else {
			quote := append(tcpICMPTestQuote4(key, 0), 0x5a)
			data = tcpICMPTestPacket4(quote, router, key.Local, 0, 11, 0)
		}
		if _, ok := parseTCPICMPPacket(data, router, ipv6); !ok {
			t.Fatalf("valid odd-length checksum rejected: ipv6=%t", ipv6)
		}
		for _, offset := range []int{icmpOffset + 2, icmpOffset + 4, len(data) - 1} {
			bad := append([]byte(nil), data...)
			bad[offset] ^= 1
			if _, ok := parseTCPICMPPacket(bad, router, ipv6); ok {
				t.Fatalf("checksum corruption accepted: ipv6=%t offset=%d", ipv6, offset)
			}
		}
		if ipv6 {
			if _, ok := parseTCPICMPPacket(data, netip.MustParseAddr("fe80::2%12"), true); ok {
				t.Fatal("IPv6 checksum did not cover recvfrom source")
			}
			bad := append([]byte(nil), data...)
			bad[8+23]++ // Quoted local address also supplies pseudoheader destination.
			if _, ok := parseTCPICMPPacket(bad, router, true); ok {
				t.Fatal("IPv6 checksum did not cover quoted local destination")
			}
		}
	}
}

func FuzzTCPICMPPacket(f *testing.F) {
	key4, key6 := tcpICMPTestKey(false), tcpICMPTestKey(true)
	f.Add(tcpICMPTestPacket4(tcpICMPTestQuote4(key4, 0), netip.MustParseAddr("198.51.100.1"), key4.Local, 0, 11, 0), false)
	f.Add(tcpICMPTestPacket6(tcpICMPTestQuote6(key6, 6, nil), netip.MustParseAddr("2001:db8::1"), 3, 0), true)
	f.Fuzz(func(t *testing.T, packet []byte, ipv6 bool) {
		source := netip.MustParseAddr("198.51.100.1")
		if ipv6 {
			source = netip.MustParseAddr("2001:db8::1")
		}
		if got, ok := parseTCPICMPPacket(packet, source, ipv6); ok {
			if got.Key.LocalPort == 0 || got.Key.TargetPort == 0 || got.Key.Local.Is6() != ipv6 || got.Key.Target.Is6() != ipv6 || got.Router != source {
				t.Fatalf("accepted packet has invalid correlation fields: %+v", got)
			}
		}
	})
}
