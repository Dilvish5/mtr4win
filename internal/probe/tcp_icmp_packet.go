package probe

import (
	"encoding/binary"
	"net/netip"
)

// tcpICMPProbeKey identifies the TCP socket quoted by an ICMP error. Addresses
// have no zones: the session must bind its receiver and TCP sockets to the same
// selected local address/interface. The session must quarantine source ports
// against delayed replies: a normal TCP socket does not expose its initial
// sequence number, so immediate port reuse could match a later probe.
type tcpICMPProbeKey struct {
	Local, Target         netip.Addr
	LocalPort, TargetPort uint16
}

// tcpICMPPacket contains copied values only, so the receiver may reuse its
// input buffer immediately after parsing. Sequence is diagnostic information;
// matching must use the complete Key and the session's port quarantine.
type tcpICMPPacket struct {
	Key      tcpICMPProbeKey
	Router   netip.Addr
	Type     uint8
	Code     uint8
	Sequence uint32
}

const maxTCPICMPIPv6Extensions = 16

// parseTCPICMPPacket parses a datagram returned by a Windows raw ICMP socket.
// IPv4 includes its outer IP header; IPv6 begins at the ICMPv6 header. source
// is the recvfrom peer address, including the IPv6 scope when supplied.
//
// RFC 792 permits an IPv4 error to quote just the original IP header and eight
// TCP bytes. Do not require a complete TCP header or the original packet's full
// Total Length; a short quote is the reason for this receive path. IPv6 error
// quotes are likewise allowed to end before the complete invoking packet.
//
// Only error quotes with a valid outer ICMP checksum are returned. The caller
// must still match the entire Key against an outstanding probe; a checksum is
// not authentication. The truncated original TCP checksum is never checked.
//
// https://learn.microsoft.com/windows/win32/winsock/tcp-ip-raw-sockets-2
// https://www.rfc-editor.org/rfc/rfc792#page-6
// https://www.rfc-editor.org/rfc/rfc4443#section-2.4
func parseTCPICMPPacket(data []byte, source netip.Addr, ipv6 bool) (tcpICMPPacket, bool) {
	var packet tcpICMPPacket
	source = source.Unmap()
	if !validTCPICMPAddress(source) || source.Is6() != ipv6 {
		return packet, false
	}
	var outerLocal netip.Addr
	icmp := data
	if !ipv6 {
		if len(data) < 20 || data[0]>>4 != 4 {
			return packet, false
		}
		headerLen := int(data[0]&0x0f) * 4
		totalLen := int(binary.BigEndian.Uint16(data[2:4]))
		// Winsock supplies a complete outer datagram. Never interpret an outer
		// fragment's contents or bytes past its declared end as an ICMP quote.
		if headerLen < 20 || totalLen < headerLen+8 || totalLen > len(data) ||
			data[9] != 1 || binary.BigEndian.Uint16(data[6:8])&0x3fff != 0 {
			return packet, false
		}
		outerSource := netip.AddrFrom4([4]byte(data[12:16]))
		outerLocal = netip.AddrFrom4([4]byte(data[16:20]))
		if outerSource != source || !validTCPICMPAddress(outerLocal) {
			return packet, false
		}
		icmp = data[headerLen:totalLen]
	}
	if len(icmp) < 8 || len(icmp) > 65535 || !validTCPICMPError(icmp[0], icmp[1], ipv6) {
		return packet, false
	}
	var ok bool
	if ipv6 {
		packet.Key, packet.Sequence, ok = parseTCPICMPQuote6(icmp[8:])
	} else {
		packet.Key, packet.Sequence, ok = parseTCPICMPQuote4(icmp[8:])
		if ok && packet.Key.Local != outerLocal {
			return tcpICMPPacket{}, false
		}
	}
	if !ok || !validTCPICMPChecksum(icmp, source, packet.Key.Local, ipv6) {
		return tcpICMPPacket{}, false
	}
	packet.Router, packet.Type, packet.Code = source, icmp[0], icmp[1]
	return packet, true
}

func validTCPICMPChecksum(icmp []byte, router, local netip.Addr, ipv6 bool) bool {
	var initial uint32
	if ipv6 {
		// Winsock omits the outer IPv6 header. For an error about this bound
		// local socket, the quoted source is also the ICMP destination. The
		// session subsequently verifies that address as part of the full Key.
		// RFC 4443 section 2.3 requires next-header 58, including when the
		// invoking TCP packet itself contains IPv6 extension headers.
		var pseudo [40]byte
		sourceBytes, localBytes := router.As16(), local.As16()
		copy(pseudo[:16], sourceBytes[:])
		copy(pseudo[16:32], localBytes[:])
		binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(icmp)))
		pseudo[39] = 58
		initial = uint32(^tcpICMPChecksum(pseudo[:], 0))
	}
	return tcpICMPChecksum(icmp, initial) == 0
}

func tcpICMPChecksum(data []byte, initial uint32) uint16 {
	sum := initial
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data[:2]))
		sum = sum&0xffff + sum>>16
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func validTCPICMPAddress(address netip.Addr) bool {
	address = address.Unmap().WithZone("")
	return address.IsValid() && !address.IsUnspecified() && !address.IsMulticast() &&
		address != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

func validTCPICMPError(typ, code byte, ipv6 bool) bool {
	if ipv6 {
		// Destination Unreachable, Packet Too Big, Time Exceeded and
		// Parameter Problem share the eight-byte error-header/quote layout.
		return typ == 1 || typ == 2 || typ == 3 && code <= 1 || typ == 4
	}
	// Redirect, Echo, Router Advertisement and the deprecated Source Quench
	// are not hop observations. Preserve unknown Unreachable codes so the
	// caller can report the explicit type/code without inventing a meaning.
	return typ == 3 || typ == 11 && code <= 1 || typ == 12 && code <= 2
}

func parseTCPICMPQuote4(quote []byte) (tcpICMPProbeKey, uint32, bool) {
	var key tcpICMPProbeKey
	if len(quote) < 20 || quote[0]>>4 != 4 || quote[9] != 6 {
		return key, 0, false
	}
	headerLen := int(quote[0]&0x0f) * 4
	originalLen := int(binary.BigEndian.Uint16(quote[2:4]))
	if headerLen < 20 || originalLen < headerLen+20 || len(quote) < headerLen+8 ||
		binary.BigEndian.Uint16(quote[6:8])&0x1fff != 0 {
		return key, 0, false
	}
	key.Local = netip.AddrFrom4([4]byte(quote[12:16]))
	key.Target = netip.AddrFrom4([4]byte(quote[16:20]))
	return readTCPICMPPorts(key, quote[headerLen:headerLen+8])
}

func parseTCPICMPQuote6(quote []byte) (tcpICMPProbeKey, uint32, bool) {
	var key tcpICMPProbeKey
	if len(quote) < 40 || quote[0]>>4 != 6 {
		return key, 0, false
	}
	key.Local = netip.AddrFrom16([16]byte(quote[8:24]))
	key.Target = netip.AddrFrom16([16]byte(quote[24:40]))
	if key.Local.Is4In6() || key.Target.Is4In6() {
		return tcpICMPProbeKey{}, 0, false
	}
	// A normal TCP SYN is not a jumbogram. Bound both the quoted bytes and
	// the declared payload so trailing ICMP extensions cannot supply a fake
	// transport header after the original packet's end.
	originalLen := 40 + int(binary.BigEndian.Uint16(quote[4:6]))
	limit := min(len(quote), originalLen)
	offset, next := 40, quote[6]
	for extensions := 0; next != 6; extensions++ {
		if extensions >= maxTCPICMPIPv6Extensions || offset+2 > limit {
			return tcpICMPProbeKey{}, 0, false
		}
		var length int
		switch next {
		case 0, 43, 60: // Hop-by-Hop Options, Routing, Destination Options.
			if next == 0 && offset != 40 {
				return tcpICMPProbeKey{}, 0, false
			}
			length = (int(quote[offset+1]) + 1) * 8
		case 44: // Fragment: later fragments do not start with a TCP header.
			length = 8
			if offset+length > limit || binary.BigEndian.Uint16(quote[offset+2:offset+4])&0xfff8 != 0 {
				return tcpICMPProbeKey{}, 0, false
			}
		case 51: // Authentication Header length is in 32-bit words, minus two.
			length = (int(quote[offset+1]) + 2) * 4
			if length < 12 {
				return tcpICMPProbeKey{}, 0, false
			}
		default: // Includes ESP, No Next Header and non-TCP upper layers.
			return tcpICMPProbeKey{}, 0, false
		}
		if offset+length > limit {
			return tcpICMPProbeKey{}, 0, false
		}
		next, offset = quote[offset], offset+length
	}
	if offset+8 > limit || offset+20 > originalLen {
		return tcpICMPProbeKey{}, 0, false
	}
	return readTCPICMPPorts(key, quote[offset:offset+8])
}

func readTCPICMPPorts(key tcpICMPProbeKey, tcp []byte) (tcpICMPProbeKey, uint32, bool) {
	if !validTCPICMPAddress(key.Local) || !validTCPICMPAddress(key.Target) {
		return tcpICMPProbeKey{}, 0, false
	}
	key.LocalPort = binary.BigEndian.Uint16(tcp[:2])
	key.TargetPort = binary.BigEndian.Uint16(tcp[2:4])
	if key.LocalPort == 0 || key.TargetPort == 0 {
		return tcpICMPProbeKey{}, 0, false
	}
	return key, binary.BigEndian.Uint32(tcp[4:8]), true
}
