package probe

import (
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"time"
)

// Only fixed-width scalar fields are read. In particular, a pointer supplied by
// an ICMP response is never dereferenced. IP Helper owns request correlation.
// The prefixes used here are identical for Windows amd64 and arm64.
const (
	ipSuccess              uint32 = 0
	ipBufferTooSmall       uint32 = 11001
	ipDestinationNetwork   uint32 = 11002
	ipDestinationHost      uint32 = 11003
	ipDestinationProtocol  uint32 = 11004
	ipDestinationPort      uint32 = 11005
	ipNoResources          uint32 = 11006
	ipBadOption            uint32 = 11007
	ipHardwareError        uint32 = 11008
	ipPacketTooBig         uint32 = 11009
	ipRequestTimedOut      uint32 = 11010
	ipBadRequest           uint32 = 11011
	ipBadRoute             uint32 = 11012
	ipTTLExpiredTransit    uint32 = 11013
	ipTTLExpiredReassembly uint32 = 11014
	ipParameterProblem     uint32 = 11015
	ipSourceQuench         uint32 = 11016
	ipOptionTooBig         uint32 = 11017
	ipBadDestination       uint32 = 11018
	ipDestinationUnknown   uint32 = 11040
	ipTimeExceeded         uint32 = 11041
	ipBadHeader            uint32 = 11042
	ipUnknownNextHeader    uint32 = 11043
	ipICMPError            uint32 = 11044
	ipScopeMismatch        uint32 = 11045
	ipGeneralFailure       uint32 = 11050
)

type rawReply struct {
	address net.IPAddr
	status  uint32
	rtt     time.Duration
}

// ICMP_ECHO_REPLY32: IPAddr + ULONG status + ULONG RTT + remaining fields.
// ICMP_ECHO_REPLY (native pointer width) has the same first 12 bytes.
func decodeIPv4Reply(buf []byte) (rawReply, error) {
	if len(buf) < 28 {
		return rawReply{}, errors.New("short Windows IPv4 ICMP reply buffer")
	}
	return rawReply{
		address: net.IPAddr{IP: net.IPv4(buf[0], buf[1], buf[2], buf[3])},
		status:  binary.LittleEndian.Uint32(buf[4:8]),
		rtt:     time.Duration(binary.LittleEndian.Uint32(buf[8:12])) * time.Millisecond,
	}, nil
}

// IPV6_ADDRESS_EX uses pack(1): port at 0, flowinfo at 2, address at 6 and
// scope ID at 22 (26 bytes). The containing ICMPV6_ECHO_REPLY aligns the next
// ULONG at 28, then stores RTT at 32. This intentionally follows Microsoft's
// actual .NET native interop layout; the prose SDK page omits the packing.
func decodeIPv6Reply(buf []byte) (rawReply, error) {
	if len(buf) < 36 {
		return rawReply{}, errors.New("short Windows IPv6 ICMP reply buffer")
	}
	ip := append(net.IP(nil), buf[6:22]...)
	zone := ""
	// The native ScopeID is a host-order interface index, as consumed by the
	// Windows .NET implementation. Only scoped addresses need a zone suffix.
	if scope := binary.LittleEndian.Uint32(buf[22:26]); scope != 0 && ip.IsLinkLocalUnicast() {
		zone = strconv.FormatUint(uint64(scope), 10)
	}
	return rawReply{
		address: net.IPAddr{IP: ip, Zone: zone},
		status:  binary.LittleEndian.Uint32(buf[28:32]),
		rtt:     time.Duration(binary.LittleEndian.Uint32(buf[32:36])) * time.Millisecond,
	}, nil
}

func statusDescription(status uint32) string {
	switch status {
	case ipSuccess:
		return "Echo reply"
	case ipRequestTimedOut:
		return "No ICMP reply before the timeout"
	case ipTTLExpiredTransit:
		return "TTL / hop limit expired in transit"
	case ipDestinationNetwork:
		return "Destination network unreachable / no route"
	case ipDestinationHost:
		return "Destination host / address unreachable"
	case ipDestinationProtocol:
		return "Protocol unreachable / communication prohibited"
	case ipDestinationPort:
		return "Destination port unreachable"
	case ipDestinationUnknown:
		return "Destination unreachable"
	case ipBufferTooSmall:
		return "Windows ICMP response buffer was too small"
	case ipNoResources:
		return "Windows had insufficient network resources"
	case ipBadOption, ipBadRequest, ipOptionTooBig:
		return "Windows rejected the ICMP request options"
	case ipHardwareError:
		return "Local network hardware reported an error"
	case ipPacketTooBig:
		return "Packet too big"
	case ipBadRoute:
		return "Windows could not use a route to this destination"
	case ipTTLExpiredReassembly:
		return "Fragment reassembly time exceeded"
	case ipParameterProblem:
		return "ICMP parameter problem"
	case ipSourceQuench:
		return "ICMP source quench"
	case ipBadDestination:
		return "Invalid destination address"
	case ipTimeExceeded:
		return "ICMP time exceeded"
	case ipBadHeader:
		return "Invalid IP header"
	case ipUnknownNextHeader:
		return "Unrecognized IPv6 next header"
	case ipICMPError:
		return "ICMP error"
	case ipScopeMismatch:
		return "IPv6 scope mismatch; specify the correct interface zone"
	case ipGeneralFailure:
		return "Windows could not send the ICMP probe"
	default:
		return "Windows ICMP status " + strconv.FormatUint(uint64(status), 10)
	}
}
