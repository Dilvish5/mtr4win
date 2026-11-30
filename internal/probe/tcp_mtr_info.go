package probe

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"time"

	"mtr4win/internal/model"
)

// ICMP_ERROR_INFO is a Windows SDK structure, not a received packet. The
// SOCKADDR_INET union occupies 28 bytes, followed by a 32-bit IPPROTO, two
// byte-sized type/code fields, and padding to 36 bytes on amd64 and arm64.
// Winsock associates this error with the exact TCP socket that sent the probe.
const tcpICMPInfoSize = 36

func decodeTCPICMPInfo(b []byte, target net.IPAddr, ttl int, elapsed time.Duration) model.ProbeResult {
	r := model.ProbeResult{TTL: ttl, Status: model.StatusLocalError, TCPStatus: "local_error"}
	if len(b) < tcpICMPInfoSize {
		r.Error = "Windows returned incomplete TCP ICMP error information"
		return r
	}
	family := binary.LittleEndian.Uint16(b[:2])
	protocol := binary.LittleEndian.Uint32(b[28:32])
	var source net.IPAddr
	switch {
	case family == 2 && protocol == 1 && target.IP.To4() != nil:
		source.IP = net.IPv4(b[4], b[5], b[6], b[7])
	case family == 23 && protocol == 58 && target.IP.To4() == nil:
		source.IP = append(net.IP(nil), b[8:24]...)
		if scope := binary.LittleEndian.Uint32(b[24:28]); scope != 0 {
			source.Zone = strconv.FormatUint(uint64(scope), 10)
		}
	default:
		r.Error = "Windows returned TCP ICMP information for an unexpected address family or protocol"
		return r
	}
	if source.IP.IsUnspecified() || source.IP.IsMulticast() || source.IP.Equal(net.IPv4bcast) {
		r.Error = "Windows returned TCP ICMP information without a valid responder address"
		return r
	}
	typ, code := b[32], b[33]
	if protocol == 1 && typ == 11 && code == 0 || protocol == 58 && typ == 3 && code == 0 {
		r.Status = model.StatusTTLExceeded
	} else if protocol == 1 && (typ == 3 || typ == 4 || typ == 11 || typ == 12) || protocol == 58 && (typ == 1 || typ == 2 || typ == 3 || typ == 4) {
		r.Status = model.StatusUnreachable
		r.Error = fmt.Sprintf("ICMP error type %d code %d in response to the TCP probe", typ, code)
	} else {
		r.Error = fmt.Sprintf("Windows returned unexpected TCP ICMP error type %d code %d", typ, code)
		return r
	}
	r.Address, r.RTT, r.TCPStatus = source.String(), elapsed, ""
	return r
}
