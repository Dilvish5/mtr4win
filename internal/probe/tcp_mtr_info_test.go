package probe

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"mtr4win/internal/model"
)

func tcpInfoFixture(ip string, protocol uint32, typ, code byte, scope uint32) []byte {
	b := make([]byte, tcpICMPInfoSize)
	address := net.ParseIP(ip)
	if v4 := address.To4(); v4 != nil {
		binary.LittleEndian.PutUint16(b[:2], 2)
		copy(b[4:8], v4)
	} else {
		binary.LittleEndian.PutUint16(b[:2], 23)
		copy(b[8:24], address.To16())
		binary.LittleEndian.PutUint32(b[24:28], scope)
	}
	binary.LittleEndian.PutUint32(b[28:32], protocol)
	b[32], b[33] = typ, code
	return b
}

func TestTCPICMPInfoReportsActualIntermediateHop(t *testing.T) {
	for _, tc := range []struct {
		name, target, source, want string
		protocol                   uint32
		typ                        byte
		scope                      uint32
	}{
		{"ipv4", "203.0.113.80", "198.51.100.7", "198.51.100.7", 1, 11, 0},
		{"ipv6", "2001:db8::80", "2001:db8::7", "2001:db8::7", 58, 3, 0},
		{"scoped", "2001:db8::80", "fe80::1", "fe80::1%12", 58, 3, 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := decodeTCPICMPInfo(tcpInfoFixture(tc.source, tc.protocol, tc.typ, 0, tc.scope), net.IPAddr{IP: net.ParseIP(tc.target)}, 4, 17*time.Millisecond)
			if r.Status != model.StatusTTLExceeded || r.Address != tc.want || r.Address == tc.target || r.Destination || r.TTL != 4 || r.RTT != 17*time.Millisecond || r.TCPStatus != "" {
				t.Fatalf("TCP TTL response lost its real router or was called an endpoint: %+v", r)
			}
		})
	}
}

func TestTCPICMPErrorsAreResponsesNotTimeoutsOrEndpointSuccess(t *testing.T) {
	for _, tc := range []struct {
		target, source string
		protocol       uint32
		typ, code      byte
	}{
		{"203.0.113.80", "198.51.100.7", 1, 3, 13},
		{"203.0.113.80", "198.51.100.7", 1, 11, 1},
		{"203.0.113.80", "203.0.113.80", 1, 3, 3},
		{"2001:db8::80", "2001:db8::7", 58, 1, 1},
		{"2001:db8::80", "2001:db8::7", 58, 2, 0},
		{"2001:db8::80", "2001:db8::7", 58, 3, 1},
	} {
		r := decodeTCPICMPInfo(tcpInfoFixture(tc.source, tc.protocol, tc.typ, tc.code, 0), net.IPAddr{IP: net.ParseIP(tc.target)}, 7, 9*time.Millisecond)
		if r.Status != model.StatusUnreachable || r.Address != tc.source || r.Error == "" || r.Destination || r.RTT != 9*time.Millisecond {
			t.Fatalf("explicit TCP ICMP error was misclassified: %+v", r)
		}
	}
}

func TestTCPICMPInfoRejectsInvalidOrMismatchedNativeData(t *testing.T) {
	target := net.IPAddr{IP: net.ParseIP("203.0.113.80")}
	valid := tcpInfoFixture("198.51.100.1", 1, 11, 0, 0)
	for n := 0; n < tcpICMPInfoSize; n++ {
		if r := decodeTCPICMPInfo(valid[:n], target, 1, time.Millisecond); r.Status != model.StatusLocalError || r.Address != "" {
			t.Fatalf("truncated data became a network observation: n=%d %+v", n, r)
		}
	}
	for _, bad := range [][]byte{
		tcpInfoFixture("2001:db8::1", 58, 3, 0, 0),
		tcpInfoFixture("198.51.100.1", 58, 11, 0, 0),
		tcpInfoFixture("0.0.0.0", 1, 11, 0, 0),
		tcpInfoFixture("224.0.0.1", 1, 11, 0, 0),
		tcpInfoFixture("255.255.255.255", 1, 11, 0, 0),
		tcpInfoFixture("198.51.100.1", 1, 0, 0, 0),
	} {
		r := decodeTCPICMPInfo(bad, target, 1, time.Millisecond)
		if r.Status != model.StatusLocalError || r.Address != "" || r.Destination || r.Error == "" {
			t.Fatalf("invalid API data became a network observation: %+v", r)
		}
	}
}
