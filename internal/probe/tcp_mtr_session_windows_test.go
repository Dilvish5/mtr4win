//go:build windows

package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"mtr4win/internal/model"
)

func TestTCPMTRRawSocketAddressLayoutAndScopes(t *testing.T) {
	if unsafe.Sizeof(syscall.RawSockaddrInet4{}) != 16 || unsafe.Sizeof(syscall.RawSockaddrInet6{}) != 28 || unsafe.Offsetof(syscall.RawSockaddrInet6{}.Scope_id) != 24 {
		t.Fatal("Winsock route/receive sockaddr layout mismatch")
	}
	var raw syscall.RawSockaddrAny
	v6 := (*syscall.RawSockaddrInet6)(unsafe.Pointer(&raw))
	*v6 = syscall.RawSockaddrInet6{Family: syscall.AF_INET6, Addr: netip.MustParseAddr("fe80::1").As16(), Scope_id: 7}
	address, err := tcpMTRRawAddress(&raw, 28)
	if err != nil || address.String() != "fe80::1%7" {
		t.Fatalf("raw IPv6 scope lost: %s, %v", address, err)
	}
	if _, err := tcpMTRRawAddress(&raw, 27); err == nil {
		t.Fatal("truncated IPv6 source address accepted")
	}
	v4 := (*syscall.RawSockaddrInet4)(unsafe.Pointer(&raw))
	*v4 = syscall.RawSockaddrInet4{Family: syscall.AF_INET, Addr: [4]byte{192, 0, 2, 1}}
	address, err = tcpMTRRawAddress(&raw, 16)
	if err != nil || address.String() != "192.0.2.1" {
		t.Fatalf("raw IPv4 source changed: %s, %v", address, err)
	}
	if _, err := tcpMTRRawAddress(&raw, 15); err == nil {
		t.Fatal("truncated IPv4 source address accepted")
	}
}

// Route queries and socket configuration create no connection or datagrams.
func TestTCPMTRRouteSelectionWithoutTraffic(t *testing.T) {
	tcpMTRAPIOnce.Do(loadTCPMTRAPI)
	if tcpMTRAPIErr != nil {
		t.Fatal(tcpMTRAPIErr)
	}
	for _, tc := range []struct {
		family int
		ip     string
	}{{syscall.AF_INET, "127.0.0.1"}, {syscall.AF_INET6, "::1"}} {
		t.Run(tc.ip, func(t *testing.T) {
			socket, err := syscall.Socket(tc.family, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
			if err != nil {
				t.Fatal(err)
			}
			defer syscall.Closesocket(socket)
			local, err := tcpMTRRouteAddress(socket, net.IPAddr{IP: net.ParseIP(tc.ip)})
			if err != nil || local.WithZone("").String() != tc.ip {
				t.Fatalf("loopback route lookup failed: local=%s err=%v", local, err)
			}
		})
	}
}

func TestTCPMTRRawSenderKeepsBoundAddressAndRequestedHopLimit(t *testing.T) {
	tcpMTRAPIOnce.Do(loadTCPMTRAPI)
	if tcpMTRAPIErr != nil {
		t.Fatal(tcpMTRAPIErr)
	}
	for _, ip := range []string{"127.0.0.1", "::1"} {
		t.Run(ip, func(t *testing.T) {
			local := netip.MustParseAddr(ip)
			s := &windowsTCPMTRSession{local: local, ipv6: local.Is6()}
			socket, port, tuningErr, err := s.openProbeSocket(3, 1000)
			if err != nil {
				t.Fatal(err)
			}
			defer syscall.Closesocket(socket)
			if tuningErr != nil {
				t.Logf("optional SYN tuning unavailable: %v", tuningErr)
			}
			level, option := syscall.IPPROTO_IP, syscall.IP_TTL
			if local.Is6() {
				level, option = syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS
			}
			if ttl, err := syscall.GetsockoptInt(socket, level, option); err != nil || ttl != 3 || port == 0 {
				t.Fatalf("per-hop sender settings changed: TTL=%d port=%d err=%v", ttl, port, err)
			}
			// A zero pending error is not a handshake, even after local bind.
			code, err := syscall.GetsockoptInt(socket, syscall.SOL_SOCKET, soError)
			r := tcpMTRPendingDeadline(3, code, err, func(int) model.ProbeResult {
				t.Fatal("unconnected raw-session sender was treated as completed")
				return model.ProbeResult{}
			})
			if r.Status != model.StatusTimeout || r.Destination {
				t.Fatalf("bound sender became an endpoint: %+v", r)
			}
		})
	}
}

func windowsRawSessionForTest(t *testing.T, address net.IPAddr, port int) *windowsTCPMTRSession {
	t.Helper()
	session, err := NewTCPMTRSession(address, port)
	if err != nil {
		if strings.Contains(err.Error(), "Run as administrator") {
			t.Skip("raw receive lifecycle tests require an elevated Windows test process")
		}
		t.Fatal(err)
	}
	s := session.(*windowsTCPMTRSession)
	t.Cleanup(func() { s.Close() })
	return s
}

// Requires an elevated native Windows test host; sends TCP only to loopback.
func TestTCPMTRRawSessionLoopbackCompletionAndCleanup(t *testing.T) {
	for _, tc := range []struct{ network, ip string }{{"tcp4", "127.0.0.1"}, {"tcp6", "::1"}} {
		t.Run(tc.network, func(t *testing.T) {
			listener, err := net.Listen(tc.network, net.JoinHostPort(tc.ip, "0"))
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			s := windowsRawSessionForTest(t, net.IPAddr{IP: net.ParseIP(tc.ip)}, listener.Addr().(*net.TCPAddr).Port)
			for _, status := range []string{"connected", "refused"} {
				r := s.Probe(context.Background(), 1, time.Second)
				if r.Status != model.StatusReply || r.TCPStatus != status || !r.Destination || r.Address != tc.ip {
					t.Fatalf("actual loopback completion wanted %s: %+v", status, r)
				}
				listener.Close()
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if r := s.Probe(ctx, 1, time.Second); r.Status != model.StatusCanceled || r.Destination {
				t.Fatalf("canceled probe fabricated a reply: %+v", r)
			}
			started := time.Now()
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil || time.Since(started) > time.Second {
				t.Fatalf("raw session close is not bounded/idempotent: %v", err)
			}
			if r := s.Probe(context.Background(), 1, time.Second); r.Status != model.StatusCanceled || r.Destination {
				t.Fatalf("closed session accepted another probe: %+v", r)
			}
		})
	}
}

func TestTCPMTRRawSessionFatalReceiverErrorIsNotNetworkLoss(t *testing.T) {
	s := windowsRawSessionForTest(t, net.IPAddr{IP: net.ParseIP("127.0.0.1")}, 443)
	failure := errors.New("injected fatal receive failure")
	s.stopWithError(failure)
	if !errors.Is(s.Err(), failure) {
		t.Fatal("receiver failure not available to runner")
	}
	r := s.Probe(context.Background(), 2, time.Second)
	if r.Status != model.StatusLocalError || r.TCPStatus != "local_error" || r.Destination || r.Address != "" {
		t.Fatalf("receiver failure became router loss/reply: %+v", r)
	}
	if err := s.Close(); !errors.Is(err, failure) {
		t.Fatalf("close lost terminal receive error: %v", err)
	}
}
