//go:build windows

package probe

import (
	"context"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"mtr4win/internal/model"
)

func TestTCPMTRWindowsEventLayout(t *testing.T) {
	if unsafe.Sizeof(tcpNetworkEvents{}) != 44 || unsafe.Offsetof(tcpNetworkEvents{}.Errors) != 4 {
		t.Fatal("WSANETWORKEVENTS layout does not match Windows SDK")
	}
	if unsafe.Sizeof(tcpInitialRTOParameters{}) != 4 || unsafe.Offsetof(tcpInitialRTOParameters{}.MaxSynRetransmissions) != 2 || tcpNoSYNRetransmits != 0xfe {
		t.Fatal("TCP_INITIAL_RTO_PARAMETERS layout or zero-retry sentinel does not match Windows SDK")
	}
}

func TestTCPMTRWindowsBoundOptionsAndDeadlineWithoutCompletion(t *testing.T) {
	for _, tc := range []struct {
		address       string
		level, option int
	}{
		{"127.0.0.1", syscall.IPPROTO_IP, syscall.IP_TTL},
		{"::1", syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS},
	} {
		t.Run(tc.address, func(t *testing.T) {
			address := net.IPAddr{IP: net.ParseIP(tc.address)}
			socket, err := openTCPMTRSocket(address, 7)
			if err != nil {
				t.Fatal(err)
			}
			defer syscall.Closesocket(socket)
			// Optional tuning must not invalidate the per-hop settings. The
			// production path rechecks these immediately before event setup.
			if err := configureTCPMTRSYNRetries(socket, 1000); err != nil {
				t.Logf("optional SYN retry tuning unavailable: %v", err)
			}
			if err := verifyTCPMTRHopOptions(socket, address, 7); err != nil {
				t.Fatal(err)
			}
			if flag, err := syscall.GetsockoptInt(socket, syscall.IPPROTO_TCP, tcpFailConnectOnICMP); err != nil || flag == 0 {
				t.Fatalf("bound socket lost fail-on-ICMP: flag=%d err=%v", flag, err)
			}
			if ttl, err := syscall.GetsockoptInt(socket, tc.level, tc.option); err != nil || ttl != 7 {
				t.Fatalf("bound socket lost TTL/hop limit: TTL=%d err=%v", ttl, err)
			}
			// No connect was submitted: a zero SO_ERROR must not fabricate a
			// successful endpoint response or a router address.
			r := finishTCPMTRDeadline(socket, address, 7, time.Now())
			if r.Status != model.StatusTimeout || r.TCPStatus != "timeout" || r.Destination || r.Address != "" || !strings.Contains(r.Error, "delivered by Windows") {
				t.Fatalf("zero socket error without a connection became success: %+v", r)
			}
		})
	}
	if r := finishTCPMTRDeadline(syscall.InvalidHandle, net.IPAddr{IP: net.ParseIP("127.0.0.1")}, 1, time.Now()); r.Status != model.StatusLocalError {
		t.Fatalf("failed socket-state query became network loss: %+v", r)
	}
}

func TestTCPMTRWindowsDeadlineDoesNotInferSuccessFromPeerAddress(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	address := net.IPAddr{IP: net.ParseIP("127.0.0.1")}
	socket, err := openTCPMTRSocket(address, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Closesocket(socket)
	started := time.Now()
	if err := syscall.Connect(socket, &syscall.SockaddrInet4{Port: listener.Addr().(*net.TCPAddr).Port, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := syscall.Getpeername(socket); err != nil {
		t.Fatal(err)
	}
	// This helper is the path for a probe without an observed completion.
	// Even a retrievable peer address must not stand in for FD_CONNECT.
	r := finishTCPMTRDeadline(socket, address, 1, started)
	if r.Status != model.StatusTimeout || r.Destination || r.Address != "" {
		t.Fatalf("peer address was used instead of connect completion: %+v", r)
	}
}

// Runs on the Windows CI/smoke host, without elevation or external traffic.
func TestTCPMTRWindowsLoopbackOpenAndRefused(t *testing.T) {
	for _, tc := range []struct{ network, address string }{{"tcp4", "127.0.0.1"}, {"tcp6", "::1"}} {
		t.Run(tc.network, func(t *testing.T) {
			listener, err := net.Listen(tc.network, net.JoinHostPort(tc.address, "0"))
			if err != nil {
				if tc.network == "tcp6" {
					t.Skipf("IPv6 loopback unavailable: %v", err)
				}
				t.Fatal(err)
			}
			defer listener.Close()
			address := net.IPAddr{IP: net.ParseIP(tc.address)}
			port := listener.Addr().(*net.TCPAddr).Port
			if err := CheckTCPMTRSupport(address); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"connected", "refused"} {
				r := ProbeTCP(context.Background(), address, port, 1, time.Second)
				if r.Status != model.StatusReply || r.TCPStatus != want || !r.Destination || r.Address != tc.address {
					t.Fatalf("loopback wanted %s: %+v", want, r)
				}
				listener.Close()
			}
		})
	}
}

func TestTCPMTRWindowsCanceledBeforeSocket(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := ProbeTCP(ctx, net.IPAddr{IP: net.ParseIP("192.0.2.1")}, 443, 1, time.Second)
	if r.Status != model.StatusCanceled || r.TCPStatus != "canceled" || r.Address != "" {
		t.Fatalf("cancellation did not stop the TCP probe before socket setup: %+v", r)
	}
}
