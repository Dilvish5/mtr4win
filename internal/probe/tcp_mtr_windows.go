//go:build windows

package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"mtr4win/internal/model"
)

// Windows 10 version 2004 introduced these options for ordinary TCP sockets.
// The kernel returns the matching ICMP error's source/type/code on that socket.
// This avoids raw TCP injection, raw ICMP listeners, drivers and elevation.
// https://learn.microsoft.com/windows/win32/winsock/ipproto-tcp-socket-options
// https://learn.microsoft.com/windows/win32/api/ws2ipdef/ns-ws2ipdef-icmp_error_info
const (
	tcpFailConnectOnICMP = 18
	tcpICMPErrorInfo     = 19
	soError              = 0x1007
	fdConnect            = 0x10
	fdConnectBit         = 4
	wsaWouldBlock        = 10035
	wsaTimedOut          = 10060
	wsaConnRefused       = 10061
	wsaHostUnreachable   = 10065
	sioTCPInitialRTO     = 0x98000011
	tcpNoSYNRetransmits  = 0xfe
)

type tcpMTRAPI struct {
	createEvent, closeEvent, eventSelect, enumEvents *syscall.LazyProc
}

type tcpNetworkEvents struct {
	Events int32
	Errors [10]int32
}

// TCP_INITIAL_RTO_PARAMETERS in mstcpip.h: USHORT, UCHAR, then padding.
// Zero retransmissions is the special value 0xfe; zero selects system defaults.
type tcpInitialRTOParameters struct {
	Rtt                   uint16
	MaxSynRetransmissions uint8
	_                     uint8
}

var (
	tcpMTRAPIOnce sync.Once
	tcpMTRNative  tcpMTRAPI
	tcpMTRAPIErr  error
)

func loadTCPMTRAPI() {
	// Retain one WSAStartup reference for process lifetime, as Go's net package
	// does. Per-probe sockets/events are always closed before the call returns.
	var data syscall.WSAData
	if err := syscall.WSAStartup(0x202, &data); err != nil {
		tcpMTRAPIErr = fmt.Errorf("initialize Windows sockets: %w", err)
		return
	}
	kernel := syscall.NewLazyDLL("kernel32.dll")
	var directory [32768]uint16
	n, _, err := kernel.NewProc("GetSystemDirectoryW").Call(uintptr(unsafe.Pointer(&directory[0])), uintptr(len(directory)))
	if n == 0 || n >= uintptr(len(directory)) {
		tcpMTRAPIErr = fmt.Errorf("locate Windows system directory: %v", err)
		return
	}
	dll := syscall.NewLazyDLL(filepath.Join(syscall.UTF16ToString(directory[:n]), "ws2_32.dll"))
	tcpMTRNative = tcpMTRAPI{dll.NewProc("WSACreateEvent"), dll.NewProc("WSACloseEvent"),
		dll.NewProc("WSAEventSelect"), dll.NewProc("WSAEnumNetworkEvents")}
	for _, p := range []*syscall.LazyProc{tcpMTRNative.createEvent, tcpMTRNative.closeEvent, tcpMTRNative.eventSelect, tcpMTRNative.enumEvents} {
		if err := p.Find(); err != nil {
			tcpMTRAPIErr = fmt.Errorf("load Windows TCP event API %s: %w", p.Name, err)
			return
		}
	}
}

// Call captures the thread's native error before returning to Go. Use that
// value: a second Call to WSAGetLastError would clear LastError on entry to
// Go's Windows syscall trampoline, even with the goroutine locked to a thread.
func callTCPEventAPI(p *syscall.LazyProc, zeroIsError bool, args ...uintptr) (uintptr, error) {
	r, _, callErr := p.Call(args...)
	failed := int32(r) == -1
	if zeroIsError {
		failed = r == 0
	}
	if failed {
		if callErr == nil || callErr == syscall.Errno(0) {
			return r, errors.New("Windows sockets returned an error without an error code")
		}
		return r, callErr
	}
	return r, nil
}

func readTCPNetworkEvents(socket syscall.Handle, event uintptr) (tcpNetworkEvents, error) {
	// Keep the Go pointer typed until the actual syscall. Passing it through
	// the generic uintptr wrapper could otherwise lose stack/GC lifetime rules.
	var events tcpNetworkEvents
	r, _, callErr := tcpMTRNative.enumEvents.Call(uintptr(socket), event, uintptr(unsafe.Pointer(&events)))
	if int32(r) == -1 {
		if callErr == nil || callErr == syscall.Errno(0) {
			return events, errors.New("Windows sockets returned an error without an error code")
		}
		return events, callErr
	}
	return events, nil
}

func openTCPMTRSocket(address net.IPAddr, ttl int) (syscall.Handle, error) {
	if err := validateDestination(address); err != nil {
		return syscall.InvalidHandle, err
	}
	tcpMTRAPIOnce.Do(loadTCPMTRAPI)
	if tcpMTRAPIErr != nil {
		return syscall.InvalidHandle, tcpMTRAPIErr
	}
	family := syscall.AF_INET6
	if address.IP.To4() != nil {
		family = syscall.AF_INET
	}
	socket, err := syscall.Socket(family, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		return syscall.InvalidHandle, fmt.Errorf("open TCP probe socket: %w", err)
	}
	failed := true
	defer func() {
		if failed {
			syscall.Closesocket(socket)
		}
	}()
	syscall.CloseOnExec(socket)
	// Bind first so readback below checks options on the bound TCP socket,
	// rather than assuming that accepted pre-bind settings became effective.
	if family == syscall.AF_INET {
		err = syscall.Bind(socket, &syscall.SockaddrInet4{})
	} else {
		err = syscall.Bind(socket, &syscall.SockaddrInet6{})
	}
	if err != nil {
		return syscall.InvalidHandle, fmt.Errorf("bind TCP probe socket: %w", err)
	}
	if err := syscall.SetsockoptInt(socket, syscall.IPPROTO_TCP, tcpFailConnectOnICMP, 1); err != nil {
		return syscall.InvalidHandle, fmt.Errorf("TCP MTR requires Windows 10 version 2004 (build 19041) or newer and a socket provider supporting TCP_FAIL_CONNECT_ON_ICMP_ERROR: %w", err)
	}
	level, ttlOption := syscall.IPPROTO_IP, syscall.IP_TTL
	if family == syscall.AF_INET6 {
		level, ttlOption = syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS
	}
	if err := syscall.SetsockoptInt(socket, level, ttlOption, ttl); err != nil {
		return syscall.InvalidHandle, fmt.Errorf("set TCP probe TTL / hop limit: %w", err)
	}
	if err := verifyTCPMTRHopOptions(socket, address, ttl); err != nil {
		return syscall.InvalidHandle, err
	}
	// An abortive close releases successful probe connections immediately, as a
	// SYN probe would after recognizing SYN-ACK. No application data is sent.
	if err := syscall.SetsockoptLinger(socket, syscall.SOL_SOCKET, syscall.SO_LINGER, &syscall.Linger{Onoff: 1}); err != nil {
		return syscall.InvalidHandle, fmt.Errorf("configure TCP probe cleanup: %w", err)
	}
	failed = false
	return socket, nil
}

func verifyTCPMTRHopOptions(socket syscall.Handle, address net.IPAddr, ttl int) error {
	enabled, err := syscall.GetsockoptInt(socket, syscall.IPPROTO_TCP, tcpFailConnectOnICMP)
	if err != nil {
		return fmt.Errorf("verify TCP_FAIL_CONNECT_ON_ICMP_ERROR on the bound socket: %w", err)
	}
	if enabled == 0 {
		return errors.New("Windows did not enable TCP_FAIL_CONNECT_ON_ICMP_ERROR on the bound socket; TCP hop replies cannot be measured")
	}
	level, ttlOption := syscall.IPPROTO_IP, syscall.IP_TTL
	if address.IP.To4() == nil {
		level, ttlOption = syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS
	}
	actualTTL, err := syscall.GetsockoptInt(socket, level, ttlOption)
	if err != nil {
		return fmt.Errorf("verify TCP probe TTL / hop limit on the bound socket: %w", err)
	}
	if actualTTL != ttl {
		return fmt.Errorf("Windows kept TCP TTL / hop limit %d instead of requested %d; the probe was not sent", actualTTL, ttl)
	}
	return nil
}

func configureTCPMTRSYNRetries(socket syscall.Handle, timeoutMS uint32) error {
	// Windows may retry SYNs after RST before notifying a connect failure.
	// Disable retries to avoid turning an immediate refusal into a short probe
	// timeout. Keep the native initial timeout beyond our own deadline (which
	// is at most 30 seconds). This tuning is optional; required hop options are
	// verified separately and an unsupported ioctl never replaces probe results.
	// https://learn.microsoft.com/windows/win32/api/mstcpip/ns-mstcpip-tcp_initial_rto_parameters
	params := tcpInitialRTOParameters{
		Rtt:                   uint16(min(uint32(65534), max(uint32(1000), timeoutMS+1000))),
		MaxSynRetransmissions: tcpNoSYNRetransmits,
	}
	var returned uint32
	return syscall.WSAIoctl(socket, sioTCPInitialRTO, (*byte)(unsafe.Pointer(&params)),
		uint32(unsafe.Sizeof(params)), nil, 0, &returned, nil, 0)
}

// CheckTCPMTRSupport configures and closes a socket without connecting. A
// missing Windows feature is a local startup error, never synthetic hop loss.
func CheckTCPMTRSupport(address net.IPAddr) error {
	socket, err := openTCPMTRSocket(address, 1)
	if err == nil {
		syscall.Closesocket(socket)
	}
	return err
}

// ProbeTCP sends a normal TCP SYN toward the selected port with a controlled
// TTL. Routers' ICMP errors are received via TCP_ICMP_ERROR_INFO; no ICMP echo
// request is sent. Every probe owns one socket/event until all calls finish.
func ProbeTCP(ctx context.Context, address net.IPAddr, port, ttl int, timeout time.Duration) (result model.ProbeResult) {
	result = model.ProbeResult{TTL: ttl, Status: model.StatusLocalError, TCPStatus: "local_error"}
	if err := ctx.Err(); err != nil {
		return canceledTCPMTR(ttl, err)
	}
	if ttl < 1 || ttl > 255 || port < 1 || port > 65535 {
		result.Error = "TCP port must be 1–65535 and TTL / hop limit must be 1–255"
		return result
	}
	ms, err := timeoutMilliseconds(ctx, timeout)
	if err != nil {
		if ctx.Err() != nil {
			return canceledTCPMTR(ttl, ctx.Err())
		}
		result.Error = err.Error()
		return result
	}
	var remote syscall.Sockaddr
	if ip := address.IP.To4(); ip != nil {
		r := &syscall.SockaddrInet4{Port: port}
		copy(r.Addr[:], ip)
		remote = r
	} else {
		scope, err := zoneIndex(address.Zone)
		if err != nil {
			result.Error = err.Error()
			return result
		}
		r := &syscall.SockaddrInet6{Port: port, ZoneId: scope}
		copy(r.Addr[:], address.IP.To16())
		remote = r
	}
	socket, err := openTCPMTRSocket(address, ttl)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	if tuningErr := configureTCPMTRSYNRetries(socket, ms); tuningErr != nil {
		defer func() {
			if result.Status == model.StatusTimeout {
				result.Error += fmt.Sprintf("; optional Windows SYN-retry tuning was unavailable: %v", tuningErr)
			}
		}()
	}
	// Check after the last optional socket mutation as well. If a provider
	// changes required settings during tuning, do not send a misleading probe.
	if err := verifyTCPMTRHopOptions(socket, address, ttl); err != nil {
		syscall.Closesocket(socket)
		result.Error = fmt.Sprintf("TCP probe options changed during socket setup: %v", err)
		return result
	}
	// Close the socket first, while its selected event handle is still valid.
	event, err := callTCPEventAPI(tcpMTRNative.createEvent, true)
	if err != nil {
		syscall.Closesocket(socket)
		result.Error = fmt.Sprintf("create TCP completion event: %v", err)
		return result
	}
	defer tcpMTRNative.closeEvent.Call(event)
	defer syscall.Closesocket(socket)
	if _, err := callTCPEventAPI(tcpMTRNative.eventSelect, false, uintptr(socket), event, fdConnect); err != nil {
		result.Error = fmt.Sprintf("enable nonblocking TCP completion: %v", err)
		return result
	}
	if err := ctx.Err(); err != nil {
		return canceledTCPMTR(ttl, err)
	}
	start := time.Now()
	deadline := start.Add(time.Duration(ms) * time.Millisecond)
	err = syscall.Connect(socket, remote)
	if !errors.Is(err, syscall.Errno(wsaWouldBlock)) {
		return finishTCPMTR(socket, address, ttl, start, err)
	}
	for {
		if err := ctx.Err(); err != nil {
			return canceledTCPMTR(ttl, err)
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return finishTCPMTRDeadline(socket, address, ttl, start)
		}
		wait := min(25*time.Millisecond, remaining)
		waitMS := uint32((wait + time.Millisecond - 1) / time.Millisecond)
		state, err := syscall.WaitForSingleObject(syscall.Handle(event), waitMS)
		if err != nil {
			result.Error = fmt.Sprintf("wait for TCP response: %v", err)
			return result
		}
		if state == syscall.WAIT_TIMEOUT {
			continue
		}
		if state != syscall.WAIT_OBJECT_0 {
			result.Error = fmt.Sprintf("unexpected TCP completion wait result %d", state)
			return result
		}
		events, err := readTCPNetworkEvents(socket, event)
		if err != nil {
			result.Error = fmt.Sprintf("read TCP completion event: %v", err)
			return result
		}
		if events.Events&fdConnect == 0 {
			continue
		}
		var connectErr error
		if events.Errors[fdConnectBit] != 0 {
			connectErr = syscall.Errno(events.Errors[fdConnectBit])
		}
		return finishTCPMTR(socket, address, ttl, start, connectErr)
	}
}

func finishTCPMTRDeadline(socket syscall.Handle, address net.IPAddr, ttl int, started time.Time) model.ProbeResult {
	// Do not rely solely on the selected completion event at the deadline.
	// SO_ERROR may contain a completed connect failure; query ICMP error info
	// only after an actual WSAEHOSTUNREACH, as the Windows contract requires.
	code, err := syscall.GetsockoptInt(socket, syscall.SOL_SOCKET, soError)
	return tcpMTRPendingDeadline(ttl, code, err, func(code int) model.ProbeResult {
		return finishTCPMTR(socket, address, ttl, started, syscall.Errno(code))
	})
}

func canceledTCPMTR(ttl int, err error) model.ProbeResult {
	r := canceledResult(ttl, err)
	r.TCPStatus = "canceled"
	return r
}

func finishTCPMTR(socket syscall.Handle, address net.IPAddr, ttl int, started time.Time, connectErr error) model.ProbeResult {
	elapsed := time.Since(started)
	r := model.ProbeResult{TTL: ttl, Status: model.StatusLocalError, TCPStatus: "local_error"}
	if connectErr == nil || errors.Is(connectErr, syscall.Errno(wsaConnRefused)) {
		r.Status, r.Address, r.Destination, r.RTT = model.StatusReply, address.String(), true, elapsed
		r.TCPStatus = "connected"
		if connectErr != nil {
			r.TCPStatus = "refused"
			r.Error = "The TCP connection was actively refused; the port is closed or a firewall rejected it"
		}
		return r
	}
	if errors.Is(connectErr, syscall.Errno(wsaHostUnreachable)) {
		var info [tcpICMPInfoSize]byte
		size := int32(len(info))
		if err := syscall.Getsockopt(socket, syscall.IPPROTO_TCP, tcpICMPErrorInfo, &info[0], &size); err != nil {
			r.Error = fmt.Sprintf("TCP connect failed and Windows could not return the ICMP source: %v", err)
			return r
		}
		if size <= 0 || size > int32(len(info)) {
			r.Error = "TCP connect was unreachable without matching ICMP error information; no hop can be identified"
			return r
		}
		return decodeTCPICMPInfo(info[:size], address, ttl, elapsed)
	}
	if errors.Is(connectErr, syscall.Errno(wsaTimedOut)) {
		return tcpMTRTimeout(ttl)
	}
	r.Error = fmt.Sprintf("TCP probe could not be measured: %v", connectErr)
	return r
}
