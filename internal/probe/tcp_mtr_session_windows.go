//go:build windows

package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"mtr4win/internal/model"
)

const (
	sioRoutingInterfaceQuery = 0xc8000014 // _WSAIORW(IOC_WS2, 20), ws2def.h.
	fdRead                   = 1
	wsaAccessDenied          = 10013
	wsaMessageSize           = 10040
	wsaNetworkUnreachable    = 10051
)

type windowsTCPMTRSession struct {
	address net.IPAddr
	port    int
	local   netip.Addr
	target  netip.Addr
	ipv6    bool
	raw     syscall.Handle
	event   uintptr
	demux   *tcpMTRDispatch

	mu          sync.Mutex
	closed      bool
	receiverErr error
	stop        chan struct{}
	receiverEnd chan struct{}
	probes      sync.WaitGroup
}

// NewTCPMTRSession opens a receive-only raw ICMP socket. Ordinary TCP sockets
// send the SYN probes; this path never sends ICMP echo or injects raw TCP and
// does not depend on TCP_FAIL_CONNECT_ON_ICMP_ERROR / TCP_ICMP_ERROR_INFO.
// Windows requires elevation to create the raw receive socket.
// https://learn.microsoft.com/windows/win32/winsock/tcp-ip-raw-sockets-2
func NewTCPMTRSession(address net.IPAddr, port int) (TCPMTRSession, error) {
	if err := validateDestination(address); err != nil {
		return nil, err
	}
	if port < 1 || port > 65535 {
		return nil, errors.New("TCP destination port must be 1–65535")
	}
	tcpMTRAPIOnce.Do(loadTCPMTRAPI)
	if tcpMTRAPIErr != nil {
		return nil, tcpMTRAPIErr
	}
	family, protocol := syscall.AF_INET, 1
	if address.IP.To4() == nil {
		family, protocol = syscall.AF_INET6, 58
	}
	raw, err := syscall.Socket(family, syscall.SOCK_RAW, protocol)
	if err != nil {
		if errors.Is(err, syscall.Errno(wsaAccessDenied)) {
			return nil, errors.New("TCP MTR needs an ICMP receive socket: Run as administrator, then start the trace again")
		}
		return nil, fmt.Errorf("open TCP MTR ICMP receive socket: %w", err)
	}
	syscall.CloseOnExec(raw)
	failed := true
	defer func() {
		if failed {
			syscall.Closesocket(raw)
		}
	}()
	local, err := tcpMTRRouteAddress(raw, address)
	if err != nil {
		return nil, err
	}
	bind, err := tcpMTRSockaddr(local, 0)
	if err != nil {
		return nil, err
	}
	if err := syscall.Bind(raw, bind); err != nil {
		return nil, fmt.Errorf("bind TCP MTR ICMP receiver to %s: %w", local, err)
	}
	// A burst of unrelated ICMP must not immediately crowd out matched quotes.
	// Buffer growth is optional: the provider's default remains usable.
	_ = syscall.SetsockoptInt(raw, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 256*1024)
	event, err := callTCPEventAPI(tcpMTRNative.createEvent, true)
	if err != nil {
		return nil, fmt.Errorf("create ICMP receive event: %w", err)
	}
	if _, err := callTCPEventAPI(tcpMTRNative.eventSelect, false, uintptr(raw), event, fdRead); err != nil {
		tcpMTRNative.closeEvent.Call(event)
		return nil, fmt.Errorf("enable nonblocking ICMP reception: %w", err)
	}
	target, _ := netip.AddrFromSlice(address.IP)
	s := &windowsTCPMTRSession{
		address: net.IPAddr{IP: append(net.IP(nil), address.IP...), Zone: address.Zone},
		port:    port, local: local, target: target.Unmap(), ipv6: family == syscall.AF_INET6,
		raw: raw, event: event, demux: newTCPMTRDispatch(),
		stop: make(chan struct{}), receiverEnd: make(chan struct{}),
	}
	failed = false
	go s.receive()
	return s, nil
}

// This query selects the local interface without sending a UDP datagram or
// creating a TCP connection. Both the receiver and all TCP probes bind to its
// concrete address; routes changing to a different local interface require a
// new session rather than silently mixing capture interfaces.
// https://learn.microsoft.com/windows/win32/winsock/winsock-ioctls
func tcpMTRRouteAddress(socket syscall.Handle, address net.IPAddr) (netip.Addr, error) {
	var output syscall.RawSockaddrAny
	var returned uint32
	var err error
	if ip := address.IP.To4(); ip != nil {
		input := syscall.RawSockaddrInet4{Family: syscall.AF_INET}
		copy(input.Addr[:], ip)
		err = syscall.WSAIoctl(socket, sioRoutingInterfaceQuery, (*byte)(unsafe.Pointer(&input)),
			uint32(unsafe.Sizeof(input)), (*byte)(unsafe.Pointer(&output)), uint32(unsafe.Sizeof(output)), &returned, nil, 0)
	} else {
		scope, scopeErr := zoneIndex(address.Zone)
		if scopeErr != nil {
			return netip.Addr{}, scopeErr
		}
		input := syscall.RawSockaddrInet6{Family: syscall.AF_INET6, Scope_id: scope}
		copy(input.Addr[:], address.IP.To16())
		err = syscall.WSAIoctl(socket, sioRoutingInterfaceQuery, (*byte)(unsafe.Pointer(&input)),
			uint32(unsafe.Sizeof(input)), (*byte)(unsafe.Pointer(&output)), uint32(unsafe.Sizeof(output)), &returned, nil, 0)
	}
	if err != nil {
		return netip.Addr{}, fmt.Errorf("select local interface for TCP MTR: %w", err)
	}
	local, err := tcpMTRRawAddress(&output, int32(returned))
	if err != nil || !validTCPICMPAddress(local) || local.Is6() != (address.IP.To4() == nil) {
		return netip.Addr{}, fmt.Errorf("Windows returned an invalid local route address for TCP MTR: %v", err)
	}
	return local, nil
}

func tcpMTRRawAddress(raw *syscall.RawSockaddrAny, size int32) (netip.Addr, error) {
	if size < 2 || size > int32(unsafe.Sizeof(*raw)) {
		return netip.Addr{}, errors.New("invalid socket address length")
	}
	switch raw.Addr.Family {
	case syscall.AF_INET:
		if size < int32(unsafe.Sizeof(syscall.RawSockaddrInet4{})) {
			return netip.Addr{}, errors.New("truncated IPv4 socket address")
		}
		a := (*syscall.RawSockaddrInet4)(unsafe.Pointer(raw))
		return netip.AddrFrom4(a.Addr), nil
	case syscall.AF_INET6:
		if size < int32(unsafe.Sizeof(syscall.RawSockaddrInet6{})) {
			return netip.Addr{}, errors.New("truncated IPv6 socket address")
		}
		a := (*syscall.RawSockaddrInet6)(unsafe.Pointer(raw))
		ip := netip.AddrFrom16(a.Addr)
		if a.Scope_id != 0 {
			ip = ip.WithZone(strconv.FormatUint(uint64(a.Scope_id), 10))
		}
		return ip, nil
	default:
		return netip.Addr{}, errors.New("unexpected socket address family")
	}
}

func tcpMTRSockaddr(address netip.Addr, port int) (syscall.Sockaddr, error) {
	if address.Is4() {
		return &syscall.SockaddrInet4{Addr: address.As4(), Port: port}, nil
	}
	scope, err := zoneIndex(address.Zone())
	if err != nil {
		return nil, err
	}
	return &syscall.SockaddrInet6{Addr: address.As16(), Port: port, ZoneId: scope}, nil
}

func (s *windowsTCPMTRSession) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.receiverErr
}

func (s *windowsTCPMTRSession) stopWithError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.receiverErr = err
	s.closed = true
	close(s.stop)
}

func (s *windowsTCPMTRSession) Close() error {
	s.stopWithError(nil)
	<-s.receiverEnd
	// Add is protected by the same mutex as closed, so no new probe can race
	// this Wait after shutdown starts. Every active probe checks stop within
	// its bounded event wait and owns/cleans its own TCP socket and event.
	s.probes.Wait()
	return s.Err()
}

func (s *windowsTCPMTRSession) receive() {
	defer close(s.receiverEnd)
	defer tcpMTRNative.closeEvent.Call(s.event)
	defer syscall.Closesocket(s.raw)
	buffer := make([]byte, 65535)
	for {
		select {
		case <-s.stop:
			return
		default:
		}
		err := s.receivePacket(buffer)
		if err == nil {
			continue
		}
		if errors.Is(err, syscall.Errno(wsaMessageSize)) {
			continue
		}
		if !errors.Is(err, syscall.Errno(wsaWouldBlock)) {
			s.stopWithError(fmt.Errorf("TCP MTR ICMP receive failed: %w", err))
			return
		}
		state, err := syscall.WaitForSingleObject(syscall.Handle(s.event), 25)
		if err != nil || (state != syscall.WAIT_OBJECT_0 && state != syscall.WAIT_TIMEOUT) {
			s.stopWithError(fmt.Errorf("TCP MTR ICMP receive wait failed (state %d): %v", state, err))
			return
		}
		if state == syscall.WAIT_OBJECT_0 {
			events, err := readTCPNetworkEvents(s.raw, s.event)
			if err != nil {
				s.stopWithError(fmt.Errorf("TCP MTR ICMP event failed: %w", err))
				return
			}
			if events.Events&fdRead != 0 && events.Errors[0] != 0 {
				s.stopWithError(fmt.Errorf("TCP MTR ICMP receive failed: %w", syscall.Errno(events.Errors[0])))
				return
			}
		}
	}
}

func (s *windowsTCPMTRSession) receivePacket(buffer []byte) error {
	// This socket is nonblocking. Keep the capture timestamp, parsing and
	// dispatch on one side of the probe's terminal-result barrier; release it
	// before any event wait so active probes can cancel and close promptly.
	s.demux.captureMu.Lock()
	defer s.demux.captureMu.Unlock()
	var from syscall.RawSockaddrAny
	fromLen := int32(unsafe.Sizeof(from))
	var received, flags uint32
	buf := syscall.WSABuf{Len: uint32(len(buffer)), Buf: &buffer[0]}
	// syscall.Recvfrom is an EWINDOWS stub. This generated wrapper invokes
	// the actual Winsock API, with typed buffers alive until it returns.
	err := syscall.WSARecvFrom(s.raw, &buf, 1, &received, &flags, &from, &fromLen, nil, nil)
	arrived := time.Now()
	if err != nil {
		return err
	}
	if received > uint32(len(buffer)) {
		return errors.New("ICMP receiver returned an invalid packet length")
	}
	if flags&0x8000 != 0 { // MSG_PARTIAL: never parse truncated datagrams.
		return nil
	}
	source, err := tcpMTRRawAddress(&from, fromLen)
	if err != nil {
		return nil
	}
	if packet, ok := parseTCPICMPPacket(buffer[:received], source, s.ipv6); ok {
		s.demux.deliver(packet, arrived)
	}
	return nil
}

func (s *windowsTCPMTRSession) stoppedResult(ttl int) model.ProbeResult {
	if err := s.Err(); err != nil {
		return model.ProbeResult{TTL: ttl, Status: model.StatusLocalError, TCPStatus: "local_error", Error: err.Error()}
	}
	return canceledTCPMTR(ttl, context.Canceled)
}

func (s *windowsTCPMTRSession) openProbeSocket(ttl int, timeoutMS uint32) (syscall.Handle, uint16, error, error) {
	family := syscall.AF_INET
	if s.ipv6 {
		family = syscall.AF_INET6
	}
	socket, err := syscall.Socket(family, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		return syscall.InvalidHandle, 0, nil, err
	}
	failed := true
	defer func() {
		if failed {
			syscall.Closesocket(socket)
		}
	}()
	syscall.CloseOnExec(socket)
	bind, err := tcpMTRSockaddr(s.local, 0)
	if err != nil {
		return syscall.InvalidHandle, 0, nil, err
	}
	if err := syscall.Bind(socket, bind); err != nil {
		return syscall.InvalidHandle, 0, nil, fmt.Errorf("bind TCP probe to capture interface: %w", err)
	}
	level, option := syscall.IPPROTO_IP, syscall.IP_TTL
	if s.ipv6 {
		level, option = syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS
	}
	if err := syscall.SetsockoptInt(socket, level, option, ttl); err != nil {
		return syscall.InvalidHandle, 0, nil, fmt.Errorf("set TCP probe TTL / hop limit: %w", err)
	}
	if err := syscall.SetsockoptLinger(socket, syscall.SOL_SOCKET, syscall.SO_LINGER, &syscall.Linger{Onoff: 1}); err != nil {
		return syscall.InvalidHandle, 0, nil, fmt.Errorf("configure TCP probe cleanup: %w", err)
	}
	tuningErr := configureTCPMTRSYNRetries(socket, timeoutMS)
	// Read back after every option mutation, including optional SYN tuning.
	actualTTL, err := syscall.GetsockoptInt(socket, level, option)
	if err != nil || actualTTL != ttl {
		return syscall.InvalidHandle, 0, nil, fmt.Errorf("verify TCP TTL / hop limit: got %d, requested %d, error %v; probe was not sent", actualTTL, ttl, err)
	}
	bound, err := syscall.Getsockname(socket)
	if err != nil {
		return syscall.InvalidHandle, 0, nil, fmt.Errorf("read TCP probe source port: %w", err)
	}
	var port int
	var local netip.Addr
	switch a := bound.(type) {
	case *syscall.SockaddrInet4:
		port, local = a.Port, netip.AddrFrom4(a.Addr)
	case *syscall.SockaddrInet6:
		port, local = a.Port, netip.AddrFrom16(a.Addr)
	}
	if port < 1 || port > 65535 || local != s.local.WithZone("") {
		return syscall.InvalidHandle, 0, nil, errors.New("TCP probe did not bind to the selected capture address and an ephemeral source port")
	}
	failed = false
	return socket, uint16(port), tuningErr, nil
}

func (s *windowsTCPMTRSession) Probe(ctx context.Context, ttl int, timeout time.Duration) (result model.ProbeResult) {
	result = model.ProbeResult{TTL: ttl, Status: model.StatusLocalError, TCPStatus: "local_error"}
	if err := ctx.Err(); err != nil {
		return canceledTCPMTR(ttl, err)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return s.stoppedResult(ttl)
	}
	s.probes.Add(1)
	s.mu.Unlock()
	defer s.probes.Done()
	if ttl < 1 || ttl > 255 {
		result.Error = "TCP TTL / hop limit must be 1–255"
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
	remoteIP := s.target
	if s.address.Zone != "" {
		remoteIP = remoteIP.WithZone(s.address.Zone)
	}
	remote, err := tcpMTRSockaddr(remoteIP, s.port)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	var socket syscall.Handle
	var event uintptr
	var pending *tcpMTRPendingProbe
	var tuningErr error
	for attempt := 0; attempt < tcpMTRPortAttempts; attempt++ {
		select {
		case <-s.stop:
			return s.stoppedResult(ttl)
		default:
		}
		if err := ctx.Err(); err != nil {
			return canceledTCPMTR(ttl, err)
		}
		var port uint16
		socket, port, tuningErr, err = s.openProbeSocket(ttl, ms)
		if err != nil {
			result.Error = err.Error()
			return result
		}
		event, err = callTCPEventAPI(tcpMTRNative.createEvent, true)
		if err == nil {
			_, err = callTCPEventAPI(tcpMTRNative.eventSelect, false, uintptr(socket), event, fdConnect)
		}
		if err != nil {
			syscall.Closesocket(socket)
			if event != 0 {
				tcpMTRNative.closeEvent.Call(event)
			}
			result.Error = fmt.Sprintf("configure TCP completion event: %v", err)
			return result
		}
		started := time.Now()
		key := tcpICMPProbeKey{Local: s.local.WithZone(""), Target: s.target, LocalPort: port, TargetPort: uint16(s.port)}
		pending, err = s.demux.register(key, ttl, started, started.Add(time.Duration(ms)*time.Millisecond))
		if err == nil {
			break
		}
		syscall.Closesocket(socket)
		tcpMTRNative.closeEvent.Call(event)
		if !errors.Is(err, errTCPMTRPortRecent) {
			result.Error = err.Error()
			return result
		}
	}
	if pending == nil {
		result.Error = "No safe TCP source port was available after 64 attempts; recent ports are reserved for 60 seconds to reject delayed ICMP replies"
		return result
	}
	defer tcpMTRNative.closeEvent.Call(event)
	defer syscall.Closesocket(socket)
	defer func() { s.demux.unregister(pending, time.Now()) }()
	defer func() {
		if tuningErr != nil && result.Status == model.StatusTimeout {
			result.Error += fmt.Sprintf("; optional SYN retry tuning unavailable: %v", tuningErr)
		}
	}()
	if err := ctx.Err(); err != nil {
		return canceledTCPMTR(ttl, err)
	}
	select {
	case <-s.stop:
		return s.stoppedResult(ttl)
	default:
	}
	// Registration precedes connect, so even the fastest router error can be
	// matched. A real connect completion is required for endpoint success.
	connectErr := syscall.Connect(socket, remote)
	if !errors.Is(connectErr, syscall.Errno(wsaWouldBlock)) {
		if r, ok := s.demux.takeCapturedReply(pending); ok {
			return r
		}
		if !tcpMTRAwaitRawError(connectErr) {
			return finishRawTCPMTR(s.address, ttl, pending.started, connectErr)
		}
	} else {
		connectErr = nil
	}
	for {
		if r, ok := s.demux.takeCapturedReply(pending); ok {
			return r
		}
		if err := ctx.Err(); err != nil {
			return canceledTCPMTR(ttl, err)
		}
		select {
		case <-s.stop:
			return s.stoppedResult(ttl)
		default:
		}
		remaining := time.Until(pending.deadline)
		if remaining <= 0 {
			code, queryErr := syscall.GetsockoptInt(socket, syscall.SOL_SOCKET, soError)
			if r, ok := s.demux.takeCapturedReply(pending); ok {
				return r
			}
			if code == 0 && queryErr == nil && connectErr != nil {
				return finishRawTCPMTR(s.address, ttl, pending.started, connectErr)
			}
			return tcpMTRPendingDeadline(ttl, code, queryErr, func(code int) model.ProbeResult {
				return finishRawTCPMTR(s.address, ttl, pending.started, syscall.Errno(code))
			})
		}
		wait := min(25*time.Millisecond, remaining)
		state, err := syscall.WaitForSingleObject(syscall.Handle(event), uint32((wait+time.Millisecond-1)/time.Millisecond))
		if r, ok := s.demux.takeCapturedReply(pending); ok {
			return r
		}
		if err != nil || (state != syscall.WAIT_OBJECT_0 && state != syscall.WAIT_TIMEOUT) {
			result.Error = fmt.Sprintf("TCP completion wait failed (state %d): %v", state, err)
			return result
		}
		if state == syscall.WAIT_TIMEOUT {
			continue
		}
		events, err := readTCPNetworkEvents(socket, event)
		if err != nil {
			result.Error = fmt.Sprintf("read TCP completion event: %v", err)
			return result
		}
		if events.Events&fdConnect == 0 {
			continue
		}
		connectErr = nil
		if events.Errors[fdConnectBit] != 0 {
			connectErr = syscall.Errno(events.Errors[fdConnectBit])
		}
		if r, ok := s.demux.takeCapturedReply(pending); ok {
			return r
		}
		if !tcpMTRAwaitRawError(connectErr) {
			return finishRawTCPMTR(s.address, ttl, pending.started, connectErr)
		}
	}
}

func tcpMTRAwaitRawError(err error) bool {
	return errors.Is(err, syscall.Errno(wsaHostUnreachable)) || errors.Is(err, syscall.Errno(wsaNetworkUnreachable)) || errors.Is(err, syscall.Errno(wsaTimedOut))
}

func finishRawTCPMTR(address net.IPAddr, ttl int, started time.Time, connectErr error) model.ProbeResult {
	if connectErr == nil || errors.Is(connectErr, syscall.Errno(wsaConnRefused)) {
		r := model.ProbeResult{TTL: ttl, Status: model.StatusReply, TCPStatus: "connected", Address: address.String(), Destination: true, RTT: time.Since(started)}
		if connectErr != nil {
			r.TCPStatus, r.Error = "refused", "The TCP connection was actively refused; the port is closed or a firewall rejected it"
		}
		return r
	}
	if errors.Is(connectErr, syscall.Errno(wsaTimedOut)) {
		return tcpMTRTimeout(ttl)
	}
	return model.ProbeResult{TTL: ttl, Status: model.StatusLocalError, TCPStatus: "local_error", Error: fmt.Sprintf("TCP connect failed without a matching captured ICMP quote; no responding hop can be identified: %v", connectErr)}
}
