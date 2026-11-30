//go:build windows

package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"mtr4win/internal/model"
)

// The functions are called synchronously (Event and APC are NULL). This keeps
// all native pointers alive until Windows has completed the call, even when
// the caller cancels. A canceled call drains within its bounded timeout; no
// handle or buffer is freed while an OS request may still refer to it.
type nativeAPI struct {
	create4, create6, close, send4, send6 *syscall.LazyProc
}

var (
	apiOnce  sync.Once
	api      nativeAPI
	apiErr   error
	sequence atomic.Uint64
)

// IP_OPTION_INFORMATION32 is specified for ICMP on 64-bit Windows. No option
// data is supplied, so the 32-bit pointer stays zero. Extra trailing bytes keep
// the zero pointer safe for implementations that read the native-width form.
type echoOptions struct {
	TTL, TOS, Flags, OptionsSize byte
	OptionsData                  uint32
	Reserved                     uint64
}

// sockaddr_in6 differs from IPV6_ADDRESS_EX: the first two bytes are family.
type socketAddress6 struct {
	Family   uint16
	Port     uint16
	FlowInfo uint32
	Address  [16]byte
	ScopeID  uint32
}

func loadNativeAPI() {
	// kernel32.dll is a KnownDLL. IP Helper is loaded with an absolute System32
	// path so a DLL beside the portable EXE cannot replace it via search order.
	kernel := syscall.NewLazyDLL("kernel32.dll")
	getSystemDirectory := kernel.NewProc("GetSystemDirectoryW")
	if err := getSystemDirectory.Find(); err != nil {
		apiErr = fmt.Errorf("locate Windows system directory: %w", err)
		return
	}
	var directory [32768]uint16
	n, _, err := getSystemDirectory.Call(uintptr(unsafe.Pointer(&directory[0])), uintptr(len(directory)))
	if n == 0 || n >= uintptr(len(directory)) {
		apiErr = fmt.Errorf("read Windows system directory: %v", err)
		return
	}
	dll := syscall.NewLazyDLL(filepath.Join(syscall.UTF16ToString(directory[:n]), "iphlpapi.dll"))
	api = nativeAPI{
		create4: dll.NewProc("IcmpCreateFile"),
		create6: dll.NewProc("Icmp6CreateFile"),
		close:   dll.NewProc("IcmpCloseHandle"),
		send4:   dll.NewProc("IcmpSendEcho2"),
		send6:   dll.NewProc("Icmp6SendEcho2"),
	}
	for _, p := range []*syscall.LazyProc{api.create4, api.create6, api.close, api.send4, api.send6} {
		if err := p.Find(); err != nil {
			apiErr = fmt.Errorf("load Windows ICMP API %s: %w", p.Name, err)
			return
		}
	}
}

// Probe sends one ICMP echo request toward address with the supplied TTL/hop
// limit. A TTL response belongs to the responding router, not the target.
// No raw socket, administrator elevation, packet driver or shell is used.
func Probe(ctx context.Context, address net.IPAddr, ttl int, timeout time.Duration) model.ProbeResult {
	result := model.ProbeResult{TTL: ttl, Status: model.StatusLocalError}
	if ctx.Err() != nil {
		return canceledResult(ttl, ctx.Err())
	}
	if err := validateDestination(address); err != nil {
		result.Error = err.Error()
		return result
	}
	if ttl < 1 || ttl > 255 {
		result.Error = "TTL / hop limit must be between 1 and 255"
		return result
	}
	ms, err := timeoutMilliseconds(ctx, timeout)
	if err != nil {
		if ctx.Err() != nil {
			return canceledResult(ttl, ctx.Err())
		}
		result.Error = err.Error()
		return result
	}
	apiOnce.Do(loadNativeAPI)
	if apiErr != nil {
		result.Error = apiErr.Error()
		return result
	}

	isV4 := address.IP.To4() != nil
	create := api.create6
	if isV4 {
		create = api.create4
	}
	handle, _, callErr := create.Call()
	if handle == 0 || handle == ^uintptr(0) {
		result.Error = fmt.Sprintf("Windows could not open an ICMP handle: %v", callErr)
		return result
	}
	defer api.close.Call(handle)

	options := echoOptions{TTL: byte(ttl)}
	var payload [32]byte
	copy(payload[:], "mtr4win network probe")
	binary.LittleEndian.PutUint64(payload[24:], sequence.Add(1))
	// uint64 storage ensures native pointer alignment on both supported arches.
	// 4096 bytes exceeds header + payload + ICMP error + IO_STATUS_BLOCK needs.
	var replyStorage [512]uint64
	reply := unsafe.Slice((*byte)(unsafe.Pointer(&replyStorage[0])), len(replyStorage)*8)
	var count uintptr
	if isV4 {
		ip := address.IP.To4()
		count, _, callErr = api.send4.Call(handle, 0, 0, 0,
			uintptr(binary.LittleEndian.Uint32(ip)),
			uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)),
			uintptr(unsafe.Pointer(&options)), uintptr(unsafe.Pointer(&replyStorage[0])),
			uintptr(len(reply)), uintptr(ms))
	} else {
		scope, err := zoneIndex(address.Zone)
		if err != nil {
			result.Error = err.Error()
			return result
		}
		// An all-zero source lets Windows select the interface/address, as used
		// by the .NET Windows Ping implementation. Destination is sockaddr_in6.
		var source socketAddress6
		destination := socketAddress6{Family: 23, ScopeID: scope} // AF_INET6 = 23 on Windows.
		copy(destination.Address[:], address.IP.To16())
		count, _, callErr = api.send6.Call(handle, 0, 0, 0,
			uintptr(unsafe.Pointer(&source)), uintptr(unsafe.Pointer(&destination)),
			uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)),
			uintptr(unsafe.Pointer(&options)), uintptr(unsafe.Pointer(&replyStorage[0])),
			uintptr(len(reply)), uintptr(ms))
		runtime.KeepAlive(source)
		runtime.KeepAlive(destination)
	}
	runtime.KeepAlive(payload)
	runtime.KeepAlive(options)
	runtime.KeepAlive(replyStorage)
	if ctx.Err() != nil {
		return canceledResult(ttl, ctx.Err())
	}
	if count == 0 {
		var errno syscall.Errno
		if errors.As(callErr, &errno) && uint32(errno) == ipRequestTimedOut {
			result.Status = model.StatusTimeout
			return result
		}
		// No returned reply means no attributable remote response. In
		// particular, no-route, access denied and local stack failure must not
		// become "100% loss" assigned to an imagined hop.
		if errors.As(callErr, &errno) && uint32(errno) >= 11000 && uint32(errno) < 11100 {
			result.Error = statusDescription(uint32(errno))
		} else {
			result.Error = fmt.Sprintf("Windows ICMP request failed: %v", callErr)
		}
		return result
	}
	var decoded rawReply
	if isV4 {
		decoded, err = decodeIPv4Reply(reply)
	} else {
		decoded, err = decodeIPv6Reply(reply)
	}
	if err != nil {
		result.Error = err.Error()
		return result
	}
	// Preserve the input zone for an echo from a scoped target; it avoids any
	// display ambiguity between the sockaddr and IPV6_ADDRESS_EX scope fields.
	if address.Zone != "" && decoded.address.IP.Equal(address.IP) {
		decoded.address.Zone = address.Zone
	}
	return classifyReply(ttl, address, decoded)
}

func zoneIndex(zone string) (uint32, error) {
	if zone == "" {
		return 0, nil
	}
	if n, err := strconv.ParseUint(zone, 10, 32); err == nil && n != 0 {
		return uint32(n), nil
	}
	iface, err := net.InterfaceByName(zone)
	if err != nil || iface.Index <= 0 {
		return 0, fmt.Errorf("unknown IPv6 interface zone %q", zone)
	}
	return uint32(iface.Index), nil
}
