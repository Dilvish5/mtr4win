//go:build windows

package probe

import (
	"errors"
	"syscall"
	"testing"
)

// These failing native calls verify that the wrapper preserves the original
// Winsock error instead of overwriting it with a second syscall's LastError.
func TestTCPMTREventErrorsPreserveWinsockCode(t *testing.T) {
	tcpMTRAPIOnce.Do(loadTCPMTRAPI)
	if tcpMTRAPIErr != nil {
		t.Fatal(tcpMTRAPIErr)
	}
	event, err := callTCPEventAPI(tcpMTRNative.createEvent, true)
	if err != nil {
		t.Fatal(err)
	}
	defer tcpMTRNative.closeEvent.Call(event)
	const notSocket = syscall.Errno(10038) // WSAENOTSOCK
	if _, err := callTCPEventAPI(tcpMTRNative.eventSelect, false, uintptr(syscall.InvalidHandle), event, fdConnect); !errors.Is(err, notSocket) {
		t.Fatalf("WSAEventSelect lost its native error: got %v, want %v", err, notSocket)
	}
	if _, err := readTCPNetworkEvents(syscall.InvalidHandle, event); !errors.Is(err, notSocket) {
		t.Fatalf("WSAEnumNetworkEvents lost its native error: got %v, want %v", err, notSocket)
	}
}
