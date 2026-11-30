//go:build !windows

package probe

import (
	"errors"
	"net"
)

func NewTCPMTRSession(address net.IPAddr, port int) (TCPMTRSession, error) {
	return nil, errors.New("TCP MTR with ICMP hop capture requires the Windows build; run mtr4win as administrator on Windows")
}
