//go:build !windows

package probe

import (
	"context"
	"errors"
	"net"
	"time"

	"mtr4win/internal/model"
)

func CheckTCPMTRSupport(address net.IPAddr) error {
	return errors.New("TCP MTR requires the Windows build on Windows 10 version 2004 (build 19041) or newer")
}

func ProbeTCP(ctx context.Context, address net.IPAddr, port, ttl int, timeout time.Duration) model.ProbeResult {
	if err := ctx.Err(); err != nil {
		r := canceledResult(ttl, err)
		r.TCPStatus = "canceled"
		return r
	}
	return model.ProbeResult{TTL: ttl, Status: model.StatusLocalError, TCPStatus: "local_error", Error: CheckTCPMTRSupport(address).Error()}
}
