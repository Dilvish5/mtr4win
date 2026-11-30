//go:build !windows

package probe

import (
	"context"
	"net"
	"time"

	"mtr4win/internal/model"
)

// The diagnostic core can be tested on other operating systems; real ICMP
// probing intentionally uses the Windows implementation only.
func Probe(ctx context.Context, address net.IPAddr, ttl int, timeout time.Duration) model.ProbeResult {
	if ctx.Err() != nil {
		return canceledResult(ttl, ctx.Err())
	}
	return model.ProbeResult{TTL: ttl, Status: model.StatusLocalError, Error: "ICMP tracing requires Windows 10 or later"}
}
