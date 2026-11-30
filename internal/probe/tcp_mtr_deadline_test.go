package probe

import (
	"errors"
	"testing"

	"mtr4win/internal/model"
)

func TestTCPMTRPendingSocketCannotBecomeEndpointAtDeadline(t *testing.T) {
	for _, target := range []string{"203.0.113.80", "2001:db8::80"} {
		t.Run(target, func(t *testing.T) {
			// The application already knows/has associated the remote address,
			// but its connect is still pending and SO_ERROR reports zero. The
			// injected completion must never run on that evidence alone.
			completionCalls := 0
			r := tcpMTRPendingDeadline(1, 0, nil, func(int) model.ProbeResult {
				completionCalls++
				return model.ProbeResult{TTL: 1, Status: model.StatusReply, TCPStatus: "connected", Address: target, Destination: true}
			})
			if completionCalls != 0 || r.Status != model.StatusTimeout || r.TCPStatus != "timeout" || r.Destination || r.Address != "" || r.RTT != 0 {
				t.Fatalf("pending connect fabricated a TTL1 endpoint: calls=%d result=%+v", completionCalls, r)
			}
		})
	}
}

func TestTCPMTRDeadlineKeepsNativeErrorsSeparateFromNoCompletion(t *testing.T) {
	for _, code := range []int{10061, 10065} {
		calls := 0
		r := tcpMTRPendingDeadline(3, code, nil, func(got int) model.ProbeResult {
			calls++
			if got != code {
				t.Fatalf("native error changed: got=%d want=%d", got, code)
			}
			return model.ProbeResult{TTL: 3, Status: model.StatusUnreachable, Error: "native error preserved"}
		})
		if calls != 1 || r.Status != model.StatusUnreachable || r.Error != "native error preserved" {
			t.Fatalf("actual native error was discarded: code=%d result=%+v", code, r)
		}
	}
	r := tcpMTRPendingDeadline(3, 10061, errors.New("socket-state query failed"), func(int) model.ProbeResult {
		t.Fatal("failed query supplied usable connection evidence")
		return model.ProbeResult{}
	})
	if r.Status != model.StatusLocalError || r.Destination || r.Address != "" {
		t.Fatalf("local query failure became a network observation: %+v", r)
	}
}
