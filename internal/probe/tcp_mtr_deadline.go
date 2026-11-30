package probe

import (
	"fmt"

	"mtr4win/internal/model"
)

func tcpMTRTimeout(ttl int) model.ProbeResult {
	return model.ProbeResult{
		TTL: ttl, Status: model.StatusTimeout, TCPStatus: "timeout",
		Error: "No TCP completion or matching ICMP response was delivered by Windows before the probe deadline",
	}
}

// tcpMTRPendingDeadline is used only when no connect completion was observed.
// SO_ERROR==0 means no pending error, not a completed TCP handshake. A known
// remote address is also not completion evidence: getpeername requires an
// already-connected socket. Only connect success or FD_CONNECT success may
// establish an open endpoint; a concrete refusal is a separate response.
func tcpMTRPendingDeadline(ttl, socketError int, queryError error, nativeFailure func(int) model.ProbeResult) model.ProbeResult {
	if queryError != nil {
		return model.ProbeResult{TTL: ttl, Status: model.StatusLocalError, TCPStatus: "local_error", Error: fmt.Sprintf("read pending TCP socket error at probe deadline: %v", queryError)}
	}
	if socketError != 0 {
		return nativeFailure(socketError)
	}
	return tcpMTRTimeout(ttl)
}
