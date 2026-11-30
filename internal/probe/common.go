package probe

import (
	"context"
	"errors"
	"net"
	"time"

	"mtr4win/internal/model"
)

func validateDestination(address net.IPAddr) error {
	if address.IP == nil || address.IP.To16() == nil {
		return errors.New("a resolved IPv4 or IPv6 address is required")
	}
	if address.IP.IsUnspecified() || address.IP.IsMulticast() || address.IP.Equal(net.IPv4bcast) {
		return errors.New("choose a unicast destination address")
	}
	if address.IP.To4() == nil && address.IP.IsLinkLocalUnicast() && address.Zone == "" {
		return errors.New("IPv6 link-local destinations require an interface zone, for example fe80::1%12")
	}
	if address.IP.To4() != nil && address.Zone != "" {
		return errors.New("interface zones are valid only for IPv6 destinations")
	}
	return nil
}

func timeoutMilliseconds(ctx context.Context, timeout time.Duration) (uint32, error) {
	if timeout <= 0 || timeout > 30*time.Second {
		return 0, errors.New("probe timeout must be greater than zero and at most 30 seconds")
	}
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return 0, context.DeadlineExceeded
		}
		if remaining < timeout {
			timeout = remaining
		}
	}
	ms := (timeout + time.Millisecond - 1) / time.Millisecond
	if ms < 1 {
		ms = 1
	}
	return uint32(ms), nil
}

func canceledResult(ttl int, err error) model.ProbeResult {
	return model.ProbeResult{TTL: ttl, Status: model.StatusCanceled, Error: err.Error()}
}

func classifyReply(ttl int, target net.IPAddr, reply rawReply) model.ProbeResult {
	r := model.ProbeResult{TTL: ttl, Status: model.StatusLocalError}
	if reply.status == ipRequestTimedOut {
		r.Status = model.StatusTimeout
		return r
	}
	// Resource/options/OS failures can be returned inside a reply structure.
	// They are not remote ICMP observations and must not affect loss counters.
	switch reply.status {
	case ipBufferTooSmall, ipNoResources, ipBadOption, ipHardwareError, ipBadRequest,
		ipBadRoute, ipOptionTooBig, ipBadDestination, ipScopeMismatch, ipGeneralFailure:
		r.Error = statusDescription(reply.status)
		return r
	}
	if reply.address.IP == nil || reply.address.IP.IsUnspecified() || reply.address.IP.IsMulticast() {
		r.Error = "Windows returned an ICMP response without a valid unicast responder address"
		return r
	}
	r.Address = reply.address.String()
	r.RTT = reply.rtt
	switch reply.status {
	case ipSuccess:
		r.Status = model.StatusReply
		r.Destination = reply.address.IP.Equal(target.IP)
	case ipTTLExpiredTransit:
		r.Status = model.StatusTTLExceeded
	case ipDestinationNetwork, ipDestinationHost, ipDestinationProtocol, ipDestinationPort,
		ipDestinationUnknown, ipPacketTooBig, ipTTLExpiredReassembly, ipParameterProblem,
		ipSourceQuench, ipTimeExceeded, ipBadHeader, ipUnknownNextHeader, ipICMPError:
		r.Status = model.StatusUnreachable
		r.Error = statusDescription(reply.status)
	default:
		r.Address = ""
		r.RTT = 0
		r.Error = statusDescription(reply.status)
	}
	return r
}
