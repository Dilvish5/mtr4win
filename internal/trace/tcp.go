package trace

import (
	"math"
	"time"

	"mtr4win/internal/model"
)

// tcpEndpointResult describes only the independent destination probe. A router's
// ICMP error is separate from port refusal, timeout, and a local API failure.
func tcpEndpointResult(port int, p model.ProbeResult) model.TCPResult {
	r := model.TCPResult{Port: port, RTT: p.RTT, Error: p.Error, CheckedAt: time.Now().UTC()}
	switch p.Status {
	case model.StatusReply:
		if p.Destination && (p.TCPStatus == "connected" || p.TCPStatus == "refused") {
			r.Status = p.TCPStatus
		} else {
			r.Status = "icmp_error"
			if r.Error == "" {
				r.Error = "A response did not establish the selected TCP endpoint"
			}
		}
	case model.StatusTTLExceeded, model.StatusUnreachable:
		r.Status = "icmp_error"
	case model.StatusTimeout:
		r.Status = "timeout"
	case model.StatusCanceled:
		r.Status = "canceled"
	default:
		r.Status = "local_error"
		if r.Error == "" {
			r.Error = "The TCP probe could not be measured"
		}
	}
	return r
}

func accumulateTCP(s *model.TCPStats, result model.TCPResult) {
	s.LastStatus = result.Status
	s.LastError = result.Error
	s.LastCheckedAt = result.CheckedAt
	switch result.Status {
	case "canceled":
		return
	case "local_error":
		s.LocalErrors++
		return
	case "refused":
		s.Attempts++
		s.Refused++
		return
	case "icmp_error":
		s.Attempts++
		s.NetworkErrors++
		return
	case "timeout":
		s.Attempts++
		s.Timeouts++
		return
	case "connected":
		s.Attempts++
		s.Connected++
	default:
		s.LocalErrors++
		s.LastStatus, s.LastError = "local_error", "unknown TCP connection outcome"
		return
	}
	ms := float64(result.RTT) / float64(time.Millisecond)
	if ms < 0 {
		return
	}
	n := s.RTTSamples
	if n == 0 {
		s.MinMS, s.MaxMS = ms, ms
	} else {
		s.MinMS = math.Min(s.MinMS, ms)
		s.MaxMS = math.Max(s.MaxMS, ms)
		delta := math.Abs(ms - s.LastMS)
		s.JitterMS += (delta - s.JitterMS) / float64(n)
	}
	s.RTTSamples++
	s.AvgMS += (ms - s.AvgMS) / float64(s.RTTSamples)
	s.LastMS = ms
}
