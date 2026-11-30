package trace

import (
	"time"

	"mtr4win/internal/model"
)

// DemoSnapshot uses documentation-only addresses and is prominently marked so
// demonstrations and tests cannot be mistaken for actual customer evidence.
func DemoSnapshot(scenario string) model.Snapshot {
	start := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	o := DefaultOptions("example.net")
	o.MaxHops, o.Rounds = 7, 100
	s := model.Snapshot{Version: model.Version, Options: o, TargetIP: "203.0.113.80", Family: "IPv4",
		StartedAt: start, UpdatedAt: start.Add(100 * time.Second), Rounds: 100, Demo: true}
	tcp := false
	tcpRefused := false
	switch scenario {
	case "tcp_open", "tcp_healthy":
		tcp, scenario = true, "healthy"
	case "tcp_persistent_loss":
		tcp, scenario = true, "persistent_loss"
	case "tcp_refused":
		tcp, tcpRefused, scenario = true, true, "healthy"
	case "tcp_timeout":
		tcp, scenario = true, "unreachable"
	}
	if tcp {
		s.Options.TCPPort = 443
		s.TCPBackend = "demo"
	}
	addresses := []string{"192.0.2.1", "192.0.2.12", "198.51.100.1", "198.51.100.24", "198.51.100.51", "203.0.113.1", s.TargetIP}
	names := []string{"gateway.home.example", "access.isp.example", "core-a.isp.example", "transit-a.example", "transit-b.example", "edge.hosting.example", "server.example"}
	s.Hostnames = make(map[string]string, len(addresses))
	means := []float64{1.4, 4.2, 9.8, 14.1, 19.3, 23.8, 25.4}
	for i, addr := range addresses {
		s.Hostnames[addr] = names[i]
		h := model.HopStats{TTL: i + 1, Sent: 100, Received: 100, Addresses: []string{addr}, LastAddress: addr,
			LastStatus: model.StatusTTLExceeded, MinMS: means[i] - 0.7, AvgMS: means[i], MaxMS: means[i] + 2.4,
			LastMS: means[i] + 0.2, JitterMS: 0.8, RTTSamples: 100, FirstRound: 1, LastRound: 100}
		if i == 2 {
			h.Received, h.Timeouts, h.RTTSamples = 28, 72, 28
		}
		if scenario == "persistent_loss" && i >= 3 {
			h.Received, h.Timeouts, h.RTTSamples = 85, 15, 85
		}
		if i == len(addresses)-1 {
			h.LastStatus = model.StatusReply
			h.DestinationReplies = h.Received
			if tcp {
				h.LastTCPStatus = "connected"
				if tcpRefused {
					h.LastTCPStatus = "refused"
				}
			}
		}
		s.Hops = append(s.Hops, h)
	}
	if scenario == "persistent_loss" {
		// Keep this example stable so a first affected segment can be suggested;
		// the healthy demo separately demonstrates the intermediate rate limit.
		s.Hops[2].Received, s.Hops[2].Timeouts, s.Hops[2].RTTSamples = 100, 0, 100
	}
	s.Destination = s.Hops[len(s.Hops)-1]
	s.Destination.TTL = 255
	s.Destination.Addresses = append([]string(nil), s.Destination.Addresses...)
	if scenario == "unreachable" {
		delete(s.Hostnames, s.TargetIP)
		// A silent destination is not proof that the host is down. Each demo
		// contains observations from one selected probe protocol only.
		s.Hops[len(s.Hops)-1] = model.HopStats{TTL: 7, Sent: 100, Timeouts: 100,
			LastStatus: model.StatusTimeout, FirstRound: 1, LastRound: 100}
		s.Destination = model.HopStats{TTL: 255, Sent: 100, Timeouts: 100,
			LastStatus: model.StatusTimeout, FirstRound: 1, LastRound: 100}
	}
	if tcp {
		d := s.Destination
		status := "connected"
		if tcpRefused {
			status = "refused"
		}
		if scenario == "unreachable" {
			status = "timeout"
		}
		s.TCPStats = &model.TCPStats{Port: 443, Attempts: d.Sent, Timeouts: d.Timeouts,
			LastStatus: status, LastCheckedAt: s.UpdatedAt}
		if tcpRefused {
			s.TCPStats.Refused = d.DestinationReplies
		} else {
			s.TCPStats.Connected = d.DestinationReplies
			s.TCPStats.MinMS, s.TCPStats.AvgMS, s.TCPStats.MaxMS = d.MinMS, d.AvgMS, d.MaxMS
			s.TCPStats.LastMS, s.TCPStats.JitterMS, s.TCPStats.RTTSamples = d.LastMS, d.JitterMS, d.RTTSamples
		}
		s.TCP = &model.TCPResult{Port: 443, Status: status,
			RTT: time.Duration(d.LastMS * float64(time.Millisecond)), CheckedAt: s.UpdatedAt}
		if status == "timeout" {
			s.Hops[len(s.Hops)-1].LastTCPStatus = "timeout"
			s.Destination.LastTCPStatus = "timeout"
			s.TCP.Error = "TCP probe timed out; filtering or a path problem can look alike"
		} else if status == "refused" {
			s.TCP.Error = "The destination actively refused the TCP connection"
		}
		s.TCPStats.LastError = s.TCP.Error
	}
	return s
}
