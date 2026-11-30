package report

import (
	"fmt"
	"strings"

	"mtr4win/internal/model"
)

func writeTCPBackend(b *strings.Builder, s model.Snapshot) {
	switch s.TCPBackend {
	case "raw-icmp":
		b.WriteString("TCP backend: raw-icmp — TCP sockets with a session-scoped raw ICMP/ICMPv6 receiver.\n")
		b.WriteString("The raw receiver requires administrator privileges. It receives router errors without sending ICMP echo requests; no packet-capture driver is used.\n")
	case "injected":
		b.WriteString("TCP backend: injected — test probe implementation; no native receiver is claimed.\n")
	case "demo":
		b.WriteString("TCP backend: demo — synthetic observations; no receiver was opened.\n")
	default:
		if s.Destination.Sent == 0 && len(s.Hops) == 0 {
			b.WriteString("TCP backend: not initialized. Live TCP MTR requires a raw ICMP receiver and administrator privileges; no fallback mode is used.\n")
		} else {
			fmt.Fprintf(b, "TCP backend: %s\n", orDash(s.TCPBackend))
		}
	}
}

// The route table is based on all per-TTL TCP probes. These connection
// outcomes describe only the separate full-hop-limit destination probes.
func writeTCPEndpoint(b *strings.Builder, s model.Snapshot) {
	if t := s.TCPStats; t != nil {
		fmt.Fprintf(b, "TCP port %d endpoint outcomes: attempts %d | connected %d | refused %d | timed out %d | network errors %d | local errors %d\n",
			s.Options.TCPPort, t.Attempts, t.Connected, t.Refused, t.Timeouts, t.NetworkErrors, t.LocalErrors)
		if t.Attempts == 0 && t.LastStatus == "" {
			b.WriteString("No TCP endpoint outcome was measured.\n")
		} else {
			fmt.Fprintf(b, "Latest TCP outcome: %s | Checked (UTC): %s\n", TCPStatus(t.LastStatus), formatTime(t.LastCheckedAt))
		}
		if t.LastError != "" {
			fmt.Fprintf(b, "Last TCP error detail: %s\n", clean(t.LastError))
		}
		b.WriteString("Refused connections count as endpoint responses. Connected means TCP establishment succeeded; application health is not tested.\n")
	}
}

// TCPStatus is shared by the native table and exported reports.
func TCPStatus(status string) string {
	switch status {
	case "connected":
		return "Open"
	case "refused":
		return "Refused"
	case "timeout":
		return "Timeout"
	case "icmp_error":
		return "Network error"
	case "local_error":
		return "Local error"
	case "canceled":
		return "Canceled"
	default:
		return "Waiting"
	}
}
