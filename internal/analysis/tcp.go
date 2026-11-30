package analysis

import (
	"fmt"

	"mtr4win/internal/model"
)

func tcpDestinationAnalysis(s model.Snapshot) model.Analysis {
	d := s.Destination
	n := max(0, d.Sent)
	replies := clamp(d.DestinationReplies, 0, n)
	port := s.Options.TCPPort
	a := model.Analysis{
		Title:    fmt.Sprintf("Waiting for TCP MTR to port %d", port),
		Summary:  "Start a TCP trace to measure each hop and the destination independently.",
		Severity: model.SeverityInfo, Provisional: n < MinimumSamples,
	}
	if n == 0 {
		return a
	}
	switch {
	case replies == n && n < MinimumSamples:
		a.Title = "Collecting TCP destination samples"
		a.Summary = fmt.Sprintf("The destination responded to %d of %d TCP probes to port %d. Both accepted and refused connections are responses. Continue collecting samples to compare the hop pattern.", replies, n, port)
	case replies == n:
		a.Title = "No destination TCP probe nonresponse observed"
		a.Summary = fmt.Sprintf("All %d independent probes to TCP port %d received a destination response. A refusal also establishes a response; this does not guarantee that the port is open or the application is healthy.", n, port)
		a.Severity = model.SeverityGood
	case replies == 0:
		a.Title = "Destination has not answered the TCP probes"
		a.Summary = fmt.Sprintf("No destination TCP response after %d independent probes to port %d. Filtering, the destination, forward or return paths, and hop-limit exhaustion can look alike. Intermediate router replies are separate evidence.", n, port)
		if n >= MinimumSamples {
			a.Severity = model.SeverityWarning
		}
	default:
		a.Title = "Destination TCP probe replies are missing"
		a.Summary = fmt.Sprintf("%d of %d independent probes to port %d received no TCP response from the destination (%.1f%%). Compare the hop pattern below; these are unanswered probe attempts, not a measurement of individual TCP packet loss.", n-replies, n, port, 100*float64(n-replies)/float64(n))
		if n >= MinimumSamples {
			a.Severity = model.SeverityWarning
		}
	}
	return a
}

// Port state supplements route evidence; a reset/refusal is never a timeout.
func addTCPContext(a *model.Analysis, s model.Snapshot) {
	if t := s.TCPStats; t != nil {
		if t.Connected > 0 {
			a.Findings = append(a.Findings, model.Finding{
				Code: "tcp_port_open", Severity: model.SeverityInfo,
				Title:  fmt.Sprintf("TCP port %d accepted connections", s.Options.TCPPort),
				Detail: fmt.Sprintf("%d independent endpoint attempts completed a TCP connection. No application payload or TLS handshake was sent; acceptance alone does not verify application health.", t.Connected),
			})
		}
		if t.Refused > 0 {
			a.Findings = append(a.Findings, model.Finding{
				Code: "tcp_refused", Severity: model.SeverityWarning,
				Title:  fmt.Sprintf("TCP port %d returned refusals", s.Options.TCPPort),
				Detail: fmt.Sprintf("%d independent endpoint attempts were actively refused. These count as received TCP responses, not loss. The service may be closed or a host/firewall may reject connections; the refusal does not identify a faulty intermediate router.", t.Refused),
			})
			if t.Connected == 0 && s.Destination.Sent > 0 && s.Destination.DestinationReplies == s.Destination.Sent {
				a.Title = fmt.Sprintf("TCP port %d responds but rejects connections", s.Options.TCPPort)
				a.Summary = fmt.Sprintf("All %d independent TCP probes received responses, but the connection attempts were refused. The port may be closed or actively rejected; this is not destination packet loss.", s.Destination.Sent)
				a.Severity = model.SeverityWarning
			}
		}
	}
	scope := "TCP SYN probes use increasing TTL/hop limits. Routers return ICMP Time Exceeded; the endpoint may accept or refuse TCP. No ICMP echo probes are sent. Probe timings may include TCP retransmissions, and changing TCP source ports can select different ECMP paths. A suggested segment is an investigation boundary, not proof of the exact faulty device."
	if s.TCPBackend == "raw-icmp" {
		scope += " This run uses a raw ICMP receiver to match router replies; opening it requires administrator privileges, without a packet-capture driver."
	}
	a.Findings = append(a.Findings, model.Finding{
		Code: "tcp_mtr_scope", Severity: model.SeverityInfo,
		Title:  "TCP MTR measures each TTL toward the selected port",
		Detail: scope,
	})
}

// This is an observation about path visibility, not a statistical fault
// location. A few repeated endpoint responses suffice, but unsampled rows and
// local errors alone must not be described as unanswered intermediate probes.
func tcpHopsUnobserved(s model.Snapshot, hops []model.HopStats) (model.Finding, bool) {
	d := s.Destination
	if d.Sent < 3 || d.DestinationReplies != d.Sent {
		return model.Finding{}, false
	}
	terminalTTL := 0
	for _, h := range hops {
		if h.DestinationReplies > 0 && (terminalTTL == 0 || h.TTL < terminalTTL) {
			terminalTTL = h.TTL
		}
	}
	if terminalTTL <= 1 {
		return model.Finding{}, false
	}
	var silentTTLs []int
	for _, h := range hops {
		if h.TTL <= 0 || h.TTL >= terminalTTL {
			continue
		}
		if h.Received > 0 || len(h.Addresses) > 0 || h.LastAddress != "" {
			return model.Finding{}, false
		}
		if h.Sent > 0 && h.Timeouts > 0 {
			silentTTLs = append(silentTTLs, h.TTL)
		}
	}
	if len(silentTTLs) == 0 {
		return model.Finding{}, false
	}
	return model.Finding{
		Code: "tcp_hops_unobserved", Severity: model.SeverityInfo,
		Title:  "TCP destination responds, but intermediate hops are not visible",
		Detail: fmt.Sprintf("All %d independent TCP probes received a destination response, and the path reached it at TTL %d. No intermediate router replies were observed. The measured No reply counters describe unanswered TTL-limited probes; they do not prove forwarding loss. ICMP Time Exceeded replies to TCP probes may be filtered or rate-limited by routers or firewalls, or lost on the return path. No matching intermediate response reached the receiver. These observations do not distinguish the cause, so a fault location cannot be established.", d.Sent, terminalTTL),
		Hops:   silentTTLs,
	}, true
}
