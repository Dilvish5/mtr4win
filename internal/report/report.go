// Package report produces readable exports of measured routes and analysis.
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"mtr4win/internal/model"
)

func Text(s model.Snapshot, a model.Analysis) string {
	tcp := s.Options.TCPPort > 0
	protocol := "ICMP"
	if tcp {
		protocol = "TCP MTR"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "mtr4win %s | %s trace report\n", model.Version, protocol)
	if s.Demo {
		b.WriteString("DEMONSTRATION DATA — no network measurements were taken.\n")
	}
	fmt.Fprintf(&b, "Target: %s\nResolved address: %s (%s)\n", clean(s.Options.Target), orDash(s.TargetIP), orDash(s.Family))
	fmt.Fprintf(&b, "Started (UTC): %s\nSnapshot (UTC): %s\n", formatTime(s.StartedAt), formatTime(s.UpdatedAt))
	state := "Stopped / completed"
	if s.Running {
		state = "Running — exported snapshot only"
	}
	fmt.Fprintf(&b, "State: %s\nCompleted rounds: %d\n", state, s.Rounds)
	fmt.Fprintf(&b, "Settings: %s; max hops %d; interval %s minimum per round; timeout %s\n", protocol, s.Options.MaxHops, s.Options.Interval, s.Options.Timeout)
	if tcp {
		fmt.Fprintf(&b, "TCP destination port: %d\n", s.Options.TCPPort)
		writeTCPBackend(&b, s)
		b.WriteString("TCP SYN probes use increasing TTL/hop limits. Intermediate routers return ICMP Time Exceeded or other errors for those TCP probes; no ICMP echo probes or application payloads are sent.\n")
	}
	if s.Options.ResolveDNS {
		b.WriteString("Reverse DNS: enabled; resolved names are shown with their IP addresses. Missing PTR records keep the IP.\n")
	} else {
		b.WriteString("Reverse DNS: disabled; hop addresses are shown as IPs.\n")
	}
	b.WriteString("Sampling: sequential path discovery, then up to 8 concurrent probes through the discovered endpoint; rounds never overlap. One independent endpoint probe (hop limit 255) per round.\n")
	if s.Options.Rounds == 0 {
		b.WriteString("Requested rounds: until Stop\n")
	} else {
		fmt.Fprintf(&b, "Requested rounds: %d\n", s.Options.Rounds)
	}
	if s.RouteChanged {
		b.WriteString("Path variation: observed; different responders or destination hop counts may be mixed.\n")
	}
	if s.Error != "" {
		fmt.Fprintf(&b, "Run error: %s\n", clean(s.Error))
	}
	b.WriteString("\nANALYSIS\n")
	fmt.Fprintf(&b, "%s\n%s\n", clean(a.Title), clean(a.Summary))
	if a.Provisional {
		b.WriteString("Assessment is provisional; collect more samples.\n")
	}
	for _, f := range a.Findings {
		fmt.Fprintf(&b, "\n[%s] %s", strings.ToUpper(string(f.Severity)), clean(f.Title))
		if len(f.Hops) > 0 {
			fmt.Fprintf(&b, " (hops %s)", hopNumbers(f.Hops))
		}
		fmt.Fprintf(&b, "\n%s\n", clean(f.Detail))
	}
	b.WriteString("\nINDEPENDENT DESTINATION CHECK\n")
	fmt.Fprintf(&b, "Destination: %s\n", Responder(s, s.TargetIP))
	d := s.Destination
	if d.Sent == 0 {
		fmt.Fprintf(&b, "No valid endpoint probe samples; local errors: %d.\n", d.LocalErrors)
	} else {
		responseLabel := "Echo replies from destination"
		if tcp {
			responseLabel = "TCP responses from destination (accepted or refused)"
		}
		fmt.Fprintf(&b, "Sent: %d | %s: %d | No response: %d (%.1f%%) | Explicit unreachable: %d | Local errors: %d\n",
			d.Sent, responseLabel, d.DestinationReplies, d.Sent-d.Received, d.LossPercent(), d.Unreachable, d.LocalErrors)
		fmt.Fprintf(&b, "RTT milliseconds (any network response): last %s | average %s | best %s | worst %s | jitter %s\n",
			lastMetric(d), metric(d, d.AvgMS), metric(d, d.MinMS), metric(d, d.MaxMS), jitter(d))
		if d.Received > d.DestinationReplies+d.Unreachable {
			b.WriteString("Some endpoint probes received another ICMP response instead of a response from the selected destination.\n")
		}
	}
	if d.LastError != "" {
		fmt.Fprintf(&b, "Last observed endpoint error detail: %s\n", clean(d.LastError))
	}
	if tcp {
		writeTCPEndpoint(&b, s)
	}
	b.WriteString("\nPATH PROBES — ALL SAMPLED TTLs\n")
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprint(w, "Hop\t")
	if tcp {
		fmt.Fprint(w, "TCP port\t")
	}
	fmt.Fprintln(w, "Responder\tSent\tRecv\tNo reply %\tUnreach\tLocal err\tLast\tAvg\tBest\tWorst\tJitter\tStatus")
	for _, h := range s.Hops {
		address := Responder(s, h.LastAddress)
		loss := "-"
		if h.Sent > 0 {
			loss = fmt.Sprintf("%.1f", h.LossPercent())
		}
		status := string(h.LastStatus)
		if status == "" {
			status = "not sampled"
		}
		if h.DestinationReplies > 0 {
			if tcp {
				status += "; endpoint TCP response observed"
			} else {
				status += "; endpoint echo observed"
			}
		}
		if tcp && h.LastTCPStatus != "" {
			status += "; " + TCPStatus(h.LastTCPStatus)
		}
		fmt.Fprintf(w, "%d\t", h.TTL)
		if tcp {
			fmt.Fprintf(w, "%d\t", s.Options.TCPPort)
		}
		fmt.Fprintf(w, "%s\t%d\t%d\t%s\t%d\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n",
			clean(address), h.Sent, h.Received, loss, h.Unreachable, h.LocalErrors,
			lastMetric(h), metric(h, h.AvgMS), metric(h, h.MinMS), metric(h, h.MaxMS), jitter(h), status)
	}
	w.Flush()
	for _, h := range s.Hops {
		if len(h.Addresses) > 1 {
			responders := make([]string, len(h.Addresses))
			for i, address := range h.Addresses {
				responders[i] = Responder(s, address)
			}
			fmt.Fprintf(&b, "Hop %d responders: %s\n", h.TTL, strings.Join(responders, ", "))
		}
		if h.LocalErrors > 0 || h.Unreachable > 0 {
			fmt.Fprintf(&b, "Hop %d last observed error detail: %s\n", h.TTL, clean(h.LastError))
		}
	}
	b.WriteString("\nHOW TO READ THIS REPORT\n")
	b.WriteString("No reply % = probes without a network response / successfully issued probes. Local API errors and canceled probes are excluded. Explicit ICMP unreachable replies are shown separately and count as received responses.\n")
	b.WriteString("RTT values are milliseconds. Jitter is the mean absolute difference between consecutive responding probes; it is unavailable before two replies. A dash means no measurement, not zero latency.\n")
	if s.Options.ResolveDNS {
		b.WriteString("PTR hostnames are descriptive labels from the system DNS resolver, not verified router identities or evidence of provider responsibility. DNS failures do not count as probe loss.\n")
	}
	b.WriteString("A router may limit, filter or deprioritize replies while forwarding traffic normally. Loss or high RTT at one intermediate hop alone does not establish a forwarding problem.\n")
	if tcp {
		b.WriteString("TCP refusal/reset is a response, not loss; it does not establish an open service. TCP timeout can come from filtering, the destination or either direction of the path. Probe attempts may include TCP retransmissions, so No reply % is not individual TCP packet loss and timings are not necessarily a single-packet RTT.\n")
		b.WriteString("Different TCP source ports may select different ECMP paths. Stable visible responder addresses do not prove that every probe followed an identical path. Fault localization is a possible segment to investigate, never proof of the exact faulty router.\n")
	} else {
		b.WriteString("ICMP endpoint nonresponses can come from rate limiting, filtering, the destination or either direction of the path. ICMP data alone cannot prove TCP/UDP application loss, identify the faulty router, or assign provider responsibility.\n")
	}
	b.WriteString("Traceroute responses may follow asymmetric return paths. Different responding IPs at one TTL may be load balancing rather than a route change. These samples are not a single packet's path.\n")
	b.WriteString("Discovery stops at the first destination response; later rounds keep that terminal TTL through ordinary timeouts. A TTL-exceeded response there triggers extension. After 10 consecutive rounds with a silent known terminal and an independently replying endpoint, a bounded tail retry checks for a longer route; silence alone does not mark a route change. Without a discovered endpoint, the responding prefix plus one silent TTL is sampled; the remaining tail is retried sequentially every 10 rounds or when endpoint responses first appear.\n")
	b.WriteString("All sampled TTL observations are retained, including earlier observations after path changes. Different sent counts can reflect adaptive discovery. Unprobed tail rows are omitted. Results apply only to this address, protocol and time window.\n")
	return strings.ReplaceAll(b.String(), "\n", "\r\n")
}

func JSON(s model.Snapshot, a model.Analysis) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetIndent("", "  ")
	e.SetEscapeHTML(false)
	data := struct {
		Schema      string         `json:"schema"`
		Observation model.Snapshot `json:"observation"`
		Analysis    model.Analysis `json:"analysis"`
	}{"mtr4win-report-v1", s, a}
	if err := e.Encode(data); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Responder formats a display label while preserving the measured IP. It is
// shared by the GUI and text export; analysis always uses the original address.
func Responder(s model.Snapshot, address string) string {
	if address == "" {
		return "*"
	}
	if s.Options.ResolveDNS {
		if name := clean(s.Hostnames[address]); name != "" {
			return name + " (" + clean(address) + ")"
		}
	}
	return clean(address)
}

func metric(h model.HopStats, v float64) string {
	if h.RTTSamples == 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f", v)
}

func lastMetric(h model.HopStats) string {
	if h.LastStatus == model.StatusTimeout || h.LastStatus == model.StatusLocalError || h.LastStatus == model.StatusCanceled {
		return "-"
	}
	return metric(h, h.LastMS)
}

func jitter(h model.HopStats) string {
	if h.RTTSamples < 2 {
		return "-"
	}
	return fmt.Sprintf("%.1f", h.JitterMS)
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return clean(s)
}

// Keep untrusted target names and error strings from injecting extra report
// rows or terminal control sequences. JSON uses its standard escaping rules.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 127 {
			return ' '
		}
		return r
	}, s)
}

func hopNumbers(hops []int) string {
	parts := make([]string, len(hops))
	for i, hop := range hops {
		parts[i] = fmt.Sprint(hop)
	}
	return strings.Join(parts, ", ")
}
