// Package analysis interprets observations, not routers' intent. In particular,
// Probe nonresponse is not automatically application-packet loss. Routers are
// allowed to limit their own ICMP replies (RFC 1812 4.3.2.8, RFC 4443 2.4(f)).
package analysis

import (
	"fmt"
	"math"
	"sort"

	"mtr4win/internal/model"
)

// MinimumSamples is a practical floor for useful initial interpretation. It is
// not a guarantee of statistical certainty or a replacement for a longer run.
const MinimumSamples = 30

// Analyze applies the same conservative route comparisons to ICMP and TCP MTR.
// Independent full-hop-limit probes provide destination evidence; the last
// responding intermediate hop is never substituted for the destination.
func Analyze(s model.Snapshot) model.Analysis {
	tcp := s.Options.TCPPort > 0
	d := s.Destination
	n := max(0, d.Sent)
	echoes := clamp(d.DestinationReplies, 0, n)
	missingEchoes := n - echoes
	a := model.Analysis{
		Title:       "Waiting for destination probes",
		Summary:     "Start a trace to measure the path and the destination separately.",
		Severity:    model.SeverityInfo,
		Provisional: n < MinimumSamples,
	}
	if tcp {
		a = tcpDestinationAnalysis(s)
	} else if n > 0 {
		switch {
		case echoes == n && n < MinimumSamples:
			a.Title = "Collecting destination samples"
			a.Summary = fmt.Sprintf("The destination answered %d of %d ICMP probes so far. Keep running for at least %d valid probes before interpreting the pattern.", echoes, n, MinimumSamples)
		case echoes == n:
			a.Title = "No destination ICMP loss observed"
			a.Summary = fmt.Sprintf("All %d independent destination probes received an echo reply. This describes ICMP during this run; it does not guarantee that an application or every route is healthy.", n)
			a.Severity = model.SeverityGood
		case echoes == 0:
			a.Title = "Destination has not answered ICMP"
			a.Summary = fmt.Sprintf("No destination echo reply after %d full-hop-limit probes. Filtering, a path failure, local connectivity or hop-limit exhaustion can look alike. The last visible hop is not automatically the fault.", n)
			if n >= MinimumSamples {
				a.Severity = model.SeverityWarning
			}
		default:
			a.Title = "Destination ICMP replies are missing"
			a.Summary = fmt.Sprintf("%d of %d destination probes received no echo reply (%.1f%%). Packet loss, ICMP filtering/rate limiting and return-path behavior are possible; application-packet loss is not proven.", missingEchoes, n, 100*float64(missingEchoes)/float64(n))
			if n >= MinimumSamples {
				a.Severity = model.SeverityWarning
			}
		}
	}

	hops := append([]model.HopStats(nil), s.Hops...)
	sort.SliceStable(hops, func(i, j int) bool { return hops[i].TTL < hops[j].TTL })
	localErrors := max(0, d.LocalErrors)
	for _, h := range hops {
		localErrors += max(0, h.LocalErrors)
	}
	if localErrors > 0 {
		a.Provisional = true
		if a.Severity == model.SeverityGood {
			a.Severity = model.SeverityInfo
		}
		a.Findings = append(a.Findings, model.Finding{
			Code: "local_probe_errors", Severity: model.SeverityWarning,
			Title:  "Some probes could not be measured locally",
			Detail: fmt.Sprintf("%d probe calls failed locally. These calls are excluded from sent/loss statistics, and their results cannot locate a network fault. Check the local adapter, IP-family connectivity and the reported Windows error.", localErrors),
		})
		if n == 0 {
			a.Title = "Destination measurements are unavailable"
			a.Summary = "No valid destination probe has been recorded. Local probe errors are not counted as network packet loss."
			a.Severity = model.SeverityWarning
		}
	}
	if s.Error != "" {
		a.Findings = append(a.Findings, model.Finding{Code: "run_error", Severity: model.SeverityError, Title: "Trace could not complete", Detail: s.Error})
		if n == 0 {
			a.Title = "Trace could not start"
			a.Summary = s.Error
			a.Severity = model.SeverityError
			a.Provisional = false
		}
	}
	if n > 0 && n < MinimumSamples {
		a.Findings = append(a.Findings, model.Finding{
			Code: "insufficient_samples", Severity: model.SeverityInfo,
			Title:  "Early result: collect more samples",
			Detail: fmt.Sprintf("Only %d valid destination probes are available. At least %d are required before suggesting a location; low loss rates need substantially longer runs. This threshold does not establish statistical certainty.", n, MinimumSamples),
		})
	}
	unstable := routeVaries(s, hops)
	if unstable {
		detail := "Responder addresses or destination hop count changed. This can reflect load balancing, different interfaces or a route change. Per-hop totals can mix different paths, so no segment is singled out. Start a new run to obtain a fresh measurement window."
		if tcp {
			detail += " TCP source ports vary between probes and can select different ECMP paths."
		}
		a.Findings = append(a.Findings, model.Finding{
			Code: "route_variation", Severity: model.SeverityInfo,
			Title:  "The observed route is not stable",
			Detail: detail,
		})
	}

	addNetworkErrors(&a, d, hops)
	// A return-path or ICMP-response policy may explain a gap; later replies do
	// not prove that every probe traversed exactly the same forward path.
	if !unstable {
		for i, h := range hops {
			if h.DestinationReplies > 0 || h.LocalErrors > 0 || h.Unreachable > 0 || h.Sent < MinimumSamples || misses(h) < 3 {
				continue
			}
			later, label, ok := laterBetterReply(hops[i+1:], d, h)
			if !ok {
				continue
			}
			a.Findings = append(a.Findings, model.Finding{
				Code: "intermediate_nonresponse", Severity: model.SeverityInfo,
				Title:  fmt.Sprintf("Hop %d: reply gaps do not persist downstream", h.TTL),
				Detail: fmt.Sprintf("Hop %d did not reply to %.1f%% of probes; %s did not reply to %.1f%% over a comparable window. This is consistent with ICMP response limiting/filtering or a different return path. This hop's percentage alone is not evidence of forwarded traffic being lost.", h.TTL, loss(h), label, loss(later)),
				Hops:   []int{h.TTL},
			})
		}
	}

	if missingEchoes > 0 && n >= MinimumSamples {
		if candidate, ok := localizedPattern(s, hops, unstable, localErrors); ok {
			a.Findings = append(a.Findings, candidate)
		} else {
			detail := "These measurements do not establish a fault location. Destination ICMP handling, a forward-path problem and the return path can produce similar observations. Compare a longer run and test the affected application."
			if tcp {
				detail = "The TCP probes and router replies do not establish a fault location. A silent or filtered port, a forward-path problem and the return path can produce similar observations. Compare a longer run and the affected service; a missing intermediate reply alone does not locate the fault."
			}
			if missingEchoes < 3 {
				detail = "Too few missing destination replies to suggest a persistent fault or a location. Collect a longer run and compare it with the application's behavior."
			}
			a.Findings = append(a.Findings, model.Finding{Code: "location_inconclusive", Severity: model.SeverityInfo, Title: "Fault location is not established", Detail: detail})
		}
	}
	if !unstable && localErrors == 0 {
		addRTTObservations(&a, hops, d)
	}
	if tcp {
		addTCPContext(&a, s)
		if f, ok := tcpHopsUnobserved(s, hops); ok {
			a.Findings = append([]model.Finding{f}, a.Findings...)
			a.Summary += " No intermediate router replies were observed; a fault location cannot be established from this trace."
			if a.Severity == model.SeverityGood || a.Severity == model.SeverityInfo {
				a.Title = "Destination responds; intermediate hops unavailable"
				a.Severity = model.SeverityInfo
			}
		}
	}
	return a
}

func addNetworkErrors(a *model.Analysis, d model.HopStats, hops []model.HopStats) {
	if d.Unreachable > 0 {
		a.Findings = append(a.Findings, model.Finding{
			Code: "destination_network_error", Severity: model.SeverityWarning,
			Title:  "Destination probes received explicit network errors",
			Detail: fmt.Sprintf("%d full-hop-limit probes received an ICMP unreachable/error response. A responding router is reporting a reachability or policy condition; this is different from a timeout and does not prove that the reporting router is faulty.", d.Unreachable),
		})
	}
	for _, h := range hops {
		if h.Unreachable == 0 {
			continue
		}
		a.Findings = append(a.Findings, model.Finding{
			Code: "hop_network_error", Severity: model.SeverityWarning,
			Title:  fmt.Sprintf("Hop %d reported a network error", h.TTL),
			Detail: fmt.Sprintf("%d probes received an explicit ICMP unreachable/error response. It counts as a response, not a timeout. The reporter is not necessarily the source of the fault; inspect the status and compare destination evidence.", h.Unreachable),
			Hops:   []int{h.TTL},
		})
	}
}

func routeVaries(s model.Snapshot, hops []model.HopStats) bool {
	if s.RouteChanged || s.Destination.RouteChanges > 0 || len(s.Destination.Addresses) > 1 {
		return true
	}
	for _, h := range hops {
		if h.RouteChanges > 0 || len(h.Addresses) > 1 {
			return true
		}
	}
	return false
}

func comparable(a, b model.HopStats) bool {
	if a.Sent < MinimumSamples || b.Sent < MinimumSamples {
		return false
	}
	// Equal totals from different time windows are not comparable. A one-round
	// difference allows an in-progress display snapshot without mixing epochs.
	if a.FirstRound <= 0 || b.FirstRound <= 0 || a.LastRound < a.FirstRound || b.LastRound < b.FirstRound {
		return false
	}
	if abs(a.FirstRound-b.FirstRound) > 1 || abs(a.LastRound-b.LastRound) > 1 {
		return false
	}
	return float64(min(a.Sent, b.Sent))/float64(max(a.Sent, b.Sent)) >= 0.9
}

func laterBetterReply(hops []model.HopStats, d model.HopStats, h model.HopStats) (model.HopStats, string, bool) {
	for _, later := range hops {
		if later.LocalErrors != 0 || later.Unreachable != 0 || later.Received == 0 || !comparable(h, later) {
			continue
		}
		if materiallyHigher(h, later) {
			return later, fmt.Sprintf("hop %d", later.TTL), true
		}
	}
	// Only responses from the selected endpoint count as endpoint evidence.
	if d.DestinationReplies > 0 && d.Unreachable == 0 && d.LocalErrors == 0 && d.Received == d.DestinationReplies && comparable(h, d) && materiallyHigher(h, d) {
		return d, "the destination", true
	}
	return model.HopStats{}, "", false
}

func localizedPattern(s model.Snapshot, hops []model.HopStats, unstable bool, localErrors int) (model.Finding, bool) {
	d := s.Destination
	if unstable || localErrors != 0 || d.DestinationReplies == 0 || d.Received != d.DestinationReplies || d.Unreachable != 0 || d.Sent < MinimumSamples || misses(d) < 3 {
		return model.Finding{}, false
	}
	end := -1
	for i, h := range hops {
		if h.DestinationReplies > 0 {
			end = i
			break
		}
	}
	// At least one healthy predecessor plus two affected levels (one of which
	// is the destination) are required. Independent endpoint probes are not an
	// additional hop and must not count as a second affected network level.
	if end < 2 {
		return model.Finding{}, false
	}
	path := hops[:end+1]
	for i, h := range path {
		if h.TTL <= 0 || h.Received == 0 || len(h.Addresses) != 1 || h.Unreachable != 0 || !comparable(h, d) {
			return model.Finding{}, false
		}
		if i > 0 && h.TTL != path[i-1].TTL+1 {
			return model.Finding{}, false
		}
	}
	if path[0].TTL != 1 {
		return model.Finding{}, false
	}
	for i := 1; i < end; i++ {
		previous := path[i-1]
		if !materiallyHigher(d, previous) {
			continue
		}
		valid := true
		for _, h := range path[i:] {
			if !materiallyHigher(h, previous) || !sameLossBand(h, d) {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}
		detail := fmt.Sprintf("A higher ICMP nonresponse rate appears from hop %d and continues across comparable samples through the destination. This is a possible boundary to investigate, not proof that either router is faulty. Matching percentages do not prove the same packets were dropped; independent ICMP policies or a shared return path can produce this pattern.", path[i].TTL)
		if s.Options.TCPPort > 0 {
			detail = fmt.Sprintf("A higher TCP-probe nonresponse rate appears from hop %d and continues across comparable samples through the destination. This is a possible boundary to investigate, not proof that either router is faulty. Intermediate replies are ICMP errors triggered by TCP probes; response policies, TCP retransmissions, per-flow routing and shared return paths can produce similar patterns. Matching percentages do not prove the same packets were dropped.", path[i].TTL)
		}
		return model.Finding{
			Code: "corroborated_nonresponse", Severity: model.SeverityWarning,
			Title:  fmt.Sprintf("Investigate the segment between hops %d and %d", previous.TTL, path[i].TTL),
			Detail: detail,
			Hops:   []int{previous.TTL, path[i].TTL},
		}, true
	}
	return model.Finding{}, false
}

func addRTTObservations(a *model.Analysis, hops []model.HopStats, d model.HopStats) {
	if d.DestinationReplies < MinimumSamples || d.RTTSamples < MinimumSamples || d.Unreachable > 0 {
		return
	}
	// Higher TTLs can reach the same endpoint too; they are not additional
	// routers. A capped sampler may also retain unsampled slots after the
	// discovered destination. Neither belongs to the downstream path comparison.
	// Analyze only calls this helper for a stable observed route.
	for i, h := range hops {
		if h.DestinationReplies > 0 {
			hops = hops[:i+1]
			break
		}
	}
	for i, h := range hops {
		if h.DestinationReplies > 0 || h.RTTSamples < MinimumSamples || h.Unreachable > 0 || h.Received == 0 || !comparable(h, d) {
			continue
		}
		if h.AvgMS-d.AvgMS >= 20 && h.AvgMS >= 2*math.Max(1, d.AvgMS) {
			a.Findings = append(a.Findings, model.Finding{
				Code: "intermediate_rtt", Severity: model.SeverityInfo,
				Title:  fmt.Sprintf("Hop %d's high reply time does not persist", h.TTL),
				Detail: fmt.Sprintf("Average RTT is %.1f ms at this hop and %.1f ms at the destination. Router reply scheduling and different return paths can cause this. This observation does not establish a forwarding-delay problem.", h.AvgMS, d.AvgMS),
				Hops:   []int{h.TTL},
			})
			continue
		}
		if i == 0 || h.MinMS-hops[i-1].MinMS < 20 || h.AvgMS-hops[i-1].AvgMS < 20 {
			continue
		}
		prev := hops[i-1]
		if prev.RTTSamples < MinimumSamples || prev.Unreachable > 0 || !comparable(prev, d) {
			continue
		}
		thresholdMin, thresholdAvg := prev.MinMS+20, prev.AvgMS+20
		if d.MinMS < thresholdMin || d.AvgMS < thresholdAvg {
			continue
		}
		persistent := true
		for _, later := range hops[i:] {
			if later.RTTSamples < MinimumSamples || later.Unreachable > 0 || !comparable(later, d) || later.MinMS < thresholdMin || later.AvgMS < thresholdAvg {
				persistent = false
				break
			}
		}
		if !persistent {
			continue
		}
		a.Findings = append(a.Findings, model.Finding{
			Code: "persistent_rtt_step", Severity: model.SeverityInfo,
			Title:  fmt.Sprintf("RTT is higher from hop %d onward", h.TTL),
			Detail: fmt.Sprintf("Minimum and average reply times increase by at least 20 ms after hop %d and stay higher downstream. Longer distance, routing or return paths may explain this; without a baseline it is not evidence of congestion or a faulty device.", prev.TTL),
			Hops:   []int{prev.TTL, h.TTL},
		})
		break
	}
}

// Wilson intervals are used only as a conservative guard against overreading
// small count differences. Probes need not be independent, so these bounds
// are not advertised as a calibrated probability of a network diagnosis.
func wilson(missed, total int) (float64, float64) {
	if total <= 0 {
		return 0, 1
	}
	p := float64(clamp(missed, 0, total)) / float64(total)
	n, z2 := float64(total), 1.96*1.96
	center := (p + z2/(2*n)) / (1 + z2/n)
	half := 1.96 * math.Sqrt((p*(1-p)+z2/(4*n))/n) / (1 + z2/n)
	return math.Max(0, center-half), math.Min(1, center+half)
}

func materiallyHigher(high, low model.HopStats) bool {
	if misses(high) < 3 {
		return false
	}
	loHigh, _ := wilson(misses(high), high.Sent)
	_, hiLow := wilson(misses(low), low.Sent)
	return loHigh > hiLow
}

func sameLossBand(a, b model.HopStats) bool {
	loA, hiA := wilson(misses(a), a.Sent)
	loB, hiB := wilson(misses(b), b.Sent)
	return loA <= hiB && loB <= hiA
}

func misses(h model.HopStats) int { return max(0, h.Sent-h.Received) }
func loss(h model.HopStats) float64 {
	if h.Sent <= 0 {
		return 0
	}
	return 100 * float64(misses(h)) / float64(h.Sent)
}
func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
func clamp(x, low, high int) int { return min(high, max(low, x)) }
