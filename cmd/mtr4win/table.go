package main

import (
	"fmt"
	"strconv"

	"mtr4win/internal/model"
	"mtr4win/internal/report"
)

func tableColumns(tcp bool) []string {
	probe := "Probe"
	if tcp {
		probe = "TCP port"
	}
	return []string{"Hop", "Hostname / IP", probe, "No reply", "Sent", "Last ms", "Avg ms", "Best ms", "Worst ms", "Jitter ms", "Observation"}
}

// hopTableRow uses the same measured TTL observations in both modes. A TCP
// refusal is a received response, while the port state remains visible.
func hopTableRow(s model.Snapshot, a model.Analysis, h model.HopStats) []string {
	address := report.Responder(s, h.LastAddress)
	if len(h.Addresses) > 1 {
		address += fmt.Sprintf(" (+%d)", len(h.Addresses)-1)
	}
	noReply := "—"
	if h.Sent > 0 {
		noReply = fmt.Sprintf("%.1f%%", h.LossPercent())
	}
	metrics := []string{"—", "—", "—", "—", "—"}
	if h.RTTSamples > 0 {
		metrics = []string{fmt.Sprintf("%.1f", h.LastMS), fmt.Sprintf("%.1f", h.AvgMS), fmt.Sprintf("%.1f", h.MinMS), fmt.Sprintf("%.1f", h.MaxMS), fmt.Sprintf("%.1f", h.JitterMS)}
		if h.LastStatus == model.StatusTimeout || h.LastStatus == model.StatusLocalError || h.LastStatus == model.StatusCanceled {
			metrics[0] = "—"
		}
	}
	if h.RTTSamples < 2 {
		metrics[4] = "—"
	}
	note := "Responding"
	switch {
	case h.LastStatus == model.StatusLocalError:
		note = "Local probe error"
	case h.LastStatus == model.StatusUnreachable:
		note = "Network error reply"
	case len(h.Addresses) > 1 || h.RouteChanges > 0:
		note = "Changing responders"
	case h.LastStatus == model.StatusTimeout:
		note = "No response to last probe"
	case h.DestinationReplies > 0:
		note = "Destination"
	case h.Received == 0:
		note = "No response"
	case h.Timeouts > 0:
		note = "Some replies missing"
	}
	unobservedHop := false
	for _, f := range a.Findings {
		for _, hop := range f.Hops {
			if hop != h.TTL {
				continue
			}
			switch f.Code {
			case "tcp_hops_unobserved":
				unobservedHop = true
			case "intermediate_nonresponse":
				note = "Reply gaps recover later"
			case "intermediate_rtt":
				note = "RTT recovers later"
			case "persistent_rtt_step":
				note = "Persistent RTT step"
			case "corroborated_nonresponse":
				note = "Possible affected segment"
			}
		}
	}
	if unobservedHop {
		note = "Hop reply not observed"
	}
	probe := "ICMP"
	if s.Options.TCPPort > 0 {
		probe = strconv.Itoa(s.Options.TCPPort)
		if h.LastStatus == model.StatusReply {
			switch h.LastTCPStatus {
			case "connected":
				note = "Destination · port open"
			case "refused":
				note = "Destination · refused"
			}
		}
	}
	return []string{strconv.Itoa(h.TTL), address, probe, noReply, strconv.Itoa(h.Sent), metrics[0], metrics[1], metrics[2], metrics[3], metrics[4], note}
}
