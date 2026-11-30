package main

import (
	"strings"
	"testing"

	"mtr4win/internal/analysis"
	"mtr4win/internal/model"
	"mtr4win/internal/trace"
)

func TestTCPTableShowsEveryHopAndChosenPort(t *testing.T) {
	s := trace.DemoSnapshot("tcp_persistent_loss")
	a := analysis.Analyze(s)
	if len(s.Hops) < 3 {
		t.Fatal("TCP demonstration must contain a route")
	}
	for _, hop := range s.Hops {
		row := hopTableRow(s, a, hop)
		if len(row) != len(tableColumns(true)) || row[2] != "443" {
			t.Fatalf("route row lost the selected TCP port: %v", row)
		}
		if hop.LastAddress != "" && (!strings.Contains(row[1], hop.LastAddress) || !strings.Contains(row[1], s.Hostnames[hop.LastAddress])) {
			t.Fatalf("route row lost raw address or PTR: %v", row)
		}
	}
	s.Options.ResolveDNS = false
	if hopTableRow(s, a, s.Hops[0])[1] != s.Hops[0].LastAddress {
		t.Fatal("DNS-disabled hop table did not show IP only")
	}
}

func TestTCPRefusalIsAReplyInHopTable(t *testing.T) {
	s := trace.DemoSnapshot("tcp_refused")
	hop := s.Hops[len(s.Hops)-1]
	row := hopTableRow(s, analysis.Analyze(s), hop)
	if row[3] != "0.0%" || !strings.Contains(row[10], "refused") || row[0] == row[2] {
		t.Fatalf("refusal was confused with loss or port replaced the hop number: %v", row)
	}
}

func TestSilentHopDoesNotInventIPOrLatency(t *testing.T) {
	s := model.Snapshot{Options: model.Options{TCPPort: 8443}}
	hop := model.HopStats{TTL: 2, Sent: 3, Timeouts: 3, LastStatus: model.StatusTimeout}
	row := hopTableRow(s, model.Analysis{}, hop)
	if row[0] != "2" || row[1] != "*" || row[2] != "8443" || row[3] != "100.0%" {
		t.Fatalf("silent hop address, port or counters incorrect: %v", row)
	}
	for _, value := range row[5:10] {
		if value != "—" {
			t.Fatal("silent hop invented a response time")
		}
	}
}

func TestTCPDestinationSuccessWithInvisibleHopsIsExplained(t *testing.T) {
	s := trace.DemoSnapshot("tcp_healthy")
	for i := range s.Hops[:len(s.Hops)-1] {
		s.Hops[i] = model.HopStats{TTL: i + 1, Sent: 100, Timeouts: 100, LastStatus: model.StatusTimeout}
	}
	a := analysis.Analyze(s)
	if a.Title != "Destination responds; intermediate hops unavailable" || a.Severity != model.SeverityInfo {
		t.Fatalf("invisible route presented as a verified healthy route: %+v", a)
	}
	row := hopTableRow(s, a, s.Hops[0])
	if row[3] != "100.0%" || row[1] != "*" || row[10] != "Hop reply not observed" {
		t.Fatalf("missing hop observation was altered or left unexplained: %v", row)
	}
	last := hopTableRow(s, a, s.Hops[len(s.Hops)-1])
	if last[3] != "0.0%" || !strings.Contains(last[10], "port open") {
		t.Fatalf("healthy destination was incorrectly marked missing: %v", last)
	}
}
