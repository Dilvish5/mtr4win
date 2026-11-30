package report

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"mtr4win/internal/analysis"
	"mtr4win/internal/model"
)

func tcpReportSnapshot() model.Snapshot {
	s := model.Snapshot{
		Version: model.Version, Options: model.Options{Target: "service.example", TCPPort: 443, ResolveDNS: true, MaxHops: 4, Rounds: 100, Interval: time.Second, Timeout: time.Second},
		TargetIP: "2001:db8::80", Family: "IPv6", Rounds: 100, TCPBackend: "raw-icmp",
		Hostnames: map[string]string{"2001:db8::1": "router.example", "2001:db8::80": "server.example"},
		TCPStats:  &model.TCPStats{Port: 443, Attempts: 100, Connected: 85, Refused: 5, Timeouts: 10, LastStatus: "refused", RTTSamples: 85, LastMS: 123.4},
	}
	for i, replies := range []int{100, 100, 90, 90} {
		addr := fmt.Sprintf("2001:db8::%d", i+1)
		if i == 3 {
			addr = s.TargetIP
		}
		h := model.HopStats{TTL: i + 1, Sent: 100, Received: replies, Timeouts: 100 - replies, Addresses: []string{addr}, LastAddress: addr, LastStatus: model.StatusTTLExceeded, FirstRound: 1, LastRound: 100, RTTSamples: replies, MinMS: 10, AvgMS: 20, LastMS: 30, MaxMS: 40, JitterMS: 2}
		if i == 3 {
			h.DestinationReplies = replies
			h.LastStatus = model.StatusReply
			h.LastTCPStatus = "refused"
		}
		s.Hops = append(s.Hops, h)
	}
	s.Destination = s.Hops[3]
	s.Destination.TTL = 255
	return s
}

func TestTCPTextExportsEveryHopAndPortWithoutEchoClaims(t *testing.T) {
	s := tcpReportSnapshot()
	text := Text(s, analysis.Analyze(s))
	for _, want := range []string{"TCP MTR trace report", "TCP destination port: 443", "TCP backend: raw-icmp", "raw ICMP/ICMPv6 receiver", "requires administrator privileges", "without sending ICMP echo requests", "PATH PROBES", "No reply %", "router.example (2001:db8::1)", "server.example (2001:db8::80)", "2001:db8::2", "2001:db8::3", "TCP port", "endpoint TCP response observed; Refused", "connected 85 | refused 5 | timed out 10", "ICMP Time Exceeded", "\r\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing TCP MTR evidence %q", want)
		}
	}
	for _, bad := range []string{"ICMP trace report", "Echo replies from destination", "endpoint echo observed", "TCP endpoint report", "123.4"} {
		if strings.Contains(text, bad) {
			t.Errorf("misleading protocol or mixed timing %q", bad)
		}
	}
	s.Options.ResolveDNS = false
	text = Text(s, analysis.Analyze(s))
	if strings.Contains(text, "server.example") || strings.Contains(text, "router.example") || !strings.Contains(text, s.TargetIP) {
		t.Fatal("DNS-off lost the raw route")
	}
}

func TestTCPJSONPreservesRawHopAndEndpointEvidence(t *testing.T) {
	s := tcpReportSnapshot()
	encoded, err := JSON(s, analysis.Analyze(s))
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Schema      string
		Observation model.Snapshot
		Analysis    model.Analysis
	}
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	o := decoded.Observation
	if decoded.Schema != "mtr4win-report-v1" || len(o.Hops) != 4 || o.Hops[3].LastTCPStatus != "refused" || o.Hops[0].LastAddress != "2001:db8::1" || o.Destination.DestinationReplies != 90 || o.TCPStats.Refused != 5 || o.Options.TCPPort != 443 || o.TCPBackend != "raw-icmp" {
		t.Fatalf("TCP MTR evidence changed during export: %s", encoded)
	}
	if decoded.Analysis.Title != analysis.Analyze(s).Title {
		t.Fatal("analysis lost")
	}
}

func TestTCPReportWithoutMeasurementsDoesNotInventAPath(t *testing.T) {
	s := model.Snapshot{Options: model.Options{TCPPort: 443, Target: "service.example"}, TCPStats: &model.TCPStats{Port: 443}, Error: "setup failed\nFORGED ROW"}
	text := Text(s, analysis.Analyze(s))
	if strings.Contains(text, "\r\nFORGED ROW") || !strings.Contains(text, "setup failed FORGED ROW") || !strings.Contains(text, "TCP destination port: 443") {
		t.Fatal("unsafe or incomplete setup error")
	}
	if strings.Contains(text, "100.0%") || strings.Contains(text, "endpoint TCP response observed") {
		t.Fatal("failed setup invented path evidence")
	}
	if !strings.Contains(text, "TCP backend: not initialized") || strings.Contains(text, "TCP backend: raw-icmp") {
		t.Fatal("failed setup claimed an active raw receiver")
	}
	if !strings.Contains(text, "No TCP endpoint outcome was measured") || strings.Contains(text, "Latest TCP outcome: Waiting") || strings.Contains(text, "collect more samples") {
		t.Fatal("failed setup was presented as still waiting for measurements")
	}
}
