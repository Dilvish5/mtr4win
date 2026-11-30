package analysis

import (
	"reflect"
	"strings"
	"testing"

	"mtr4win/internal/model"
	"mtr4win/internal/trace"
)

func TestTCPMTRLocalizesPersistentPatternAcrossRealHopRows(t *testing.T) {
	s := trace.DemoSnapshot("tcp_persistent_loss")
	a := Analyze(s)
	f := mustHave(t, a, "corroborated_nonresponse")
	if !reflect.DeepEqual(f.Hops, []int{3, 4}) || !strings.Contains(f.Detail, "TCP-probe") || !strings.Contains(f.Detail, "not proof") {
		t.Fatalf("missing conservative TCP boundary: %+v", f)
	}
	if a.Severity != model.SeverityWarning || strings.Contains(a.Title, "ICMP") || strings.Contains(a.Summary, "echo") {
		t.Fatalf("wrong TCP destination interpretation: %+v", a)
	}
	scope := mustHave(t, a, "tcp_mtr_scope")
	for _, text := range []string{"TTL", "ICMP Time Exceeded", "source ports", "retransmissions"} {
		if !strings.Contains(scope.Detail, text) {
			t.Fatalf("missing TCP measurement limit %q", text)
		}
	}
}

func TestTCPMTRDoesNotBlameIntermediateReplyLimiting(t *testing.T) {
	s := trace.DemoSnapshot("tcp_healthy")
	a := Analyze(s)
	f := mustHave(t, a, "intermediate_nonresponse")
	if !reflect.DeepEqual(f.Hops, []int{3}) || a.Severity != model.SeverityGood {
		t.Fatalf("intermediate reply limiting became TCP path failure: %+v", a)
	}
	mustNotHave(t, a, "corroborated_nonresponse")
	mustHave(t, a, "tcp_port_open")
}

func TestTCPRefusedEndpointIsReachableAndNotLoss(t *testing.T) {
	s := trace.DemoSnapshot("tcp_refused")
	a := Analyze(s)
	if s.Destination.LossPercent() != 0 || !strings.Contains(a.Title, "rejects connections") || !strings.Contains(a.Summary, "not destination packet loss") {
		t.Fatalf("refused port confused with nonresponse: %+v", a)
	}
	mustHave(t, a, "tcp_refused")
	mustNotHave(t, a, "corroborated_nonresponse")
	mustNotHave(t, a, "location_inconclusive")
}

func TestTCPSilentDestinationAndRouteVariationRemainInconclusive(t *testing.T) {
	s := trace.DemoSnapshot("tcp_timeout")
	a := Analyze(s)
	mustHave(t, a, "location_inconclusive")
	mustNotHave(t, a, "corroborated_nonresponse")
	s = trace.DemoSnapshot("tcp_persistent_loss")
	s.Hops[2].Addresses = append(s.Hops[2].Addresses, "192.0.2.99")
	a = Analyze(s)
	f := mustHave(t, a, "route_variation")
	if !strings.Contains(f.Detail, "ECMP") {
		t.Fatal("TCP flow variation not explained")
	}
	mustNotHave(t, a, "corroborated_nonresponse")
}

func TestTCPMTRExplicitNetworkErrorsAndLocalFailuresAreNotLoss(t *testing.T) {
	s := trace.DemoSnapshot("tcp_persistent_loss")
	s.Destination.Unreachable = 2
	s.Destination.Received += 2
	a := Analyze(s)
	mustHave(t, a, "destination_network_error")
	mustNotHave(t, a, "corroborated_nonresponse")
	s = model.Snapshot{Options: model.Options{TCPPort: 443}, Destination: model.HopStats{LocalErrors: 3}, Error: "TCP MTR is unavailable"}
	a = Analyze(s)
	mustHave(t, a, "local_probe_errors")
	mustHave(t, a, "run_error")
	if a.Provisional || a.Severity != model.SeverityError || strings.Contains(a.Summary, "100%") {
		t.Fatalf("unavailable TCP backend became path loss or a request to collect more samples: %+v", a)
	}
}

func tcpUnobservedPathSnapshot(samples int) model.Snapshot {
	s := trace.DemoSnapshot("tcp_healthy")
	s.Rounds = samples
	for i := range s.Hops {
		if i < len(s.Hops)-1 {
			s.Hops[i] = model.HopStats{TTL: i + 1, Sent: samples, Timeouts: samples, LastStatus: model.StatusTimeout,
				LastTCPStatus: "timeout", FirstRound: 1, LastRound: samples}
		} else {
			h := &s.Hops[i]
			h.Sent, h.Received, h.DestinationReplies, h.RTTSamples, h.LastRound = samples, samples, samples, samples, samples
		}
	}
	s.Destination = s.Hops[len(s.Hops)-1]
	s.Destination.TTL = 255
	s.TCPStats = &model.TCPStats{Port: s.Options.TCPPort, Attempts: samples, Connected: samples, LastStatus: "connected"}
	return s
}

func TestTCPMTRExplainsUnobservedIntermediatePathWithoutInventingLoss(t *testing.T) {
	for _, tc := range []struct {
		name    string
		samples int
	}{{"early screenshot", 5}, {"longer run", 40}} {
		t.Run(tc.name, func(t *testing.T) {
			s := tcpUnobservedPathSnapshot(tc.samples)
			a := Analyze(s)
			f := mustHave(t, a, "tcp_hops_unobserved")
			if !reflect.DeepEqual(f.Hops, []int{1, 2, 3, 4, 5, 6}) || a.Findings[0].Code != f.Code || a.Severity != model.SeverityInfo {
				t.Fatalf("missing prominent path-visibility observation: %+v", a)
			}
			for _, want := range []string{"TTL 7", "do not prove forwarding loss", "ICMP Time Exceeded", "may be", "routers or firewalls", "do not distinguish the cause"} {
				if !strings.Contains(f.Detail, want) {
					t.Fatalf("missing qualification %q: %s", want, f.Detail)
				}
			}
			if !strings.Contains(a.Summary, "fault location cannot be established") || s.Destination.LossPercent() != 0 {
				t.Fatalf("missing route visibility was confused with destination loss: %+v", a)
			}
			for _, h := range s.Hops[:6] {
				if h.Sent != tc.samples || h.Timeouts != tc.samples || h.LossPercent() != 100 || h.LastAddress != "" {
					t.Fatalf("raw unanswered-probe evidence changed: %+v", h)
				}
			}
			mustNotHave(t, a, "corroborated_nonresponse")
			mustHave(t, a, "tcp_port_open")
		})
	}
}

func TestTCPUnobservedHopsRequiresMeasuredSilentPathAndRepeatedEndpointReplies(t *testing.T) {
	cases := []struct {
		name   string
		change func(*model.Snapshot)
	}{
		{"too early", func(s *model.Snapshot) { *s = tcpUnobservedPathSnapshot(2) }},
		{"some intermediate evidence", func(s *model.Snapshot) {
			s.Hops[2].Received, s.Hops[2].Timeouts = 1, 4
			s.Hops[2].LastAddress = "192.0.2.3"
			s.Hops[2].Addresses = []string{"192.0.2.3"}
		}},
		{"unprobed intermediate rows", func(s *model.Snapshot) {
			for i := 0; i < 6; i++ {
				s.Hops[i] = model.HopStats{TTL: i + 1}
			}
		}},
		{"only local failures", func(s *model.Snapshot) {
			for i := 0; i < 6; i++ {
				s.Hops[i] = model.HopStats{TTL: i + 1, LocalErrors: 5, LastStatus: model.StatusLocalError}
			}
		}},
		{"independent endpoint has missing replies", func(s *model.Snapshot) {
			s.Destination.DestinationReplies, s.Destination.Received, s.Destination.Timeouts = 4, 4, 1
		}},
		{"no intermediate hop expected", func(s *model.Snapshot) {
			s.Hops = s.Hops[6:]
			s.Hops[0].TTL = 1
		}},
		{"ICMP trace", func(s *model.Snapshot) { s.Options.TCPPort = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := tcpUnobservedPathSnapshot(5)
			tc.change(&s)
			mustNotHave(t, Analyze(s), "tcp_hops_unobserved")
		})
	}
}
