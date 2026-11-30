package analysis

import (
	"reflect"
	"strings"
	"testing"

	"mtr4win/internal/model"
)

func hop(ttl, sent, replies int) model.HopStats {
	address := "192.0.2." + string(rune('0'+ttl))
	h := model.HopStats{TTL: ttl, Sent: sent, Received: replies, Timeouts: sent - replies, Addresses: []string{address}, LastAddress: address, FirstRound: 1, LastRound: sent, RTTSamples: replies, MinMS: float64(ttl * 5), AvgMS: float64(ttl*5 + 1), MaxMS: float64(ttl*5 + 2)}
	if replies == 0 {
		h.Addresses = nil
		h.LastAddress = ""
	}
	return h
}

func snapshot(sent, destinationReplies int, hopReplies ...int) model.Snapshot {
	s := model.Snapshot{TargetIP: "203.0.113.10", Rounds: sent}
	for i, replies := range hopReplies {
		h := hop(i+1, sent, replies)
		if i == len(hopReplies)-1 && destinationReplies > 0 {
			h.DestinationReplies = replies
			h.Addresses = []string{s.TargetIP}
			h.LastAddress = s.TargetIP
		}
		s.Hops = append(s.Hops, h)
	}
	s.Destination = hop(255, sent, destinationReplies)
	s.Destination.DestinationReplies = destinationReplies
	if destinationReplies > 0 {
		s.Destination.Addresses = []string{s.TargetIP}
		s.Destination.LastAddress = s.TargetIP
	}
	s.Destination.MinMS, s.Destination.AvgMS, s.Destination.MaxMS = 20, 21, 22
	return s
}

func finding(a model.Analysis, code string) (model.Finding, bool) {
	for _, f := range a.Findings {
		if f.Code == code {
			return f, true
		}
	}
	return model.Finding{}, false
}

func mustHave(t *testing.T, a model.Analysis, code string) model.Finding {
	t.Helper()
	f, ok := finding(a, code)
	if !ok {
		t.Fatalf("missing finding %q: %+v", code, a)
	}
	return f
}

func mustNotHave(t *testing.T, a model.Analysis, code string) {
	t.Helper()
	if f, ok := finding(a, code); ok {
		t.Fatalf("unexpected finding %q: %+v", code, f)
	}
}

func TestHealthyDestinationDoesNotBlameSilentOrLimitedIntermediateHops(t *testing.T) {
	for _, replies := range []int{0, 20, 70} {
		t.Run(string(rune('A'+replies)), func(t *testing.T) {
			a := Analyze(snapshot(100, 100, 100, replies, 100, 100))
			if a.Severity != model.SeverityGood || a.Provisional {
				t.Fatalf("unexpected verdict: %+v", a)
			}
			f := mustHave(t, a, "intermediate_nonresponse")
			if !reflect.DeepEqual(f.Hops, []int{2}) || f.Severity != model.SeverityInfo {
				t.Fatalf("unexpected hop annotation: %+v", f)
			}
			mustNotHave(t, a, "corroborated_nonresponse")
		})
	}
}

func TestCorroboratedDestinationPatternSuggestsBoundaryNotFaultyRouter(t *testing.T) {
	a := Analyze(snapshot(100, 80, 100, 100, 80, 79, 81))
	f := mustHave(t, a, "corroborated_nonresponse")
	if !reflect.DeepEqual(f.Hops, []int{2, 3}) {
		t.Fatalf("wrong boundary: %+v", f)
	}
	if !strings.Contains(f.Detail, "not proof") || !strings.Contains(f.Detail, "return path") {
		t.Fatalf("missing limits: %s", f.Detail)
	}
	if a.Severity != model.SeverityWarning {
		t.Fatalf("wrong endpoint severity: %+v", a)
	}
}

func TestEarlyResultsNeverLocateAProblem(t *testing.T) {
	a := Analyze(snapshot(10, 4, 10, 10, 4, 4))
	if !a.Provisional {
		t.Fatal("early result is not provisional")
	}
	mustHave(t, a, "insufficient_samples")
	mustNotHave(t, a, "corroborated_nonresponse")
}

func TestOneMissingReplyDoesNotIdentifyPersistentFault(t *testing.T) {
	a := Analyze(snapshot(100, 99, 100, 100, 99, 99))
	mustNotHave(t, a, "corroborated_nonresponse")
	f := mustHave(t, a, "location_inconclusive")
	if !strings.Contains(f.Detail, "Too few") {
		t.Fatalf("unexpected explanation: %s", f.Detail)
	}
}

func TestDestinationOnlyLossDoesNotBlameLastRouter(t *testing.T) {
	a := Analyze(snapshot(100, 80, 100, 100, 100, 80))
	mustNotHave(t, a, "corroborated_nonresponse")
	mustHave(t, a, "location_inconclusive")
}

func TestRepeatedEndpointRepliesAreNotAdditionalAffectedHops(t *testing.T) {
	s := snapshot(100, 80, 100, 80)
	for ttl := 3; ttl <= 8; ttl++ {
		duplicate := hop(ttl, 100, 80)
		duplicate.DestinationReplies = 80
		duplicate.Addresses = []string{s.TargetIP}
		duplicate.LastAddress = s.TargetIP
		s.Hops = append(s.Hops, duplicate)
	}
	mustNotHave(t, Analyze(s), "corroborated_nonresponse")
}

func TestNoHealthyPredecessorDoesNotPinpointFirstHop(t *testing.T) {
	a := Analyze(snapshot(100, 80, 80, 80, 80, 80))
	mustNotHave(t, a, "corroborated_nonresponse")
}

func TestMixedRoutesSuppressLocalization(t *testing.T) {
	mutators := map[string]func(*model.Snapshot){
		"route_flag":          func(s *model.Snapshot) { s.RouteChanged = true },
		"changed_responder":   func(s *model.Snapshot) { s.Hops[1].RouteChanges = 1 },
		"multiple_responders": func(s *model.Snapshot) { s.Hops[1].Addresses = []string{"192.0.2.2", "192.0.2.22"} },
	}
	for name, mutate := range mutators {
		t.Run(name, func(t *testing.T) {
			s := snapshot(100, 80, 100, 100, 80, 80)
			mutate(&s)
			a := Analyze(s)
			mustHave(t, a, "route_variation")
			mustNotHave(t, a, "corroborated_nonresponse")
		})
	}
}

func TestMissingHopSuppressesLocalization(t *testing.T) {
	s := snapshot(100, 80, 100, 0, 100, 80, 80)
	a := Analyze(s)
	mustNotHave(t, a, "corroborated_nonresponse")
	mustHave(t, a, "intermediate_nonresponse")
	// A completely absent TTL is also an unobserved part of the path.
	s = snapshot(100, 80, 100, 100, 80, 80)
	s.Hops[1].TTL = 3
	s.Hops[2].TTL = 4
	s.Hops[3].TTL = 5
	mustNotHave(t, Analyze(s), "corroborated_nonresponse")
}

func TestDifferentMeasurementWindowsAreNotCompared(t *testing.T) {
	s := snapshot(100, 80, 100, 100, 80, 80)
	s.Hops[2].FirstRound, s.Hops[2].LastRound = 101, 200
	mustNotHave(t, Analyze(s), "corroborated_nonresponse")
	s = snapshot(100, 100, 100, 20, 100)
	s.Hops[1].FirstRound, s.Hops[1].LastRound = 101, 200
	mustNotHave(t, Analyze(s), "intermediate_nonresponse")
}

func TestMateriallyDifferentProbeCountsAreNotCompared(t *testing.T) {
	s := snapshot(100, 80, 100, 100, 80, 80)
	s.Hops[2].Sent, s.Hops[2].Received = 40, 32
	mustNotHave(t, Analyze(s), "corroborated_nonresponse")
}

func TestUnknownWindowsAreNotAssumedComparable(t *testing.T) {
	s := snapshot(100, 80, 100, 100, 80, 80)
	s.Hops[2].FirstRound, s.Hops[2].LastRound = 0, 0
	mustNotHave(t, Analyze(s), "corroborated_nonresponse")
}

func TestLocalFailuresAreNotDestinationPacketLoss(t *testing.T) {
	s := snapshot(100, 100, 100, 100, 100)
	s.Destination.LocalErrors = 15
	a := Analyze(s)
	mustHave(t, a, "local_probe_errors")
	if strings.Contains(a.Summary, "15.0%") || !strings.Contains(a.Summary, "All 100") {
		t.Fatalf("counted local errors as loss: %+v", a)
	}
	if !a.Provisional || a.Severity == model.SeverityGood {
		t.Fatalf("overconfident result: %+v", a)
	}
	s = snapshot(100, 80, 100, 100, 80, 80)
	s.Hops[0].LocalErrors = 1
	mustNotHave(t, Analyze(s), "corroborated_nonresponse")
}

func TestOnlyLocalFailuresYieldNoRemoteDiagnosis(t *testing.T) {
	s := model.Snapshot{Destination: model.HopStats{LocalErrors: 10}}
	a := Analyze(s)
	if !strings.Contains(a.Title, "unavailable") || !a.Provisional {
		t.Fatalf("wrong verdict: %+v", a)
	}
	mustNotHave(t, a, "corroborated_nonresponse")
}

func TestUnreachableIsAResponseButNotDestinationEchoSuccess(t *testing.T) {
	s := snapshot(100, 0, 100, 100, 100)
	s.Destination.Received = 100
	s.Destination.Unreachable = 100
	a := Analyze(s)
	mustHave(t, a, "destination_network_error")
	if strings.Contains(a.Title, "No destination ICMP loss") || !strings.Contains(a.Title, "not answered") {
		t.Fatalf("network errors treated as success: %+v", a)
	}
	mustNotHave(t, a, "corroborated_nonresponse")
}

func TestHealthyLastVisibleHopNeverBecomesDestination(t *testing.T) {
	s := snapshot(100, 0, 100, 100, 100)
	a := Analyze(s)
	if !strings.Contains(a.Title, "not answered") {
		t.Fatalf("last hop substituted for destination: %+v", a)
	}
	mustHave(t, a, "location_inconclusive")
}

func TestIntermediateHighRTTDoesNotBecomeCongestionFinding(t *testing.T) {
	s := snapshot(100, 100, 100, 100, 100)
	s.Hops[1].AvgMS, s.Hops[1].MinMS, s.Hops[1].MaxMS = 200, 150, 250
	a := Analyze(s)
	f := mustHave(t, a, "intermediate_rtt")
	if f.Severity != model.SeverityInfo || !reflect.DeepEqual(f.Hops, []int{2}) {
		t.Fatalf("wrong RTT verdict: %+v", f)
	}
	mustNotHave(t, a, "persistent_rtt_step")
}

func TestPersistentRTTStepIsObservationNotFaultAttribution(t *testing.T) {
	s := snapshot(100, 100, 100, 100, 100, 100)
	for i := 2; i < len(s.Hops); i++ {
		s.Hops[i].MinMS = 50
		s.Hops[i].AvgMS = 55
	}
	s.Destination.MinMS, s.Destination.AvgMS = 55, 60
	a := Analyze(s)
	f := mustHave(t, a, "persistent_rtt_step")
	if f.Severity != model.SeverityInfo || !strings.Contains(f.Detail, "not evidence of congestion") {
		t.Fatalf("overclaimed RTT change: %+v", f)
	}
}

func TestRTTStepIgnoresDuplicateDestinationAndUnsampledTail(t *testing.T) {
	s := snapshot(100, 100, 100, 100, 100, 100)
	for i := 2; i < len(s.Hops); i++ {
		s.Hops[i].MinMS, s.Hops[i].AvgMS = 50, 55
	}
	s.Destination.MinMS, s.Destination.AvgMS = 55, 60
	// A higher-TTL echo from the same target is not another path segment.
	duplicate := hop(5, 100, 100)
	duplicate.DestinationReplies = 100
	duplicate.Addresses = []string{s.TargetIP}
	duplicate.MinMS, duplicate.AvgMS = 1, 2
	s.Hops = append(s.Hops, duplicate, model.HopStats{TTL: 6})
	f := mustHave(t, Analyze(s), "persistent_rtt_step")
	if !reflect.DeepEqual(f.Hops, []int{2, 3}) {
		t.Fatalf("postterminal probes changed observed RTT boundary: %+v", f)
	}
}

func TestObservedLossRatesMustAgreeDownstream(t *testing.T) {
	// Router 3 suppresses 80% of replies, but the destination misses 20%.
	// These cannot be represented as a single common loss boundary.
	a := Analyze(snapshot(100, 80, 100, 100, 20, 80))
	mustNotHave(t, a, "corroborated_nonresponse")
	mustHave(t, a, "intermediate_nonresponse")
}

func TestSmallLossDifferenceDoesNotYieldLocationClaim(t *testing.T) {
	// Nonoverlapping Wilson guards prevent turning noisy percentages into
	// definitive boundaries, even when all counts exceed the sample floor.
	a := Analyze(snapshot(30, 27, 30, 30, 27, 27))
	mustNotHave(t, a, "corroborated_nonresponse")
}

func TestAnalyzerDoesNotMutateInputHopOrder(t *testing.T) {
	s := snapshot(100, 100, 100, 100, 100)
	s.Hops[0], s.Hops[1] = s.Hops[1], s.Hops[0]
	_ = Analyze(s)
	if s.Hops[0].TTL != 2 {
		t.Fatal("analyzer mutated caller-owned hops")
	}
}

func TestNoSamplesIsInformational(t *testing.T) {
	a := Analyze(model.Snapshot{})
	if a.Severity != model.SeverityInfo || !a.Provisional || len(a.Findings) != 0 {
		t.Fatalf("unexpected empty verdict: %+v", a)
	}
}
