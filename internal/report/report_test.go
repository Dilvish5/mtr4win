package report

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"mtr4win/internal/analysis"
	"mtr4win/internal/model"
	"mtr4win/internal/trace"
)

func TestReadableExportIncludesEvidence(t *testing.T) {
	s := trace.DemoSnapshot("healthy")
	a := model.Analysis{Title: "Destination responded", Summary: "100 independent ICMP replies."}
	text := Text(s, a)
	for _, want := range []string{"DEMONSTRATION DATA", "example.net", "203.0.113.80", "Echo replies from destination: 100", "72.0", "Local err", "not a single packet", "\r\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestDNSLabelsPreserveIPAndDoNotChangeAnalysis(t *testing.T) {
	s := trace.DemoSnapshot("persistent_loss")
	s.Hostnames = map[string]string{
		"192.0.2.1": "router.example",
		s.TargetIP:  "destination.example",
	}
	s.Options.ResolveDNS = true
	before := analysis.Analyze(s)
	text := Text(s, before)
	for _, want := range []string{"Reverse DNS: enabled", "router.example (192.0.2.1)", "destination.example (203.0.113.80)"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing DNS information %q", want)
		}
	}
	encoded, err := JSON(s, before)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct{ Observation model.Snapshot }
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Observation.Hops[0].LastAddress != "192.0.2.1" || decoded.Observation.Hostnames["192.0.2.1"] != "router.example" || !decoded.Observation.Options.ResolveDNS {
		t.Fatal("JSON replaced raw evidence or lost DNS metadata")
	}
	s.Options.ResolveDNS = false
	if Responder(s, "192.0.2.1") != "192.0.2.1" || strings.Contains(Text(s, before), "router.example") {
		t.Fatal("DNS-disabled display revealed a cached hostname")
	}
	if !reflect.DeepEqual(before, analysis.Analyze(s)) {
		t.Fatal("DNS setting changed the diagnostic conclusion")
	}
}

func TestResponderFallbackAndUntrustedNames(t *testing.T) {
	s := model.Snapshot{Options: model.Options{ResolveDNS: true}, Hostnames: map[string]string{"2001:db8::1": "router.example\nFORGED\t\x00"}}
	if Responder(s, "") != "*" || Responder(s, "192.0.2.1") != "192.0.2.1" {
		t.Fatal("missing reply or PTR did not retain the normal IP fallback")
	}
	label := Responder(s, "2001:db8::1")
	if strings.ContainsAny(label, "\n\t\x00") || !strings.Contains(label, "(2001:db8::1)") {
		t.Fatalf("unsafe DNS label: %q", label)
	}
}

func TestExportDistinguishesMissingMeasurementsAndSanitizesRows(t *testing.T) {
	s := model.Snapshot{Options: model.Options{Target: "example.net\nFORGED ROW"}, Hops: []model.HopStats{{TTL: 1, Sent: 5, Timeouts: 5}}}
	text := Text(s, model.Analysis{})
	if strings.Contains(text, "\r\nFORGED ROW") {
		t.Fatal("untrusted target injected a new row")
	}
	if !strings.Contains(text, "example.net FORGED ROW") {
		t.Fatal("sanitized target missing")
	}
	if !strings.Contains(text, "No valid endpoint probe samples") {
		t.Fatal("absence presented as success")
	}
	if metric(s.Hops[0], 0) != "-" || jitter(s.Hops[0]) != "-" {
		t.Fatal("missing latency rendered as zero")
	}
}

func TestJSONPreservesAllSamplesAndAnalysis(t *testing.T) {
	s := trace.DemoSnapshot("persistent_loss")
	a := model.Analysis{Title: "Observed endpoint nonresponses", Provisional: false}
	encoded, err := JSON(s, a)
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
	if decoded.Schema != "mtr4win-report-v1" || len(decoded.Observation.Hops) != 7 || decoded.Observation.Destination.Timeouts != 15 || decoded.Analysis.Title != a.Title {
		t.Fatalf("lost report content: %s", encoded)
	}
}

func TestTextLastRTTTracksLatestOutcomeWithoutDiscardingHistory(t *testing.T) {
	for _, status := range []model.ProbeStatus{model.StatusTimeout, model.StatusLocalError, model.StatusCanceled, model.StatusReply} {
		t.Run(string(status), func(t *testing.T) {
			h := model.HopStats{TTL: 1, Sent: 3, Received: 3, DestinationReplies: 3, LastAddress: "192.0.2.1", LastStatus: status,
				RTTSamples: 3, LastMS: 20, AvgMS: 70.0 / 3, MinMS: 10, MaxMS: 40, JitterMS: 25}
			if status == model.StatusTimeout {
				h.Sent++
				h.Timeouts++
			} else if status == model.StatusLocalError {
				h.LocalErrors++
			}
			s := model.Snapshot{TargetIP: h.LastAddress, Destination: h, Hops: []model.HopStats{h}}
			text := Text(s, model.Analysis{})
			wantLast := "-"
			if status == model.StatusReply {
				wantLast = "20.0"
			}
			if !strings.Contains(text, "last "+wantLast+" | average 23.3 | best 10.0 | worst 40.0 | jitter 25.0") {
				t.Fatal("destination timing showed a stale last sample or lost historical measurements")
			}
			for _, line := range strings.Split(text, "\r\n") {
				fields := strings.Fields(line)
				if len(fields) > 11 && fields[0] == "1" && fields[1] == h.LastAddress {
					if !reflect.DeepEqual(fields[7:12], []string{wantLast, "23.3", "10.0", "40.0", "25.0"}) {
						t.Fatalf("hop timing differs from latest outcome/history: %v", fields[7:12])
					}
					return
				}
			}
			t.Fatal("missing measured hop row")
		})
	}
}
