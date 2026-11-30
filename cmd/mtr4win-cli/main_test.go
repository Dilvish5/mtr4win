package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"mtr4win/internal/model"
)

func TestDemoJSONIntegratesSamplerModelAnalysisAndExport(t *testing.T) {
	for _, scenario := range []string{"healthy", "persistent_loss", "unreachable", "tcp_open", "tcp_healthy", "tcp_persistent_loss", "tcp_refused", "tcp_timeout"} {
		t.Run(scenario, func(t *testing.T) {
			var out, stderr bytes.Buffer
			if code := run([]string{"--demo", scenario, "--format", "json"}, &out, &stderr); code != 0 {
				t.Fatalf("code=%d: %s", code, stderr.String())
			}
			var data struct {
				Schema      string
				Observation model.Snapshot
				Analysis    model.Analysis
			}
			if err := json.Unmarshal(out.Bytes(), &data); err != nil {
				t.Fatal(err)
			}
			if data.Schema != "mtr4win-report-v1" || !data.Observation.Demo || data.Analysis.Title == "" {
				t.Fatal("missing demonstration analysis")
			}
			if scenario == "unreachable" && (data.Observation.Destination.DestinationReplies != 0 || data.Observation.TCP != nil || data.Observation.Options.TCPPort != 0) {
				t.Fatal("ICMP-silent example must not mix in TCP measurements")
			}
			if strings.HasPrefix(scenario, "tcp_") && (data.Observation.TCPStats == nil || data.Observation.TCPStats.Attempts != 100 || len(data.Observation.Hops) < 2 || data.Observation.Destination.Sent != 100 || data.Observation.Options.TCPPort != 443) {
				t.Fatal("TCP MTR example is missing its route or independent destination statistics")
			}
		})
	}
}

func TestTCPTextContainsHopResultsAndPort(t *testing.T) {
	var out, stderr bytes.Buffer
	if code := run([]string{"--demo", "tcp_refused", "--no-dns"}, &out, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	text := out.String()
	if !strings.Contains(text, "443") || !strings.Contains(strings.ToLower(text), "refused") || !strings.Contains(text, "203.0.113.80") || !strings.Contains(text, "192.0.2.1") || !strings.Contains(text, "Hop") {
		t.Fatal("TCP port, route, destination or outcome missing")
	}
	for _, forbidden := range []string{"ICMP trace report", "Echo replies from destination", "server.example"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("unexpected ICMP evidence or disabled DNS label %q", forbidden)
		}
	}
}

func TestInvalidFlagsDoNotStartNetworkOrPrintAReport(t *testing.T) {
	for _, args := range [][]string{
		{"--ipv4", "--ipv6", "--demo", "healthy"},
		{"--demo", "bogus"},
		{"--demo", "healthy", "--host", "192.0.2.1"},
		{"--demo", "healthy", "--format", "csv"},
		{"--host", "https://example.net"},
		{"--host", "192.0.2.1", "--timeout-ms", "9223372036854775807"},
	} {
		var out, stderr bytes.Buffer
		if code := run(args, &out, &stderr); code != 2 || out.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("args=%v code=%d stdout=%s stderr=%s", args, code, out.String(), stderr.String())
		}
	}
}

func TestDemoTextIsLabeledAndIncludesAnalysis(t *testing.T) {
	var out, stderr bytes.Buffer
	if code := run([]string{"--demo=healthy"}, &out, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	if !strings.Contains(out.String(), "DEMONSTRATION DATA") || !strings.Contains(out.String(), "ANALYSIS") {
		t.Fatal("demo label or analysis missing")
	}
}

func TestDNSDefaultAndDisableReachExport(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		args := []string{"--demo", "healthy", "--format", "json"}
		if disabled {
			args = append(args, "--no-dns")
		}
		var out, stderr bytes.Buffer
		if code := run(args, &out, &stderr); code != 0 {
			t.Fatalf("code=%d: %s", code, stderr.String())
		}
		var decoded struct{ Observation model.Snapshot }
		if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.Observation.Options.ResolveDNS == disabled {
			t.Fatalf("DNS setting not preserved for no-dns=%t", disabled)
		}
		if disabled && len(decoded.Observation.Hostnames) != 0 {
			t.Fatal("disabled DNS retained example hostnames")
		}
	}
}
