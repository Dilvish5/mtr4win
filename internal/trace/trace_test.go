package trace

import (
	"context"
	"errors"
	"math"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mtr4win/internal/model"
)

// Keep sampler tests isolated from the operating system DNS resolver.
func testOptions(target string) model.Options {
	opts := DefaultOptions(target)
	opts.ResolveDNS = false
	return opts
}

func TestTargetValidation(t *testing.T) {
	for _, target := range []string{"example.net", "router", "192.0.2.1", "2001:db8::1", "[2001:db8::1]", "fe80::1%12"} {
		if err := ValidateOptions(DefaultOptions(target)); err != nil {
			t.Errorf("%q: %v", target, err)
		}
	}
	for _, target := range []string{"", "https://example.net/", "example.net:443", "a b", "-invalid.net", "example..net", "0.0.0.0", "::", "ff02::1%12", "fe80::1", "a\nexample.net", strings.Repeat("a", 64) + ".net"} {
		if err := ValidateOptions(DefaultOptions(target)); err == nil {
			t.Errorf("accepted invalid target %q", target)
		}
	}
}

func TestResolverPinsSelectedFamily(t *testing.T) {
	r := Runner{Resolve: func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("2001:db8::5")}, {IP: net.ParseIP("192.0.2.5")}}, nil
	}}
	for _, tc := range []struct{ family, want string }{{"auto", "2001:db8::5"}, {"ipv6", "2001:db8::5"}, {"ipv4", "192.0.2.5"}} {
		a, err := r.resolveTarget(context.Background(), "example.net", tc.family)
		if err != nil || a.String() != tc.want {
			t.Fatalf("%s => %s, %v", tc.family, a.String(), err)
		}
	}
	if _, err := r.resolveTarget(context.Background(), "192.0.2.1", "ipv6"); err == nil {
		t.Fatal("literal family mismatch accepted")
	}
}

func TestLocalErrorsAndExplicitUnreachableAreNotPacketLoss(t *testing.T) {
	opts := testOptions("192.0.2.80")
	opts.MaxHops, opts.Rounds = 2, 1
	r := Runner{Probe: func(_ context.Context, _ net.IPAddr, ttl int, _ time.Duration) model.ProbeResult {
		switch ttl {
		case 1:
			return model.ProbeResult{Status: model.StatusLocalError, Error: "No IPv6 route"}
		case 2:
			return model.ProbeResult{Status: model.StatusUnreachable, Address: "192.0.2.1", RTT: 3 * time.Millisecond}
		default:
			return model.ProbeResult{Status: model.StatusTimeout}
		}
	}}
	var final model.Snapshot
	if err := r.Run(context.Background(), opts, func(s model.Snapshot) { final = s }); err != nil {
		t.Fatal(err)
	}
	if final.Hops[0].Sent != 0 || final.Hops[0].LocalErrors != 1 {
		t.Fatalf("local failure became loss: %+v", final.Hops[0])
	}
	if final.Hops[1].Sent != 1 || final.Hops[1].Received != 1 || final.Hops[1].Unreachable != 1 || final.Hops[1].LossPercent() != 0 {
		t.Fatalf("unreachable became timeout: %+v", final.Hops[1])
	}
	if final.Destination.Sent != 1 || final.Destination.Timeouts != 1 || final.Destination.DestinationReplies != 0 {
		t.Fatalf("destination not independently sampled: %+v", final.Destination)
	}
	if final.Running || final.Rounds != 1 {
		t.Fatalf("bad final state: %+v", final)
	}
}

func TestConcurrencyBoundAndSnapshotIsolation(t *testing.T) {
	opts := testOptions("192.0.2.80")
	opts.MaxHops, opts.Rounds = 20, 1
	var active, peak, calls atomic.Int32
	r := Runner{Probe: func(_ context.Context, _ net.IPAddr, ttl int, _ time.Duration) model.ProbeResult {
		current := active.Add(1)
		defer active.Add(-1)
		for {
			old := peak.Load()
			if current <= old || peak.CompareAndSwap(old, current) {
				break
			}
		}
		calls.Add(1)
		time.Sleep(2 * time.Millisecond)
		if ttl < 20 {
			return model.ProbeResult{Status: model.StatusTTLExceeded, Address: "192.0.2.1", RTT: time.Millisecond}
		}
		return model.ProbeResult{Status: model.StatusReply, Destination: true, Address: "192.0.2.80", RTT: time.Millisecond}
	}}
	var final model.Snapshot
	if err := r.Run(context.Background(), opts, func(s model.Snapshot) {
		if s.Running && s.Rounds == 1 {
			s.Hops[0].Addresses[0] = "mutated"
			s.Hops[0].Sent = 999
			s.Destination.Addresses[0] = "mutated"
		}
		if !s.Running {
			final = s
		}
	}); err != nil {
		t.Fatal(err)
	}
	if peak.Load() > maxConcurrency || calls.Load() != 21 || active.Load() != 0 {
		t.Fatalf("peak=%d calls=%d active=%d", peak.Load(), calls.Load(), active.Load())
	}
	if final.Hops[0].Sent != 1 || final.Hops[0].Addresses[0] != "192.0.2.1" || final.Destination.Addresses[0] != "192.0.2.80" {
		t.Fatal("callback mutated live statistics")
	}
	// Discovery is deliberately sequential. Verify the later bounded path
	// sampler separately without adding a wall-clock interval to this test.
	calls.Store(0)
	peak.Store(0)
	path := r.samplePath(context.Background(), net.IPAddr{IP: net.ParseIP(opts.Target)}, opts, 20)
	if len(path) != 21 || calls.Load() != 20 || peak.Load() > maxConcurrency || peak.Load() < 2 || active.Load() != 0 {
		t.Fatalf("path sampler: peak=%d calls=%d active=%d", peak.Load(), calls.Load(), active.Load())
	}
}

func TestTerminalCapAvoidsEchoFloodAndSurvivesOrdinaryTimeout(t *testing.T) {
	opts := testOptions("192.0.2.80")
	opts.MaxHops, opts.Rounds = 32, 3
	var round, calls, endpointSubmissions atomic.Int32
	r := Runner{Probe: func(_ context.Context, _ net.IPAddr, ttl int, _ time.Duration) model.ProbeResult {
		calls.Add(1)
		if ttl == 255 {
			round.Add(1)
		}
		if ttl == 255 || ttl >= 3 {
			endpointSubmissions.Add(1)
			if ttl == 3 && round.Load() == 2 {
				return model.ProbeResult{Status: model.StatusTimeout}
			}
			return model.ProbeResult{Status: model.StatusReply, Address: "192.0.2.80", RTT: time.Millisecond}
		}
		return model.ProbeResult{Status: model.StatusTTLExceeded, Address: "192.0.2.1", RTT: time.Millisecond}
	}}
	var final model.Snapshot
	discoveryProgress := 0
	if err := r.Run(context.Background(), opts, func(s model.Snapshot) {
		if s.Running && s.Rounds == 0 && len(s.Hops) > 0 {
			discoveryProgress++
		}
		final = s
	}); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 12 || endpointSubmissions.Load() != 6 {
		t.Fatalf("excess probes: total=%d endpoint=%d", calls.Load(), endpointSubmissions.Load())
	}
	if len(final.Hops) != 3 || final.Hops[2].Timeouts != 1 || final.Hops[2].Sent != 3 || final.Destination.Sent != 3 {
		t.Fatalf("wrong terminal/endpoint samples: %+v", final)
	}
	if final.RouteChanged {
		t.Fatal("an ordinary terminal timeout falsely changed the path")
	}
	if discoveryProgress < 3 {
		t.Fatal("sequential discovery did not report progress")
	}
	for _, h := range final.Hops {
		if h.FirstRound != 1 || h.LastRound != 3 {
			t.Fatal("discovery broke comparable sample windows")
		}
	}
}

func TestTTLExceededAtPreviousTerminalExtendsPath(t *testing.T) {
	opts := testOptions("192.0.2.80")
	opts.MaxHops, opts.Rounds = 32, 2
	var round, calls atomic.Int32
	r := Runner{Probe: func(_ context.Context, _ net.IPAddr, ttl int, _ time.Duration) model.ProbeResult {
		calls.Add(1)
		if ttl == 255 {
			round.Add(1)
		}
		terminal := 3
		if round.Load() > 1 {
			terminal = 4
		}
		if ttl == 255 || ttl >= terminal {
			return model.ProbeResult{Status: model.StatusReply, Address: "192.0.2.80", RTT: time.Millisecond}
		}
		return model.ProbeResult{Status: model.StatusTTLExceeded, Address: "192.0.2.1", RTT: time.Millisecond}
	}}
	var final model.Snapshot
	if err := r.Run(context.Background(), opts, func(s model.Snapshot) { final = s }); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 9 || len(final.Hops) != 4 || !final.RouteChanged {
		t.Fatalf("extension failed: calls=%d snapshot=%+v", calls.Load(), final)
	}
	if final.Hops[3].FirstRound != 2 || final.Hops[3].DestinationReplies != 1 {
		t.Fatal("new path segment lost its sample coverage")
	}
}

func TestSilentDestinationDoesNotRepeatEntireSilentSuffix(t *testing.T) {
	opts := testOptions("192.0.2.80")
	opts.MaxHops, opts.Rounds = 8, 2
	var calls atomic.Int32
	r := Runner{Probe: func(_ context.Context, _ net.IPAddr, ttl int, _ time.Duration) model.ProbeResult {
		calls.Add(1)
		if ttl == 1 {
			return model.ProbeResult{Status: model.StatusTTLExceeded, Address: "192.0.2.1", RTT: time.Millisecond}
		}
		return model.ProbeResult{Status: model.StatusTimeout}
	}}
	var final model.Snapshot
	if err := r.Run(context.Background(), opts, func(s model.Snapshot) { final = s }); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 12 || len(final.Hops) != 8 {
		t.Fatalf("silent suffix was repeated or history lost: calls=%d hops=%d", calls.Load(), len(final.Hops))
	}
	if final.Hops[1].Sent != 2 || final.Hops[2].Sent != 1 || final.Hops[7].Sent != 1 || final.Destination.Sent != 2 {
		t.Fatal("adaptive coverage was not recorded")
	}
}

func TestCancellationWaitsForWorkersAndDoesNotCountLoss(t *testing.T) {
	opts := testOptions("192.0.2.80")
	opts.MaxHops, opts.Rounds = 32, 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var active atomic.Int32
	r := Runner{Probe: func(context.Context, net.IPAddr, int, time.Duration) model.ProbeResult {
		active.Add(1)
		defer active.Add(-1)
		cancel()
		time.Sleep(2 * time.Millisecond)
		return model.ProbeResult{Status: model.StatusCanceled}
	}}
	var final model.Snapshot
	err := r.Run(ctx, opts, func(s model.Snapshot) { final = s })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	if active.Load() != 0 || final.Running || final.Error != "" || final.Rounds != 0 {
		t.Fatalf("unfinished stop: %+v", final)
	}
	if final.Destination.Sent != 0 {
		t.Fatal("canceled destination counted as sent")
	}
	for _, h := range final.Hops {
		if h.Sent != 0 {
			t.Fatal("canceled hop counted as sent")
		}
	}
}

func TestBackendCannotMislabelUnrelatedReplyAsDestination(t *testing.T) {
	opts := testOptions("192.0.2.80")
	opts.MaxHops, opts.Rounds = 1, 1
	r := Runner{Probe: func(context.Context, net.IPAddr, int, time.Duration) model.ProbeResult {
		return model.ProbeResult{Status: model.StatusReply, Destination: true, Address: "192.0.2.1", RTT: time.Millisecond}
	}}
	var final model.Snapshot
	r.Run(context.Background(), opts, func(s model.Snapshot) { final = s })
	if final.Destination.DestinationReplies != 0 || final.Hops[0].DestinationReplies != 0 {
		t.Fatal("unrelated response treated as destination")
	}
}

func TestAccumulateJitterCoverageAndPathVariation(t *testing.T) {
	h := model.HopStats{TTL: 2}
	accumulate(&h, model.ProbeResult{Status: model.StatusTTLExceeded, Address: "192.0.2.1", RTT: 10 * time.Millisecond}, 1)
	accumulate(&h, model.ProbeResult{Status: model.StatusTimeout}, 2)
	accumulate(&h, model.ProbeResult{Status: model.StatusTTLExceeded, Address: "192.0.2.1", RTT: 20 * time.Millisecond}, 3)
	accumulate(&h, model.ProbeResult{Status: model.StatusTTLExceeded, Address: "192.0.2.2", RTT: 14 * time.Millisecond}, 4)
	if math.Abs(h.AvgMS-44.0/3) > 0.0001 || h.JitterMS != 8 || h.MinMS != 10 || h.MaxMS != 20 || h.LastMS != 14 {
		t.Fatalf("bad RTT aggregation: %+v", h)
	}
	if h.Sent != 4 || h.Received != 3 || h.FirstRound != 1 || h.LastRound != 4 || h.RouteChanges != 1 || len(h.Addresses) != 2 {
		t.Fatalf("bad coverage/path stats: %+v", h)
	}
}

func TestValidationAndResolverFailuresStillEmitFinalSnapshot(t *testing.T) {
	for _, resolveErr := range []bool{false, true} {
		opts := testOptions("example.net")
		if !resolveErr {
			opts.MaxHops = 0
		}
		r := Runner{Resolve: func(context.Context, string) ([]net.IPAddr, error) { return nil, errors.New("lookup failed") }}
		var final model.Snapshot
		if err := r.Run(context.Background(), opts, func(s model.Snapshot) { final = s }); err == nil {
			t.Fatal("expected error")
		}
		if final.Running || final.Error == "" {
			t.Fatalf("missing final error snapshot: %+v", final)
		}
	}
}

func TestVisibleHopsDoesNotDiscardHistoryAfterPathVariation(t *testing.T) {
	s := DemoSnapshot("healthy")
	s.Hops[3].DestinationReplies = 1
	if len(VisibleHops(s)) != 4 || len(s.Hops) != 7 {
		t.Fatal("wrong trimmed view")
	}
	s.RouteChanged = true
	if len(VisibleHops(s)) != 7 {
		t.Fatal("route change hidden by historical destination")
	}
}
