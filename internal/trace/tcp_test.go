package trace

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mtr4win/internal/model"
)

func TestTCPMTRRepeatsEveryTTLWithoutICMPEcho(t *testing.T) {
	opts := testOptions("192.0.2.80")
	opts.TCPPort, opts.MaxHops, opts.Rounds = 8443, 12, 2
	var mu sync.Mutex
	calls := map[int]int{}
	var starts []time.Time
	var icmp atomic.Int32
	r := Runner{
		Probe: func(context.Context, net.IPAddr, int, time.Duration) model.ProbeResult {
			icmp.Add(1)
			return model.ProbeResult{}
		},
		ProbeTCP: func(_ context.Context, address net.IPAddr, port, ttl int, timeout time.Duration) model.ProbeResult {
			if address.String() != opts.Target || port != opts.TCPPort || timeout != opts.Timeout {
				t.Errorf("wrong TCP settings: %s:%d ttl%d timeout%s", address.String(), port, ttl, timeout)
			}
			mu.Lock()
			calls[ttl]++
			if ttl == 255 {
				starts = append(starts, time.Now())
			}
			mu.Unlock()
			if ttl == 255 || ttl == 4 {
				return model.ProbeResult{Status: model.StatusReply, TCPStatus: "connected", Address: opts.Target, RTT: 4 * time.Millisecond}
			}
			if ttl == 2 {
				return model.ProbeResult{Status: model.StatusTimeout, TCPStatus: "timeout"}
			}
			return model.ProbeResult{Status: model.StatusTTLExceeded, Address: fmt.Sprintf("192.0.2.%d", ttl), RTT: time.Duration(ttl) * time.Millisecond}
		},
	}
	var final model.Snapshot
	if err := r.Run(context.Background(), opts, func(s model.Snapshot) { final = s }); err != nil {
		t.Fatal(err)
	}
	if icmp.Load() != 0 || !reflect.DeepEqual(calls, map[int]int{255: 2, 1: 2, 2: 2, 3: 2, 4: 2}) {
		t.Fatalf("TCP did not sample its full route exclusively: ICMP=%d TTLs=%v", icmp.Load(), calls)
	}
	if len(final.Hops) != 4 || final.Rounds != 2 || final.Destination.DestinationReplies != 2 || final.TCPStats.Attempts != 2 || final.TCPStats.Connected != 2 {
		t.Fatalf("path probes were missing or pooled into endpoint counts: %+v", final)
	}
	if final.Hops[1].LossPercent() != 100 || final.Hops[2].LossPercent() != 0 || final.Hops[3].LastTCPStatus != "connected" {
		t.Fatalf("silent intermediate hop or terminal metadata lost: %+v", final.Hops)
	}
	if len(starts) != 2 || starts[1].Sub(starts[0]) < opts.Interval {
		t.Fatal("round interval not respected")
	}
}

func TestTCPMTRRefusalTerminatesRouteWithoutPacketLoss(t *testing.T) {
	opts := testOptions("192.0.2.80")
	opts.TCPPort, opts.MaxHops, opts.Rounds = 443, 32, 1
	var ttls []int
	r := Runner{ProbeTCP: func(_ context.Context, _ net.IPAddr, _ int, ttl int, _ time.Duration) model.ProbeResult {
		ttls = append(ttls, ttl)
		if ttl == 255 || ttl == 3 {
			return model.ProbeResult{Status: model.StatusReply, TCPStatus: "refused", Address: opts.Target, RTT: time.Millisecond}
		}
		return model.ProbeResult{Status: model.StatusTTLExceeded, Address: fmt.Sprintf("192.0.2.%d", ttl), RTT: time.Millisecond}
	}}
	var final model.Snapshot
	if err := r.Run(context.Background(), opts, func(s model.Snapshot) { final = s }); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(ttls, []int{255, 1, 2, 3}) || len(final.Hops) != 3 {
		t.Fatalf("closed port did not end discovery: %v", ttls)
	}
	if final.Hops[2].DestinationReplies != 1 || final.Hops[2].LossPercent() != 0 || final.Destination.LossPercent() != 0 || final.TCPStats.Refused != 1 || final.TCPStats.Connected != 0 {
		t.Fatalf("refusal was confused with timeout or an open port: %+v", final)
	}
}

func TestTCPMTRFamilyAndReverseDNSApplyToAllHops(t *testing.T) {
	for _, tc := range []struct {
		family, target, router string
		dns                    bool
	}{
		{"ipv4", "192.0.2.80", "192.0.2.1", true}, {"ipv6", "2001:db8::80", "2001:db8::1", true},
		{"ipv4", "192.0.2.80", "192.0.2.1", false}, {"ipv6", "2001:db8::80", "2001:db8::1", false},
	} {
		t.Run(fmt.Sprintf("%s/dns=%t", tc.family, tc.dns), func(t *testing.T) {
			opts := testOptions("server.example")
			opts.Family, opts.TCPPort, opts.MaxHops, opts.Rounds, opts.ResolveDNS = tc.family, 443, 2, 1, tc.dns
			var dnsCalls atomic.Int32
			r := Runner{
				Resolve: func(context.Context, string) ([]net.IPAddr, error) {
					return []net.IPAddr{{IP: net.ParseIP("192.0.2.80")}, {IP: net.ParseIP("2001:db8::80")}}, nil
				},
				LookupAddr: func(_ context.Context, address string) ([]string, error) {
					dnsCalls.Add(1)
					if address == tc.target {
						return []string{"server.example."}, nil
					}
					if address == tc.router {
						return []string{"router.example."}, nil
					}
					return nil, errors.New("unexpected IP")
				},
				ProbeTCP: func(_ context.Context, address net.IPAddr, _, ttl int, _ time.Duration) model.ProbeResult {
					if address.String() != tc.target {
						t.Errorf("wrong IP family: %s", address.String())
					}
					if ttl == 1 {
						return model.ProbeResult{Status: model.StatusTTLExceeded, Address: tc.router, RTT: time.Millisecond}
					}
					return model.ProbeResult{Status: model.StatusReply, TCPStatus: "connected", Address: tc.target, RTT: time.Millisecond}
				},
			}
			var final model.Snapshot
			if err := r.Run(context.Background(), opts, func(s model.Snapshot) {
				final = s
				if s.Running && s.TCPStats.Attempts > 0 {
					s.TCPStats.Connected = 999
					s.TCP.Status = "mutated"
				}
			}); err != nil {
				t.Fatal(err)
			}
			if final.TargetIP != tc.target || len(final.Hops) != 2 || final.TCPStats.Connected != 1 || final.TCP.Status != "connected" {
				t.Fatalf("family/path/snapshot isolation failed: %+v", final)
			}
			if tc.dns && (dnsCalls.Load() != 2 || final.Hostnames[tc.target] != "server.example" || final.Hostnames[tc.router] != "router.example") {
				t.Fatalf("hop DNS missing: %d %v", dnsCalls.Load(), final.Hostnames)
			}
			if !tc.dns && (dnsCalls.Load() != 0 || len(final.Hostnames) > 0) {
				t.Fatal("disabled PTR still ran")
			}
		})
	}
}

func TestTCPMTRNetworkErrorsAreReceivedRepliesNotLocalFailures(t *testing.T) {
	opts := testOptions("192.0.2.80")
	opts.TCPPort, opts.MaxHops, opts.Rounds = 443, 2, 1
	r := Runner{ProbeTCP: func(_ context.Context, _ net.IPAddr, _, ttl int, _ time.Duration) model.ProbeResult {
		if ttl == 255 {
			return model.ProbeResult{Status: model.StatusUnreachable, Address: "192.0.2.1", RTT: time.Millisecond, Error: "administratively prohibited"}
		}
		if ttl == 1 {
			return model.ProbeResult{Status: model.StatusTTLExceeded, Address: "192.0.2.1", RTT: time.Millisecond}
		}
		return model.ProbeResult{Status: model.StatusTimeout, TCPStatus: "timeout"}
	}}
	var final model.Snapshot
	if err := r.Run(context.Background(), opts, func(s model.Snapshot) { final = s }); err != nil {
		t.Fatal(err)
	}
	d, c := final.Destination, final.TCPStats
	if d.Sent != 1 || d.Received != 1 || d.Unreachable != 1 || d.DestinationReplies != 0 || c.Attempts != 1 || c.NetworkErrors != 1 || c.LocalErrors != 0 || c.Timeouts != 0 || final.TCP.Status != "icmp_error" {
		t.Fatalf("network errors were misclassified: destination=%+v TCP=%+v", d, c)
	}
}

func TestTCPMTRStopDoesNotInventMissingHopReplies(t *testing.T) {
	opts := testOptions("2001:db8::80")
	opts.TCPPort, opts.MaxHops, opts.Rounds = 443, 12, 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var icmp, calls atomic.Int32
	r := Runner{
		Probe: func(context.Context, net.IPAddr, int, time.Duration) model.ProbeResult {
			icmp.Add(1)
			return model.ProbeResult{}
		},
		ProbeTCP: func(_ context.Context, _ net.IPAddr, _, ttl int, _ time.Duration) model.ProbeResult {
			calls.Add(1)
			if ttl == 255 {
				return model.ProbeResult{Status: model.StatusReply, TCPStatus: "connected", Address: opts.Target, RTT: time.Millisecond}
			}
			if ttl == 1 {
				return model.ProbeResult{Status: model.StatusTTLExceeded, Address: "2001:db8::1", RTT: time.Millisecond}
			}
			cancel()
			return model.ProbeResult{Status: model.StatusCanceled, TCPStatus: "canceled"}
		},
	}
	var final model.Snapshot
	err := r.Run(ctx, opts, func(s model.Snapshot) { final = s })
	if !errors.Is(err, context.Canceled) || icmp.Load() != 0 || calls.Load() != 3 || final.Rounds != 0 || len(final.Hops) != 1 || final.Hops[0].Sent != 1 || final.TCPStats.Attempts != 1 || final.Error != "" || final.Running {
		t.Fatalf("canceled partial round fabricated observations: err=%v calls=%d snapshot=%+v", err, calls.Load(), final)
	}
}

func TestTCPMTRUnsupportedStopsBeforeAnyProbe(t *testing.T) {
	opts := testOptions("192.0.2.80")
	opts.TCPPort = 443
	var support, probes int
	r := Runner{CheckTCPMTRSupport: func(net.IPAddr) error { support++; return errors.New("requires Windows 10 version 2004 or newer") }, ProbeTCP: func(context.Context, net.IPAddr, int, int, time.Duration) model.ProbeResult {
		probes++
		return model.ProbeResult{}
	}}
	var final model.Snapshot
	err := r.Run(context.Background(), opts, func(s model.Snapshot) { final = s })
	if err == nil || !strings.Contains(err.Error(), "Windows 10") || support != 1 || probes != 0 || final.Running || final.Destination.Sent != 0 || len(final.Hops) != 0 || final.TCPStats.Attempts != 0 {
		t.Fatalf("unsupported TCP MTR sent probes or hid error: err=%v snapshot=%+v", err, final)
	}
	opts.MaxHops = 0
	if ValidateOptions(opts) == nil {
		t.Fatal("TCP MTR accepted an invalid max-hop setting")
	}
}

func TestTCPMTRRouteExtensionRetainsNewHopAndVariation(t *testing.T) {
	opts := testOptions("192.0.2.80")
	opts.TCPPort, opts.MaxHops, opts.Rounds = 443, 8, 2
	var round atomic.Int32
	r := Runner{ProbeTCP: func(_ context.Context, _ net.IPAddr, _, ttl int, _ time.Duration) model.ProbeResult {
		if ttl == 255 {
			round.Add(1)
			return model.ProbeResult{Status: model.StatusReply, TCPStatus: "connected", Address: opts.Target, RTT: time.Millisecond}
		}
		if ttl == 3 && round.Load() == 1 || ttl == 4 {
			return model.ProbeResult{Status: model.StatusReply, TCPStatus: "connected", Address: opts.Target, RTT: 4 * time.Millisecond}
		}
		return model.ProbeResult{Status: model.StatusTTLExceeded, Address: fmt.Sprintf("192.0.2.%d", ttl), RTT: time.Millisecond}
	}}
	var final model.Snapshot
	if err := r.Run(context.Background(), opts, func(s model.Snapshot) { final = s }); err != nil {
		t.Fatal(err)
	}
	if !final.RouteChanged || len(final.Hops) != 4 || final.Hops[3].DestinationReplies != 1 || final.Hops[2].LastStatus != model.StatusTTLExceeded {
		t.Fatalf("TCP path extension was hidden: %+v", final)
	}
}

func TestTCPMTRRediscoversLongerRouteAfterSilentFormerEndpoint(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		tailRouter, endpoint bool
	}{
		{"new_endpoint", true, true},
		{"later_router_only", true, false},
		{"tail_stays_silent", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := testOptions("192.0.2.80")
			opts.TCPPort, opts.MaxHops, opts.Rounds = 443, 8, silentTerminalRetryRounds+2
			var round atomic.Int32
			var mu sync.Mutex
			calls := map[int]int{}
			r := Runner{ProbeTCP: func(_ context.Context, _ net.IPAddr, _, ttl int, _ time.Duration) model.ProbeResult {
				if ttl == 255 {
					round.Add(1)
				}
				mu.Lock()
				calls[ttl]++
				mu.Unlock()
				if ttl > 3 && ttl != 255 && round.Load() <= silentTerminalRetryRounds {
					t.Errorf("tail probed too early: round=%d TTL=%d", round.Load(), ttl)
				}
				if ttl == 255 || ttl == 3 && round.Load() == 1 || ttl == 5 && tc.endpoint {
					return model.ProbeResult{Status: model.StatusReply, TCPStatus: "connected", Address: opts.Target, RTT: time.Millisecond}
				}
				if ttl < 3 || ttl == 4 && tc.tailRouter {
					return model.ProbeResult{Status: model.StatusTTLExceeded, Address: fmt.Sprintf("192.0.2.%d", ttl), RTT: time.Millisecond}
				}
				return model.ProbeResult{Status: model.StatusTimeout, TCPStatus: "timeout"}
			}}
			var final model.Snapshot
			if err := r.Run(context.Background(), opts, func(s model.Snapshot) {
				if s.RouteChanged && (len(s.Hops) <= 3 || !tc.tailRouter) {
					t.Error("terminal silence alone was called a route change")
				}
				final = s
			}); err != nil {
				t.Fatal(err)
			}
			if final.RouteChanged != tc.tailRouter || final.Hops[2].Timeouts != opts.Rounds-1 || final.Destination.DestinationReplies != opts.Rounds {
				t.Fatalf("terminal silence or observed extension was misclassified: %+v", final)
			}
			want := map[int]int{255: opts.Rounds, 1: opts.Rounds, 2: opts.Rounds, 3: opts.Rounds, 4: 1, 5: 1}
			if tc.tailRouter {
				want[4], want[5] = 2, 2
			}
			if tc.endpoint {
				if len(final.Hops) != 5 || final.Hops[4].DestinationReplies != 2 || final.Hops[4].FirstRound != silentTerminalRetryRounds+1 {
					t.Fatalf("new endpoint was not discovered and sampled again: %+v", final)
				}
			} else {
				want[6], want[7], want[8] = 1, 1, 1
				visible := VisibleHops(final)
				if tc.tailRouter && (len(visible) != 8 || final.Hops[3].Received != 2 || final.Hops[3].LastRound != opts.Rounds) {
					t.Fatalf("later router was hidden or not sampled again without a new endpoint: %+v", final)
				}
				if !tc.tailRouter && len(visible) != 3 {
					t.Fatalf("silent retry discarded the previous terminal cap: %+v", final)
				}
			}
			if !reflect.DeepEqual(calls, want) {
				t.Fatalf("rediscovery or continued prefix sampling was not bounded: calls=%v want=%v", calls, want)
			}
		})
	}
}

func TestTCPIndependentStatisticsExcludeLocalErrorsAndCanceledProbes(t *testing.T) {
	s := model.TCPStats{Port: 443}
	for _, p := range []model.TCPResult{
		{Status: "connected", RTT: 10 * time.Millisecond}, {Status: "refused", RTT: time.Millisecond},
		{Status: "timeout", RTT: 5 * time.Second}, {Status: "icmp_error", Error: "unreachable"},
		{Status: "local_error", Error: "no adapter"}, {Status: "canceled"}, {Status: "connected", RTT: 20 * time.Millisecond},
	} {
		accumulateTCP(&s, p)
	}
	if s.Attempts != 5 || s.Connected != 2 || s.Refused != 1 || s.Timeouts != 1 || s.NetworkErrors != 1 || s.LocalErrors != 1 || s.FailedPercent() != 60 {
		t.Fatalf("wrong endpoint denominators: %+v", s)
	}
	if s.RTTSamples != 2 || s.MinMS != 10 || s.MaxMS != 20 || s.AvgMS != 15 || s.JitterMS != 10 || math.Abs(s.LastMS-20) > 0.00001 {
		t.Fatalf("nonconnect latency contaminated connect timings: %+v", s)
	}
}

func TestTCPMTRDemosContainMeasuredPathPatterns(t *testing.T) {
	for _, scenario := range []string{"tcp_healthy", "tcp_open", "tcp_persistent_loss", "tcp_refused", "tcp_timeout"} {
		s := DemoSnapshot(scenario)
		if !s.Demo || s.Running || s.Options.TCPPort != 443 || s.Options.MaxHops != 7 || len(s.Hops) != 7 || s.Destination.Sent != 100 || s.TCPStats.Attempts != 100 {
			t.Fatalf("TCP demo has no path: %s %+v", scenario, s)
		}
		if scenario == "tcp_persistent_loss" && (s.Hops[2].Timeouts != 0 || s.Hops[3].Timeouts != 15 || s.Destination.Timeouts != 15 || s.TCPStats.Connected != 85) {
			t.Fatal("persistent TCP loss scenario lost its onset")
		}
		if scenario == "tcp_refused" && (s.Destination.DestinationReplies != 100 || s.Destination.LossPercent() != 0 || s.TCPStats.Refused != 100 || s.Hops[6].LastTCPStatus != "refused") {
			t.Fatal("closed port demo is shown as lost traffic")
		}
	}
	if s := DemoSnapshot("unreachable"); s.Options.TCPPort != 0 || s.TCPStats != nil || s.TCP != nil {
		t.Fatal("ICMP demo still mixes TCP observations")
	}
}
