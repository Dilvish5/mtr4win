package trace

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mtr4win/internal/model"
	"mtr4win/internal/probe"
)

type testTCPSession struct {
	probe func(context.Context, int, time.Duration) model.ProbeResult
	close func() error
	err   func() error
}

func (s *testTCPSession) Probe(ctx context.Context, ttl int, timeout time.Duration) model.ProbeResult {
	return s.probe(ctx, ttl, timeout)
}
func (s *testTCPSession) Close() error {
	if s.close != nil {
		return s.close()
	}
	return nil
}
func (s *testTCPSession) Err() error {
	if s.err != nil {
		return s.err()
	}
	return nil
}

func TestTCPMTRSessionSharedByAllTTLsAndClosedBeforeFinalSnapshot(t *testing.T) {
	opts := testOptions("server.example")
	opts.TCPPort, opts.MaxHops, opts.Rounds = 8443, 6, 1
	var opened, closed, echoes int
	var ttls []int
	session := &testTCPSession{
		probe: func(_ context.Context, ttl int, timeout time.Duration) model.ProbeResult {
			if opened != 1 || closed != 0 || timeout != opts.Timeout {
				t.Fatal("probe did not use the initialized live session")
			}
			ttls = append(ttls, ttl)
			if ttl == 255 || ttl == 3 {
				return model.ProbeResult{Status: model.StatusReply, TCPStatus: "connected", Address: "192.0.2.80"}
			}
			return model.ProbeResult{Status: model.StatusTTLExceeded, Address: fmt.Sprintf("192.0.2.%d", ttl)}
		},
		close: func() error { closed++; return nil },
	}
	r := Runner{
		Resolve: func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("192.0.2.80")}}, nil
		},
		Probe: func(context.Context, net.IPAddr, int, time.Duration) model.ProbeResult {
			echoes++
			return model.ProbeResult{}
		},
		OpenTCPMTRSession: func(address net.IPAddr, port int) (probe.TCPMTRSession, error) {
			opened++
			if address.String() != "192.0.2.80" || port != 8443 {
				t.Fatal("session was opened before target resolution or with the wrong port")
			}
			return session, nil
		},
	}
	var final model.Snapshot
	if err := r.Run(context.Background(), opts, func(s model.Snapshot) {
		final = s
		if !s.Running && closed != 1 {
			t.Error("final snapshot preceded receiver cleanup")
		}
	}); err != nil {
		t.Fatal(err)
	}
	if opened != 1 || closed != 1 || echoes != 0 || !reflect.DeepEqual(ttls, []int{255, 1, 2, 3}) || final.TCPBackend != "raw-icmp" || len(final.Hops) != 3 {
		t.Fatalf("wrong session lifecycle/path: open=%d close=%d echo=%d TTLs=%v snapshot=%+v", opened, closed, echoes, ttls, final)
	}
}

func TestTCPMTRSessionStartupFailureDoesNotInventAPath(t *testing.T) {
	for _, partial := range []bool{false, true} {
		t.Run(fmt.Sprintf("partial-session=%t", partial), func(t *testing.T) {
			opts := testOptions("192.0.2.80")
			opts.TCPPort, opts.Rounds, opts.ResolveDNS = 443, 1, true
			var opened, closed, probes, lookups int
			session := &testTCPSession{
				probe: func(context.Context, int, time.Duration) model.ProbeResult { probes++; return model.ProbeResult{} },
				close: func() error { closed++; return nil },
			}
			failure := errors.New("raw ICMP access denied; run mtr4win as administrator")
			r := Runner{
				Probe: func(context.Context, net.IPAddr, int, time.Duration) model.ProbeResult {
					probes++
					return model.ProbeResult{}
				},
				LookupAddr: func(context.Context, string) ([]string, error) { lookups++; return nil, nil },
				OpenTCPMTRSession: func(net.IPAddr, int) (probe.TCPMTRSession, error) {
					opened++
					if partial {
						return session, failure
					}
					return nil, failure
				},
			}
			var final model.Snapshot
			err := r.Run(context.Background(), opts, func(s model.Snapshot) { final = s })
			wantClosed := 0
			if partial {
				wantClosed = 1
			}
			if !errors.Is(err, failure) || opened != 1 || closed != wantClosed || probes != 0 || lookups != 0 || final.Running || final.TCPBackend != "" || final.Destination.Sent != 0 || len(final.Hops) != 0 || len(VisibleHops(final)) != 0 || final.TCPStats.Attempts != 0 || !strings.Contains(final.Error, "administrator") {
				t.Fatalf("failed receiver startup produced measurements: err=%v open=%d close=%d probes=%d DNS=%d snapshot=%+v", err, opened, closed, probes, lookups, final)
			}
		})
	}
}

func TestTCPMTRSessionCancellationDrainsConcurrentProbesBeforeClose(t *testing.T) {
	t.Parallel()
	opts := testOptions("192.0.2.80")
	opts.TCPPort, opts.MaxHops, opts.Rounds = 443, 3, 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	var round, active, closed atomic.Int32
	session := &testTCPSession{
		probe: func(ctx context.Context, ttl int, _ time.Duration) model.ProbeResult {
			if ttl == 255 {
				round.Add(1)
				return model.ProbeResult{Status: model.StatusReply, TCPStatus: "connected", Address: opts.Target}
			}
			if round.Load() == 1 {
				if ttl == 3 {
					return model.ProbeResult{Status: model.StatusReply, TCPStatus: "connected", Address: opts.Target}
				}
				return model.ProbeResult{Status: model.StatusTTLExceeded, Address: fmt.Sprintf("192.0.2.%d", ttl)}
			}
			if active.Add(1) == 3 {
				close(ready)
			}
			defer active.Add(-1)
			<-ctx.Done()
			return model.ProbeResult{Status: model.StatusCanceled, TCPStatus: "canceled"}
		},
		close: func() error {
			if active.Load() != 0 {
				t.Error("receiver closed while path probes were still active")
			}
			closed.Add(1)
			return nil
		},
	}
	r := Runner{OpenTCPMTRSession: func(net.IPAddr, int) (probe.TCPMTRSession, error) { return session, nil }}
	var final model.Snapshot
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx, opts, func(s model.Snapshot) { final = s }) }()
	select {
	case <-ready:
		cancel()
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent path probes did not start")
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || active.Load() != 0 || closed.Load() != 1 || final.Running || final.Error != "" || final.Rounds != 1 || final.Destination.Sent != 2 {
			t.Fatalf("cancel did not drain the session: err=%v active=%d close=%d snapshot=%+v", err, active.Load(), closed.Load(), final)
		}
		for _, h := range final.Hops {
			if h.Sent != 1 || h.Timeouts != 0 {
				t.Fatalf("canceled path probes were counted as loss: %+v", h)
			}
		}
	case <-time.After(time.Second):
		t.Fatal("session did not close after cancellation")
	}
}

func TestTCPMTRSessionReceiverFailureStopsRunAndCloses(t *testing.T) {
	for _, duringWait := range []bool{false, true} {
		t.Run(fmt.Sprintf("during-interval=%t", duringWait), func(t *testing.T) {
			opts := testOptions("192.0.2.80")
			opts.TCPPort, opts.MaxHops, opts.Rounds, opts.Interval = 443, 1, 0, time.Minute
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			failure := errors.New("raw receiver failed")
			var failed atomic.Bool
			var closed, probes int
			session := &testTCPSession{
				probe: func(context.Context, int, time.Duration) model.ProbeResult {
					probes++
					if !duringWait {
						failed.Store(true)
						return model.ProbeResult{Status: model.StatusLocalError, TCPStatus: "local_error", Error: failure.Error()}
					}
					return model.ProbeResult{Status: model.StatusReply, TCPStatus: "connected", Address: opts.Target}
				},
				err: func() error {
					if failed.Load() {
						return failure
					}
					return nil
				},
				close: func() error { closed++; return nil },
			}
			r := Runner{OpenTCPMTRSession: func(net.IPAddr, int) (probe.TCPMTRSession, error) { return session, nil }}
			var final model.Snapshot
			err := r.Run(ctx, opts, func(s model.Snapshot) {
				final = s
				if duringWait && s.Running && s.Rounds == 1 {
					failed.Store(true)
				}
			})
			if !errors.Is(err, failure) || closed != 1 || final.Running || !strings.Contains(final.Error, failure.Error()) || final.TCPBackend != "raw-icmp" {
				t.Fatalf("receiver failure was hidden or not cleaned up: err=%v close=%d snapshot=%+v", err, closed, final)
			}
			if !duringWait && (probes != 1 || len(final.Hops) != 0 || final.Destination.Sent != 0 || final.TCPStats.Attempts != 0) {
				t.Fatal("receiver failure was treated as a route or packet loss")
			}
		})
	}
}

func TestTCPMTRSessionCloseErrorReachesFinalSnapshot(t *testing.T) {
	opts := testOptions("192.0.2.80")
	opts.TCPPort, opts.MaxHops, opts.Rounds = 443, 1, 1
	failure := errors.New("receiver cleanup failed")
	session := &testTCPSession{
		probe: func(context.Context, int, time.Duration) model.ProbeResult {
			return model.ProbeResult{Status: model.StatusReply, TCPStatus: "refused", Address: opts.Target}
		},
		close: func() error { return failure },
	}
	r := Runner{OpenTCPMTRSession: func(net.IPAddr, int) (probe.TCPMTRSession, error) { return session, nil }}
	var final model.Snapshot
	err := r.Run(context.Background(), opts, func(s model.Snapshot) { final = s })
	if !errors.Is(err, failure) || !strings.Contains(final.Error, failure.Error()) || final.Running {
		t.Fatalf("cleanup error was lost after final snapshot: err=%v snapshot=%+v", err, final)
	}
}

func TestInjectedTCPAndICMPProbesDoNotOpenNativeSession(t *testing.T) {
	for _, tcp := range []bool{false, true} {
		t.Run(fmt.Sprintf("TCP=%t", tcp), func(t *testing.T) {
			opts := testOptions("192.0.2.80")
			opts.Rounds, opts.MaxHops = 1, 1
			if tcp {
				opts.TCPPort = 443
			}
			var opened int
			r := Runner{
				OpenTCPMTRSession: func(net.IPAddr, int) (probe.TCPMTRSession, error) {
					opened++
					return nil, errors.New("unexpected native call")
				},
				Probe: func(context.Context, net.IPAddr, int, time.Duration) model.ProbeResult {
					return model.ProbeResult{Status: model.StatusReply, Address: opts.Target}
				},
				ProbeTCP: func(context.Context, net.IPAddr, int, int, time.Duration) model.ProbeResult {
					return model.ProbeResult{Status: model.StatusReply, TCPStatus: "connected", Address: opts.Target}
				},
			}
			var final model.Snapshot
			if err := r.Run(context.Background(), opts, func(s model.Snapshot) { final = s }); err != nil {
				t.Fatal(err)
			}
			wantBackend := ""
			if tcp {
				wantBackend = "injected"
			}
			if opened != 0 || final.TCPBackend != wantBackend || final.Destination.DestinationReplies != 1 {
				t.Fatalf("injected/ICMP path was replaced with raw TCP: %+v", final)
			}
		})
	}
}
