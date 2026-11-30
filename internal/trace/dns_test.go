package trace

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mtr4win/internal/model"
)

func TestReverseDNSDefaultAndDisabled(t *testing.T) {
	opts := DefaultOptions("192.0.2.80")
	if !opts.ResolveDNS {
		t.Fatal("reverse DNS must be enabled by default")
	}
	opts.ResolveDNS = false
	opts.MaxHops, opts.Rounds = 1, 1
	var calls atomic.Int32
	r := Runner{LookupAddr: func(context.Context, string) ([]string, error) {
		calls.Add(1)
		return []string{"server.example."}, nil
	}, Probe: func(context.Context, net.IPAddr, int, time.Duration) model.ProbeResult {
		return model.ProbeResult{Status: model.StatusReply, Address: opts.Target, RTT: time.Millisecond}
	}}
	var final model.Snapshot
	if err := r.Run(context.Background(), opts, func(s model.Snapshot) { final = s }); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 || len(final.Hostnames) != 0 || final.Destination.Sent != 1 || final.Hops[0].Received != 1 {
		t.Fatalf("disabled DNS changed measurements or queried names: calls=%d snapshot=%+v", calls.Load(), final)
	}
}

func TestReverseDNSCachesSuccessAndFailureWithoutChangingSamples(t *testing.T) {
	opts := DefaultOptions("192.0.2.80")
	opts.MaxHops, opts.Rounds = 5, 1
	var mu sync.Mutex
	calls := map[string]int{}
	r := Runner{LookupAddr: func(_ context.Context, ip string) ([]string, error) {
		mu.Lock()
		calls[ip]++
		mu.Unlock()
		if ip == "192.0.2.2" {
			return nil, &net.DNSError{Err: "no such host", Name: ip, IsNotFound: true}
		}
		if ip == opts.Target {
			return []string{"server.example."}, nil
		}
		return []string{"router.example."}, nil
	}, Probe: func(_ context.Context, _ net.IPAddr, ttl int, _ time.Duration) model.ProbeResult {
		if ttl == 255 || ttl == 5 {
			return model.ProbeResult{Status: model.StatusReply, Address: opts.Target, RTT: 4 * time.Millisecond}
		}
		return model.ProbeResult{Status: model.StatusTTLExceeded, Address: fmt.Sprintf("192.0.2.%d", (ttl-1)%2+1), RTT: time.Millisecond}
	}}
	var snapshots []model.Snapshot
	if err := r.Run(context.Background(), opts, func(s model.Snapshot) { snapshots = append(snapshots, s) }); err != nil {
		t.Fatal(err)
	}
	final := snapshots[len(snapshots)-1]
	if !reflect.DeepEqual(calls, map[string]int{"192.0.2.80": 1, "192.0.2.1": 1, "192.0.2.2": 1}) {
		t.Fatalf("duplicate or missing PTR lookups: %v", calls)
	}
	if !reflect.DeepEqual(final.Hostnames, map[string]string{"192.0.2.80": "server.example", "192.0.2.1": "router.example"}) {
		t.Fatalf("final names were missing, unsafe or error-derived: %v", final.Hostnames)
	}
	if final.Error != "" || final.Rounds != 1 || final.Destination.DestinationReplies != 1 {
		t.Fatalf("DNS altered trace state: %+v", final)
	}
	for _, h := range final.Hops {
		if h.Sent != 1 || h.Received != 1 || h.LocalErrors != 0 || h.LossPercent() != 0 || net.ParseIP(h.LastAddress) == nil {
			t.Fatalf("DNS altered probe evidence: %+v", h)
		}
	}
	// A consumer must not be able to mutate another snapshot's names.
	for _, s := range snapshots[:len(snapshots)-1] {
		if len(s.Hostnames) > 0 {
			s.Hostnames[opts.Target] = "changed.example"
		}
	}
	if final.Hostnames[opts.Target] != "server.example" {
		t.Fatal("published hostname maps share mutable state")
	}
	copy := clone(final)
	copy.Hostnames[opts.Target] = "changed.example"
	if final.Hostnames[opts.Target] != "server.example" {
		t.Fatal("clone did not isolate hostname metadata")
	}
}

func TestReverseDNSStallDoesNotBlockProbesAndStopJoinsWorkers(t *testing.T) {
	opts := DefaultOptions("192.0.2.80")
	opts.MaxHops, opts.Rounds = 20, 0
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	started := make(chan struct{})
	var once sync.Once
	var active, peak, probes atomic.Int32
	r := Runner{LookupAddr: func(ctx context.Context, _ string) ([]string, error) {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		once.Do(func() { close(started) })
		<-ctx.Done()
		return nil, ctx.Err()
	}, Probe: func(ctx context.Context, _ net.IPAddr, ttl int, _ time.Duration) model.ProbeResult {
		probes.Add(1)
		if ttl == 255 {
			return model.ProbeResult{Status: model.StatusReply, Address: opts.Target}
		}
		if ttl == 1 {
			select {
			case <-started:
			case <-ctx.Done():
			}
		}
		return model.ProbeResult{Status: model.StatusTTLExceeded, Address: fmt.Sprintf("192.0.2.%d", ttl)}
	}}
	var final model.Snapshot
	err := r.Run(ctx, opts, func(s model.Snapshot) {
		final = s
		if s.Rounds == 1 {
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) || probes.Load() != 21 || final.Rounds != 1 {
		t.Fatalf("slow DNS blocked sampling: err=%v probes=%d rounds=%d", err, probes.Load(), final.Rounds)
	}
	if active.Load() != 0 || peak.Load() > reverseDNSWorkers || peak.Load() == 0 {
		t.Fatalf("resolver workers leaked or exceeded bounds: active=%d peak=%d", active.Load(), peak.Load())
	}
	if len(final.Hostnames) != 0 || final.Error != "" {
		t.Fatal("canceled DNS became a trace error or fabricated name")
	}
}

func TestReverseDNSStopInterruptsFinalGrace(t *testing.T) {
	opts := DefaultOptions("192.0.2.80")
	opts.MaxHops, opts.Rounds = 1, 1
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started, complete := make(chan struct{}), make(chan struct{})
	var active atomic.Int32
	r := Runner{LookupAddr: func(ctx context.Context, _ string) ([]string, error) {
		active.Add(1)
		defer active.Add(-1)
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}, Probe: func(context.Context, net.IPAddr, int, time.Duration) model.ProbeResult {
		return model.ProbeResult{Status: model.StatusReply, Address: opts.Target}
	}}
	done := make(chan error, 1)
	go func() {
		done <- r.Run(ctx, opts, func(s model.Snapshot) {
			if s.Running && s.Rounds == 1 {
				close(complete)
			}
		})
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("DNS worker did not start")
	}
	<-complete
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Stop waited for the final DNS grace instead of canceling")
	}
	if active.Load() != 0 {
		t.Fatal("Run returned with a live lookup")
	}
}

func TestReverseDNSCanonicalIPv6QueriesKeepOriginalAddresses(t *testing.T) {
	var mu sync.Mutex
	calls := map[string]int{}
	d := newReverseDNS(context.Background(), func(_ context.Context, address string) ([]string, error) {
		mu.Lock()
		calls[address]++
		mu.Unlock()
		return []string{"router.example."}, nil
	})
	addresses := []string{"fe80::1%12", "fe80:0:0:0:0:0:0:1%3", "::ffff:192.0.2.1", "192.0.2.1"}
	for _, address := range addresses {
		d.observe(address)
	}
	d.finish(true)
	if !reflect.DeepEqual(calls, map[string]int{"fe80::1": 1, "192.0.2.1": 1}) {
		t.Fatalf("scoped/mapped IPs were queried incorrectly: %v", calls)
	}
	names := d.snapshot()
	for _, address := range addresses {
		if names[address] != "router.example" {
			t.Errorf("missing name for original address %q: %v", address, names)
		}
	}
}

func TestReverseDNSCacheIsBoundedAndKeepsNegativeEntries(t *testing.T) {
	called := make(chan struct{})
	var calls atomic.Int32
	d := newReverseDNS(context.Background(), func(ctx context.Context, _ string) ([]string, error) {
		calls.Add(1)
		select {
		case called <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return nil, errors.New("no PTR record")
	})
	for i := 0; i < reverseDNSCacheSize; i++ {
		d.observe(fmt.Sprintf("198.18.%d.%d", i/256, i%256))
		<-called
	}
	d.observe("198.18.0.0")    // Negative result is cached, even after reaching the cap.
	d.observe("203.0.113.200") // New unique addresses must not grow the cache.
	d.finish(true)
	if calls.Load() != reverseDNSCacheSize || len(d.entries) != reverseDNSCacheSize || d.aliases != reverseDNSCacheSize || len(d.snapshot()) != 0 {
		t.Fatalf("cache bounds or negative caching failed: calls=%d entries=%d aliases=%d", calls.Load(), len(d.entries), d.aliases)
	}
}

func TestReverseDNSQueueOverflowCanBeRetried(t *testing.T) {
	gate := make(chan struct{})
	started := make(chan string, reverseDNSQueueSize+reverseDNSWorkers+1)
	d := newReverseDNS(context.Background(), func(ctx context.Context, address string) ([]string, error) {
		started <- address
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return []string{"router.example."}, nil
	})
	for i := 0; i < reverseDNSWorkers; i++ {
		d.observe(fmt.Sprintf("192.0.2.%d", i+1))
		<-started
	}
	for i := 0; i < reverseDNSQueueSize; i++ {
		d.observe(fmt.Sprintf("198.51.100.%d", i+1))
	}
	const overflow = "203.0.113.99"
	d.observe(overflow)
	if _, ok := d.entries[overflow]; ok {
		t.Fatal("unqueued lookup was cached as already attempted")
	}
	close(gate)
	for i := 0; i < reverseDNSQueueSize; i++ {
		<-started
	}
	d.observe(overflow)
	d.finish(true)
	if d.snapshot()[overflow] != "router.example" {
		t.Fatal("overflowed address could not be looked up when observed again")
	}
}

func TestPTRNamesAreSafeDisplayMetadata(t *testing.T) {
	for _, name := range []string{"router.example.", "core_1.example", "Router-1.example"} {
		if got := safePTRName([]string{name}); got != strings.TrimSuffix(name, ".") {
			t.Errorf("valid name %q became %q", name, got)
		}
	}
	for _, name := range []string{"", ".", "bad\n.example", "bad\x00.example", "bad\t.example", " space.example", "bad\u202e.example", "bad..example", "-bad.example", strings.Repeat("a", 64) + ".example"} {
		if got := safePTRName([]string{name}); got != "" {
			t.Errorf("unsafe name %q accepted as %q", name, got)
		}
	}
	if got := safePTRName([]string{"bad\n.example", "good.example."}); got != "good.example" {
		t.Fatalf("valid alternate PTR name lost: %q", got)
	}
}
