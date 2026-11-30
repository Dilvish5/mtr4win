package probe

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"mtr4win/internal/model"
)

func TestTCPMTRDispatchMatchesEntireQuotedTupleAndCaptureTime(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		name, local, target, router := "IPv4", "192.0.2.10", "203.0.113.80", "192.0.2.1"
		typ := uint8(11)
		if ipv6 {
			name, local, target, router = "IPv6", "2001:db8:1::10", "2001:db8:2::80", "fe80::1%7"
			typ = 3
		}
		t.Run(name, func(t *testing.T) {
			d := newTCPMTRDispatch()
			start := time.Unix(1000, 0)
			key := tcpICMPProbeKey{Local: netip.MustParseAddr(local), Target: netip.MustParseAddr(target), LocalPort: 50000, TargetPort: 443}
			p, err := d.register(key, 4, start, start.Add(time.Second))
			if err != nil {
				t.Fatal(err)
			}
			packet := tcpICMPPacket{Key: key, Router: netip.MustParseAddr(router), Type: typ}
			for _, mutate := range []func(*tcpICMPProbeKey){
				func(k *tcpICMPProbeKey) { k.Local = k.Target },
				func(k *tcpICMPProbeKey) { k.Target = k.Local },
				func(k *tcpICMPProbeKey) { k.LocalPort++ },
				func(k *tcpICMPProbeKey) { k.TargetPort++ },
			} {
				unrelated := packet
				mutate(&unrelated.Key)
				if d.deliver(unrelated, start.Add(4*time.Millisecond)) {
					t.Fatalf("unrelated quote assigned to a pending probe: %+v", unrelated.Key)
				}
			}
			if d.deliver(packet, start.Add(-time.Nanosecond)) || d.deliver(packet, start.Add(time.Second+time.Nanosecond)) {
				t.Fatal("packet outside probe lifetime accepted")
			}
			if !d.deliver(packet, start.Add(4*time.Millisecond)) || d.deliver(packet, start.Add(5*time.Millisecond)) {
				t.Fatal("first matching quote was lost or duplicate was accepted")
			}
			// Processing can happen much later; latency must use capture time,
			// not the event-loop polling delay or time.Now at result delivery.
			r, ok := p.takeReply()
			if !ok || r.TTL != 4 || r.Address != router || r.RTT != 4*time.Millisecond || r.Status != model.StatusTTLExceeded || r.Destination {
				t.Fatalf("matching router quote was not preserved: %+v", r)
			}
			d.unregister(p, start.Add(10*time.Millisecond))
			if d.deliver(packet, start.Add(20*time.Millisecond)) {
				t.Fatal("retired probe received a late packet")
			}
		})
	}
}

func TestTCPMTRDispatchQuarantinesRetiredSourcePortsButExpiresThem(t *testing.T) {
	d := newTCPMTRDispatch()
	start := time.Unix(1000, 0)
	key := tcpICMPProbeKey{Local: netip.MustParseAddr("192.0.2.10"), Target: netip.MustParseAddr("203.0.113.80"), LocalPort: 50000, TargetPort: 443}
	p, err := d.register(key, 1, start, start.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.register(key, 2, start.Add(time.Second), start.Add(2*time.Second)); !errors.Is(err, errTCPMTRPortRecent) {
		t.Fatalf("active port could be reused: %v", err)
	}
	ended := start.Add(time.Second)
	d.unregister(p, ended)
	if _, err := d.register(key, 2, ended.Add(59*time.Second), ended.Add(60*time.Second)); !errors.Is(err, errTCPMTRPortRecent) {
		t.Fatalf("delayed ICMP could attach to a recently reused port: %v", err)
	}
	newStart := ended.Add(tcpMTRPortQuarantine)
	newProbe, err := d.register(key, 2, newStart, newStart.Add(time.Second))
	if err != nil {
		t.Fatalf("expired quarantine prevents a continuous run: %v", err)
	}
	// A stale unregister from an older probe must not remove the new owner.
	d.unregister(p, newStart)
	packet := tcpICMPPacket{Key: key, Router: netip.MustParseAddr("192.0.2.2"), Type: 11}
	if !d.deliver(packet, newStart.Add(time.Millisecond)) {
		t.Fatal("stale cleanup removed a different probe's registration")
	}
	r, ok := newProbe.takeReply()
	if !ok || r.TTL != 2 {
		t.Fatalf("new probe did not retain its own TTL: %+v", r)
	}
}

func TestTCPMTRDispatchPortLimitDoesNotEvictProtectedPorts(t *testing.T) {
	d := newTCPMTRDispatch()
	start := time.Unix(1000, 0)
	for i := 1; i <= tcpMTRPortLimit; i++ {
		d.retired[uint16(i)] = start.Add(tcpMTRPortQuarantine)
	}
	key := tcpICMPProbeKey{Local: netip.MustParseAddr("192.0.2.10"), Target: netip.MustParseAddr("203.0.113.80"), LocalPort: 50000, TargetPort: 443}
	if _, err := d.register(key, 1, start, start.Add(time.Second)); !errors.Is(err, errTCPMTRPortLimit) {
		t.Fatalf("full quarantine did not stop safely: %v", err)
	}
	if len(d.retired) != tcpMTRPortLimit {
		t.Fatal("quarantine evicted still-protected ports")
	}
	if _, err := d.register(key, 1, start.Add(tcpMTRPortQuarantine), start.Add(tcpMTRPortQuarantine+time.Second)); err != nil {
		t.Fatalf("expired quarantine capacity was not reclaimed: %v", err)
	}
}

func TestTCPMTRDispatchConcurrentProbesDoNotCrossAssignReplies(t *testing.T) {
	d := newTCPMTRDispatch()
	start := time.Unix(1000, 0)
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			key := tcpICMPProbeKey{Local: netip.MustParseAddr("192.0.2.10"), Target: netip.MustParseAddr("203.0.113.80"), LocalPort: uint16(50000 + i), TargetPort: 443}
			p, err := d.register(key, i+1, start, start.Add(time.Second))
			if err != nil {
				t.Error(err)
				return
			}
			packet := tcpICMPPacket{Key: key, Router: netip.MustParseAddr("192.0.2.1"), Type: 3, Code: 13}
			d.deliver(packet, start.Add(time.Duration(i+1)*time.Millisecond))
			r, ok := p.takeReply()
			if !ok || r.TTL != i+1 || r.RTT != time.Duration(i+1)*time.Millisecond || r.Status != model.StatusUnreachable || r.Destination {
				t.Errorf("concurrent quote crossed probe ownership: %+v", r)
			}
			d.unregister(p, start.Add(time.Second))
		}(i)
	}
	wg.Wait()
}

func TestTCPMTRAlreadyCapturedReplyWinsDeadlineArbitration(t *testing.T) {
	d := newTCPMTRDispatch()
	start := time.Unix(1000, 0)
	key := tcpICMPProbeKey{Local: netip.MustParseAddr("192.0.2.10"), Target: netip.MustParseAddr("203.0.113.80"), LocalPort: 50000, TargetPort: 443}
	p, err := d.register(key, 4, start, start.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	// Model WSARecvFrom having returned before the deadline, while parsing
	// has not yet reached dispatch. The deadline path must join this short
	// capture section instead of observing an empty queue and returning loss.
	d.captureMu.Lock()
	started := make(chan struct{})
	finished := make(chan model.ProbeResult, 1)
	go func() {
		close(started)
		if r, ok := d.takeCapturedReply(p); ok {
			finished <- r
			return
		}
		finished <- tcpMTRPendingDeadline(4, 0, nil, func(int) model.ProbeResult {
			return model.ProbeResult{Status: model.StatusReply, Destination: true}
		})
	}()
	<-started
	select {
	case r := <-finished:
		d.captureMu.Unlock()
		t.Fatalf("deadline overtook an in-progress captured packet: %+v", r)
	case <-time.After(20 * time.Millisecond):
	}
	packet := tcpICMPPacket{Key: key, Router: netip.MustParseAddr("192.0.2.1"), Type: 11}
	d.deliver(packet, start.Add(4*time.Millisecond))
	d.captureMu.Unlock()
	select {
	case r := <-finished:
		if r.Status != model.StatusTTLExceeded || r.Address != "192.0.2.1" || r.RTT != 4*time.Millisecond || r.Destination {
			t.Fatalf("captured router reply lost terminal arbitration: %+v", r)
		}
	case <-time.After(time.Second):
		t.Fatal("capture arbitration did not resume after dispatch")
	}
}
