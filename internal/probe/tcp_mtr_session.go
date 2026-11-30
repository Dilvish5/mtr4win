package probe

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"mtr4win/internal/model"
)

// TCPMTRSession owns one ICMP receiver and the TCP probes for a resolved target.
// Close stops and joins the receiver and active probes. Err reports a terminal
// receiver failure, so a capture failure cannot masquerade as silent routers.
type TCPMTRSession interface {
	Probe(context.Context, int, time.Duration) model.ProbeResult
	Err() error
	Close() error
}

const (
	tcpMTRPortQuarantine = 60 * time.Second
	tcpMTRPortLimit      = 8192
	tcpMTRPortAttempts   = 64
)

var (
	errTCPMTRPortRecent = errors.New("TCP source port is still pending or quarantined")
	errTCPMTRPortLimit  = errors.New("TCP probe source-port quarantine is full; wait 60 seconds before retrying")
)

type tcpMTRRawReply struct {
	packet   tcpICMPPacket
	received time.Time
}

type tcpMTRPendingProbe struct {
	key      tcpICMPProbeKey
	ttl      int
	started  time.Time
	deadline time.Time
	replies  chan tcpMTRRawReply
}

// The kernel chooses an ephemeral TCP source port. The complete quoted tuple
// must match a pending probe, and a retired port cannot be reused for 60 seconds.
// This bounds delayed-packet attribution risk without exhausting the dynamic
// port range during a continuous run. Packets delayed longer than the finite
// quarantine cannot be distinguished solely by this tuple.
type tcpMTRDispatch struct {
	// A receive can be timestamped before a probe deadline, then still be in
	// parsing when the probe checks its queue. Capture and final arbitration
	// share this short barrier so that already-read quotes are delivered first.
	// Never hold it during a blocking socket/event wait.
	captureMu sync.Mutex
	mu        sync.Mutex
	pending   map[tcpICMPProbeKey]*tcpMTRPendingProbe
	retired   map[uint16]time.Time
}

func (d *tcpMTRDispatch) takeCapturedReply(p *tcpMTRPendingProbe) (model.ProbeResult, bool) {
	d.captureMu.Lock()
	defer d.captureMu.Unlock()
	return p.takeReply()
}

func newTCPMTRDispatch() *tcpMTRDispatch {
	return &tcpMTRDispatch{pending: make(map[tcpICMPProbeKey]*tcpMTRPendingProbe), retired: make(map[uint16]time.Time)}
}

func (d *tcpMTRDispatch) register(key tcpICMPProbeKey, ttl int, started, deadline time.Time) (*tcpMTRPendingProbe, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for port, until := range d.retired {
		if !started.Before(until) {
			delete(d.retired, port)
		}
	}
	if _, exists := d.retired[key.LocalPort]; exists {
		return nil, errTCPMTRPortRecent
	}
	for existing := range d.pending {
		if existing.LocalPort == key.LocalPort {
			return nil, errTCPMTRPortRecent
		}
	}
	if len(d.pending)+len(d.retired) >= tcpMTRPortLimit {
		return nil, errTCPMTRPortLimit
	}
	p := &tcpMTRPendingProbe{key: key, ttl: ttl, started: started, deadline: deadline, replies: make(chan tcpMTRRawReply, 1)}
	d.pending[key] = p
	return p, nil
}

func (d *tcpMTRDispatch) unregister(p *tcpMTRPendingProbe, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pending[p.key] == p {
		delete(d.pending, p.key)
		d.retired[p.key.LocalPort] = now.Add(tcpMTRPortQuarantine)
	}
}

func (d *tcpMTRDispatch) deliver(packet tcpICMPPacket, received time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.pending[packet.Key]
	if p == nil || received.Before(p.started) || received.After(p.deadline) {
		return false
	}
	select {
	case p.replies <- tcpMTRRawReply{packet: packet, received: received}:
		return true
	default:
		return false
	}
}

func (p *tcpMTRPendingProbe) takeReply() (model.ProbeResult, bool) {
	select {
	case reply := <-p.replies:
		return tcpMTRRawResult(p.ttl, p.started, reply), true
	default:
		return model.ProbeResult{}, false
	}
}

func tcpMTRRawResult(ttl int, started time.Time, reply tcpMTRRawReply) model.ProbeResult {
	p := reply.packet
	r := model.ProbeResult{TTL: ttl, Address: p.Router.String(), RTT: reply.received.Sub(started), Status: model.StatusUnreachable}
	if (p.Router.Is4() && p.Type == 11 && p.Code == 0) || (p.Router.Is6() && p.Type == 3 && p.Code == 0) {
		r.Status = model.StatusTTLExceeded
	} else {
		r.Error = fmt.Sprintf("ICMP error from %s: type %d, code %d", p.Router, p.Type, p.Code)
	}
	return r
}
