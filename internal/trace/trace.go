// Package trace orchestrates bounded ICMP or TCP path sampling. It never shells out to
// ping/tracert and keeps local API failures outside the nonresponse denominator.
package trace

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"mtr4win/internal/model"
	"mtr4win/internal/probe"
)

const (
	maxConcurrency            = 8
	silentTerminalRetryRounds = 10
)

type ProbeFunc func(context.Context, net.IPAddr, int, time.Duration) model.ProbeResult
type TCPProbeFunc func(context.Context, net.IPAddr, int, int, time.Duration) model.ProbeResult
type ResolveFunc func(context.Context, string) ([]net.IPAddr, error)
type LookupAddrFunc func(context.Context, string) ([]string, error)

// Runner permits deterministic tests without sending packets. A zero-value
// Runner uses the operating system resolver and native Windows probe backend.
type Runner struct {
	Probe    ProbeFunc
	ProbeTCP TCPProbeFunc
	Resolve  ResolveFunc
	// OpenTCPMTRSession opens one receiver for the entire native TCP run. Nil
	// uses the Windows raw ICMP receiver. ProbeTCP injection bypasses the factory.
	OpenTCPMTRSession func(net.IPAddr, int) (probe.TCPMTRSession, error)
	// CheckTCPMTRSupport is an optional preflight for injected ProbeTCP tests.
	// Native sessions perform their own preflight and never use this hook.
	CheckTCPMTRSupport func(net.IPAddr) error
	// LookupAddr must honor context cancellation, as net.Resolver.LookupAddr does.
	LookupAddr LookupAddrFunc
}

func DefaultOptions(target string) model.Options {
	return model.Options{Target: strings.TrimSpace(target), Family: "auto", MaxHops: 32,
		Rounds: 100, Interval: time.Second, Timeout: time.Second, ResolveDNS: true}
}

func ValidateOptions(o model.Options) error {
	if _, err := normalizeTarget(o.Target); err != nil {
		return err
	}
	switch o.Family {
	case "auto", "ipv4", "ipv6":
	default:
		return errors.New("choose Auto, IPv4 or IPv6")
	}
	if o.MaxHops < 1 || o.MaxHops > 64 {
		return errors.New("maximum hops must be between 1 and 64")
	}
	if o.Rounds < 0 || o.Rounds > 100000 {
		return errors.New("samples must be between 0 (until Stop) and 100000")
	}
	if o.Interval < time.Second || o.Interval > 60*time.Second {
		return errors.New("round interval must be between 1 and 60 seconds")
	}
	if o.Timeout < 250*time.Millisecond || o.Timeout > 5*time.Second {
		return errors.New("timeout must be between 250 and 5000 milliseconds")
	}
	if o.TCPPort < 0 || o.TCPPort > 65535 {
		return errors.New("TCP port must be between 1 and 65535, or 0 to disable")
	}
	return nil
}

func normalizeTarget(raw string) (string, error) {
	target := strings.TrimSpace(raw)
	if target == "" {
		return "", errors.New("enter a hostname or IP address")
	}
	if strings.HasPrefix(target, "[") && strings.HasSuffix(target, "]") {
		target = strings.TrimSuffix(strings.TrimPrefix(target, "["), "]")
	}
	if addr, err := netip.ParseAddr(target); err == nil {
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() {
			return "", errors.New("use a unicast destination address")
		}
		if addr.Is6() && addr.IsLinkLocalUnicast() && addr.Zone() == "" {
			return "", errors.New("a link-local IPv6 address needs a scope, for example fe80::1%12")
		}
		return addr.String(), nil
	}
	if len(target) > 253 || strings.ContainsAny(target, ":/\\@?#%[]") {
		return "", errors.New("enter only a hostname or IP address, without a URL, port or path")
	}
	name := strings.TrimSuffix(target, ".")
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid hostname")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("use an ASCII hostname (punycode for international names) or an IP address")
			}
		}
	}
	return strings.ToLower(target), nil
}

func Run(ctx context.Context, opts model.Options, emit func(model.Snapshot)) error {
	return (Runner{}).Run(ctx, opts, emit)
}

// Run emits snapshots on its calling goroutine. A round starts no sooner than
// Interval after the prior round started, and never overlaps it. Slow/time-out
// rounds therefore take longer than Interval. Stop waits for in-flight native
// calls to finish (bounded by Timeout), preventing untracked background probes.
func (r Runner) Run(ctx context.Context, opts model.Options, emit func(model.Snapshot)) (err error) {
	now := time.Now().UTC()
	s := model.Snapshot{Version: model.Version, Options: opts, StartedAt: now,
		UpdatedAt: now, Running: true, Destination: model.HopStats{TTL: 255}}
	if opts.TCPPort > 0 {
		s.TCPStats = &model.TCPStats{Port: opts.TCPPort}
	}
	if emit == nil {
		emit = func(model.Snapshot) {}
	}
	defer func() {
		s.Running = false
		s.UpdatedAt = time.Now().UTC()
		if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			s.Error = err.Error()
		}
		emit(clone(s))
	}()
	if err = ValidateOptions(opts); err != nil {
		return err
	}
	opts.Target, _ = normalizeTarget(opts.Target)
	s.Options = opts
	s.Hops = make([]model.HopStats, opts.MaxHops)
	for i := range s.Hops {
		s.Hops[i].TTL = i + 1
	}
	emit(clone(s))
	if r.Probe == nil {
		r.Probe = probe.Probe
	}
	if r.Resolve == nil {
		r.Resolve = net.DefaultResolver.LookupIPAddr
	}
	resolveCtx, resolveCancel := context.WithTimeout(ctx, 10*time.Second)
	address, resolveErr := r.resolveTarget(resolveCtx, opts.Target, opts.Family)
	resolveCancel()
	if resolveErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("resolve target: %w", resolveErr)
	}
	s.TargetIP = address.String()
	if address.IP.To4() != nil {
		s.Family = "IPv4"
	} else {
		s.Family = "IPv6"
	}
	var tcpSession probe.TCPMTRSession
	var receiverPoll <-chan time.Time
	receiverError := func() error {
		if tcpSession != nil {
			if err := tcpSession.Err(); err != nil {
				return fmt.Errorf("TCP MTR receiver stopped: %w", err)
			}
		}
		return nil
	}
	if opts.TCPPort > 0 {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if r.ProbeTCP != nil {
			if r.CheckTCPMTRSupport != nil {
				if err := r.CheckTCPMTRSupport(address); err != nil {
					return fmt.Errorf("TCP MTR cannot start: %w", err)
				}
			}
			s.TCPBackend = "injected"
			r.Probe = func(ctx context.Context, address net.IPAddr, ttl int, timeout time.Duration) model.ProbeResult {
				return r.ProbeTCP(ctx, address, opts.TCPPort, ttl, timeout)
			}
		} else {
			if r.OpenTCPMTRSession == nil {
				r.OpenTCPMTRSession = probe.NewTCPMTRSession
			}
			var openErr error
			tcpSession, openErr = r.OpenTCPMTRSession(address, opts.TCPPort)
			if tcpSession != nil {
				// Run drains every probe worker before returning. Close then stops
				// and joins the session receiver before the final snapshot is sent.
				defer func() {
					if closeErr := tcpSession.Close(); closeErr != nil && err == nil {
						err = fmt.Errorf("close TCP MTR receiver: %w", closeErr)
					}
				}()
			}
			if openErr != nil {
				return fmt.Errorf("TCP MTR cannot start: %w", openErr)
			}
			if tcpSession == nil {
				return errors.New("TCP MTR cannot start: the receiver was not initialized")
			}
			s.TCPBackend = "raw-icmp"
			runCtx, cancelRun := context.WithCancelCause(ctx)
			defer cancelRun(nil)
			ctx = runCtx
			// Detect receiver failures during a long interval as well as during
			// probes. An error cancels sibling probes instead of inventing loss.
			poll := time.NewTicker(100 * time.Millisecond)
			defer poll.Stop()
			receiverPoll = poll.C
			r.Probe = func(ctx context.Context, _ net.IPAddr, ttl int, timeout time.Duration) model.ProbeResult {
				if err := receiverError(); err != nil {
					cancelRun(err)
					return model.ProbeResult{TTL: ttl, Status: model.StatusLocalError, TCPStatus: "local_error", Error: err.Error()}
				}
				result := tcpSession.Probe(ctx, ttl, timeout)
				if err := receiverError(); err != nil {
					cancelRun(err)
				}
				return result
			}
		}
	}
	var dns *reverseDNS
	var dnsUpdates <-chan struct{}
	if opts.ResolveDNS {
		dns = newReverseDNS(ctx, r.LookupAddr)
		dnsUpdates = dns.updates
		defer func() {
			// Give quick final lookups a bounded grace period after sampling.
			// On Stop/errors, cancel immediately; no resolver workers survive Run.
			dns.finish(err == nil)
			s.Hostnames = dns.snapshot()
		}()
	}
	publish := func() {
		if dns != nil {
			s.Hostnames = dns.snapshot()
		}
		s.UpdatedAt = time.Now().UTC()
		emit(clone(s))
	}
	emit(clone(s))
	terminalTTL := 0
	silentTerminalRounds := 0
	endpointEverAnswered := false
	for round := 1; opts.Rounds == 0 || round <= opts.Rounds; round++ {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		started := time.Now()
		observed := make([]model.ProbeResult, opts.MaxHops+1)
		record := func(i int, result model.ProbeResult) {
			result.Destination = result.Status == model.StatusReply && sameIP(result.Address, address)
			if opts.TCPPort > 0 && result.Status == model.StatusReply && result.TCPStatus != "connected" && result.TCPStatus != "refused" {
				result.Destination = false
				result.Status, result.TCPStatus = model.StatusLocalError, "local_error"
				result.Error = "TCP probe returned a reply without a confirmed connection or refusal"
			}
			observed[i] = result
			if opts.TCPPort > 0 && i == 0 {
				t := tcpEndpointResult(opts.TCPPort, result)
				s.TCP = &t
				accumulateTCP(s.TCPStats, t)
			}
			if result.Status == "" || result.Status == model.StatusCanceled {
				return
			}
			// A backend's success flag alone cannot turn an unrelated source into
			// an endpoint response. TTL-exceeded/unreachable are never success.
			var h *model.HopStats
			if i == 0 {
				h = &s.Destination
			} else {
				h = &s.Hops[i-1]
			}
			accumulate(h, result, round)
			if dns != nil && (result.Status == model.StatusReply || result.Status == model.StatusTTLExceeded || result.Status == model.StatusUnreachable) {
				dns.observe(result.Address)
			}
			if h.RouteChanges > 0 || len(h.Addresses) > 1 {
				s.RouteChanged = true
			}
		}
		// One independent full-hop-limit probe is never substituted for or
		// pooled with the path's terminal TTL sample.
		record(0, r.Probe(ctx, address, 255, opts.Timeout))
		firstEndpointResponse := observed[0].Destination && !endpointEverAnswered
		endpointEverAnswered = endpointEverAnswered || observed[0].Destination
		publish()
		// Sequential discovery stops immediately at the first endpoint response,
		// including an active TCP refusal (a closed port still ends the route).
		// This is essential: sending all TTLs through MaxHops can otherwise
		// deliver dozens of probes per round to a nearby destination.
		discover := func(first int) int {
			for ttl := first; ttl <= opts.MaxHops; ttl++ {
				if ctx.Err() != nil {
					return 0
				}
				record(ttl, r.Probe(ctx, address, ttl, opts.Timeout))
				publish()
				if observed[ttl].Destination {
					return ttl
				}
			}
			return 0
		}
		if ctx.Err() == nil {
			if round == 1 {
				terminalTTL = discover(1)
			} else {
				limit := terminalTTL
				if limit == 0 {
					limit = unknownPathLimit(s.Hops, opts.MaxHops)
				}
				path := r.samplePath(ctx, address, opts, limit)
				currentDestinationTTL := 0
				for ttl := 1; ttl <= limit; ttl++ {
					record(ttl, path[ttl])
					if observed[ttl].Destination && currentDestinationTTL == 0 {
						currentDestinationTTL = ttl
					}
				}
				if currentDestinationTTL == 0 && terminalTTL > 0 && observed[terminalTTL].Status == model.StatusTimeout && observed[0].Destination {
					silentTerminalRounds++
				} else {
					silentTerminalRounds = 0
				}
				switch {
				case currentDestinationTTL > 0:
					if terminalTTL > 0 && currentDestinationTTL < terminalTTL {
						s.RouteChanged = true
					}
					terminalTTL = currentDestinationTTL
				case terminalTTL > 0 && observed[terminalTTL].Status == model.StatusTTLExceeded:
					// This is evidence that the previous terminal TTL now ends at
					// an intermediate router. A mere timeout is NOT that evidence.
					s.RouteChanged = true
					terminalTTL = discover(limit + 1)
				case terminalTTL > 0 && silentTerminalRounds >= silentTerminalRetryRounds:
					// A longer route may put an ICMP-silent router at the former
					// endpoint TTL. Retry the tail only after repeated silence
					// while independent endpoint probes still answer. Silence
					// alone never changes the route flag or discards its cap.
					silentTerminalRounds = 0
					if newTerminal := discover(limit + 1); newTerminal > 0 {
						s.RouteChanged = true
						terminalTTL = newTerminal
					} else {
						// A router beyond the old endpoint proves an extension
						// even if the new endpoint remains outside our visible
						// path. Keep that evidence visible and regularly sample
						// the responding prefix using the unknown-path limit.
						for ttl := limit + 1; ttl <= opts.MaxHops; ttl++ {
							if observed[ttl].Status == model.StatusTTLExceeded && observed[ttl].Address != "" {
								s.RouteChanged = true
								terminalTTL = 0
								break
							}
						}
					}
				case terminalTTL == 0 && (round%10 == 0 || firstEndpointResponse):
					terminalTTL = discover(limit + 1)
				}
			}
		}
		// A canceled partial round is represented by per-hop sample counts,
		// never reported as a completed round.
		if ctx.Err() == nil {
			s.Rounds = round
		}
		publish()
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if opts.Rounds > 0 && round == opts.Rounds {
			break
		}
		if wait := opts.Interval - time.Since(started); wait > 0 {
			timer := time.NewTimer(wait)
		waiting:
			for {
				select {
				case <-ctx.Done():
					timer.Stop()
					return context.Cause(ctx)
				case <-receiverPoll:
					if err := receiverError(); err != nil {
						timer.Stop()
						return err
					}
				case <-dnsUpdates:
					publish()
				case <-timer.C:
					break waiting
				}
			}
		}
	}
	return nil
}

func (r Runner) resolveTarget(ctx context.Context, target, family string) (net.IPAddr, error) {
	if ip, parseErr := netip.ParseAddr(target); parseErr == nil {
		ip = ip.Unmap()
		if family == "ipv4" && !ip.Is4() || family == "ipv6" && !ip.Is6() {
			return net.IPAddr{}, errors.New("the IP address does not match the selected family")
		}
		return net.IPAddr{IP: net.IP(ip.AsSlice()), Zone: ip.Zone()}, nil
	}
	addresses, err := r.Resolve(ctx, target)
	if err != nil {
		return net.IPAddr{}, err
	}
	// Auto uses resolver ordering and freezes one address for this run. It does
	// not switch families on later failures or merge samples from many servers.
	for _, address := range addresses {
		if address.IP == nil || address.IP.IsUnspecified() || address.IP.IsMulticast() {
			continue
		}
		v4 := address.IP.To4() != nil
		if family == "ipv4" && !v4 || family == "ipv6" && v4 {
			continue
		}
		if !v4 && address.IP.IsLinkLocalUnicast() && address.Zone == "" {
			continue
		}
		return address, nil
	}
	return net.IPAddr{}, fmt.Errorf("no usable %s address was returned", family)
}

// For a silent target, repeatedly probing an entirely silent suffix adds
// little evidence. Retain all its observations, sample the responding prefix
// plus one TTL, and retry the tail sequentially at controlled intervals.
func unknownPathLimit(hops []model.HopStats, maxHops int) int {
	lastResponse := 0
	for _, h := range hops {
		if h.Received > 0 && h.TTL > lastResponse {
			lastResponse = h.TTL
		}
	}
	if lastResponse >= maxHops {
		return maxHops
	}
	return lastResponse + 1
}

func (r Runner) samplePath(ctx context.Context, address net.IPAddr, opts model.Options, limit int) []model.ProbeResult {
	results := make([]model.ProbeResult, limit+1)
	jobs := make(chan int, len(results))
	for i := 1; i <= limit; i++ {
		jobs <- i
	}
	close(jobs)
	workers := maxConcurrency
	if workers > limit {
		workers = limit
	}
	var wg sync.WaitGroup
	for n := 0; n < workers; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				if ctx.Err() != nil {
					return
				}
				result := r.Probe(ctx, address, index, opts.Timeout)
				result.TTL = index
				results[index] = result
			}
		}()
	}
	wg.Wait()
	return results
}

func sameIP(reply string, expected net.IPAddr) bool {
	ip, err := netip.ParseAddr(reply)
	if err != nil {
		return false
	}
	if ip.Zone() != "" && expected.Zone != "" && ip.Zone() != expected.Zone {
		return false
	}
	return net.IP(ip.AsSlice()).Equal(expected.IP)
}

func accumulate(h *model.HopStats, p model.ProbeResult, round int) {
	if p.Status == model.StatusCanceled {
		return
	}
	h.LastStatus = p.Status
	h.LastTCPStatus = p.TCPStatus
	if p.Error != "" {
		h.LastError = p.Error
	}
	switch p.Status {
	case model.StatusLocalError:
		h.LocalErrors++
		return
	case model.StatusReply, model.StatusTTLExceeded, model.StatusTimeout, model.StatusUnreachable:
	default:
		h.LocalErrors++
		h.LastStatus = model.StatusLocalError
		h.LastError = "unknown probe outcome"
		return
	}
	if h.Sent == 0 {
		h.FirstRound = round
	}
	h.Sent++
	h.LastRound = round
	if p.Status == model.StatusTimeout {
		h.Timeouts++
		return
	}
	h.Received++
	if p.Status == model.StatusUnreachable {
		h.Unreachable++
	}
	if p.Destination {
		h.DestinationReplies++
	}
	if p.Address != "" {
		if h.LastAddress != "" && h.LastAddress != p.Address {
			h.RouteChanges++
		}
		h.LastAddress = p.Address
		found := false
		for _, address := range h.Addresses {
			if address == p.Address {
				found = true
				break
			}
		}
		if !found && len(h.Addresses) < 128 {
			h.Addresses = append(h.Addresses, p.Address)
		}
	}
	ms := float64(p.RTT) / float64(time.Millisecond)
	if ms < 0 {
		return
	}
	n := h.RTTSamples
	if n == 0 {
		h.MinMS = ms
		h.MaxMS = ms
	} else {
		h.MinMS = math.Min(h.MinMS, ms)
		h.MaxMS = math.Max(h.MaxMS, ms)
		delta := math.Abs(ms - h.LastMS)
		h.JitterMS += (delta - h.JitterMS) / float64(n)
	}
	h.RTTSamples++
	h.AvgMS += (ms - h.AvgMS) / float64(h.RTTSamples)
	h.LastMS = ms
}

func clone(s model.Snapshot) model.Snapshot {
	// Unprobed tail rows are not measurements and should not appear as 100%
	// loss or as a fictitious continuation beyond a discovered destination.
	count := len(s.Hops)
	for count > 0 {
		h := s.Hops[count-1]
		if h.Sent != 0 || h.LocalErrors != 0 || h.LastStatus != "" {
			break
		}
		count--
	}
	s.Hops = s.Hops[:count]
	s.Hops = append([]model.HopStats(nil), s.Hops...)
	for i := range s.Hops {
		s.Hops[i].Addresses = append([]string(nil), s.Hops[i].Addresses...)
	}
	s.Destination.Addresses = append([]string(nil), s.Destination.Addresses...)
	if s.Hostnames != nil {
		names := make(map[string]string, len(s.Hostnames))
		for address, name := range s.Hostnames {
			names[address] = name
		}
		s.Hostnames = names
	}
	if s.TCP != nil {
		tcp := *s.TCP
		s.TCP = &tcp
	}
	if s.TCPStats != nil {
		tcpStats := *s.TCPStats
		s.TCPStats = &tcpStats
	}
	return s
}

// VisibleHops returns independent copies up to the first TTL that returned an
// endpoint response in this run. Exporters retain all measured TTLs. After a
// route change the full list is shown, because past reachability is not current
// route length evidence.
func VisibleHops(s model.Snapshot) []model.HopStats {
	count := len(s.Hops)
	if !s.RouteChanged {
		for i, hop := range s.Hops {
			if hop.DestinationReplies > 0 {
				count = i + 1
				break
			}
		}
	}
	out := append([]model.HopStats(nil), s.Hops[:count]...)
	for i := range out {
		out[i].Addresses = append([]string(nil), out[i].Addresses...)
	}
	return out
}
