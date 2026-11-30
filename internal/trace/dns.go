package trace

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	reverseDNSWorkers   = 4
	reverseDNSTimeout   = 2 * time.Second
	reverseDNSQueueSize = 128
	reverseDNSCacheSize = 1024
)

type reverseDNSEntry struct {
	aliases  []string
	hostname string
}

type reverseDNSJob struct {
	address string
	entry   *reverseDNSEntry
}

// reverseDNS owns only presentation metadata. Its bounded, nonblocking queue
// must never hold up ICMP sampling. Both successful and failed lookups remain
// cached for this run; a fresh run starts with a fresh cache.
type reverseDNS struct {
	ctx     context.Context
	cancel  context.CancelFunc
	lookup  LookupAddrFunc
	jobs    chan reverseDNSJob
	updates chan struct{}
	done    chan struct{}
	mu      sync.Mutex
	entries map[string]*reverseDNSEntry
	aliases int
}

func newReverseDNS(ctx context.Context, lookup LookupAddrFunc) *reverseDNS {
	if lookup == nil {
		lookup = net.DefaultResolver.LookupAddr
	}
	ctx, cancel := context.WithCancel(ctx)
	d := &reverseDNS{ctx: ctx, cancel: cancel, lookup: lookup,
		jobs: make(chan reverseDNSJob, reverseDNSQueueSize), updates: make(chan struct{}, 1),
		done: make(chan struct{}), entries: make(map[string]*reverseDNSEntry)}
	var workers sync.WaitGroup
	workers.Add(reverseDNSWorkers)
	for i := 0; i < reverseDNSWorkers; i++ {
		go func() {
			defer workers.Done()
			d.worker()
		}()
	}
	go func() {
		workers.Wait()
		close(d.done)
	}()
	return d
}

func (d *reverseDNS) observe(raw string) {
	address, err := netip.ParseAddr(raw)
	address = address.Unmap()
	if err != nil || address.IsUnspecified() || address.IsMulticast() || d.ctx.Err() != nil {
		return
	}
	// A zone belongs to the local interface, not the DNS PTR query. Canonical
	// keys also prevent duplicate requests for IPv4-mapped IPv6 representations.
	key := address.WithZone("").String()
	d.mu.Lock()
	defer d.mu.Unlock()
	if entry, ok := d.entries[key]; ok {
		for _, alias := range entry.aliases {
			if alias == raw {
				return
			}
		}
		if d.aliases < reverseDNSCacheSize {
			entry.aliases = append(entry.aliases, raw)
			d.aliases++
			if entry.hostname != "" {
				d.notify()
			}
		}
		return
	}
	if d.aliases >= reverseDNSCacheSize {
		return
	}
	entry := &reverseDNSEntry{aliases: []string{raw}}
	select {
	case d.jobs <- reverseDNSJob{address: key, entry: entry}:
		d.entries[key] = entry
		d.aliases++
	default:
		// Do not mark an unqueued address as attempted. If it appears again
		// after the queue drains, it can still receive a name.
	}
}

func (d *reverseDNS) worker() {
	for {
		select {
		case <-d.ctx.Done():
			return
		case job, ok := <-d.jobs:
			if !ok || d.ctx.Err() != nil {
				return
			}
			ctx, cancel := context.WithTimeout(d.ctx, reverseDNSTimeout)
			names, err := d.lookup(ctx, job.address)
			var name string
			if err == nil && ctx.Err() == nil {
				name = safePTRName(names)
			}
			cancel()
			if name != "" {
				d.mu.Lock()
				job.entry.hostname = name
				d.mu.Unlock()
				d.notify()
			}
		}
	}
}

func (d *reverseDNS) notify() {
	select {
	case d.updates <- struct{}{}:
	default:
	}
}

func (d *reverseDNS) snapshot() map[string]string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var names map[string]string
	for _, entry := range d.entries {
		if entry.hostname == "" {
			continue
		}
		if names == nil {
			names = make(map[string]string)
		}
		for _, alias := range entry.aliases {
			names[alias] = entry.hostname
		}
	}
	return names
}

// finish is called once, after the last observation. Even a large pending
// queue gets at most one lookup timeout of grace in total, not per address.
// Cancellation interrupts the grace period immediately and joins the workers.
func (d *reverseDNS) finish(grace bool) {
	close(d.jobs)
	if grace && d.ctx.Err() == nil {
		timer := time.NewTimer(reverseDNSTimeout)
		select {
		case <-d.done:
		case <-d.ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
	}
	d.cancel()
	<-d.done
}

// PTR replies are untrusted labels, never proof of a router's identity. Accept
// ASCII DNS names (including common underscores), strip the terminal dot, and
// reject control characters and other text that could alter a report or UI.
func safePTRName(names []string) string {
	for _, name := range names {
		name = strings.TrimSuffix(name, ".")
		if name == "" || len(name) > 253 {
			continue
		}
		valid := true
		for _, label := range strings.Split(name, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				valid = false
				break
			}
			for _, c := range label {
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
					valid = false
					break
				}
			}
		}
		if valid {
			return name
		}
	}
	return ""
}
