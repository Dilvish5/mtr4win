// Package model contains the platform-independent observations shared by the
// sampler, analysis engine, GUI and exporters. Loss means probe nonresponse;
// it must never be presented as proof of application-packet loss.
package model

import "time"

const Version = "0.1.5-preview"

type ProbeStatus string

const (
	StatusReply       ProbeStatus = "reply"
	StatusTTLExceeded ProbeStatus = "ttl_exceeded"
	StatusTimeout     ProbeStatus = "timeout"
	StatusUnreachable ProbeStatus = "unreachable"
	StatusLocalError  ProbeStatus = "local_error"
	StatusCanceled    ProbeStatus = "canceled"
)

type ProbeResult struct {
	TTL         int           `json:"ttl"`
	Address     string        `json:"address,omitempty"`
	RTT         time.Duration `json:"rtt_ns"`
	Status      ProbeStatus   `json:"status"`
	TCPStatus   string        `json:"tcp_status,omitempty"` // connected/refused for a matched TCP endpoint response.
	Destination bool          `json:"destination"`
	Error       string        `json:"error,omitempty"`
}

type HopStats struct {
	TTL int `json:"ttl"`
	// Sent excludes failed local calls and cancellation. Received counts all
	// actual network responses, including explicit ICMP unreachable responses.
	Sent               int         `json:"sent"`
	Received           int         `json:"received"`
	Timeouts           int         `json:"timeouts"`
	Unreachable        int         `json:"unreachable"`
	LocalErrors        int         `json:"local_errors"`
	DestinationReplies int         `json:"destination_replies"`
	Addresses          []string    `json:"addresses"`
	LastAddress        string      `json:"last_address,omitempty"`
	LastStatus         ProbeStatus `json:"last_status"`
	LastTCPStatus      string      `json:"last_tcp_status,omitempty"`
	LastError          string      `json:"last_error,omitempty"`
	MinMS              float64     `json:"min_ms"`
	AvgMS              float64     `json:"avg_ms"`
	MaxMS              float64     `json:"max_ms"`
	LastMS             float64     `json:"last_ms"`
	JitterMS           float64     `json:"jitter_ms"`
	RTTSamples         int         `json:"rtt_samples"`
	FirstRound         int         `json:"first_round"`
	LastRound          int         `json:"last_round"`
	RouteChanges       int         `json:"route_changes"`
}

func (h HopStats) LossPercent() float64 {
	if h.Sent == 0 {
		return 0
	}
	return float64(h.Sent-h.Received) * 100 / float64(h.Sent)
}

type TCPResult struct {
	Port int `json:"port"`
	// Status: connected, refused, timeout, icmp_error, local_error, canceled.
	Status    string        `json:"status"`
	RTT       time.Duration `json:"rtt_ns"`
	Error     string        `json:"error,omitempty"`
	CheckedAt time.Time     `json:"checked_at"`
}

// TCPStats describes only the independent full-hop-limit TCP destination probes,
// never a sum of path-hop probes. Attempts includes connection, refusal, timeout
// and explicit ICMP error outcomes; local errors and cancellation are excluded.
// A refusal is a destination response, not probe nonresponse. Connection latency
// and jitter include successful connects only; hop statistics retain all replies.
type TCPStats struct {
	Port          int       `json:"port"`
	Attempts      int       `json:"attempts"`
	Connected     int       `json:"connected"`
	Refused       int       `json:"refused"`
	Timeouts      int       `json:"timeouts"`
	NetworkErrors int       `json:"network_errors"`
	LocalErrors   int       `json:"local_errors"`
	LastStatus    string    `json:"last_status"`
	LastError     string    `json:"last_error,omitempty"`
	LastCheckedAt time.Time `json:"last_checked_at"`
	MinMS         float64   `json:"min_ms"`
	AvgMS         float64   `json:"avg_ms"`
	MaxMS         float64   `json:"max_ms"`
	LastMS        float64   `json:"last_ms"`
	JitterMS      float64   `json:"jitter_ms"`
	RTTSamples    int       `json:"rtt_samples"`
}

func (s TCPStats) FailedPercent() float64 {
	if s.Attempts == 0 {
		return 0
	}
	return float64(s.Refused+s.Timeouts+s.NetworkErrors) * 100 / float64(s.Attempts)
}

type Options struct {
	Target     string        `json:"target"`
	Family     string        `json:"family"` // auto, ipv4, ipv6
	MaxHops    int           `json:"max_hops"`
	Rounds     int           `json:"rounds"` // 0 runs until Stop
	Interval   time.Duration `json:"interval_ns"`
	Timeout    time.Duration `json:"timeout_ns"`
	TCPPort    int           `json:"tcp_port"`    // >0 selects TCP MTR to this destination port; 0 selects ICMP MTR.
	ResolveDNS bool          `json:"resolve_dns"` // Optional reverse DNS metadata; never used for diagnosis.
}

type Snapshot struct {
	Version   string     `json:"version"`
	Options   Options    `json:"options"`
	TargetIP  string     `json:"target_ip"`
	Family    string     `json:"family"`
	StartedAt time.Time  `json:"started_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	Rounds    int        `json:"completed_rounds"`
	Running   bool       `json:"running"`
	Demo      bool       `json:"demo"`
	Error     string     `json:"error,omitempty"`
	Hops      []HopStats `json:"hops"`
	// PTR names are optional display metadata, keyed by the original responder
	// address. Probe addresses and diagnostic evidence remain unchanged.
	Hostnames map[string]string `json:"hostnames,omitempty"`
	// Independent full-hop-limit endpoint probes. A trace's last visible hop
	// is never silently substituted for the destination.
	Destination HopStats   `json:"destination"`
	TCP         *TCPResult `json:"tcp,omitempty"`
	TCPStats    *TCPStats  `json:"tcp_stats,omitempty"`
	// TCPBackend identifies the initialized receive backend for this run.
	// Empty means it has not started; injected/demo are explicitly synthetic.
	TCPBackend string `json:"tcp_backend,omitempty"`
	// Once changed or multiple responders observed, precise localization is
	// suppressed for the whole run. Start a new run to get a new sample window.
	RouteChanged bool `json:"route_changed"`
}

type Severity string

const (
	SeverityGood    Severity = "good"
	SeverityInfo    Severity = "info"
	SeverityWarning Severity = "warning"
	SeverityError   Severity = "error"
)

type Finding struct {
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	Hops     []int    `json:"hops,omitempty"`
}

type Analysis struct {
	Title       string    `json:"title"`
	Summary     string    `json:"summary"`
	Severity    Severity  `json:"severity"`
	Provisional bool      `json:"provisional"`
	Findings    []Finding `json:"findings"`
}
