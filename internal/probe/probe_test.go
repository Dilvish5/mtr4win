package probe

import (
	"context"
	"net"
	"testing"
	"time"

	"mtr4win/internal/model"
)

func TestRemoteResponsesAndLocalErrorsAreSeparated(t *testing.T) {
	target := net.IPAddr{IP: net.ParseIP("192.0.2.20")}
	router := net.IPAddr{IP: net.ParseIP("192.0.2.1")}
	tests := []struct {
		name        string
		code        uint32
		address     net.IPAddr
		status      model.ProbeStatus
		destination bool
	}{
		{"destination", ipSuccess, target, model.StatusReply, true},
		{"intermediate echo", ipSuccess, router, model.StatusReply, false},
		{"expired TTL", ipTTLExpiredTransit, router, model.StatusTTLExceeded, false},
		{"unreachable", ipDestinationHost, router, model.StatusUnreachable, false},
		{"timeout", ipRequestTimedOut, target, model.StatusTimeout, false},
		{"local resources", ipNoResources, router, model.StatusLocalError, false},
		{"local hardware", ipHardwareError, router, model.StatusLocalError, false},
		{"local route", ipBadRoute, router, model.StatusLocalError, false},
		{"general failure", ipGeneralFailure, router, model.StatusLocalError, false},
		{"unknown status", 99999, router, model.StatusLocalError, false},
		{"missing responder", ipSuccess, net.IPAddr{IP: net.IPv4zero}, model.StatusLocalError, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := classifyReply(3, target, rawReply{address: tt.address, status: tt.code, rtt: 20 * time.Millisecond})
			if r.Status != tt.status || r.Destination != tt.destination || r.TTL != 3 {
				t.Fatalf("got %+v, want status=%s destination=%t", r, tt.status, tt.destination)
			}
			if (r.Status == model.StatusLocalError || r.Status == model.StatusTimeout) && r.Address != "" {
				t.Fatalf("local error/timeout attributed to remote address: %+v", r)
			}
		})
	}
}

func TestValidateScopeAndUnicast(t *testing.T) {
	for _, a := range []net.IPAddr{
		{}, {IP: net.ParseIP("0.0.0.0")}, {IP: net.ParseIP("255.255.255.255")},
		{IP: net.ParseIP("224.0.0.1")}, {IP: net.ParseIP("ff02::1")},
		{IP: net.ParseIP("fe80::1")}, {IP: net.ParseIP("192.0.2.1"), Zone: "12"},
	} {
		if err := validateDestination(a); err == nil {
			t.Errorf("accepted unsuitable address %+v", a)
		}
	}
	for _, a := range []net.IPAddr{
		{IP: net.ParseIP("127.0.0.1")}, {IP: net.ParseIP("::1")},
		{IP: net.ParseIP("2001:db8::1")}, {IP: net.ParseIP("fe80::1"), Zone: "12"},
	} {
		if err := validateDestination(a); err != nil {
			t.Errorf("rejected %+v: %v", a, err)
		}
	}
}

func TestTimeoutBoundsAndRounding(t *testing.T) {
	if ms, err := timeoutMilliseconds(context.Background(), 100*time.Microsecond); err != nil || ms != 1 {
		t.Fatalf("submillisecond timeout: %d %v", ms, err)
	}
	for _, d := range []time.Duration{0, -time.Second, 31 * time.Second} {
		if _, err := timeoutMilliseconds(context.Background(), d); err == nil {
			t.Errorf("accepted timeout %s", d)
		}
	}
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if _, err := timeoutMilliseconds(ctx, time.Second); err == nil {
		t.Fatal("accepted expired deadline")
	}
}
