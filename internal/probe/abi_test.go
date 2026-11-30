package probe

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestDecodeWindowsIPv4TTLReply(t *testing.T) {
	buf := make([]byte, 128)
	copy(buf, []byte{192, 0, 2, 7})
	binary.LittleEndian.PutUint32(buf[4:8], ipTTLExpiredTransit)
	binary.LittleEndian.PutUint32(buf[8:12], 24)
	// Malicious-looking data pointer must not be dereferenced.
	for i := 16; i < 20; i++ {
		buf[i] = 0xff
	}
	r, err := decodeIPv4Reply(buf)
	if err != nil || r.address.String() != "192.0.2.7" || r.status != ipTTLExpiredTransit || r.rtt != 24*time.Millisecond {
		t.Fatalf("IPv4 TTL reply = %+v, %v", r, err)
	}
}

func TestDecodeWindowsIPv6Reply(t *testing.T) {
	buf := make([]byte, 128)
	copy(buf[6:22], net.ParseIP("2001:db8::42").To16())
	buf[26], buf[27] = 0xaa, 0xbb // Padding is not part of the IPv6 address/scope.
	binary.LittleEndian.PutUint32(buf[28:32], ipSuccess)
	binary.LittleEndian.PutUint32(buf[32:36], 17)
	r, err := decodeIPv6Reply(buf)
	if err != nil || r.address.String() != "2001:db8::42" || r.status != ipSuccess || r.rtt != 17*time.Millisecond {
		t.Fatalf("IPv6 echo reply = %+v, %v", r, err)
	}
}

func TestDecodeWindowsIPv6ScopedReply(t *testing.T) {
	buf := make([]byte, 36)
	copy(buf[6:22], net.ParseIP("fe80::1").To16())
	binary.LittleEndian.PutUint32(buf[22:26], 14)
	binary.LittleEndian.PutUint32(buf[28:32], ipTTLExpiredTransit)
	r, err := decodeIPv6Reply(buf)
	if err != nil || r.address.String() != "fe80::1%14" {
		t.Fatalf("IPv6 scoped reply = %+v, %v", r, err)
	}
}

func TestRejectShortNativeReplies(t *testing.T) {
	if _, err := decodeIPv4Reply(make([]byte, 27)); err == nil {
		t.Fatal("IPv4 accepted an incomplete native response")
	}
	if _, err := decodeIPv6Reply(make([]byte, 35)); err == nil {
		t.Fatal("IPv6 accepted an incomplete native response")
	}
}

func TestSubmillisecondWindowsRTTIsNotInvented(t *testing.T) {
	buf := make([]byte, 28)
	copy(buf, []byte{127, 0, 0, 1})
	r, err := decodeIPv4Reply(buf)
	if err != nil || r.rtt != 0 {
		t.Fatalf("Native zero milliseconds was changed: %+v %v", r, err)
	}
}
