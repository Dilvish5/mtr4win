# Native Windows probing

## ICMP MTR

IPv4 uses `IcmpCreateFile` and `IcmpSendEcho2`; IPv6 uses `Icmp6CreateFile` and
`Icmp6SendEcho2`. Both close through `IcmpCloseHandle`. These APIs work as a normal
user, without a raw socket or capture driver. Native DLLs load from the Windows
system directory.

Calls have bounded timeouts and check cancellation before and after each call.
Buffers and handles remain valid until completion. The parser reads fixed-width
fields rather than returned pointers. IPv4 decoding supports native and
32-bit-pointer reply headers. IPv6 uses packed `IPV6_ADDRESS_EX`: address at 6,
scope at 22, status at 28 and RTT at 32. ICMP RTT retains millisecond precision.

Echo replies, transit TTL expiry, other remote errors, timeouts, local API errors
and cancellation stay distinct. Local failures are excluded from packet-loss
counts and do not identify a responding router.

## TCP MTR

A `TCPMTRSession` owns one receive-only raw ICMP/ICMPv6 socket and the ordinary
TCP sockets that send each probe. Reports identify a successfully initialized
native session as `raw-icmp`. **Run as administrator** is required to open this
receiver. The app uses no capture driver, raw TCP injection or ICMP echo fallback.
The manifest remains `asInvoker`; the app does not elevate itself or modify
firewall rules.

### Address selection and transmission

`SIO_ROUTING_INTERFACE_QUERY` selects a local address without sending traffic.
The receiver and every TCP probe bind to that address; the destination stays
fixed for the run. Scoped IPv6 retains the interface index. Start a new session
when switching local interfaces.

Each probe binds an ephemeral source port, sets TTL/hop limit and abortive
cleanup, then optionally tunes SYN retries. TTL is read back after all option
changes and before connect; a mismatch is a local failure without transmission.

`SIO_TCP_INITIAL_RTO` requests zero SYN retries with
`TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS` (`0xfe`) and an initial RTT estimate one
second beyond the probe timeout. If rejected, ordinary retry behavior remains
and timeout details record the limitation. System-wide settings are untouched.

The pending probe is registered before nonblocking `connect`. Endpoint success
requires synchronous completion or successful `FD_CONNECT`; `SO_ERROR == 0`
without completion at the deadline remains a timeout. Active refusal counts as a
destination response. Successful connections close immediately without HTTP,
TLS or other application payload.

### Receive matching

`WSARecvFrom` reads the nonblocking raw socket, with `FD_READ` waits bounded to
25 ms. IPv4 buffers contain the outer IP header; IPv6 buffers start at ICMPv6.
The parser validates the outer ICMP checksum, including the ICMPv6 pseudoheader.
It does not validate the truncated original TCP checksum.

Eight quoted TCP bytes are sufficient. IPv4 options, IPv6 scopes and bounded
IPv6 extension chains are supported. Truncated headers, noninitial fragments,
unsupported protocols, informational ICMP and unrelated tuples are ignored.
No full packet captures are saved.

A response must match the pending local address, target address, source port and
destination port within the receive-time window. Arrival time is recorded before
dispatch. A short synchronization barrier preserves a reply already being parsed
when timeout or completion processing begins.

Retired source ports remain quarantined for **60 seconds**. The table holds at
most **8,192 active/retired entries**; allocation makes at most **64 attempts**.
Exhaustion is a local error. The quarantine bounds delayed-reply attribution risk,
but normal TCP sockets do not expose their initial sequence number: a reply
delayed beyond the quarantine can be indistinguishable by its quoted tuple.

Transit Time Exceeded (`11:0` for IPv4, `3:0` for IPv6) records a router at that
TTL. Other captured ICMP errors are explicit network responses, not endpoint
success. Native socket failures without a matched quote do not invent a router.

### Lifecycle and visibility

Receiver initialization completes before any TCP probe. Missing privileges,
route-selection errors or receiver setup failures produce zero measured hops
and zero sent probes. There is no automatic fallback.

Stop and fatal receiver errors cancel in-flight probes. Closing a session joins
the receiver and active probes, releases native handles and preserves receiver
failure in the final report. Injected test sessions and synthetic demos have
separate backend labels.

The sampler keeps per-TTL results and an independent TTL-255 endpoint measurement
per round. SYN retries and completion scheduling can affect timings. Changing
source ports can select different ECMP paths.

Router reply policies, return-path filtering and local firewall policy can hide
hop responses even while the endpoint responds. Missing replies alone do not
establish forwarding loss. See [analysis rules](../../docs/ANALYSIS.md) and
[firewall helper usage](../../README.md).

## References

- [Windows raw sockets: privileges and receive format](https://learn.microsoft.com/en-us/windows/win32/winsock/tcp-ip-raw-sockets-2)
- [Winsock IOCTLs: routing interface query](https://learn.microsoft.com/en-us/windows/win32/winsock/winsock-ioctls)
- [WSARecvFrom](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-wsarecvfrom) and [WSAEventSelect](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-wsaeventselect)
- [TCP_INITIAL_RTO_PARAMETERS](https://learn.microsoft.com/en-us/windows/win32/api/mstcpip/ns-mstcpip-tcp_initial_rto_parameters)
- [RFC 792: ICMP error quotes](https://www.rfc-editor.org/rfc/rfc792), [RFC 4443: ICMPv6](https://www.rfc-editor.org/rfc/rfc4443) and [RFC 8200: IPv6 headers](https://www.rfc-editor.org/rfc/rfc8200)
- [IcmpSendEcho2](https://learn.microsoft.com/en-us/windows/win32/api/icmpapi/nf-icmpapi-icmpsendecho2) and [Icmp6SendEcho2](https://learn.microsoft.com/en-us/windows/win32/api/icmpapi/nf-icmpapi-icmp6sendecho2)
- [ICMP_ECHO_REPLY32](https://learn.microsoft.com/en-us/windows/win32/api/ipexport/ns-ipexport-icmp_echo_reply32), [ICMPV6_ECHO_REPLY](https://learn.microsoft.com/en-us/windows/win32/api/ipexport/ns-ipexport-icmpv6_echo_reply_lh) and [IPV6_ADDRESS_EX](https://learn.microsoft.com/en-us/windows/win32/api/ipexport/ns-ipexport-ipv6_address_ex)
- [.NET native ICMP layouts](https://github.com/dotnet/runtime/blob/main/src/libraries/Common/src/Interop/Windows/IpHlpApi/Interop.ICMP.cs)
