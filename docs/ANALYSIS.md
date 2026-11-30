# Measurement and interpretation

## What is measured

ICMP MTR sends echo probes with increasing TTL/hop limits. TCP MTR sends
ordinary TCP connection probes to the selected port and receives the matching
router ICMP errors directly. TCP mode requires **Run as administrator**; ICMP
mode runs as a normal user. TCP mode sends no ICMP echo or application payload.

Both modes collect per-hop statistics and one independent TTL-255 destination
sample per round. Destination samples are kept separate from the path's terminal
TTL and are never replaced by the last responding router.

Each row aggregates separate probes. Responder addresses can represent different
interfaces or ECMP paths, and return paths can differ. TCP source ports change
between probes, so matching visible addresses do not establish a single path.

## Outcomes and counters

| TCP outcome | Interpretation |
| --- | --- |
| Connected | TCP establishment completed. A destination response; application health is untested. |
| Refused | An active rejection. A destination response that ends discovery; the service may be closed or rejected by a host/firewall. |
| ICMP Time Exceeded | A router answered the TTL-limited probe. A response at that hop. |
| Other ICMP error | An explicit network response, classified separately. It does not establish destination success. |
| Timeout | No matching network response before the deadline. |
| Local error / canceled | No usable measurement; excluded from sent and nonresponse counts. |

`No reply % = 100 × (Sent − Received) / Sent`. Received includes explicit ICMP
errors and TCP refusals. A high intermediate percentage alone does not establish
loss of forwarded application traffic.

`DestinationReplies` counts echo responses from the target in ICMP mode and
accepted/refused connections in TCP mode. TCP endpoint attempts equal connected
+ refused + timeouts + network errors; local errors and cancellation are excluded.
JSON keeps success-only connection timing separately from all-response hop timing.

## Missing intermediate replies

When an intermediate hop misses more responses than later hops over comparable
windows, the analysis describes a gap that does not persist downstream. Reply
limiting, filtering, deprioritization or a different return path can explain it.
See [RFC 1812 §4.3.2.8](https://www.rfc-editor.org/rfc/rfc1812.html#section-4.3.2.8)
and [RFC 4443 §2.4(f)](https://www.rfc-editor.org/rfc/rfc4443.html#section-2.4)
for router ICMP rate limiting.

The `tcp_hops_unobserved` finding appears when at least three independent TCP
destination probes have all received responses, the path has reached the endpoint
at TTL greater than one, and earlier sampled TTLs have timed out without any
intermediate responder. It preserves the measured counters and states that a
fault location cannot be established.

Router policies, firewall filtering and the return path can hide ICMP replies.
A responding TCP endpoint does not distinguish those causes. Receiver startup or
runtime errors are local measurement failures, not router loss. Firewall helper
usage is documented in [README.md](../README.md).

## Suggesting a segment to investigate

A segment is suggested only when all relevant guards pass:

1. At least 30 valid destination and relevant path samples, with at least three
   nonresponses where a persistent gap is suggested.
2. Comparable windows and counts: within 10%, with a one-round tolerance for
   an in-progress snapshot.
3. Stable responders and contiguous observed TTLs, without route changes,
   local probe errors or explicit network errors invalidating the comparison.
4. A materially healthier predecessor followed by a matching affected suffix
   through the path's endpoint and the independent destination samples.
5. At least two affected path levels. Repeated endpoint TTLs and the independent
   destination measurement do not count as extra routers. Missing coverage
   blocks localization.

Wilson 95% intervals are comparison guards, not a calibrated probability of a
correct diagnosis. Probes may be correlated. Matching percentages do not prove
that the same packets were lost. TCP retries, per-flow routing, independent
reply policies and shared return paths can produce similar patterns.

The result identifies a segment to investigate. It does not prove which router,
physical link, direction, policy or provider caused the degradation.

## Timing and jitter

Windows echo APIs supply integer millisecond RTT; 0.0 ms can represent a result
below that resolution. TCP timing ends at connection/refusal completion or the
receive timestamp of a matching router error. Optional per-socket tuning requests
no SYN retransmissions; if unavailable, normal retry behavior remains and timeout
details record the limitation. Retransmissions and scheduling can affect elapsed
time, so unanswered TCP attempts are not individual TCP packet-loss estimates.

High intermediate RTT that recovers downstream is described as reply behavior.
Minimum and average increases of at least 20 ms that persist through sufficiently
sampled downstream hops are noted. Distance, routing and return paths can also
explain them; without a baseline they do not establish congestion.

Jitter is the mean absolute difference between consecutive responding probe RTTs,
skipping gaps, and requires two responses. It is not RFC 3550 RTP jitter or
one-way delay. Hop timing includes any network response; the GUI hides the
destination RTT when upstream errors contaminate that aggregate.

## Sampling and route changes

The first round discovers the route sequentially, stopping at a destination
response, including refusal. Later rounds sample through that TTL with up to
eight concurrent path probes. Rounds never overlap; interval is the minimum
round start-to-start time. Exports retain all sampled TTLs, including history.

An ordinary terminal timeout does not expand the route. A confirmed TTL-exceeded
response can do so. After 10 consecutive rounds with a silent known terminal and
responding independent endpoint, a bounded tail retry checks for a longer path.
Unknown tails are retried periodically. Silence alone does not mark a route change.

Silent destinations, missing coverage, changing paths and local failures can
leave location inconclusive. DNS labels never determine loss or responsibility.
See [native probing](../internal/probe/README.md) for receive matching and limits.
