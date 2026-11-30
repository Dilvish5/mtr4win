# Privacy

mtr4win performs diagnostics and analysis locally. It has no accounts,
telemetry, advertising, crash uploads, report uploads or automatic update check.

## Network activity

- A hostname target is resolved through the system DNS resolver.
- Reverse DNS is enabled by default for responding hop addresses. Disable
  **Resolve DNS** or use `--no-dns` to stop PTR queries. Resolving a hostname
  target still requires forward DNS. Lookup results are cached for the run.
- ICMP MTR sends ICMP/ICMPv6 echo probes at increasing TTL/hop limits and a
  separate destination probe each round.
- TCP MTR sends ordinary TCP connection probes to the selected address and
  port at increasing TTL/hop limits, plus a separate destination probe. It
  sends no ICMP echo requests. Windows may retransmit SYN packets.
- TCP connections close immediately after a result, without sending HTTP,
  TLS or other application payload.

## Local access

ICMP MTR and offline examples run as a normal user. TCP MTR requires the user
to start the application as Administrator. Its raw ICMP/ICMPv6 receiver inspects
error messages delivered to the selected local address and retains only replies
matching active probes. Unrelated messages are discarded. No packet captures
or application payloads are saved. No capture driver is used, and the app does
not elevate itself.

The application never changes firewall rules. The optional
`scripts/tcp-firewall.ps1` shows rule status without modifying it. Explicit
administrator use of `-Enable` adds inbound ICMPv4 11:0 and ICMPv6 3:0 rules for
all programs, addresses, interfaces and profiles; `-Remove` removes those rules.
They remain in effect until removed. The helper does not enable ping, disable
the firewall or upload data.

## Reports

Results stay in memory until copied or saved as TXT/JSON. Closing the application
discards unsaved results. Reports contain target and hop names, IP addresses,
the selected TCP port, timestamps, measurements and findings. The user chooses
where to save or share them. No background worker remains after exit.
