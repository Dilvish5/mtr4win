# mtr4win

Native Windows MTR for IPv4 and IPv6, with ICMP and TCP probes, reverse DNS,
and local analysis of packet nonresponse and latency.

mtr4win repeatedly measures the route to a destination and explains which
patterns suggest reply filtering, an unavailable service, or a network segment
worth investigating. It provides a native desktop interface and a command-line
version. No account, telemetry or cloud service is required.

## Features

- ICMP and TCP MTR with per-hop response counts and latency statistics.
- Independent destination measurements on every round.
- Reverse DNS enabled by default, with an option to display only IP addresses.
- Analysis that distinguishes intermediate reply limiting from degradation
  continuing through later hops and the destination.
- TXT and JSON exports, plus offline examples.
- Portable Windows x64 and ARM64 builds, without an installer or capture driver.

## Run

Extract a Windows package and launch `mtr4win.exe`.

| Mode | How to start |
| --- | --- |
| ICMP MTR | Open the application normally. |
| TCP MTR | Right-click the application and select **Run as administrator**. |

TCP MTR sends ordinary TCP probes and receives the matching router ICMP replies
directly. Windows requires administrator privileges for that receiver. TCP mode
sends no ICMP echo requests or application payload.

1. Enter a hostname or IPv4/IPv6 address, without a URL or port.
2. Select the IP family. For TCP, enable **TCP MTR (admin)** and enter the port.
3. Start the trace. The default is 100 rounds; **Continuous** runs until stopped.
4. Read the analysis and use **Copy report**, **Save TXT** or **Save JSON**.

**Max hops**, timeout and interval apply to both protocols. **Resolve DNS** controls
reverse lookups; resolving a hostname entered as the target still uses DNS.
**Example** displays synthetic results without sending network traffic.

## Read the results

| Observation | Interpretation |
| --- | --- |
| One hop misses replies, while later hops and the destination respond | The router may filter or limit its own diagnostic replies. This alone does not show forwarding loss. |
| Degradation begins after a healthier hop and persists downstream | With enough comparable samples and a stable route, the analysis suggests a segment to investigate. |
| The destination responds but intermediate hops are unavailable | Path visibility is incomplete; a fault cannot be localized. |
| A TCP port refuses the connection | A response was received, but the service is closed or actively rejected. Refusal is not counted as loss. |
| High latency at one hop recovers downstream | The router's reply timing does not establish a forwarding delay. |

At least 30 valid samples are required before suggesting a segment. The results
cannot prove that one router or provider is responsible: reply policies, return
paths, TCP retries and load balancing affect measurements. See
[measurement and interpretation](docs/ANALYSIS.md) for the rules.

## Command line

```powershell
.\mtr4win-cli.exe --host example.net --ipv4 --count 100
.\mtr4win-cli.exe --host example.net --tcp-port 443 --format json > report.json
.\mtr4win-cli.exe --host example.net --no-dns --count 0
.\mtr4win-cli.exe --demo tcp_healthy --format text
```

Use an Administrator terminal for live TCP MTR. `--count 0` runs continuously;
Ctrl+C stops and exports the collected results. Progress goes to stderr and the
report to stdout. `--help` lists all options. Live probing requires Windows;
offline demo reports also run on Linux.

## Build

The project uses Go with no external module dependencies. Go 1.23 or newer is
required; CI uses Go 1.27.4. Windows resource objects are included in the source.

### Linux

Install Go, `zip` and `sha256sum`, then run from the repository root:

```sh
./scripts/build.sh all
```

Use `amd64` or `arm64` instead of `all` to build one architecture. The script
cross-compiles the GUI and CLI and creates portable ZIPs with documentation,
licenses and checksums in `dist/`. No C/C++ cross-compiler is needed.

For only the x64 GUI executable:

```sh
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build \
  -buildvcs=false -trimpath -ldflags='-H=windowsgui -s -w' \
  -o mtr4win.exe ./cmd/mtr4win
```

### Windows

With Go on `PATH`, run:

```powershell
.\scripts\build.ps1
```

Use `-Architecture amd64` or `-Architecture arm64` for one target. The packages
are written to `dist/`.

### Tests and resources

```sh
go test ./...
python3 scripts/generate-resources.py --check
```

The resource check requires Python 3.10+. See `assets/README.md` in the source
tree for icon, manifest and version changes. Native API tests run on Windows; raw
TCP receiver tests require elevation. On Windows, `scripts/smoke-windows.ps1`
checks loopback probing and GUI startup. Run it as Administrator for TCP, or
pass `-SkipTCP` for ordinary-user ICMP and GUI checks.

GitHub Actions runs tests and builds Windows packages. The workflow uploads
build artifacts; publishing a release is a separate action.

## Missing TCP hop replies

Router policies, return-path filtering and local firewall policy can prevent
ICMP Time Exceeded replies from reaching the receiver. A silent hop does not
establish that forwarded traffic was lost.

The optional firewall helper is read-only by default:

```powershell
.\scripts\tcp-firewall.ps1
```

From an Administrator PowerShell, `-Enable` adds inbound ICMPv4 type 11/code 0
and ICMPv6 type 3/code 0 allow rules; `-Remove` removes the helper's rules. These
rules cover all programs, addresses, interfaces and firewall profiles. They do
not enable ping or disable the firewall, and do not guarantee visible hops.
The application never changes firewall rules automatically.

## Privacy and license

Measurements and analysis stay on the computer. Network activity consists of
the requested probes and DNS queries. Reports are shared only when the user
chooses to share them. See [PRIVACY.md](PRIVACY.md).

Copyright © 2026 Bogdan Ionescu and mtr4win contributors. Licensed under
[MIT](LICENSE). Go runtime notices are included in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
