// mtr4win-cli is the optional console frontend for the same sampler and
// deterministic analysis used by the Windows GUI. Reports go to stdout;
// progress and errors go to stderr, so shell redirection remains reliable.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"time"

	"mtr4win/internal/analysis"
	"mtr4win/internal/model"
	"mtr4win/internal/report"
	"mtr4win/internal/trace"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("mtr4win-cli", flag.ContinueOnError)
	flags.SetOutput(stderr)
	host := flags.String("host", "", "Hostname or literal IP address to trace")
	ipv4 := flags.Bool("ipv4", false, "Use IPv4 only")
	ipv6 := flags.Bool("ipv6", false, "Use IPv6 only")
	count := flags.Int("count", 100, "MTR rounds, with a probe at each TTL; 0 runs until Ctrl+C")
	maxHops := flags.Int("max-hops", 32, "Maximum TTL / hop limit for ICMP or TCP MTR (1–64)")
	timeout := flags.Int("timeout-ms", 1000, "Per-probe timeout in milliseconds (250–5000)")
	interval := flags.Int("interval-ms", 1000, "Minimum round interval in milliseconds (1000–60000)")
	tcpPort := flags.Int("tcp-port", 0, "TCP MTR to this port (1–65535); needs Administrator for router replies; 0 selects ICMP MTR")
	noDNS := flags.Bool("no-dns", false, "Disable reverse DNS (PTR); show hop IP addresses only")
	format := flags.String("format", "text", "Report format: text or json")
	demo := flags.String("demo", "", "No network: healthy, persistent_loss, unreachable, tcp_healthy, tcp_persistent_loss, tcp_refused, tcp_timeout")
	version := flags.Bool("version", false, "Print version and exit")
	flags.Usage = func() {
		fmt.Fprintf(stderr, "mtr4win-cli %s — ICMP and TCP MTR with local analysis\n\n", model.Version)
		fmt.Fprintln(stderr, "Usage: mtr4win-cli --host example.net [options]")
		fmt.Fprintln(stderr, "       mtr4win-cli --demo healthy --format json")
		fmt.Fprintln(stderr, "\nReal diagnostics require Windows. Demo exports work on any supported Go platform.")
		fmt.Fprintln(stderr, "Reports are written to stdout. Redirect with > report.txt or > report.json.")
		fmt.Fprintln(stderr, "\nOptions:")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "Unexpected positional arguments; use --host for the destination.")
		return 2
	}
	if *version {
		fmt.Fprintln(stdout, "mtr4win-cli "+model.Version)
		return 0
	}
	if *format != "text" && *format != "json" {
		fmt.Fprintln(stderr, "--format must be text or json.")
		return 2
	}
	if *ipv4 && *ipv6 {
		fmt.Fprintln(stderr, "Choose either --ipv4 or --ipv6, not both.")
		return 2
	}
	if *demo != "" {
		switch *demo {
		case "healthy", "persistent_loss", "unreachable", "tcp_open", "tcp_healthy", "tcp_persistent_loss", "tcp_refused", "tcp_timeout":
		default:
			fmt.Fprintln(stderr, "--demo must be healthy, persistent_loss, unreachable, tcp_healthy, tcp_persistent_loss, tcp_refused, or tcp_timeout (tcp_open is an alias for tcp_healthy).")
			return 2
		}
		if *host != "" {
			fmt.Fprintln(stderr, "Use --demo without --host; demonstration data does not measure a target.")
			return 2
		}
		s := trace.DemoSnapshot(*demo)
		s.Options.ResolveDNS = !*noDNS
		if *noDNS {
			s.Hostnames = nil
		}
		return output(s, *format, stdout, stderr)
	}
	if *host == "" {
		flags.Usage()
		return 2
	}
	opts := trace.DefaultOptions(*host)
	opts.ResolveDNS = !*noDNS
	if *ipv4 {
		opts.Family = "ipv4"
	}
	if *ipv6 {
		opts.Family = "ipv6"
	}
	opts.Rounds, opts.MaxHops, opts.TCPPort = *count, *maxHops, *tcpPort
	// Bound integer inputs before duration conversion so very large flag
	// values cannot overflow and become a misleading small positive duration.
	if *timeout < 250 || *timeout > 5000 || *interval < 1000 || *interval > 60000 {
		fmt.Fprintln(stderr, "--timeout-ms must be 250–5000 and --interval-ms must be 1000–60000.")
		return 2
	}
	opts.Timeout, opts.Interval = time.Duration(*timeout)*time.Millisecond, time.Duration(*interval)*time.Millisecond
	if err := trace.ValidateOptions(opts); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if runtime.GOOS != "windows" {
		fmt.Fprintln(stderr, "Live ICMP and TCP MTR require the Windows build. Use --demo healthy for an offline report.")
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if opts.TCPPort > 0 {
		fmt.Fprintf(stderr, "Tracing %s with TCP MTR on port %d; Ctrl+C stops and exports the collected samples.\n", opts.Target, opts.TCPPort)
	} else {
		fmt.Fprintf(stderr, "Tracing %s with ICMP; Ctrl+C stops and exports the collected samples.\n", opts.Target)
	}
	var latest model.Snapshot
	lastAnnounced := -1
	err := trace.Run(ctx, opts, func(s model.Snapshot) {
		latest = s
		if s.Running && s.Rounds > 0 && s.Rounds%10 == 0 && s.Rounds != lastAnnounced {
			if s.Options.TCPPort > 0 && s.TCPStats != nil {
				fmt.Fprintf(stderr, "Rounds: %d | Destination replies: %d/%d | TCP open: %d | Refused: %d | Timeouts: %d\n", s.Rounds, s.Destination.DestinationReplies, s.Destination.Sent, s.TCPStats.Connected, s.TCPStats.Refused, s.TCPStats.Timeouts)
			} else {
				fmt.Fprintf(stderr, "Rounds: %d | Destination echoes: %d/%d\n", s.Rounds, s.Destination.DestinationReplies, s.Destination.Sent)
			}
			lastAnnounced = s.Rounds
		}
	})
	if code := output(latest, *format, stdout, stderr); code != 0 {
		return code
	}
	if errors.Is(err, context.Canceled) {
		fmt.Fprintln(stderr, "Stopped. The report includes the samples collected before cancellation.")
		return 130
	}
	if err != nil {
		fmt.Fprintf(stderr, "Trace failed: %v\n", err)
		return 1
	}
	return 0
}

func output(s model.Snapshot, format string, stdout, stderr io.Writer) int {
	a := analysis.Analyze(s)
	var content []byte
	var err error
	if format == "json" {
		content, err = report.JSON(s, a)
	} else {
		content = []byte(report.Text(s, a))
	}
	if err != nil {
		fmt.Fprintf(stderr, "Encode report: %v\n", err)
		return 1
	}
	if _, err := stdout.Write(content); err != nil {
		fmt.Fprintf(stderr, "Write report: %v\n", err)
		return 1
	}
	return 0
}
