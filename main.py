#!/usr/bin/env python3
"""Stateful Packet Inspection Firewall CLI."""
import argparse
import signal

from cli.dashboard import render_dashboard
from core.interceptor import PacketInterceptor
from core.rule_engine import RuleEngine


def synthetic_scenarios():
    base=dict(src_ip="10.0.0.10", dst_ip="192.0.2.10", src_port=49152, dst_port=80, protocol="TCP", direction="INBOUND")
    return [
        ("valid SYN", {**base,"flags":2,"seq":100,"ack":0}),
        ("SYN flood sample 1", {**base,"src_ip":"198.51.100.11","src_port":51001,"flags":2,"seq":10}),
        ("SYN flood sample 2", {**base,"src_ip":"198.51.100.12","src_port":51002,"flags":2,"seq":20}),
        ("SYN flood sample 3", {**base,"src_ip":"198.51.100.13","src_port":51003,"flags":2,"seq":30}),
        ("valid SYN-ACK", {**base,"src_ip":"192.0.2.10","dst_ip":"10.0.0.10","src_port":80,"dst_port":49152,"direction":"OUTBOUND","flags":18,"seq":900,"ack":101}),
        ("valid final ACK", {**base,"flags":16,"seq":101,"ack":901}),
        ("data", {**base,"flags":24,"seq":101,"ack":901,"payload_len":5}),
        ("out-of-window", {**base,"flags":24,"seq":100000,"ack":901,"payload_len":5}),
        ("graceful FIN", {**base,"flags":17,"seq":106,"ack":901}),
        ("peer FIN", {**base,"src_ip":"192.0.2.10","dst_ip":"10.0.0.10","src_port":80,"dst_port":49152,"direction":"OUTBOUND","flags":17,"seq":901,"ack":107}),
        ("final ACK", {**base,"flags":16,"seq":107,"ack":902}),
        ("XMAS scan", {**base,"src_port":49153,"flags":41,"seq":5}),
        ("ACK probe", {**base,"src_port":49154,"flags":16,"seq":5}),
    ]


def main(argv=None):
    parser=argparse.ArgumentParser(description="Stateful SPI firewall (offline replay or Linux NFQUEUE)")
    parser.add_argument("--mode", choices=("replay","live","dashboard"), default="replay")
    parser.add_argument("--pcap", help="Read packets from a PCAP file in replay mode")
    parser.add_argument("--rules", default="rules.yaml")
    parser.add_argument("--queue", type=int, default=0, help="Linux NFQUEUE number")
    parser.add_argument("--internal-net", action="append", metavar="CIDR", default=None,
                        help="Override rules.yaml internal_networks (repeatable)")
    parser.add_argument("--queue-direction", action="append", metavar="N=DIRECTION", default=None,
                        help="Pin live-mode direction per queue, e.g. 0=INPUT 1=OUTPUT 2=FORWARD (repeatable)")
    parser.add_argument("--events", default="firewall_events.json")
    parser.add_argument("--drop-privileges", nargs="?", const="nobody", default="nobody",
                        metavar="USER",
                        help="live mode: after binding NFQUEUE drop to USER "
                             "(default: nobody; pass an empty string to keep root)")
    parser.add_argument("--sink-allow-insecure-http", action="store_true",
                        help="SEC-4: allow sending SPI_SPECTRA_TOKEN to a "
                             "cleartext http:// collector (WARNING: logs a "
                             "warning; https:// or loopback normally "
                             "required when a token is set)")
    parser.add_argument("--sink-http", metavar="URL", default=None,
                        help="also ship events to this http(s) collector "
                             "(bearer token from SPI_SPECTRA_TOKEN env only; "
                             "overrides sinks.http.url from rules.yaml)")
    parser.add_argument("--tcp-loose", action="store_true",
                        help="Adopt mid-stream TCP flows (nf_conntrack_tcp_loose semantics)")
    parser.add_argument("--audit", action="store_true",
                        help="Dry-run: log verdicts but always ACCEPT")
    parser.add_argument("--metrics-port", type=int, default=None,
                        help="Serve Prometheus /metrics on this port "
                             "(default: rules.yaml metrics.port; 0 = disabled)")
    parser.add_argument("--metrics-host", default=None,
                        help="Bind address for /metrics (default: rules.yaml "
                             "metrics.host, else 127.0.0.1; a non-loopback "
                             "bind requires SPI_METRICS_TOKEN or "
                             "--insecure-metrics)")
    parser.add_argument("--insecure-metrics", action="store_true",
                        help="Allow a non-loopback /metrics bind WITHOUT "
                             "SPI_METRICS_TOKEN (WARNING: unauthenticated)")
    parser.add_argument("--metrics-tls-cert", default=None,
                        help="PEM certificate for HTTPS /metrics "
                             "(requires --metrics-tls-key)")
    parser.add_argument("--metrics-tls-key", default=None,
                        help="PEM private key for HTTPS /metrics "
                             "(requires --metrics-tls-cert)")
    parser.add_argument("--no-watch-rules", action="store_true",
                        help="Disable automatic rules reload on file change (SIGHUP still works)")
    crash = parser.add_mutually_exclusive_group()
    crash.add_argument("--fail-open", dest="fail_open", action="store_true",
                       help="Crash policy: pass packets if processing unexpectedly fails")
    crash.add_argument("--fail-closed", dest="fail_open", action="store_false",
                       help="Crash policy: drop packets if processing fails (default)")
    parser.set_defaults(fail_open=False)
    parser.add_argument("--queue-bypass", action="store_true",
                        help="Hint for setup_iptables.sh: add --queue-bypass so the "
                             "kernel ACCEPTs packets while the firewall is not running")
    parser.add_argument("--dashboard", action="store_true", help="Show conntrack dashboard (also during live mode)")
    parser.add_argument("--once", action="store_true", help="Render dashboard once")
    args=parser.parse_args(argv)
    from core.lifecycle import install_exit_handlers
    install_exit_handlers()   # G1: SIGTERM/SIGINT -> SystemExit(0) so finally runs
    queue_directions = {}
    for item in args.queue_direction or []:
        q, _, direction = item.partition("=")
        if not direction or not q.isdigit():
            parser.error(f"--queue-direction expects N=DIRECTION, got {item!r}")
        queue_directions[int(q)] = direction.upper()
    engine = RuleEngine.from_file(args.rules)
    # G6: HTTP event sink (OFF unless a URL is configured anywhere).
    from core.sink import resolve_sink_config
    sink_config = resolve_sink_config(
        getattr(engine, "sinks", None), cli_url=args.sink_http,
        allow_insecure=args.sink_allow_insecure_http)
    firewall=PacketInterceptor(engine, event_path=args.events,
                               internal_networks=args.internal_net,
                               tcp_loose=True if args.tcp_loose else None,
                               audit=args.audit, fail_open=args.fail_open,
                               sink_config=sink_config)
    # Hot reload (part 3): poll the rules file and honor SIGHUP where available.
    from core.rule_watcher import RuleWatcher
    watcher = RuleWatcher(args.rules, firewall)
    if not args.no_watch_rules:
        watcher.start()
    if hasattr(signal, "SIGHUP"):
        def _reload_rules(signum, frame):
            watcher.check_once(force=True)
        try:
            signal.signal(signal.SIGHUP, _reload_rules)
        except ValueError:
            pass  # not the main thread (e.g. embedded use)
    # SEC-3: host/port resolution -- CLI > rules.yaml metrics: > defaults
    # (loopback, disabled). The bearer token comes from SPI_METRICS_TOKEN
    # only; a non-loopback bind without one refuses to start here.
    engine_metrics = getattr(engine, "metrics_config", None) or {}
    metrics_port = args.metrics_port if args.metrics_port is not None \
        else int(engine_metrics.get("port") or 0)
    metrics_host = args.metrics_host or engine_metrics.get("host") \
        or "127.0.0.1"
    if metrics_port:
        from core.metrics import start_metrics_server
        server = start_metrics_server(
            firewall.metrics, host=metrics_host, port=metrics_port,
            insecure=args.insecure_metrics,
            tls_cert=args.metrics_tls_cert, tls_key=args.metrics_tls_key)
        scheme = "https" if args.metrics_tls_cert else "http"
        print(f"Prometheus metrics on "
              f"{scheme}://{server.server_address[0]}:{server.server_address[1]}/metrics")
    try:
        if args.mode == "live":
            if args.queue_bypass:
                print("NOTE: apply rules with QUEUE_BYPASS=1 to pass --queue-bypass to "
                      "NFQUEUE (kernel ACCEPTs while the firewall process is down):")
                print(f"  sudo QUEUE={args.queue} QUEUE_BYPASS=1 scripts/setup_iptables.sh setup")
            if args.dashboard:
                from threading import Thread
                Thread(target=render_dashboard, args=(firewall,), daemon=True).start()
            firewall.run_live(args.queue, queue_directions=queue_directions,
                              drop_to=args.drop_privileges); return 0
        if args.mode == "dashboard": render_dashboard(firewall, once=args.once); return 0
        if args.pcap:
            results=firewall.replay_pcap(args.pcap)
            for i, result in enumerate(results, 1): print(f"{i:05d} {result['verdict']:6} {result['reason'] or result['state']}")
        else:
            for name, packet in synthetic_scenarios():
                result=firewall.inspect(packet); print(f"{name:20} {result['verdict']:6} {result['reason'] or result['state']}")
        print(f"Active conntrack sessions: {len(firewall.table)}")
        if args.dashboard: render_dashboard(firewall, once=args.once)
        return 0
    finally:
        # Buffered event log: persist pending drops on every exit path (replay,
        # synthetic scenarios, live shutdown), or short runs write nothing.
        firewall.event_log.close()

if __name__ == "__main__": raise SystemExit(main())
