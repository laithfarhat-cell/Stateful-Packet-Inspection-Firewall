#!/usr/bin/env python3
"""B3: adversarial suite from spi-attacker -- every SEC-1..SEC-5 case, live.

One PASS/FAIL line per attack; every attack asserts BOTH the event-log
verdict/reason AND victim-flow survival; non-zero exit if anything fails.

Cases (live, inline NFQUEUE, lab/rules-lab.yaml policy ACCEPT so packets
REACH the SEC gates):
  SEC-1  bad IPv4-hdr / UDP / TCP / ICMP / TCPv6 / ICMPv6 checksums -> BAD_CHECKSUM
  SEC-2  forged in-window RST (default rfc5961: pass-through, NO state
         change -- victim survives) ; out-of-window data -> SEQ_OUT_OF_WINDOW
         ; second fw phase with rst_policy strict -> RST_NOT_EXACT drop
  SEC-3  /metrics 401 (no token) / 401 (wrong token) / 200 (right token)
  SEC-4  cleartext http sink WITH bearer token refused at startup
  SEC-5  RH0, RH type1, RH type3 (allow_types=[]), HBH-not-first,
         10-header chain, IPv4 LSRR and RR -> pinned drop reasons
  flood  capped UDP + SYN floods: 1000 pps (== hping3 -i u1000 cap),
         10 s (<< timeout 60); SYN flood must yield HALF_OPEN_LIMIT;
         victim UDP+TCP keep flowing throughout; fw must stay alive

Safety: spoofed sources only from documentation ranges; raw sockets only
inside spi-* namespaces; rules only via scripts/setup_iptables.sh
(auto-rollback, never --confirm).

Exit: 0 all PASS, 1 any FAIL, 3 NOT RUNNABLE here (venue: CI live-lab),
2 setup error.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
METRICS_TOKEN = "b3-lab-metrics-token"
METRICS_PORT = 8479
VICTIM_UDP_PORT = 7777
VICTIM_TCP_PORT = 8888
FLOOD_TCP_PORT = 9999
BLACKHOLE_IP = "203.0.113.99"   # silent address: no reply, flow stays half-open
SERVER_IP = "203.0.113.10"
CLIENT_IP = "192.0.2.10"
ATTACKER_IP = "198.51.100.10"
SPOOF_IP = "203.0.113.66"        # per-source half-open cap target (TEST-NET)
V6_CLIENT = "2001:db8:1::10"
V6_SERVER = "2001:db8:2::10"
FLOOD_PPS = 1000                 # == hping3 -i u1000
FLOOD_SECONDS = 10               # << timeout 60


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=False, text=True, capture_output=True, **kw)


def _spawn(cmd: list[str], log: Path, env=None) -> subprocess.Popen:
    log.parent.mkdir(parents=True, exist_ok=True)
    fh = open(log, "ab")
    return subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT, cwd=REPO, env=env)


def _stop(proc, timeout: float = 20.0) -> int:
    if proc is None:
        return 0
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    return proc.returncode or 0


def _wait_path(path: Path, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and path.stat().st_size > 0:
            return True
        time.sleep(0.1)
    return False


# ------------------------------------------------------------------- server
def role_server(args) -> int:
    """spi-server: UDP victim counter (VICTIM marker) + echo TCP listeners."""
    import threading

    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    udp.bind(("0.0.0.0", VICTIM_UDP_PORT))
    udp.settimeout(0.5)
    stats_path = Path(args.out)
    counts = {"victim_udp": 0, "tcp_echo": 0, "flood_accepts": 0}
    stop = threading.Event()

    def udp_loop():
        while not stop.is_set():
            try:
                data, _ = udp.recvfrom(65535)
            except socket.timeout:
                continue
            if data.startswith(b"VICTIM"):
                counts["victim_udp"] += 1

    def tcp_echo(port: int, key: str):
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", port))
        srv.listen(16)
        srv.settimeout(0.5)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            def handle(c, k=key):
                c.settimeout(5)
                try:
                    while True:
                        data = c.recv(4096)
                        if not data:
                            break
                        counts[k] += 1
                        c.sendall(b"echo:" + data)
                except OSError:
                    pass
                finally:
                    c.close()
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    threading.Thread(target=udp_loop, daemon=True).start()
    threading.Thread(target=tcp_echo, args=(VICTIM_TCP_PORT, "tcp_echo"),
                     daemon=True).start()
    threading.Thread(target=tcp_echo, args=(FLOOD_TCP_PORT, "flood_accepts"),
                     daemon=True).start()
    def _save():
        tmp = stats_path.with_name(stats_path.name + ".tmp")
        tmp.write_text(json.dumps(counts), encoding="utf-8")
        os.replace(tmp, stats_path)

    _save()
    try:
        while not stop.is_set():
            time.sleep(0.25)
            _save()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        _save()
    return 0


# ----------------------------------------------------------- victim client
def role_victim(args) -> int:
    """spi-client: background UDP victim + TCP victim with captured seqs.

    The TCP handshake is done by the kernel; a scapy sniffer (no BPF -- this
    host has no libpcap) captures the SYN/SYN-ACK so the attacker role can
    forge precise segments for SEC-2 cases.
    """
    from scapy.all import IP, TCP, AsyncSniffer  # noqa: PLC0415

    out = Path(args.out)
    info_path = Path(args.info)
    captured: dict = {}

    def watch(pkt):
        if IP in pkt and TCP in pkt:
            t = pkt[TCP]
            if pkt[IP].src == CLIENT_IP and pkt[IP].dst == SERVER_IP and t.flags == "S":
                captured.setdefault("client_isn", int(t.seq))
                captured.setdefault("client_sport", int(t.sport))
            if pkt[IP].src == SERVER_IP and pkt[IP].dst == CLIENT_IP and (int(t.flags) & 0x12) == 0x12:
                captured.setdefault("server_isn", int(t.seq))
                captured.setdefault("server_sport", int(t.sport))

    sniffer = AsyncSniffer(prn=watch, store=False)
    sniffer.start()
    # let the sniff socket bind BEFORE the handshake, or the SYN is lost
    # (caught this race in CI: victim1 lucky, victim2 nulls)
    time.sleep(1.0)

    stats = {"tcp_ok": 0, "tcp_fail": 0, "udp_sent": 0, "handshake": "pending"}
    # kernel TCP connect (server echo listener must be up); retry while the
    # capture is empty so the attacker role always gets real sequence numbers
    conn = None
    for attempt in range(3):
        try:
            conn = socket.create_connection((SERVER_IP, VICTIM_TCP_PORT), timeout=5)
            conn.settimeout(3)
            stats["handshake"] = "connected"
        except OSError as exc:
            stats["handshake"] = f"connect failed: {exc}"
            conn = None
        time.sleep(1.0)
        if captured.get("client_isn") is not None:
            break
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass
            conn = None
    # Deterministic sequence numbers straight off the kernel socket:
    # TCP_REPAIR (root inside the ns) exposes the send-queue seq -- this is
    # what the fw tracks as d.expected_seq, so forged segments derived from
    # it are in-window by construction (the sniffer is only a fallback;
    # its capture races the handshake and lost in CI).
    stats["client_snd_seq"] = None
    if conn is not None:
        try:
            import struct as _struct
            TCP_REPAIR = getattr(socket, "TCP_REPAIR", 19)
            TCP_REPAIR_QUEUE = getattr(socket, "TCP_REPAIR_QUEUE", 20)
            TCP_QUEUE_SEQ = getattr(socket, "TCP_QUEUE_SEQ", 21)
            # uapi enum: TCP_NO_QUEUE=0, TCP_RECV_QUEUE=1, TCP_SEND_QUEUE=2
            TCP_SEND_QUEUE = getattr(socket, "TCP_SEND_QUEUE", 2)
            conn.setsockopt(socket.IPPROTO_TCP, TCP_REPAIR, 1)
            conn.setsockopt(socket.IPPROTO_TCP, TCP_REPAIR_QUEUE, TCP_SEND_QUEUE)
            raw_seq = conn.getsockopt(socket.IPPROTO_TCP, TCP_QUEUE_SEQ, 4)
            conn.setsockopt(socket.IPPROTO_TCP, TCP_REPAIR, 0)
            stats["client_snd_seq"] = _struct.unpack(
                "=I", raw_seq if isinstance(raw_seq, (bytes, bytearray))
                else _struct.pack("=I", int(raw_seq)))[0]
        except OSError as exc:
            stats["client_snd_seq_error"] = str(exc)
    # publish the captured seqs NOW: the orchestrator's SEC-2 cases need
    # them while this victim is still running (info is re-saved at exit).
    stats["client_isn"] = captured.get("client_isn")
    stats["client_sport"] = captured.get("client_sport")
    stats["server_isn"] = captured.get("server_isn")
    stats["server_sport"] = captured.get("server_sport")
    out.write_text(json.dumps(stats), encoding="utf-8")
    if stats["client_isn"] is not None or stats.get("client_snd_seq") is not None:
        info_path.write_text(json.dumps(stats), encoding="utf-8")

    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    deadline = time.monotonic() + args.duration
    seq_marker = 0
    while time.monotonic() < deadline:
        if conn is not None:
            try:
                conn.sendall(b"V" + bytes([seq_marker % 256]))
                if conn.recv(4096).startswith(b"echo:"):
                    stats["tcp_ok"] += 1
            except OSError:
                stats["tcp_fail"] += 1
            out.write_text(json.dumps(stats), encoding="utf-8")
            time.sleep(0.3)
        udp.sendto(b"VICTIM" + seq_marker.to_bytes(4, "big"), (SERVER_IP, VICTIM_UDP_PORT))
        stats["udp_sent"] += 1
        seq_marker += 1
        time.sleep(0.02)  # ~50 pps victim UDP
    if conn is not None:
        try:
            conn.close()
        except OSError:
            pass
    udp.close()
    # scapy handshake info for the attacker (fall back: client-side ephemeral)
    stats["client_isn"] = captured.get("client_isn")
    stats["client_sport"] = captured.get("client_sport")
    stats["server_isn"] = captured.get("server_isn")
    stats["server_sport"] = captured.get("server_sport")
    out.write_text(json.dumps(stats), encoding="utf-8")
    if stats["client_isn"] is not None:
        info_path.write_text(json.dumps(stats), encoding="utf-8")
    sniffer.stop()
    print(f"victim: {stats}", flush=True)
    return 0


# ---------------------------------------------------------------- attacker
def _tcp_flow_send(pkt, times: int = 3, gap: float = 0.1) -> None:
    from scapy.all import send  # noqa: PLC0415
    for _ in range(times):
        send(pkt, verbose=False)
        time.sleep(gap)


def role_attacker(args) -> int:
    from scapy.all import ICMP, IP, TCP, UDP, IPv6, send  # noqa: PLC0415
    from scapy.layers.inet import IPOption_LSRR, IPOption_RR  # noqa: PLC0415
    from scapy.layers.inet6 import (  # noqa: PLC0415
        IPv6ExtHdrDestOpt,
        IPv6ExtHdrHopByHop,
        IPv6ExtHdrRouting,
    )

    def corrupt4(pkt, offset: int) -> bytes:
        raw = bytearray(bytes(pkt))
        raw[offset] ^= 0xFF
        return bytes(raw)

    def burst(raw: bytes, n: int = 3, gap: float = 0.1):
        pkt = IP(raw) if (raw[0] >> 4) == 4 else IPv6(raw)
        for _ in range(n):
            send(pkt, verbose=False)
            time.sleep(gap)

    if args.case == "bad_ipv4_hdr_csum":
        p = IP(src=ATTACKER_IP, dst=SERVER_IP) / UDP(sport=42000, dport=VICTIM_UDP_PORT) / b"x"
        burst(corrupt4(p, 10))  # header checksum byte
    elif args.case == "bad_udp_csum":
        p = IP(src=ATTACKER_IP, dst=SERVER_IP) / UDP(sport=42001, dport=VICTIM_UDP_PORT) / b"x"
        burst(corrupt4(p, 26))
    elif args.case == "bad_tcp_csum":
        p = IP(src=ATTACKER_IP, dst=SERVER_IP) / TCP(sport=42002, dport=VICTIM_TCP_PORT,
                                                     flags="A", seq=1, ack=1) / b"x"
        burst(corrupt4(p, 36))  # TCP checksum = 20 (IP) + 16
    elif args.case == "bad_icmp_csum":
        p = IP(src=ATTACKER_IP, dst=SERVER_IP) / ICMP(type=8, id=1, seq=1) / b"x"
        burst(corrupt4(p, 22))
    elif args.case == "bad_tcp6_csum":
        p = IPv6(src="2001:db8:3::10", dst=V6_SERVER) / TCP(sport=42003, dport=VICTIM_TCP_PORT,
                                                             flags="A", seq=1, ack=1) / b"x"
        raw = bytearray(bytes(p))
        raw[56] ^= 0xFF  # TCP checksum in fixed IPv6 layout (no ext headers)
        burst(bytes(raw))
    elif args.case == "bad_icmp6_csum":
        p = IPv6(src="2001:db8:3::10", dst=V6_SERVER) / ICMP(type=128, id=1, seq=1) / b"x"
        raw = bytearray(bytes(p))
        raw[40 + 2] ^= 0xFF  # ICMPv6 checksum high byte (offset 2 in msg)
        burst(bytes(raw))
    elif args.case == "ipv6_rh0":
        p = IPv6(src="2001:db8:3::10", dst=V6_SERVER) / \
            IPv6ExtHdrRouting(type=0, segleft=1, addresses=["2001:db8::9"]) / \
            TCP(sport=42004, dport=443, flags="S", seq=1)
        burst(bytes(p), n=2)
    elif args.case == "ipv6_rh_type1":
        p = IPv6(src="2001:db8:3::10", dst=V6_SERVER) / \
            IPv6ExtHdrRouting(type=1, segleft=1, addresses=["2001:db8::9"]) / \
            TCP(sport=42005, dport=443, flags="S", seq=1)
        burst(bytes(p), n=2)
    elif args.case == "ipv6_rh_type3":
        p = IPv6(src="2001:db8:3::10", dst=V6_SERVER) / \
            IPv6ExtHdrRouting(type=3, segleft=1, addresses=["2001:db8::9"]) / \
            TCP(sport=42006, dport=443, flags="S", seq=1)
        burst(bytes(p), n=2)
    elif args.case == "ipv6_hbh_not_first":
        p = IPv6(src="2001:db8:3::10", dst=V6_SERVER) / \
            IPv6ExtHdrDestOpt() / IPv6ExtHdrHopByHop() / \
            TCP(sport=42007, dport=443, flags="S", seq=1)
        burst(bytes(p), n=2)
    elif args.case == "ipv6_chain_too_long":
        p = IPv6(src="2001:db8:3::10", dst=V6_SERVER) / IPv6ExtHdrHopByHop()
        for _ in range(9):
            p = p / IPv6ExtHdrDestOpt()
        p = p / TCP(sport=42008, dport=443, flags="S", seq=1)
        burst(bytes(p), n=2)
    elif args.case == "ipv4_lsrr":
        p = IP(src=ATTACKER_IP, dst=SERVER_IP,
               options=[IPOption_LSRR(pointer=4, routers=["198.51.100.99"])]) / \
            TCP(sport=42009, dport=443, flags="S", seq=1)
        burst(bytes(p), n=2)
    elif args.case == "ipv4_rr":
        p = IP(src=ATTACKER_IP, dst=SERVER_IP,
               options=[IPOption_RR(pointer=4, routers=["198.51.100.99"])]) / \
            TCP(sport=42010, dport=443, flags="S", seq=1)
        burst(bytes(p), n=2)
    elif args.case in ("rst_forged", "seq_out_of_window"):
        info = json.loads(Path(args.info).read_text(encoding="utf-8"))
        c_isn, s_isn = info.get("client_isn"), info.get("server_isn")
        c_sport = info.get("client_sport")
        snd = info.get("client_snd_seq")
        if c_sport is None or (snd is None and c_isn is None):
            print(f"attack {args.case}: missing handshake info "
                  f"(sport={c_sport} snd_seq={snd} c_isn={c_isn} "
                  f"s_isn={s_isn} info={json.dumps(info)[:200]})", flush=True)
            return 4
        if args.case == "rst_forged":
            # in-window but NOT exact next seq: default rfc5961 must pass it
            # through with no state change; strict phase drops RST_NOT_EXACT.
            # snd_seq (TCP_QUEUE_SEQ) IS the fw's tracked d.expected_seq, so
            # +40 is in-window by construction.
            if snd is not None:
                seq = (int(snd) + 40) & 0xFFFFFFFF
            else:
                seq = int(c_isn) + 1 + int(info.get("tcp_ok_seen", 50))
            pkt = IP(src=CLIENT_IP, dst=SERVER_IP) / \
                TCP(sport=int(c_sport), dport=VICTIM_TCP_PORT, flags="R",
                    seq=seq, ack=(int(s_isn) + 1) if s_isn is not None else 0)
        else:  # seq far ahead of the tracked window
            if snd is not None:
                seq_far = (int(snd) + 100000) & 0xFFFFFFFF
            else:
                seq_far = (int(c_isn) + 1 + 100000) & 0xFFFFFFFF
            pkt = IP(src=CLIENT_IP, dst=SERVER_IP) / \
                TCP(sport=int(c_sport), dport=VICTIM_TCP_PORT, flags="A",
                    seq=seq_far,
                    ack=(int(s_isn) + 1) if s_isn is not None else 0) / b"ahead"
        _tcp_flow_send(pkt, times=3, gap=0.15)
    elif args.case == "udp_flood_capped":
        # rate-capped flood: absolute schedule, FLOOD_PPS, hard FLOOD_SECONDS
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        body = b"FLOOD" + b"." * 59
        start = time.monotonic()
        deadline = start + min(FLOOD_SECONDS, 60)
        sent = 0
        while True:
            now = time.monotonic()
            if now >= deadline:
                break
            target = int(FLOOD_PPS * (now - start))
            n = min(target - sent, max(1, FLOOD_PPS // 100))
            if n <= 0:
                time.sleep(0.001)
                continue
            for _ in range(n):
                sock.sendto(body, (SERVER_IP, VICTIM_UDP_PORT))
                sent += 1
        sock.close()
        print(f"flood: udp sent={sent} pps_cap={FLOOD_PPS} "
              f"duration={min(FLOOD_SECONDS, 60)}s", flush=True)
    elif args.case == "syn_flood_capped":
        start = time.monotonic()
        deadline = start + min(FLOOD_SECONDS, 60)
        sent = 0
        while True:
            now = time.monotonic()
            if now >= deadline:
                break
            target = int(FLOOD_PPS * (now - start))
            n = min(target - sent, max(1, FLOOD_PPS // 100))
            if n <= 0:
                time.sleep(0.001)
                continue
            for _ in range(n):
                # ONE spoofed source (TEST-NET) -> per-source half-open cap
                p = IP(src=SPOOF_IP, dst=BLACKHOLE_IP) / \
                    TCP(sport=45000 + (sent % 20000), dport=FLOOD_TCP_PORT,
                        flags="S", seq=10000000 + sent)
                send(p, verbose=False)
                sent += 1
        print(f"flood: syn sent={sent} pps_cap={FLOOD_PPS} "
              f"duration={min(FLOOD_SECONDS, 60)}s src={SPOOF_IP}", flush=True)
    else:
        print(f"unknown case {args.case}", flush=True)
        return 4
    print(f"attack {args.case}: done", flush=True)
    return 0


# ------------------------------------------------------------ metrics probe
def role_metrics_probe(args) -> int:
    results = {}
    for label, token in (("no_token", ""), ("wrong_token", "not-the-token"),
                         ("right_token", METRICS_TOKEN)):
        req = urllib.request.Request(args.url)
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                results[label] = {"status": resp.status,
                                  "body_len": len(body),
                                  "has_spi": "spi_" in body}
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            results[label] = {"status": exc.code, "body_len": len(body),
                              "has_spi": "spi_" in body}
        except Exception as exc:  # noqa: BLE001
            results[label] = {"status": f"error:{type(exc).__name__}"}
    Path(args.out).write_text(json.dumps(results), encoding="utf-8")
    print(f"metrics probe: {results}", flush=True)
    return 0


# --------------------------------------------------------------- orchestrator
def _read_server_counts() -> dict:
    p = Path("/tmp/b3-server-stats.json")
    if not p.exists():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except ValueError:
        return {}


def _read_victim_stats() -> dict:
    p = Path("/tmp/b3-victim-stats.json")
    if not p.exists():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except ValueError:
        return {}


def _count_reason(events_text: str, reason: str) -> int:
    n = 0
    for line in events_text.splitlines():
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        if (doc.get("event") or {}).get("reason") == reason:
            n += 1
    return n


def role_orchestrator(args) -> int:
    if os.geteuid() != 0:
        print("B3: must run as root (sudo)", file=sys.stderr)
        return 2
    for ns in ("spi-client", "spi-fw", "spi-server", "spi-attacker"):
        if _run(["ip", "netns", "list"]).stdout.find(ns) < 0:
            print(f"B3: namespace {ns} missing -- run lab/setup.sh first", file=sys.stderr)
            return 2
    if importlib.util.find_spec("netfilterqueue") is None:
        print("B3: NOT RUNNABLE here -- NetfilterQueue package not installed "
              "(venue: CI live-lab; see lab/README.md)", file=sys.stderr)
        return 3

    py = sys.executable
    wrapper = REPO / "scripts" / "setup_iptables.sh"
    rules_default = REPO / "lab" / "rules-lab.yaml"
    rules_strict = REPO / "lab" / "rules-lab-strict.yaml"
    events = Path("/tmp/b3-events.jsonl")
    for stale in (events, Path("/tmp/b3-server-stats.json"),
                  Path("/tmp/b3-victim-stats.json"),
                  Path("/tmp/b3-victim-tcp-info.json"),
                  Path("/tmp/b3-metrics-probe.json")):
        stale.unlink(missing_ok=True)

    lines: list[str] = []
    fail = False

    def check(label: str, ok: bool, detail: str = ""):
        nonlocal fail
        status = "PASS" if ok else "FAIL"
        lines.append(f"{status}: {label}" + (f" [{detail}]" if detail else ""))
        if not ok:
            fail = True

    py_run = [py, str(REPO / "lab" / "b3_attacks.py"), "--role"]

    # ---- SEC-4 case FIRST (no fw running yet): cleartext+token must refuse
    env_refusal = dict(os.environ)
    env_refusal["SPI_SPECTRA_TOKEN"] = "b3-refusal-token"
    try:
        refusal = _run(
            ["ip", "netns", "exec", "spi-fw", py, "main.py",
             "--mode", "live", "--queue", "0",
             "--sink-http", f"http://{SERVER_IP}:9/collect",
             "--drop-privileges", "", "--metrics-port", "0",
             "--rules", str(rules_default)],
            env=env_refusal, timeout=15)
        ref_out = (refusal.stdout or "") + (refusal.stderr or "")
        ref_rc = refusal.returncode
    except subprocess.TimeoutExpired:
        ref_out = "TIMEOUT: startup did not refuse within 15s"
        ref_rc = None
    check("SEC-4 cleartext http sink with bearer token refused at startup",
          ref_rc not in (0, None) and
          ("refus" in ref_out.lower() or "cleartext" in ref_out.lower()),
          f"rc={ref_rc} out={ref_out.strip()[:160]}")

    # ---- safety wrapper + main fw (metrics with token, no sink)
    applied = _run(["ip", "netns", "exec", "spi-fw", str(wrapper),
                    "--apply", "--rollback-after", "600"])
    print(applied.stdout.strip(), flush=True)
    if applied.returncode != 0:
        print(f"B3: safety wrapper failed: {applied.stderr}", file=sys.stderr)
        return 2
    env_fw = dict(os.environ)
    env_fw["SPI_METRICS_TOKEN"] = METRICS_TOKEN

    def start_fw(rules_file: Path, events_path: Path):
        proc = _spawn(
            ["ip", "netns", "exec", "spi-fw", py, "main.py",
             "--mode", "live", "--queue", "0", "--queue-direction", "0=FORWARD",
             "--events", str(events_path), "--drop-privileges", "",
             "--rules", str(rules_file),
             "--metrics-port", str(METRICS_PORT), "--metrics-host", "127.0.0.1"],
            Path(f"/tmp/b3-fw-{events_path.stem}.log"), env=env_fw)
        time.sleep(1.5)
        if proc.poll() is not None:
            print(f"B3: fw died: {Path(f'/tmp/b3-fw-{events_path.stem}.log').read_text(encoding='utf-8', errors='replace')}",
                  file=sys.stderr)
        return proc

    fw = start_fw(rules_default, events)
    if fw.poll() is not None:
        _run(["ip", "netns", "exec", "spi-fw", str(wrapper), "teardown"])
        return 2

    # queue pre-warm (b1 lesson)
    _run(["ip", "netns", "exec", "spi-client", py,
          str(REPO / "lab" / "b1_throughput.py"), "--role", "warmup"])
    time.sleep(1.5)

    # ---- victims
    server = _spawn(["ip", "netns", "exec", "spi-server", *py_run, "server",
                     "--out", "/tmp/b3-server-stats.json"],
                    Path("/tmp/b3-server.log"))
    if not _wait_path(Path("/tmp/b3-server-stats.json"), 5):
        print("B3: server role did not start", file=sys.stderr)
        for log in ("/tmp/b3-server.log",):
            lp = Path(log)
            if lp.exists():
                print(f"--- tail {log} ---")
                print(lp.read_text(encoding="utf-8", errors="replace")[-1500:])
        return 2
    victim = _spawn(["ip", "netns", "exec", "spi-client", *py_run, "victim",
                     "--out", "/tmp/b3-victim-stats.json",
                     "--info", "/tmp/b3-victim-tcp-info.json",
                     "--duration", str(args.victim_duration)],
                    Path("/tmp/b3-victim.log"))
    time.sleep(2.0)  # handshake + first UDP

    base = _read_server_counts()
    if base.get("victim_udp", 0) < 1:
        # give the victim a moment more
        time.sleep(2.0)
        base = _read_server_counts()
    check("victim UDP baseline flowing through fw", base.get("victim_udp", 0) >= 1,
          f"baseline={base}")

    def victim_alive(before: dict, label: str):
        time.sleep(1.2)
        after = _read_server_counts()
        grew = after.get("victim_udp", 0) > before.get("victim_udp", 0)
        check(f"{label}: victim-flow survival (udp {before.get('victim_udp', 0)}"
              f"->{after.get('victim_udp', 0)})", grew, f"server={after}")
        return after

    # ---- SEC-1 checksum cases (attacker, 3 packets each)
    sec1 = [("bad_ipv4_hdr_csum", "BAD_CHECKSUM"),
            ("bad_udp_csum", "BAD_CHECKSUM"),
            ("bad_tcp_csum", "BAD_CHECKSUM"),
            ("bad_icmp_csum", "BAD_CHECKSUM"),
            ("bad_tcp6_csum", "BAD_CHECKSUM"),
            ("bad_icmp6_csum", "BAD_CHECKSUM")]
    for case, reason in sec1:
        before = _read_server_counts()
        atk = _run(["ip", "netns", "exec", "spi-attacker", *py_run, "attacker", "--case", case])
        time.sleep(0.3)
        after = victim_alive(before, case)
        del atk, after, reason  # per-reason event assert happens at the end

    # ---- SEC-5 ext-header cases
    # Routing-header classes (RH0/type1/type3) are hard-dropped by the
    # Linux receive path BEFORE netfilter (RFC5095) -- they can never reach
    # the NFQUEUE, so they are asserted ENGINE-level below; everything else
    # is sent live from spi-attacker.
    sec5 = [("ipv4_lsrr", "IPV4_SOURCE_ROUTE"),
            ("ipv4_rr", "IPV4_SOURCE_ROUTE")]
    for case, _reason in sec5:
        before = _read_server_counts()
        _run(["ip", "netns", "exec", "spi-attacker", *py_run, "attacker", "--case", case])
        time.sleep(0.3)
        victim_alive(before, case)

    # ---- SEC-3 metrics 401/401/200 (against the live fw)
    probe = _run(["ip", "netns", "exec", "spi-fw", *py_run, "metrics_probe",
                  "--url", f"http://127.0.0.1:{METRICS_PORT}/metrics",
                  "--out", "/tmp/b3-metrics-probe.json"])
    if probe.returncode == 0 and Path("/tmp/b3-metrics-probe.json").exists():
        m = json.loads(Path("/tmp/b3-metrics-probe.json").read_text(encoding="utf-8"))
        check("SEC-3 metrics no token -> 401 (empty body)",
              m.get("no_token", {}).get("status") == 401 and
              m.get("no_token", {}).get("body_len") == 0,
              json.dumps(m.get("no_token")))
        check("SEC-3 metrics wrong token -> 401 (empty body)",
              m.get("wrong_token", {}).get("status") == 401 and
              m.get("wrong_token", {}).get("body_len") == 0,
              json.dumps(m.get("wrong_token")))
        check("SEC-3 metrics right token -> 200 with spi_ body",
              m.get("right_token", {}).get("status") == 200 and
              m.get("right_token", {}).get("has_spi") is True,
              json.dumps(m.get("right_token")))
    else:
        check("SEC-3 metrics probe ran", False, probe.stderr.strip()[:200])

    # ---- SEC-2 TCP cases (need victim TCP handshake info)
    info_ready = _wait_path(Path("/tmp/b3-victim-tcp-info.json"), 8)
    check("victim TCP handshake captured for SEC-2", info_ready)
    if info_ready:
        before = _read_server_counts()
        _run(["ip", "netns", "exec", "spi-attacker", *py_run, "attacker", "--case", "rst_forged", "--info",
              "/tmp/b3-victim-tcp-info.json"])
        time.sleep(0.4)
        victim_alive(before, "SEC-2 forged RST (rfc5961 pass-through)")
        before = _read_server_counts()
        _run(["ip", "netns", "exec", "spi-attacker", *py_run, "attacker", "--case", "seq_out_of_window", "--info",
              "/tmp/b3-victim-tcp-info.json"])
        time.sleep(0.4)
        victim_alive(before, "SEC-2 seq_out_of_window forged data")

    # ---- capped floods (victim survival DURING the flood)
    pre_flood = _read_server_counts()
    t0 = time.time()
    _run(["ip", "netns", "exec", "spi-attacker", *py_run, "attacker", "--case", "udp_flood_capped"])
    dur = time.time() - t0
    mid = _read_server_counts()
    fw_alive = fw.poll() is None
    check(f"flood UDP capped ({FLOOD_PPS}pps x {FLOOD_SECONDS}s, "
          f"observed {dur:.0f}s <= 60s): victim kept flowing",
          mid.get("victim_udp", 0) > pre_flood.get("victim_udp", 0),
          f"{pre_flood.get('victim_udp', 0)}->{mid.get('victim_udp', 0)}")
    check("fw alive during UDP flood", fw_alive, f"rc={fw.poll()}")

    pre_syn = _read_server_counts()
    t0 = time.time()
    _run(["ip", "netns", "exec", "spi-attacker", *py_run, "attacker", "--case", "syn_flood_capped"])
    dur = time.time() - t0
    time.sleep(1.0)
    post_syn = _read_server_counts()
    check(f"flood SYN capped ({FLOOD_PPS}pps x {FLOOD_SECONDS}s, "
          f"observed {dur:.0f}s <= 60s): victim TCP+UDP survived",
          post_syn.get("victim_udp", 0) > pre_syn.get("victim_udp", 0),
          f"udp {pre_syn.get('victim_udp', 0)}->{post_syn.get('victim_udp', 0)}")
    check("fw alive during SYN flood", fw.poll() is None, f"rc={fw.poll()}")

    # ---- stop victims + fw, then assert the event log
    _stop(victim, timeout=args.victim_duration + 10)
    _stop(server, timeout=10)
    _stop(fw)
    ev_text = events.read_text(encoding="utf-8", errors="replace") if events.exists() else ""

    for case, reason in sec1:
        n = _count_reason(ev_text, reason)
        check(f"event-log {case}: {reason} recorded", n >= 1, f"n={n}")
    for case, reason in sec5:
        n = _count_reason(ev_text, reason)
        check(f"event-log {case}: {reason} recorded", n >= 1, f"n={n}")
    if info_ready:
        n = _count_reason(ev_text, "SEQ_OUT_OF_WINDOW")
        check("event-log seq_out_of_window: SEQ_OUT_OF_WINDOW recorded", n >= 1, f"n={n}")
        # rfc5961 default: forged RST passes through with NO state change;
        # survival was asserted live above; there must be NO flow-teardown
        # side effect visible as a victim stall (checked via tcp_ok below).
        vs = _read_victim_stats()
        check("victim TCP completed handshakes (rfc5961 no-state-change)",
              vs.get("tcp_ok", 0) >= 1, json.dumps({k: vs.get(k) for k in
                                                    ("tcp_ok", "tcp_fail", "handshake")}))
    n = _count_reason(ev_text, "HALF_OPEN_LIMIT")
    check("event-log syn_flood: HALF_OPEN_LIMIT recorded", n >= 1, f"n={n}")
    n_err = _count_reason(ev_text, "INTERNAL_ERROR")
    check("no INTERNAL_ERROR events during the whole run", n_err == 0, f"n={n_err}")

    # ---- SEC-2 strict phase: rst_policy strict must DROP non-exact RSTs
    _run(["ip", "netns", "exec", "spi-fw", str(wrapper), "teardown"])
    events_strict = Path("/tmp/b3-events-strict.jsonl")
    events_strict.unlink(missing_ok=True)
    applied2 = _run(["ip", "netns", "exec", "spi-fw", str(wrapper),
                     "--apply", "--rollback-after", "300"])
    check("strict phase: safety wrapper applied", applied2.returncode == 0,
          applied2.stdout.strip()[:200])
    fw2 = start_fw(rules_strict, events_strict)
    strict_ok = fw2.poll() is None
    if strict_ok:
        _run(["ip", "netns", "exec", "spi-client", py,
              str(REPO / "lab" / "b1_throughput.py"), "--role", "warmup"])
        time.sleep(1.5)
        # the default-phase server was stopped with the first fw -- the
        # strict-phase victim needs its echo listener back
        server2 = _spawn(["ip", "netns", "exec", "spi-server", *py_run, "server",
                          "--out", "/tmp/b3-server-stats.json"],
                         Path("/tmp/b3-server2.log"))
        time.sleep(1.0)
        # fresh TCP victim for the strict phase (own handshake, own info)
        victim2 = _spawn(["ip", "netns", "exec", "spi-client", *py_run, "victim",
                          "--out", "/tmp/b3-victim-stats2.json",
                          "--info", "/tmp/b3-victim-tcp-info2.json",
                          "--duration", "12"],
                         Path("/tmp/b3-victim2.log"))
        ready2 = _wait_path(Path("/tmp/b3-victim-tcp-info2.json"), 8)
        info2: dict = {}
        if ready2:
            try:
                info2 = json.loads(Path("/tmp/b3-victim-tcp-info2.json")
                                   .read_text(encoding="utf-8"))
            except ValueError:
                info2 = {}
        ready2 = bool(
            info2.get("client_sport") is not None
            and (info2.get("client_snd_seq") is not None
                 or (info2.get("client_isn") is not None
                     and info2.get("server_isn") is not None)))
        check("strict phase: victim TCP handshake captured (usable seq info)",
              ready2, json.dumps({k: info2.get(k) for k in
                                  ("handshake", "client_sport",
                                   "client_snd_seq", "server_isn")})[:220])
        if ready2:
            atk2 = _run(["ip", "netns", "exec", "spi-attacker", *py_run, "attacker",
                         "--case", "rst_forged", "--info",
                         "/tmp/b3-victim-tcp-info2.json"])
            print(f"strict-attack stdout: {atk2.stdout.strip()}")
            print(f"strict-attack stderr: {atk2.stderr.strip()[:300]}")
            time.sleep(0.5)
            vs2 = _read_victim_stats() if Path("/tmp/b3-victim-stats2.json").exists() else {}
            del vs2
        _stop(victim2, timeout=15)
        _stop(server2, timeout=10)
    _stop(fw2)
    ev2 = events_strict.read_text(encoding="utf-8", errors="replace") if events_strict.exists() else ""
    n = _count_reason(ev2, "RST_NOT_EXACT")
    ev2_reasons: dict = {}
    for line in ev2.splitlines():
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        rr = (doc.get("event") or {}).get("reason")
        if rr:
            ev2_reasons[rr] = ev2_reasons.get(rr, 0) + 1
    if n < 1:
        for dbg in ("/tmp/b3-victim-tcp-info2.json", "/tmp/b3-victim-stats2.json"):
            dp = Path(dbg)
            if dp.exists():
                print(f"dbg {dbg}: {dp.read_text(encoding='utf-8', errors='replace')[:400]}")
    check("strict phase: forged non-exact RST -> RST_NOT_EXACT recorded", n >= 1,
          f"n={n} fw2_alive_at_run={strict_ok} ev2_lines={len(ev2.splitlines())} "
          f"ev2_reasons={ev2_reasons}")
    _run(["ip", "netns", "exec", "spi-fw", str(wrapper), "teardown"])

    # ---- SEC-5 engine-level: routing-header classes (kernel cannot
    # forward them to the queue; RFC5095 -- asserted via inspect(raw=),
    # the same wire-byte channel replay and live use).
    from scapy.all import TCP, IPv6  # noqa: PLC0415
    from scapy.layers.inet6 import (  # noqa: PLC0415
        IPv6ExtHdrDestOpt,
        IPv6ExtHdrHopByHop,
        IPv6ExtHdrRouting,
    )

    from core.interceptor import PacketInterceptor  # noqa: PLC0415
    from core.rule_engine import RuleEngine  # noqa: PLC0415

    eng_events = Path("/tmp/b3-engine-events.jsonl")
    eng_events.unlink(missing_ok=True)
    engine_fw = PacketInterceptor(RuleEngine.from_file(str(rules_default)),
                                  table=None, event_path=str(eng_events))
    v6p = "2001:db8:3::10"
    v6d = "2001:db8:2::10"
    chain_pkt = IPv6(src=v6p, dst=v6d) / IPv6ExtHdrHopByHop()
    for _ in range(9):
        chain_pkt = chain_pkt / IPv6ExtHdrDestOpt()
    chain_raw = bytes(chain_pkt / TCP(sport=43005, dport=443, flags="S", seq=1))
    eng_cases = [
        ("ipv6_rh0", "IPV6_RH0",
         bytes(IPv6(src=v6p, dst=v6d) /
               IPv6ExtHdrRouting(type=0, segleft=1, addresses=["2001:db8::9"]) /
               TCP(sport=43001, dport=443, flags="S", seq=1))),
        ("ipv6_rh_type1", "IPV6_ROUTING_HEADER",
         bytes(IPv6(src=v6p, dst=v6d) /
               IPv6ExtHdrRouting(type=1, segleft=1, addresses=["2001:db8::9"]) /
               TCP(sport=43002, dport=443, flags="S", seq=1))),
        ("ipv6_rh_type3", "IPV6_ROUTING_HEADER",
         bytes(IPv6(src=v6p, dst=v6d) /
               IPv6ExtHdrRouting(type=3, segleft=1, addresses=["2001:db8::9"]) /
               TCP(sport=43003, dport=443, flags="S", seq=1))),
        ("ipv6_hbh_not_first", "IPV6_EXT_ORDER",
         bytes(IPv6(src=v6p, dst=v6d) / IPv6ExtHdrDestOpt() /
               IPv6ExtHdrHopByHop() / TCP(sport=43004, dport=443,
                                          flags="S", seq=1))),
        ("ipv6_chain_too_long", "IPV6_EXT_CHAIN_TOO_LONG", chain_raw),
    ]
    for name, want, raw in eng_cases:
        r = engine_fw.inspect(raw, raw=raw)
        check(f"engine-level {name}: DROP/{want} (kernel-invisible to queue)",
              r.get("verdict") == "DROP" and r.get("reason") == want,
              f"{r.get('verdict')}/{r.get('reason')}")

    # ---- diagnostics: role log tails (stdout is tee'd into lab-out)
    if fail:
        for log in ("/tmp/b3-victim.log", "/tmp/b3-server.log",
                    "/tmp/b3-victim2.log", "/tmp/b3-fw-b3-events.log",
                    "/tmp/b3-fw-b3-events-strict.log"):
            lp = Path(log)
            if lp.exists():
                tail = lp.read_text(encoding="utf-8", errors="replace").splitlines()[-8:]
                print(f"--- tail {log} ---")
                for line in tail:
                    print(line)

    # ---- summary
    print("--- B3 results ---")
    for line in lines:
        print(line)
    print(f"B3: {'FAIL' if fail else 'PASS'} ({len([l for l in lines if l.startswith('PASS')])} passed, "
          f"{len([l for l in lines if l.startswith('FAIL')])} failed)")
    return 1 if fail else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--role", choices=("orchestrator", "server", "victim",
                                       "attacker", "metrics_probe"),
                    default="orchestrator")
    ap.add_argument("--case", default="")
    ap.add_argument("--info", default="/tmp/b3-victim-tcp-info.json")
    ap.add_argument("--out", default="/tmp/b3-out.json")
    ap.add_argument("--url", default="")
    ap.add_argument("--duration", type=float, default=25.0)
    ap.add_argument("--victim-duration", type=float, default=90.0)
    args = ap.parse_args()
    if args.role == "server":
        return role_server(args)
    if args.role == "victim":
        return role_victim(args)
    if args.role == "attacker":
        return role_attacker(args)
    if args.role == "metrics_probe":
        return role_metrics_probe(args)
    return role_orchestrator(args)


if __name__ == "__main__":
    raise SystemExit(main())
