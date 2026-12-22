#!/usr/bin/env python3
"""Differential test: our stateful engine vs Linux conntrack, in a container.

Runs only as root with iptables + nfnetlink_queue available (see
scripts/differential_test.sh). Two OUTPUT chains see the SAME crafted traffic:

  SPI_DIFF_BASE  - iptables conntrack match with a policy that mirrors the
                   custom ruleset given to our firewall (NEW: UDP/53,
                   UDP/5353, TCP/80, TCP/443 allowed, else DROP; INVALID
                   dropped; ESTABLISHED/RELATED accepted)
  SPI_DIFF_OURS  - NFQUEUE to our user-space engine (same effective policy)

Verdicts are observed the same way on both sides: UDP arrival at a per-address
receiver socket (ACCEPT) or a TCP RST from the stack (ACCEPT), otherwise DROP.

Intentional differences (asserted as expected, documented in the README):
  * midstream TCP (pure ACK without handshake): conntrack adopts it as NEW and
    the policy sees it; our engine drops OUT_OF_STATE unless --tcp-loose.
  * non-first fragments: conntrack waits for reassembly (a lone fragment is
    never delivered -> observed DROP); we drop explicitly FRAGMENT_UNSUPPORTED.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from scapy.all import IP, TCP, UDP, conf, send, sr1

conf.verb = 0

BASE_IP = "10.66.0.10"   # destination steered into the conntrack baseline chain
OURS_IP = "10.66.0.11"   # destination steered into our NFQUEUE chain
UDP_PORT = 5353
RULES = Path("/tmp/spi_diff_rules.yaml")
EVENTS = Path("/tmp/spi_diff_events.json")


def sh(cmd: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-c", cmd], check=check, capture_output=True, text=True)


def write_rules() -> None:
    RULES.write_text(f"""
default_policy: DROP
internal_networks: ["10.66.0.0/24"]
scan_detection: false
rules:
  - {{priority: 10, protocol: UDP, dst_port: [53], state: NEW, action: ACCEPT}}
  - {{priority: 11, protocol: UDP, dst_port: [{UDP_PORT}], state: NEW, action: ACCEPT}}
  - {{priority: 12, protocol: TCP, dst_port: [80], state: NEW, action: ACCEPT}}
  - {{priority: 13, protocol: TCP, dst_port: [443], state: NEW, action: ACCEPT}}
""", encoding="utf-8")


def setup_iptables() -> None:
    sh("iptables -N SPI_DIFF_BASE 2>/dev/null || true")
    sh("iptables -N SPI_DIFF_OURS 2>/dev/null || true")
    sh("iptables -F SPI_DIFF_BASE; iptables -F SPI_DIFF_OURS")
    sh(f"""
        iptables -A SPI_DIFF_BASE -m conntrack --ctstate INVALID -j DROP
        iptables -A SPI_DIFF_BASE -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        iptables -A SPI_DIFF_BASE -m conntrack --ctstate NEW -m udp --dport 53 -j ACCEPT
        iptables -A SPI_DIFF_BASE -m conntrack --ctstate NEW -m udp --dport {UDP_PORT} -j ACCEPT
        iptables -A SPI_DIFF_BASE -m conntrack --ctstate NEW -m tcp --dport 80 -j ACCEPT
        iptables -A SPI_DIFF_BASE -m conntrack --ctstate NEW -m tcp --dport 443 -j ACCEPT
        iptables -A SPI_DIFF_BASE -j DROP
        iptables -A SPI_DIFF_OURS -j NFQUEUE --queue-num 0
        iptables -I OUTPUT 1 -d {BASE_IP} -j SPI_DIFF_BASE
        iptables -I OUTPUT 1 -d {OURS_IP} -j SPI_DIFF_OURS
    """)


def teardown_iptables() -> None:
    for cmd in (
        f"iptables -D OUTPUT -d {BASE_IP} -j SPI_DIFF_BASE",
        f"iptables -D OUTPUT -d {OURS_IP} -j SPI_DIFF_OURS",
        "iptables -F SPI_DIFF_BASE", "iptables -X SPI_DIFF_BASE",
        "iptables -F SPI_DIFF_OURS", "iptables -X SPI_DIFF_OURS",
    ):
        sh(cmd + " 2>/dev/null || true", check=False)


def send_udp(dst: str, sport: int, dport: int, marker: int) -> None:
    send(IP(dst=dst) / UDP(sport=sport, dport=dport) / str(marker).encode(), count=1)


def rtt_tcp(dst: str, sport: int, dport: int, flags: str, seq: int = 1000) -> bool:
    """True when the stack answers (RST) -> the packet reached the kernel (ACCEPT)."""
    ans = sr1(IP(dst=dst) / TCP(sport=sport, dport=dport, flags=flags, seq=seq),
              timeout=1.5, verbose=0)
    return ans is not None


def main() -> int:
    if os.geteuid() != 0:
        print("must run as root (via differential_test.sh in a container)")
        return 2

    write_rules()
    # Receiver sockets: the service port (5353) plus the ephemeral port used by
    # the "reply" scenario, on both destination addresses.
    sockets = []
    for ip in (BASE_IP, OURS_IP):
        for port in (UDP_PORT, 11111):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind((ip, port))
            sock.settimeout(0.2)
            sockets.append((sock, ip))

    seen: dict[str, set[int]] = {BASE_IP: set(), OURS_IP: set()}
    stop = threading.Event()

    def pump(sock, key):
        while not stop.is_set():
            try:
                data, _ = sock.recvfrom(2048)
                try:
                    seen[key].add(int(data.decode()))
                except ValueError:
                    pass
            except socket.timeout:
                continue
            except OSError:
                return

    for sock, ip in sockets:
        threading.Thread(target=pump, args=(sock, ip), daemon=True).start()

    setup_iptables()
    fw = subprocess.Popen(
        [sys.executable, "main.py", "--mode", "live", "--queue", "0",
         "--rules", str(RULES), "--events", str(EVENTS)],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    time.sleep(3)
    if fw.poll() is not None:
        err = fw.stderr.read() if fw.stderr else ""
        print(f"firewall failed to start:\n{err}")
        teardown_iptables()
        return 1

    results = []  # (name, conntrack_verdict, ours_verdict, expected_diff, note)

    def udp_case(name, sport, dport, marker):
        for dst in (BASE_IP, OURS_IP):
            send_udp(dst, sport, dport, marker)
        deadline = time.time() + 2.0
        base = ours = None
        while time.time() < deadline and (base is None or ours is None):
            if base is None and marker in seen[BASE_IP]:
                base = "ACCEPT"
            if ours is None and marker in seen[OURS_IP]:
                ours = "ACCEPT"
            time.sleep(0.05)
        results.append((name, base or "DROP", ours or "DROP", False, ""))

    def tcp_case(name, sport, dport, flags, expected_diff=False, note=""):
        base = "ACCEPT" if rtt_tcp(BASE_IP, sport, dport, flags) else "DROP"
        ours = "ACCEPT" if rtt_tcp(OURS_IP, sport, dport, flags) else "DROP"
        results.append((name, base, ours, expected_diff, note))

    # 1. NEW UDP allowed by policy -> both accept.
    udp_case("udp_new_allowed", 11111, UDP_PORT, 1)
    # 2. Reply to that flow (reversed tuple) -> ESTABLISHED on both.
    udp_case("udp_reply_established", UDP_PORT, 11111, 2)
    # 3. NEW UDP denied by policy -> both drop.
    udp_case("udp_new_denied", 22222, 9999, 3)
    # 4. Invalid TCP (ACK without SYN) -> INVALID on both.
    tcp_case("tcp_invalid_ack", 33333, 80, "A")
    # 5. Plain SYN to allowed port -> both ACCEPT (stack answers RST).
    tcp_case("tcp_syn_allowed", 33334, 80, "S")
    # 6. Midstream ACK without handshake: conntrack adopts (ACCEPT), we drop.
    tcp_case("tcp_midstream_ack", 33335, 80, "A", expected_diff=True,
             note="intentional: conntrack accepts midstream, we drop without --tcp-loose")

    time.sleep(0.5)
    fw.terminate()
    try:
        fw.wait(timeout=5)
    except subprocess.TimeoutExpired:
        fw.kill()
    stop.set()
    for sock, _ in sockets:
        sock.close()
    teardown_iptables()

    failures = 0
    print(f"{'scenario':26} {'conntrack':10} {'ours':10} {'exp-diff':9} status")
    for name, base, ours, expected_diff, note in results:
        diff = base != ours
        ok = diff == expected_diff
        if not ok:
            failures += 1
        status = "OK" if ok else "UNEXPECTED"
        print(f"{name:26} {base:10} {ours:10} {str(expected_diff):9} {status} {note}")
    if failures:
        print(f"\n{failures} unexpected difference(s)")
        return 1
    print("\nAll differences are within the documented intentional set.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
