#!/usr/bin/env python3
"""Generate tests/fixtures/https_download_sample.pcap (Phase 0.1 fixture).

Deterministic, pseudonymized traffic shaped like a bulk HTTPS download:

* RFC 5737 documentation addresses only (192.0.2.0/24 server side) plus the
  internal host 10.0.0.5 that matches the shipped rules.yaml -- no real
  captured addresses or payloads exist in this file;
* TCP handshake with RFC 7323 window scaling (client WScale 7, server
  WScale 8), SACK-permitted, MSS and Timestamps -- the Bug-1 surface;
* a long server -> client transfer (1448-byte segments) with cumulative
  client ACKs, correct seq/ack arithmetic throughout;
* a short parallel connection and graceful FIN teardown plus an in-window
  RST close on the second flow;
* synthetic payload bytes (a deterministic byte pattern).

Usage:
  python scripts/generate_https_fixture.py [output.pcap]
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

DEFAULT_OUT = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "https_download_sample.pcap"

CLIENT = "10.0.0.5"          # internal (shipped rules.yaml)
SERVER = "192.0.2.10"        # RFC 5737 documentation address
CLIENT_MAC = "02:00:00:00:00:01"
SERVER_MAC = "02:00:00:00:00:02"

SEGMENTS = 120               # bulk-download data segments
SEG_LEN = 1448               # typical MSS payload


def _payload(seed: int, length: int) -> bytes:
    """Deterministic synthetic payload (no real captured data)."""
    return bytes((seed * 131 + i * 7 + 13) & 0xFF for i in range(length))


def _ethernet():
    from scapy.all import Ether
    return Ether(src=SERVER_MAC, dst=CLIENT_MAC)


def _client_ethernet():
    from scapy.all import Ether
    return Ether(src=CLIENT_MAC, dst=SERVER_MAC)


def _syn_options():
    return [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (1000, 0)),
            ("WScale", 7)]


def _synack_options():
    return [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (2000, 1000)),
            ("WScale", 8)]


def build_packets() -> list:
    from scapy.all import IP, TCP, conf
    conf.verb = 0

    packets = []
    c_isn, s_isn = 100_000, 900_000
    cport = 49152
    t = 1_700_000_000.0     # fixed epoch for byte-stable output

    def stamp(pkt, i):
        pkt.time = t + i * 0.0004
        return pkt

    def client(pkt):
        return stamp(pkt, len(packets))

    def server(pkt):
        return stamp(pkt, len(packets))

    # ---- flow 1: bulk download ----------------------------------------
    packets.append(client(_client_ethernet() /
                          IP(src=CLIENT, dst=SERVER, id=1) /
                          TCP(sport=cport, dport=443, flags="S",
                              seq=c_isn, options=_syn_options(),
                              window=64240)))
    packets.append(server(_ethernet() /
                          IP(src=SERVER, dst=CLIENT, id=100) /
                          TCP(sport=443, dport=cport, flags="SA",
                              seq=s_isn, ack=c_isn + 1,
                              options=_synack_options(), window=65535)))
    packets.append(client(_client_ethernet() /
                          IP(src=CLIENT, dst=SERVER, id=2) /
                          TCP(sport=cport, dport=443, flags="A",
                              seq=c_isn + 1, ack=s_isn + 1, window=64240)))
    # Client hello-ish request (synthetic 240 bytes).
    packets.append(client(_client_ethernet() /
                          IP(src=CLIENT, dst=SERVER, id=3) /
                          TCP(sport=cport, dport=443, flags="PA",
                              seq=c_isn + 1, ack=s_isn + 1, window=64240) /
                          _payload(1, 240)))
    c_seq = c_isn + 1 + 240
    s_seq = s_isn + 1
    c_ack = s_seq

    # Bulk download: server streams SEGMENTS * SEG_LEN bytes; the client
    # acknowledges every second segment (cumulative acks).
    for k in range(SEGMENTS):
        packets.append(server(_ethernet() /
                              IP(src=SERVER, dst=CLIENT, id=100 + k + 1) /
                              TCP(sport=443, dport=cport, flags="PA",
                                  seq=s_seq, ack=c_seq, window=65535) /
                              _payload(k + 2, SEG_LEN)))
        s_seq += SEG_LEN
        if k % 2 == 1:
            packets.append(client(_client_ethernet() /
                                  IP(src=CLIENT, dst=SERVER, id=4 + k) /
                                  TCP(sport=cport, dport=443, flags="A",
                                      seq=c_seq, ack=s_seq, window=64240)))
            c_ack = s_seq
    # Final cumulative ack (odd segment count leaves one unacked).
    if c_ack != s_seq:
        packets.append(client(_client_ethernet() /
                              IP(src=CLIENT, dst=SERVER, id=900) /
                              TCP(sport=cport, dport=443, flags="A",
                                  seq=c_seq, ack=s_seq, window=64240)))

    # Graceful close: server FIN, client ACK, client FIN, server ACK.
    packets.append(server(_ethernet() /
                          IP(src=SERVER, dst=CLIENT, id=950) /
                          TCP(sport=443, dport=cport, flags="FA",
                              seq=s_seq, ack=c_seq, window=65535)))
    s_seq += 1
    packets.append(client(_client_ethernet() /
                          IP(src=CLIENT, dst=SERVER, id=5) /
                          TCP(sport=cport, dport=443, flags="A",
                              seq=c_seq, ack=s_seq, window=64240)))
    packets.append(client(_client_ethernet() /
                          IP(src=CLIENT, dst=SERVER, id=6) /
                          TCP(sport=cport, dport=443, flags="FA",
                              seq=c_seq, ack=s_seq, window=64240)))
    c_seq += 1
    packets.append(server(_ethernet() /
                          IP(src=SERVER, dst=CLIENT, id=951) /
                          TCP(sport=443, dport=cport, flags="A",
                              seq=s_seq, ack=c_seq, window=65535)))

    # ---- flow 2: short parallel connection, in-window RST close --------
    cport2 = 49153
    c_isn2, s_isn2 = 300_000, 700_000
    packets.append(client(_client_ethernet() /
                          IP(src=CLIENT, dst=SERVER, id=10) /
                          TCP(sport=cport2, dport=443, flags="S",
                              seq=c_isn2, options=_syn_options(),
                              window=64240)))
    packets.append(server(_ethernet() /
                          IP(src=SERVER, dst=CLIENT, id=200) /
                          TCP(sport=443, dport=cport2, flags="SA",
                              seq=s_isn2, ack=c_isn2 + 1,
                              options=_synack_options(), window=65535)))
    packets.append(client(_client_ethernet() /
                          IP(src=CLIENT, dst=SERVER, id=11) /
                          TCP(sport=cport2, dport=443, flags="A",
                              seq=c_isn2 + 1, ack=s_isn2 + 1, window=64240)))
    packets.append(client(_client_ethernet() /
                          IP(src=CLIENT, dst=SERVER, id=12) /
                          TCP(sport=cport2, dport=443, flags="PA",
                              seq=c_isn2 + 1, ack=s_isn2 + 1, window=64240) /
                          _payload(9, 100)))
    packets.append(server(_ethernet() /
                          IP(src=SERVER, dst=CLIENT, id=201) /
                          TCP(sport=443, dport=cport2, flags="A",
                              seq=s_isn2 + 1, ack=c_isn2 + 101,
                              window=65535)))
    # In-window RST from the server (connection reset after the request).
    packets.append(server(_ethernet() /
                          IP(src=SERVER, dst=CLIENT, id=202) /
                          TCP(sport=443, dport=cport2, flags="R",
                              seq=s_isn2 + 1, ack=c_isn2 + 101)))
    return packets


def main(argv=None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    out = Path(argv[0]) if argv else DEFAULT_OUT
    out.parent.mkdir(parents=True, exist_ok=True)
    from scapy.all import conf, wrpcap
    conf.verb = 0
    packets = build_packets()
    wrpcap(str(out), packets)
    print(f"wrote {len(packets)} packets -> {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
