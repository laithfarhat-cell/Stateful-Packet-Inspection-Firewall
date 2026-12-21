"""Packet normalization, deterministic replay, and optional Linux NFQUEUE adapter."""
from __future__ import annotations

import ipaddress
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from .checksum import validate_ip_checksums
from .conntrack import ConntrackTable
from .eventlog import EventLog
from .ext_headers import check_ipv4_source_route, check_ipv6_ext_policy
from .metrics import Metrics
from .rule_engine import Limits
from .scandet import ScanDetector
from .tcp_fsm import ACK, RST, SYN, correlate_datagram, inspect_tcp

# Lazy scapy layer classes for the SEC-1 checksum gate (populated on first use).
_SCAPY_IP = None
_SCAPY_IPV6 = None

# ICMP error types that quote an original datagram (part 2.4): destination
# unreachable, source quench, time exceeded, parameter problem; ICMPv6 adds
# packet-too-big (PMTUD).
ICMP_ERROR_TYPES = {"ICMP": (3, 4, 11, 12), "ICMPV6": (1, 2, 3, 4)}

# RFC 7323 window-scale option names: Scapy dissects wire bytes as "WScale"
# (its kind-3 name), while in-memory packets are often built as "WindowScale".
# Accept both so PCAP replay and NFQUEUE live traffic negotiate scaling.
WINDOW_SCALE_OPTION_NAMES = frozenset({"WScale", "WindowScale"})

class PacketInterceptor:
    def __init__(self, rules, table=None, event_path="firewall_events.json", clock=time.monotonic,
                 internal_networks=None, tcp_loose=None, event_log=None, audit=False,
                 metrics=None, fail_open=False, sink_config=None):
        self.rules = rules; self.table = table or ConntrackTable(clock=clock); self.clock = clock
        self.event_path = Path(event_path) if event_path else None; self.events = []
        # Prometheus metrics first: the event log and the optional HTTP sink
        # report spi_eventlog_events into the same registry (G6).
        self.metrics = metrics or Metrics()
        # G6: optional HTTP fan-out sink -- OFF unless a URL was configured
        # (rules.yaml sinks.http.url, --sink-http, or SPI_SPECTRA_URL).
        sink = None
        if sink_config and (sink_config.get("http") or {}).get("url"):
            from .sink import HttpEventSink
            http_cfg = sink_config["http"]
            sink = HttpEventSink(
                http_cfg["url"], token=http_cfg.get("token"),
                batch_events=http_cfg.get("batch_events", 500),
                batch_seconds=http_cfg.get("batch_seconds", 1.0),
                queue_size=http_cfg.get("queue_size", 4096),
                timeout_seconds=http_cfg.get("timeout_seconds", 2.0),
                metrics=self.metrics,
                ca_file=http_cfg.get("ca_file"),
                allow_insecure_http=bool(
                    http_cfg.get("allow_insecure_http")))
        # Buffered/rotating/ECS/rate-limited writer (part 3, logging).
        self.event_log = event_log or EventLog(event_path, clock=clock,
                                               metrics=self.metrics, sink=sink)
        self.replay_stats = {"packets": 0, "inspected": 0, "non_ip": 0}
        # Mid-stream pickup (part 2.3): constructor arg overrides rules.yaml.
        self._tcp_loose_override = tcp_loose is not None
        self.tcp_loose = bool(tcp_loose) if tcp_loose is not None \
            else bool(getattr(rules, "tcp_loose", False))
        # SEC-1: checksum gate (strict|skip_local|off) and RFC 5961 RST policy.
        self.checksum_validation = getattr(rules, "checksum_validation", "strict")
        self.rst_policy = getattr(rules, "rst_policy", "rfc5961")
        # SEC-5: IPv6 extension-header policy (RH0/Nimrod always denied;
        # types 2/3/4 only via allow_types) + IPv4 source-route options.
        rh_cfg = getattr(rules, "ipv6_routing_header", None) or {}
        self.ipv6_rh_allow = frozenset(rh_cfg.get("allow_types", ()))
        self.ipv4_source_route = getattr(rules, "ipv4_source_route",
                                         "drop") or "drop"
        # SYN-flood / table / rate limits (part 3), applied from the rules engine.
        self.limits = getattr(rules, "limits", None) or Limits()
        if self.limits.max_flows > 0:
            self.table.max_flows = self.limits.max_flows
        self._rate_buckets: Dict[str, Any] = {}
        # Port-scan detection (part 3): None when disabled in the rules file.
        # Audit/dry-run mode (part 3): log the verdict, always ACCEPT.
        self.audit = bool(audit)
        # Crash policy (part 3): fail-open passes packets when processing
        # unexpectedly fails; the default fail-closed drops them.
        self.fail_open = bool(fail_open)
        # Prometheus metrics (part 3): packets, rule hits, conntrack, latency.
        # spi_eventlog_events (written/suppressed/http_*) is a counter family
        # incremented by EventLog/HttpEventSink directly (G6).
        self.metrics.register_gauge(
            "spi_conntrack_flows",
            lambda: {f'state="{state}"': float(count)
                     for state, count in sorted(self.table.state_counts().items())})
        self.metrics.register_gauge(
            "spi_conntrack_early_drops",
            lambda: {"": float(getattr(self.table, "early_drops", 0))})
        if getattr(self.rules, "on_hit", None) is None:
            self.rules.on_hit = lambda index: self.metrics.inc(
                "spi_rule_hits_total", rule=str(index))
        scan_cfg = getattr(rules, "scan", None)
        self.scan = ScanDetector(clock, **{
            "window_seconds": scan_cfg.window_seconds,
            "distinct_ports": scan_cfg.distinct_ports,
            "block_seconds": scan_cfg.block_seconds,
        }) if scan_cfg is not None else None
        # Direction source: explicit constructor arg (--internal-net) wins over rules.yaml.
        self._internal_override = internal_networks is not None
        self._internal_cache: Dict[str, bool] = {}  # ip -> membership, cleared on reload
        nets = internal_networks if internal_networks is not None else getattr(rules, "internal_networks", None)
        self.internal_networks = [ipaddress.ip_network(str(n), strict=False) for n in (nets or [])]

    def _is_internal(self, ip: Optional[str]) -> bool:
        if not ip:
            return False
        cached = self._internal_cache.get(ip)
        if cached is not None:
            return cached
        try:
            addr = ipaddress.ip_address(str(ip))
        except ValueError:
            return False
        result = any(addr in net for net in self.internal_networks)
        if len(self._internal_cache) < 8192:
            self._internal_cache[ip] = result
        return result

    def _classify_direction(self, src: Optional[str], dst: Optional[str]) -> str:
        """internal->external OUTBOUND, external->internal INBOUND,
        internal->internal INTERNAL, external->external EXTERNAL.
        Without configured networks this keeps the legacy INBOUND default."""
        if not self.internal_networks or src is None or dst is None:
            return "INBOUND"
        src_in, dst_in = self._is_internal(src), self._is_internal(dst)
        if src_in and dst_in:
            return "INTERNAL"
        if src_in:
            return "OUTBOUND"
        if dst_in:
            return "INBOUND"
        return "EXTERNAL"

    def normalize(self, packet, direction: Optional[str] = None) -> Dict[str, Any]:
        if isinstance(packet, dict):
            out = dict(packet)
            out.setdefault("protocol", "TCP"); out["protocol"] = str(out["protocol"]).upper()
            out.setdefault("src_port", 0); out.setdefault("dst_port", 0); out.setdefault("payload_len", 0)
            if not out.get("direction"):
                out["direction"] = self._classify_direction(out.get("src_ip"), out.get("dst_ip"))
            out.setdefault("interface", "")
            out.setdefault("flags", 0); out.setdefault("seq", 0); out.setdefault("ack", 0); out.setdefault("window", 65535)
            out.setdefault("wscale", None)
            return out
        from scapy.layers.inet import ICMP, IP, TCP, UDP
        from scapy.layers.inet6 import (
            ICMPv6DestUnreach,
            ICMPv6EchoReply,
            ICMPv6EchoRequest,
            ICMPv6PacketTooBig,
            ICMPv6ParamProblem,
            ICMPv6TimeExceeded,
            IPv6,
            IPv6ExtHdrFragment,
        )
        icmpv6_errors = (ICMPv6DestUnreach, ICMPv6PacketTooBig,
                         ICMPv6TimeExceeded, ICMPv6ParamProblem)
        if isinstance(packet, (bytes, bytearray, memoryview)):
            # Raw IPv4/IPv6 datagram (e.g. from NFQUEUE before dissection).
            data = bytes(packet)
            if not data or data[0] >> 4 not in (4, 6):
                raise ValueError("raw bytes are not an IPv4/IPv6 packet")
            try:
                packet = IP(data) if data[0] >> 4 == 4 else IPv6(data)
            except Exception as exc:
                raise ValueError("undecodable raw IP packet") from exc
        ip = packet[IP] if IP in packet else packet[IPv6] if IPv6 in packet else None
        if ip is None: raise ValueError("packet has no IPv4/IPv6 header")
        # payload_len is computed lazily in the branches that need it: serializing
        # the payload here cost ~20% of the replay hot path (benchmark).
        p = {"src_ip": ip.src, "dst_ip": ip.dst, "payload_len": 0,
             "direction": self._classify_direction(ip.src, ip.dst), "interface": ""}
        # Non-first IP fragments carry no transport header (part 2.6): flag them for an
        # explicit FRAGMENT_UNSUPPORTED drop instead of the MALFORMED fallthrough.
        frag_offset = None
        if IP in packet:
            frag_offset = int(packet[IP].frag)
        elif IPv6ExtHdrFragment in packet:
            frag_offset = int(packet[IPv6ExtHdrFragment].offset)
        if frag_offset:
            nh = packet[IP].proto if IP in packet else packet[IPv6].nh
            p["protocol"] = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPV6"}.get(int(nh), "IP")
            p["non_first_fragment"] = True
            p["frag_offset"] = frag_offset
            return p
        # ICMP comes first: scapy's haslayer() is recursive, and ICMP errors quote
        # an inner IP/transport header that would otherwise match TCP/UDP first.
        if ICMP in packet:
            i = packet[ICMP]
            p.update(protocol="ICMP", icmp_type=i.type, icmp_code=getattr(i, "code", 0),
                     icmp_id=getattr(i, "id", None), icmp_seq=getattr(i, "seq", None),
                     payload_len=len(bytes(packet.payload)))
            if i.type in ICMP_ERROR_TYPES["ICMP"]:
                self._extract_quoted(i.payload, p)
        elif ICMPv6EchoRequest in packet or ICMPv6EchoReply in packet:
            i = packet[ICMPv6EchoRequest] if ICMPv6EchoRequest in packet else packet[ICMPv6EchoReply]
            p.update(protocol="ICMPV6", icmp_type=i.type, icmp_code=getattr(i, "code", 0),
                     icmp_id=i.id, icmp_seq=i.seq, payload_len=len(bytes(packet.payload)))
        elif IPv6 in packet and any(cls in packet for cls in icmpv6_errors):
            i = packet[ICMPv6DestUnreach] if ICMPv6DestUnreach in packet else \
                packet[ICMPv6PacketTooBig] if ICMPv6PacketTooBig in packet else \
                packet[ICMPv6TimeExceeded] if ICMPv6TimeExceeded in packet else \
                packet[ICMPv6ParamProblem]
            p.update(protocol="ICMPV6", icmp_type=i.type, icmp_code=getattr(i, "code", 0),
                     icmp_id=None, icmp_seq=None, payload_len=len(bytes(packet.payload)))
            if i.type in ICMP_ERROR_TYPES["ICMPV6"]:
                self._extract_quoted(i.payload, p)
        elif TCP in packet:
            t = packet[TCP]
            wscale = None
            for opt in (t.options or []):
                if isinstance(opt, tuple) and len(opt) >= 2 and opt[0] in WINDOW_SCALE_OPTION_NAMES:
                    wscale = int(opt[1])
            p.update(protocol="TCP", src_port=t.sport, dst_port=t.dport, flags=int(t.flags), seq=t.seq, ack=t.ack, window=t.window, payload_len=len(bytes(t.payload)), wscale=wscale)
        elif UDP in packet:
            u=packet[UDP]; p.update(protocol="UDP", src_port=u.sport, dst_port=u.dport, payload_len=len(bytes(u.payload)))
        else: raise ValueError("unsupported IP protocol")
        return p

    @staticmethod
    def _extract_quoted(inner, p):
        """Pull the quoted original datagram out of an ICMP error payload (part 2.4).

        Dissected quoted packets use scapy's IPerror/UDPerror/TCPerror subclasses,
        and haslayer() matches classes exactly, so isinstance() is used throughout.
        """
        from scapy.layers.inet import ICMP, IP, TCP, UDP
        from scapy.layers.inet6 import IPv6
        if isinstance(inner, (IP, IPv6)):
            qip = inner
        elif IP in inner or IPv6 in inner:
            qip = inner[IP] if IP in inner else inner[IPv6]
        else:
            return
        p["inner_src_ip"], p["inner_dst_ip"] = qip.src, qip.dst
        payload = qip.payload
        if isinstance(payload, TCP):
            p.update(inner_protocol="TCP", inner_sport=payload.sport, inner_dport=payload.dport)
        elif isinstance(payload, UDP):
            p.update(inner_protocol="UDP", inner_sport=payload.sport, inner_dport=payload.dport)
        elif isinstance(payload, ICMP):
            p.update(inner_protocol="ICMP", inner_sport=0, inner_dport=0)
        else:
            p.update(inner_protocol="IP", inner_sport=0, inner_dport=0)

    def _wire_ip_bytes(self, packet, raw) -> Optional[bytes]:
        """Wire bytes starting at the IP header, or None when not available.

        ``raw`` (NFQUEUE payload) wins; dissected scapy packets expose the
        captured bytes as ``.original`` on the IP layer (zero-copy fast path
        for replay/tests); in-memory-built packets are serialized once --
        scapy fills their checksum fields during build, so they validate.
        Dict-shaped packets (synthetic tests) carry no wire form: None.
        """
        global _SCAPY_IP, _SCAPY_IPV6
        if raw is not None:
            return raw if isinstance(raw, bytes) else bytes(raw)
        if isinstance(packet, dict):
            return None
        try:
            if _SCAPY_IP is None:  # lazy: keep scapy out of import time
                from scapy.layers.inet import IP
                from scapy.layers.inet6 import IPv6
                _SCAPY_IP, _SCAPY_IPV6 = IP, IPv6
            # Walk the payload chain (Ether/VLAN/SLL -> IP): much cheaper
            # than getlayer()'s recursive class search on the hot path.
            layer = packet
            for _ in range(8):
                if isinstance(layer, (_SCAPY_IP, _SCAPY_IPV6)):
                    original = getattr(layer, "original", None)
                    if original:
                        return original if isinstance(original, bytes) \
                            else bytes(original)
                    return bytes(layer)
                layer = getattr(layer, "payload", None)
                if layer is None:
                    return None
            return None
        except Exception:
            return None

    def _checksum_failure(self, wire_bytes: Optional[bytes],
                          direction: Optional[str]) -> Optional[str]:
        """SEC-1 gate: run BEFORE lookup/FSM/scan/rate-limit side effects."""
        if self.checksum_validation == "off":
            return None
        if self.checksum_validation == "skip_local" and direction == "OUTPUT":
            # Locally generated packets on the OUTPUT queue may carry
            # CHECKSUM_PARTIAL (kernel NIC offload) -- see README.
            return None
        if not wire_bytes:
            return None
        try:
            return validate_ip_checksums(wire_bytes)
        except Exception:
            return None  # unparseable: MALFORMED_PACKET owns it downstream

    def _ext_policy_failure(self, wire_bytes: Optional[bytes]) -> Optional[str]:
        """SEC-5 static policy on wire bytes (no state touched either way)."""
        if not wire_bytes:
            return None
        try:
            version = wire_bytes[0] >> 4
            if version == 6:
                return check_ipv6_ext_policy(wire_bytes, self.ipv6_rh_allow)
            if version == 4 and self.ipv4_source_route == "drop":
                return check_ipv4_source_route(wire_bytes)
        except Exception:
            return None
        return None

    def _drop_static(self, packet, direction: Optional[str],
                     reason: str) -> Dict[str, Any]:
        """DROP with no state change: rate-limited event log, INVALID state."""
        p = self.normalize(packet, direction)
        self._log_drop(p, "INVALID", reason)
        return {"verdict": "DROP", "reason": reason, "state": "INVALID",
                "connection_state": "INVALID", "packet": p}

    def _drop_bad_checksum(self, packet, protocol: str,
                           direction: Optional[str]) -> Dict[str, Any]:
        """DROP BAD_CHECKSUM with no state change: metric + rate-limited log."""
        self.metrics.inc("spi_checksum_failures_total", protocol=protocol)
        return self._drop_static(packet, direction, "BAD_CHECKSUM")

    def inspect(self, packet, direction: Optional[str] = None,
                raw: Optional[bytes] = None) -> Dict[str, Any]:
        # Keep lookup, validation, FSM transition, and table insertion atomic per firewall.
        started = time.perf_counter()
        try:
            # Wire bytes fetched once (fast: IP layer .original / raw NFQUEUE
            # payload) and shared by the SEC-1 checksum gate and the SEC-5
            # extension-header policy. Both run before ANY side effect -- no
            # conntrack lookup/insert/delete, no FSM transition, no window
            # update, no scan-detection recording, no rate-limit tokens.
            wire_bytes = self._wire_ip_bytes(packet, raw)
            # SEC-5 static policy first: side-effect-free, cheaper than the
            # checksum sums, and it yields the policy-specific reason
            # (IPV6_RH0, IPV4_SOURCE_ROUTE, ...). The SEC-1 checksum gate
            # runs next -- still before every conntrack/FSM/scan/rate side
            # effect, which is what SEC-1 requires.
            ext_reason = self._ext_policy_failure(wire_bytes)
            if ext_reason is not None:
                result = self._drop_static(packet, direction, ext_reason)
            else:
                checksum_failure = self._checksum_failure(wire_bytes,
                                                          direction)
                if checksum_failure is not None:
                    result = self._drop_bad_checksum(packet, checksum_failure,
                                                     direction)
                else:
                    with self.table.transaction():
                        result = self._inspect(packet, direction)
        except Exception:
            result = self._internal_error()
        self.metrics.observe("spi_inspect_duration_seconds", time.perf_counter() - started)
        self.metrics.inc("spi_packets_total", verdict=result.get("verdict", "?"),
                         reason=result.get("reason") or "none")
        if self.audit and result.get("verdict") == "DROP":
            # Dry-run: the drop is already logged; pass the packet through instead.
            result = dict(result, verdict="ACCEPT", would_verdict="DROP", audit=True)
        return result

    def _internal_error(self) -> Dict[str, Any]:
        """Processing crashed: apply the crash policy and log INTERNAL_ERROR."""
        try:
            self._write_event({"event": "INTERNAL_ERROR", "reason": "INTERNAL_ERROR"})
        except Exception:
            pass  # never let error reporting crash the crash handler
        return {"verdict": "ACCEPT" if self.fail_open else "DROP",
                "reason": "INTERNAL_ERROR", "state": "INVALID",
                "connection_state": "INVALID", "packet": None}

    def _inspect(self, packet, direction: Optional[str] = None) -> Dict[str, Any]:
        try:
            p = self.normalize(packet)
        except Exception:
            p = {"protocol": "UNKNOWN", "src_ip": None, "dst_ip": None}
            self._log_drop(p, "INVALID", "MALFORMED_PACKET")
            return {"verdict": "DROP", "reason": "MALFORMED_PACKET", "state": "INVALID", "connection_state": "INVALID", "packet": p}
        if direction:
            # Live mode: the NFQUEUE the packet arrived on can pin its direction
            # (e.g. queue 0 = INPUT, queue 1 = OUTPUT, queue 2 = FORWARD).
            p["direction"] = str(direction).upper()
        if p.get("non_first_fragment"):
            # Never silently drop fragments as malformed (part 2.6).
            self._log_drop(p, p.get("protocol", "IP"), "FRAGMENT_UNSUPPORTED")
            return {"verdict": "DROP", "reason": "FRAGMENT_UNSUPPORTED", "state": "INVALID",
                    "connection_state": "INVALID", "packet": p}
        proto = p["protocol"]; now = self.clock()
        # ICMP errors quoting a tracked flow are RELATED (part 2.4): accepting them
        # keeps path-MTU discovery working; unquoted errors fall through to policy.
        if proto in ICMP_ERROR_TYPES and p.get("icmp_type") in ICMP_ERROR_TYPES[proto]:
            related = None
            if p.get("inner_src_ip"):
                related = self.table.lookup(
                    p["inner_src_ip"], p["inner_dst_ip"],
                    int(p.get("inner_sport") or 0), int(p.get("inner_dport") or 0),
                    str(p.get("inner_protocol") or "TCP").upper())
            if related is not None:
                related.last_seen = now
                return {"verdict": "ACCEPT", "reason": "", "state": "RELATED",
                        "connection_state": "RELATED", "packet": p}
            # No matching flow: let policy decide (state NEW); never install a flow
            # for an error message itself.
            action = self.rules.evaluate(p, "NEW")
            reason = "" if action == "ACCEPT" else "POLICY_DEFAULT_DENY"
            if action != "ACCEPT":
                self._log_drop(p, "NEW", reason)
            return {"verdict": action, "reason": reason, "state": "NEW",
                    "connection_state": "NEW", "packet": p}
        sport, dport = int(p.get("src_port", 0)), int(p.get("dst_port", 0))
        # ICMP's echo identifier is its conntrack discriminator (pseudo-port).
        if proto in ("ICMP", "ICMPV6"):
            sport = dport = int(p.get("icmp_id") or 0)
        flow = self.table.lookup(p["src_ip"], p["dst_ip"], sport, dport, proto)
        if flow is None and self.scan is not None:
            new_attempt = (proto == "TCP" and int(p.get("flags", 0) or 0) & SYN) or proto == "UDP"
            if new_attempt:
                src = str(p.get("src_ip"))
                if self.scan.is_blocked(src):
                    self._log_drop(p, "INVALID", "SOURCE_BLOCKED")
                    return {"verdict": "DROP", "reason": "SOURCE_BLOCKED", "state": "INVALID",
                            "connection_state": "INVALID", "packet": p}
                scan_event = self.scan.record(src, dport)
                if scan_event:
                    self._write_event(scan_event)
        if flow is None and proto == "TCP" and self.tcp_loose:
            # Mid-stream pickup (part 2.3, nf_conntrack_tcp_loose semantics):
            # adopt an in-flight segment as ESTABLISHED. SYN/RST are not adopted.
            pickup_flags = int(p.get("flags", 0) or 0)
            if pickup_flags & ACK and not pickup_flags & (SYN | RST):
                flow = self.table.create(p["src_ip"], p["dst_ip"], sport, dport, "TCP",
                                         state="ESTABLISHED")
                flow.directions[True].state = flow.directions[False].state = "ESTABLISHED"
        forward = flow is None or flow.direction((str(p["src_ip"]), sport)) is True
        if proto == "TCP":
            result = inspect_tcp(flow, forward, int(p["flags"]), int(p["seq"]), int(p["ack"]), int(p["window"]), int(p["payload_len"]), now, wscale=p.get("wscale"), rst_policy=self.rst_policy)
        elif proto in ("UDP", "ICMP", "ICMPV6"):
            result = correlate_datagram(flow, proto, forward, icmp_type=p.get("icmp_type"), identifier=p.get("icmp_id"), icmp_seq=p.get("icmp_seq"))
        else:
            result = type("Result", (), {"accepted": False, "state": "CLOSED", "reason": "UNSUPPORTED_PROTOCOL", "connection_state": "INVALID"})()
        policy_state = "ESTABLISHED" if result.connection_state == "ESTABLISHED" else "NEW" if result.connection_state == "NEW" else "INVALID"
        action = "DROP"; reason = result.reason
        if result.accepted:
            if policy_state == "ESTABLISHED": action = "ACCEPT"  # verified fast path
            else:
                action = self.rules.evaluate(p, policy_state)
                if action != "ACCEPT": reason = "POLICY_DEFAULT_DENY" if action == "DROP" else ""
        if action == "ACCEPT" and flow is None:
            # SYN-flood protection: half-open caps and per-source NEW rate limit.
            limit_reason = self._admission_check(p, proto, now)
            if limit_reason:
                action = "DROP"; reason = limit_reason
        if action == "ACCEPT":
            if flow is None:
                flow = self.table.create(p["src_ip"], p["dst_ip"], sport, dport, proto,
                                         icmp_id=p.get("icmp_id"), icmp_seq=p.get("icmp_seq"))
                if flow is None:
                    # Table full and nothing evictable: hard drop (part 3).
                    action = "DROP"; reason = "TABLE_FULL"
                elif proto == "TCP" and int(p["flags"]) & SYN:
                    d=flow.directions[True]; d.expected_seq=(int(p["seq"])+1)&0xffffffff; d.window=int(p["window"])
                    # First SYN bookkeeping happens here (the flow did not exist
                    # during inspect_tcp), so record the offer for RFC 7323 2.2
                    # negotiation too; the SYN-ACK's inspect_tcp pass reconciles.
                    d.wscale_offered = p.get("wscale") is not None
                    if p.get("wscale") is not None: d.wscale=max(0, min(int(p["wscale"]), 14))
                    # Responder received the SYN (passive-open side), like nf_conntrack.
                    flow.directions[False].state="SYN_RECEIVED"
                    d.state="SYN_SENT"; flow.state="SYN_SENT"; d.packets += 1; d.last_seen=now
                elif proto in ("UDP", "ICMP", "ICMPV6"):
                    d=flow.directions[forward]; d.packets += 1; d.bytes += int(p.get("payload_len",0)); d.last_seen=now
            elif proto in ("UDP", "ICMP", "ICMPV6"):
                flow.last_seen=now
                d=flow.directions[forward]; d.packets+=1; d.bytes+=int(p.get("payload_len",0)); d.last_seen=now
            if flow is not None and flow.half_open and flow.state not in ("SYN_SENT", "SYN_RECEIVED"):
                self.table.mark_established(flow)
            if flow is not None and proto == "TCP" and flow.state == "CLOSED":
                self.table.remove(flow)
        if action == "DROP":
            self._log_drop(p, result.state, reason or "OUT_OF_STATE")
        return {"verdict": action, "reason": reason, "state": result.state, "connection_state": policy_state, "packet": p}

    def reload_rules(self, new_rules) -> bool:
        """Atomically swap in validated rules (part 3, hot reload).

        Existing flows are untouched, so ESTABLISHED sessions survive; CLI
        overrides (--internal-net/--tcp-loose) keep winning over the new file.
        Derived config (limits, scan detection, direction networks) is re-applied.
        """
        with self.table.transaction():
            self.rules = new_rules
            if not self._internal_override:
                nets = getattr(new_rules, "internal_networks", None)
                self.internal_networks = [ipaddress.ip_network(str(n), strict=False)
                                          for n in (nets or [])]
                self._internal_cache.clear()
            if not self._tcp_loose_override:
                self.tcp_loose = bool(getattr(new_rules, "tcp_loose", False))
            self.limits = getattr(new_rules, "limits", None) or Limits()
            self.table.max_flows = self.limits.max_flows if self.limits.max_flows > 0 else None
            scan_cfg = getattr(new_rules, "scan", None)
            self.scan = ScanDetector(
                self.clock,
                window_seconds=scan_cfg.window_seconds,
                distinct_ports=scan_cfg.distinct_ports,
                block_seconds=scan_cfg.block_seconds,
            ) if scan_cfg is not None else None
            if getattr(new_rules, "on_hit", None) is None:
                new_rules.on_hit = lambda index: self.metrics.inc(
                    "spi_rule_hits_total", rule=str(index))
        self._write_event({"event": "rules_reloaded", "reason": "RULES_RELOADED",
                           "rules": len(new_rules.rules)})
        return True

    def _admission_check(self, p, proto, now) -> Optional[str]:
        """Return a drop reason when SYN-flood/table/rate limits reject a NEW flow."""
        limits = self.limits
        if proto == "TCP" and int(p.get("flags", 0) or 0) & SYN:
            if limits.max_half_open_per_source and \
                    self.table.half_open(str(p.get("src_ip"))) >= limits.max_half_open_per_source:
                return "HALF_OPEN_LIMIT"
            if limits.max_half_open_global and self.table.half_open() >= limits.max_half_open_global:
                return "HALF_OPEN_LIMIT"
        if limits.rate > 0 and not self._rate_allow(str(p.get("src_ip")), now):
            return "RATE_LIMITED"
        return None

    def _rate_allow(self, src: str, now: float) -> bool:
        """Per-source token bucket for NEW connections (part 3)."""
        limits = self.limits
        if len(self._rate_buckets) > 8192:
            stale_after = (limits.burst / limits.rate if limits.rate > 0 else 0.0) + 10.0
            self._rate_buckets = {
                s: (t, last) for s, (t, last) in self._rate_buckets.items()
                if now - last < stale_after
            }
        tokens, last = self._rate_buckets.get(src, (limits.burst, now))
        tokens = min(limits.burst, tokens + max(0.0, now - last) * limits.rate)
        if tokens >= 1.0:
            self._rate_buckets[src] = (tokens - 1.0, now)
            return True
        self._rate_buckets[src] = (tokens, now)
        return False

    def _log_drop(self, p, state, reason):
        event={"timestamp": datetime.now(timezone.utc).isoformat(), "event":"packet_drop", "reason":reason,
               "state":state, "src_ip":p.get("src_ip"), "dst_ip":p.get("dst_ip"), "protocol":p.get("protocol")}
        if p.get("protocol") in ("ICMP", "ICMPV6"):
            # ICMP has no ports: log its conntrack discriminator instead of nulls (2.5).
            event["icmp_type"]=p.get("icmp_type"); event["icmp_code"]=p.get("icmp_code")
            event["icmp_id"]=p.get("icmp_id")
        else:
            event["src_port"]=p.get("src_port"); event["dst_port"]=p.get("dst_port")
        if self.audit:
            event["audit"] = True
        self._write_event(event)

    def _write_event(self, event):
        """Record an event in memory (capped) and through the buffered event log."""
        self.events.append(event)
        if len(self.events) > 10000:
            del self.events[:2000]
        self.event_log.write(event)

    def replay(self, packets):
        return [self.inspect(p) for p in packets]

    @staticmethod
    def _replay_ip_packet(packet):
        """Return a packet that carries IPv4/IPv6, or None when it is non-IP (skip).

        Handles dissected frames (Ethernet, Linux SLL/SLL2, raw-IP link types) plus a
        Raw fallback for link types scapy cannot map: raw bytes whose version nibble
        is 4/6 are decoded as IP; frames whose EtherType claims IP are passed through
        so normalize() can report MALFORMED; everything else (ARP, ...) is non-IP.
        """
        from scapy.layers.inet import IP
        from scapy.layers.inet6 import IPv6
        from scapy.packet import Raw
        if IP in packet or IPv6 in packet:
            return packet
        if Raw in packet:
            data = bytes(packet)
            if data and data[0] >> 4 in (4, 6):
                try:
                    return IP(data) if data[0] >> 4 == 4 else IPv6(data)
                except Exception:
                    return packet  # undecodable IP -> normalize() reports MALFORMED
            return None
        # Dissected L2 frame: an EtherType that claims IP but carries none is malformed,
        # anything else (ARP, RARP, ...) is simply not an IP packet.
        from scapy.layers.l2 import Dot1Q
        if Dot1Q in packet:
            et = packet[Dot1Q].type
        else:
            # Ether uses `type`; Linux SLL/SLL2 use `proto`.
            et = getattr(packet, "type", None)
            if et is None:
                et = getattr(packet, "proto", None)
        if et in (0x0800, 0x86DD, 0x8100, 0x88A8):
            return packet
        return None

    def replay_pcap(self, path):
        # Register layer dissectors BEFORE opening the reader: importing only
        # scapy.utils leaves link types 1/101/113/276 unknown, so every packet is
        # yielded as Raw and dropped as MALFORMED (bug 1.1).
        import scapy.layers.inet  # noqa: F401  IPv4/IPv6 + raw-IP link types 101/228/229
        import scapy.layers.inet6  # noqa: F401  ICMPv6 etc.
        import scapy.layers.l2  # noqa: F401  Ethernet (1), Linux SLL (113), SLL2 (276)
        from scapy.utils import PcapReader
        results = []
        self.replay_stats = {"packets": 0, "inspected": 0, "non_ip": 0}
        with PcapReader(str(path)) as reader:
            for packet in reader:
                self.replay_stats["packets"] += 1
                ip_packet = self._replay_ip_packet(packet)
                if ip_packet is None:
                    # Non-IP (ARP etc.): counted separately, never labeled MALFORMED.
                    self.replay_stats["non_ip"] += 1
                    results.append({"verdict": "SKIP", "reason": "NON_IP", "state": "",
                                    "connection_state": "", "packet": {}})
                    continue
                self.replay_stats["inspected"] += 1
                results.append(self.inspect(ip_packet))
        return results

    def run_live(self, queue_num=0, queue_directions=None, drop_to=None):
        try:
            from netfilterqueue import NetfilterQueue
        except ImportError as exc:
            raise RuntimeError("Live mode requires NetfilterQueue and Linux NFQUEUE support") from exc
        queue=NetfilterQueue()
        def callback(nfpacket):
            try:
                from scapy.all import IP, IPv6
                raw=nfpacket.get_payload()
                pkt=IPv6(raw) if raw and raw[0] >> 4 == 6 else IP(raw)
                direction=(queue_directions or {}).get(queue_num)
                verdict=self.inspect(pkt, direction=direction, raw=raw)["verdict"]
                nfpacket.accept() if verdict == "ACCEPT" else nfpacket.drop()
            except Exception:
                self._log_drop({"protocol":"UNKNOWN"}, "INVALID", "MALFORMED_PACKET")
                nfpacket.drop()
        self.table.start_reaper()
        try:
            queue.bind(queue_num, callback)
            # G1: privileged setup is complete (queue bound; iptables rules
            # installed by setup_iptables.sh) -- the packet path only needs the
            # already-open queue fd, so drop to the unprivileged account now.
            import sys

            from core.lifecycle import drop_privileges
            status = drop_privileges(user=drop_to, enabled=drop_to is not None)
            if status == "dropped":
                print(f"dropped privileges to {drop_to!r}", file=sys.stderr)
            queue.run()
        finally:
            queue.unbind(); self.table.stop_reaper()
