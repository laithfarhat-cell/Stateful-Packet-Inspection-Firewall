"""Thread-safe bidirectional 5-tuple connection tracking."""
from __future__ import annotations

import copy
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, Optional, Tuple

Endpoint = Tuple[str, int]
FlowKey = Tuple[Endpoint, Endpoint, str]

TCP_TIMEOUTS = {"SYN_SENT": 30.0, "SYN_RECEIVED": 30.0, "ESTABLISHED": 3600.0,
                "FIN_WAIT_1": 60.0, "FIN_WAIT_2": 60.0, "CLOSE_WAIT": 60.0,
                "CLOSING": 60.0, "LAST_ACK": 60.0, "TIME_WAIT": 60.0, "CLOSED": 0.0}
UDP_TIMEOUT = 60.0
ICMP_TIMEOUT = 15.0


def canonical_key(src_ip: str, dst_ip: str, src_port: int, dst_port: int, protocol: str) -> FlowKey:
    """Return an order-independent flow key; endpoint sorting is deterministic."""
    a, b = (str(src_ip), int(src_port)), (str(dst_ip), int(dst_port))
    return (a, b, protocol.upper()) if a <= b else (b, a, protocol.upper())


@dataclass
class DirectionMetadata:
    state: str = "CLOSED"
    expected_seq: Optional[int] = None
    window: int = 0
    # Window scale factor negotiated in this direction's SYN (RFC 7323), shift count.
    wscale: int = 0
    # Whether this side's SYN/SYN-ACK carried the window-scale option at all
    # (None until a SYN is seen from this side) -- RFC 7323 2.2 negotiation.
    wscale_offered: Optional[bool] = None
    packets: int = 0
    bytes: int = 0
    last_seen: float = field(default_factory=time.monotonic)


@dataclass
class Flow:
    key: FlowKey
    initiator: Endpoint
    responder: Endpoint
    protocol: str
    created_at: float = field(default_factory=time.monotonic)
    last_seen: float = field(default_factory=time.monotonic)
    state: str = "SYN_SENT"
    directions: Dict[bool, DirectionMetadata] = field(default_factory=lambda: {True: DirectionMetadata(), False: DirectionMetadata()})
    icmp_id: Optional[int] = None
    icmp_seq: Optional[int] = None
    # True while the TCP handshake is unfinished (SYN_SENT/SYN_RECEIVED); used for
    # half-open flood limits and table early-drop (part 3).
    half_open: bool = False

    def direction(self, src: Endpoint) -> Optional[bool]:
        if src == self.initiator: return True
        if src == self.responder: return False
        return None


class ConntrackTable:
    """A synchronized flow table with optional daemon reaper.

    `clock` is injectable so expiration behavior can be tested deterministically.
    """
    def __init__(self, clock: Callable[[], float] = time.monotonic, reap_interval: float = 1.0,
                 max_flows: Optional[int] = None):
        self._clock = clock
        self._reap_interval = reap_interval
        self._flows: Dict[FlowKey, Flow] = {}
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        # Hard table size limit with early-drop of the oldest half-open flow (part 3).
        self.max_flows = max_flows
        self.early_drops = 0
        self._half_open_global = 0
        self._half_open_src: Dict[str, int] = {}

    @staticmethod
    def key(src_ip, dst_ip, src_port=0, dst_port=0, protocol="TCP"):
        return canonical_key(src_ip, dst_ip, src_port, dst_port, protocol)

    def lookup(self, src_ip, dst_ip, src_port=0, dst_port=0, protocol="TCP") -> Optional[Flow]:
        with self._lock:
            return self._flows.get(canonical_key(src_ip, dst_ip, src_port, dst_port, protocol))

    def _note_half_open(self, flow: Flow) -> None:
        if flow.protocol == "TCP" and flow.state in ("SYN_SENT", "SYN_RECEIVED"):
            flow.half_open = True
            self._half_open_global += 1
            src = flow.initiator[0]
            self._half_open_src[src] = self._half_open_src.get(src, 0) + 1

    def _unnote_half_open(self, flow: Flow) -> None:
        if flow.half_open:
            flow.half_open = False
            self._half_open_global = max(0, self._half_open_global - 1)
            src = flow.initiator[0]
            remaining = self._half_open_src.get(src, 1) - 1
            if remaining > 0:
                self._half_open_src[src] = remaining
            else:
                self._half_open_src.pop(src, None)

    def half_open(self, src_ip: Optional[str] = None) -> int:
        """Half-open (unfinished handshake) count, globally or per source IP."""
        with self._lock:
            if src_ip is None:
                return self._half_open_global
            return self._half_open_src.get(str(src_ip), 0)

    def mark_established(self, flow: Flow) -> None:
        """Called when a TCP flow leaves the handshake states."""
        with self._lock:
            self._unnote_half_open(flow)

    def _evict_oldest_half_open(self) -> bool:
        """Early-drop the oldest half-open flow when the table is full (part 3)."""
        candidates = [(f.created_at, key) for key, f in self._flows.items() if f.half_open]
        if not candidates:
            return False
        _, key = min(candidates)
        flow = self._flows.pop(key)
        self._unnote_half_open(flow)
        self.early_drops += 1
        return True

    def create(self, src_ip, dst_ip, src_port=0, dst_port=0, protocol="TCP", **kwargs) -> Optional[Flow]:
        key = canonical_key(src_ip, dst_ip, src_port, dst_port, protocol)
        with self._lock:
            flow = self._flows.get(key)
            if flow is not None: return flow
            if self.max_flows is not None and len(self._flows) >= self.max_flows:
                # Prefer evicting the oldest half-open flow; if there is none the
                # caller must drop the packet with TABLE_FULL.
                if not self._evict_oldest_half_open():
                    return None
            proto = protocol.upper()
            kwargs.setdefault("state", "UDP" if proto == "UDP" else "ICMP" if proto.startswith("ICMP") else "SYN_SENT")
            flow = Flow(key, (str(src_ip), int(src_port)), (str(dst_ip), int(dst_port)), proto, created_at=self._clock(), last_seen=self._clock(), **kwargs)
            self._flows[key] = flow
            self._note_half_open(flow)
            return flow

    def remove(self, flow_or_key) -> bool:
        key = flow_or_key.key if isinstance(flow_or_key, Flow) else flow_or_key
        with self._lock:
            flow = self._flows.pop(key, None)
            if flow is None: return False
            self._unnote_half_open(flow)
            return True

    def state_counts(self) -> Dict[str, int]:
        """Flow counts by session summary state (cheap, for metrics)."""
        with self._lock:
            counts: Dict[str, int] = {}
            for flow in self._flows.values():
                counts[flow.state] = counts.get(flow.state, 0) + 1
            return counts

    def snapshot(self):
        with self._lock: return tuple(copy.deepcopy(tuple(self._flows.values())))

    def transaction(self):
        """Hold the table lock while a caller performs a flow state transition."""
        return self._lock

    def __len__(self):
        with self._lock: return len(self._flows)

    def _timeout(self, flow: Flow) -> float:
        if flow.protocol == "UDP": return UDP_TIMEOUT
        if flow.protocol in ("ICMP", "ICMPV6", "ICMP6"): return ICMP_TIMEOUT
        return TCP_TIMEOUTS.get(flow.state, 60.0)

    def reap(self, now: Optional[float] = None) -> int:
        now = self._clock() if now is None else now
        with self._lock:
            stale = [key for key, flow in self._flows.items() if now - flow.last_seen >= self._timeout(flow)]
            for key in stale:
                flow = self._flows.pop(key)
                self._unnote_half_open(flow)
            return len(stale)

    def start_reaper(self):
        with self._lock:
            if self._thread and self._thread.is_alive(): return
            self._stop.clear()
            self._thread = threading.Thread(target=self._reaper, name="conntrack-reaper", daemon=True)
            self._thread.start()

    def _reaper(self):
        while not self._stop.wait(self._reap_interval): self.reap()

    def stop_reaper(self):
        self._stop.set()
        if self._thread and self._thread is not threading.current_thread(): self._thread.join(timeout=2)
        self._thread = None
