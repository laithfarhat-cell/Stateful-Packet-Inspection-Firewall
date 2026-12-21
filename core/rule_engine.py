"""Ordered YAML policy evaluation with strict schema validation.

Port matching semantics (breaking change, bug 1.3):
  * a YAML list is a SET of ports: ``dst_port: [80, 443]`` matches 80 and 443 only
  * ranges must be explicit: ``"8000-8100"`` or ``{from: 8000, to: 8100}``
  * lists may mix both: ``[22, "8000-8100", {from: 9000, to: 9100}]``

Every rule is validated at load time. Unknown keys, bad CIDRs, bad ports, bad
actions/protocols/states/directions raise RuleValidationError naming the rule index.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

import yaml


class RuleValidationError(ValueError):
    """Raised when a rules file or rule dict fails strict schema validation."""


# G3 guardrails: refuse absurd config sizes before doing any parse work and
# cap the rule count so evaluation stays bounded.
MAX_RULES_FILE_BYTES = 5 * 1024 * 1024   # 5 MB
MAX_RULES = 1000

# G6: outbound event sinks. Secrets are rejected here -- the bearer token may
# only come from the SPI_SPECTRA_TOKEN environment variable.
ALLOWED_SINK_KEYS = {"url", "batch_events", "batch_seconds", "queue_size",
                     "timeout_seconds", "ca_file"}

ALLOWED_TOP_KEYS = {"default_policy", "rules", "internal_networks", "tcp_loose", "limits",
                    "scan_detection", "sinks", "checksum_validation", "rst_policy", "metrics",
                    "ipv6_routing_header", "ipv4_source_route"}
ALLOWED_METRICS_KEYS = {"host", "port"}
ALLOWED_IPV6_RH_KEYS = {"allow_types"}
# SEC-5: only MIP6-style types 2/3/4 are configurable; RH0 (0) and Nimrod
# (1) are always dropped (RFC 5095), everything else is never allow-listed.
ALLOWABLE_IPV6_RH_TYPES = {2, 3, 4}
ALLOWED_IPV4_SOURCE_ROUTE = ("drop", "allow")
# SEC-1: checksum gate before any conntrack side effect; RFC 5961 RST policy.
VALID_CHECKSUM_MODES = ("strict", "skip_local", "off")
VALID_RST_POLICIES = ("rfc5961", "permissive", "strict")
ALLOWED_SCAN_KEYS = {"window_seconds", "distinct_ports", "block_seconds"}
ALLOWED_LIMIT_KEYS = {"max_flows", "max_half_open_per_source", "max_half_open_global", "rate_limit"}
ALLOWED_RATE_KEYS = {"rate", "burst"}
ALLOWED_RULE_KEYS = {"priority", "direction", "protocol", "src", "source", "dst", "destination",
                     "src_port", "dst_port", "state", "interface", "action"}
ALLOWED_PROTOCOLS = {"TCP", "UDP", "ICMP", "ICMPV6", "ANY"}
ALLOWED_STATES = {"NEW", "ESTABLISHED", "INVALID", "RELATED", "ANY"}
ALLOWED_DIRECTIONS = {"INBOUND", "OUTBOUND", "INTERNAL", "EXTERNAL", "INPUT", "OUTPUT", "FORWARD", "ANY"}
ALLOWED_ACTIONS = {"ACCEPT", "DROP"}


def _check_port_number(value: int, where: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 65535:
        raise RuleValidationError(f"{where}: invalid port {value!r} (must be 0-65535)")


def _validate_port(value: Any, where: str) -> None:
    """Validate an int | 'any' | 'LOW-HIGH' | {from,to} | list mixing these."""
    if value is None or value == "any":
        return
    if isinstance(value, bool):
        raise RuleValidationError(f"{where}: invalid port {value!r}")
    if isinstance(value, int):
        _check_port_number(value, where)
        return
    if isinstance(value, str):
        if "-" in value:
            lo, _, hi = value.partition("-")
            try:
                loi, hii = int(lo), int(hi)
            except ValueError:
                raise RuleValidationError(
                    f"{where}: invalid port range {value!r} (use \"LOW-HIGH\", e.g. \"8000-8100\")") from None
            _check_port_number(loi, where)
            _check_port_number(hii, where)
            if loi > hii:
                raise RuleValidationError(f"{where}: port range {value!r} is reversed (low > high)")
            return
        try:
            number = int(value)
        except ValueError:
            raise RuleValidationError(f"{where}: invalid port {value!r}") from None
        _check_port_number(number, where)
        return
    if isinstance(value, dict):
        if set(value) != {"from", "to"}:
            raise RuleValidationError(
                f"{where}: range mapping must have exactly the keys 'from' and 'to', got {sorted(value)}")
        _check_port_number(value["from"], f"{where}.from")
        _check_port_number(value["to"], f"{where}.to")
        if value["from"] > value["to"]:
            raise RuleValidationError(f"{where}: port range from={value['from']} is greater than to={value['to']}")
        return
    if isinstance(value, (list, tuple)):
        for i, item in enumerate(value):
            _validate_port(item, f"{where}[{i}]")
        return
    raise RuleValidationError(f"{where}: invalid port spec {value!r}")


def _validate_cidr(value: Any, where: str) -> None:
    if value is None or value == "any":
        return
    try:
        ipaddress.ip_network(str(value), strict=False)
    except ValueError as exc:
        raise RuleValidationError(f"{where}: invalid CIDR {value!r} ({exc})") from None


def _validate_rule(rule: Any, index: int) -> None:
    where = f"rules[{index}]"
    if not isinstance(rule, dict):
        raise RuleValidationError(f"{where}: expected a mapping, got {type(rule).__name__}")
    unknown = set(rule) - ALLOWED_RULE_KEYS
    if unknown:
        raise RuleValidationError(
            f"{where}: unknown key(s): {', '.join(sorted(map(str, unknown)))} "
            f"(allowed: {', '.join(sorted(ALLOWED_RULE_KEYS))})")
    if "action" not in rule:
        raise RuleValidationError(f"{where}: missing required key 'action'")
    action = str(rule["action"]).upper()
    if action not in ALLOWED_ACTIONS:
        raise RuleValidationError(f"{where}: invalid action {rule['action']!r} (expected ACCEPT or DROP)")
    if "priority" in rule:
        prio = rule["priority"]
        if isinstance(prio, bool) or not isinstance(prio, int):
            raise RuleValidationError(f"{where}.priority: must be an integer, got {prio!r}")
    if "protocol" in rule:
        proto = str(rule["protocol"]).upper()
        if proto not in ALLOWED_PROTOCOLS:
            raise RuleValidationError(
                f"{where}.protocol: invalid protocol {rule['protocol']!r} "
                f"(expected one of {', '.join(sorted(ALLOWED_PROTOCOLS))})")
    if "state" in rule:
        state = str(rule["state"]).upper()
        if state not in ALLOWED_STATES:
            raise RuleValidationError(
                f"{where}.state: invalid state {rule['state']!r} "
                f"(expected one of {', '.join(sorted(ALLOWED_STATES))})")
    if "direction" in rule:
        direction = str(rule["direction"]).upper()
        if direction not in ALLOWED_DIRECTIONS:
            raise RuleValidationError(
                f"{where}.direction: invalid direction {rule['direction']!r} "
                f"(expected one of {', '.join(sorted(ALLOWED_DIRECTIONS))})")
    for key in ("src", "source", "dst", "destination"):
        if key in rule:
            _validate_cidr(rule[key], f"{where}.{key}")
    for key in ("src_port", "dst_port"):
        if key in rule:
            _validate_port(rule[key], f"{where}.{key}")
    if "interface" in rule and not isinstance(rule["interface"], str):
        raise RuleValidationError(f"{where}.interface: must be a string, got {rule['interface']!r}")


@dataclass
class Limits:
    """SYN-flood / table / rate-limit knobs (part 3). 0 disables a limit."""
    max_flows: int = 65536
    max_half_open_per_source: int = 128
    max_half_open_global: int = 4096
    rate: float = 0.0    # NEW connections/sec per source (token bucket), 0 = off
    burst: float = 0.0


def _non_negative_number(value, where: str, integer: bool) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RuleValidationError(f"{where}: must be a number, got {value!r}")
    if integer and not isinstance(value, int):
        raise RuleValidationError(f"{where}: must be an integer, got {value!r}")
    if value < 0:
        raise RuleValidationError(f"{where}: must be >= 0, got {value!r}")
    return value


def _positive_number(value, where: str, integer: bool) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RuleValidationError(f"{where}: must be a number, got {value!r}")
    if integer and not isinstance(value, int):
        raise RuleValidationError(f"{where}: must be an integer, got {value!r}")
    if value <= 0:
        raise RuleValidationError(f"{where}: must be > 0, got {value!r}")
    return value


def _parse_sinks(data):
    """Validate the optional ``sinks:`` block (G6). Returns None when absent."""
    if data is None:
        return None
    if not isinstance(data, dict):
        raise RuleValidationError("sinks: must be a mapping of sink names (supported: http)")
    unknown = set(data) - {"http"}
    if unknown:
        raise RuleValidationError(
            f"sinks: unknown sink(s): {', '.join(sorted(map(str, unknown)))} (supported: http)")
    http = data["http"]
    if not isinstance(http, dict):
        raise RuleValidationError("sinks.http: must be a mapping")
    if "token" in http:
        raise RuleValidationError(
            "sinks.http.token: secrets must not be stored in rules.yaml -- "
            "put the bearer token in the SPI_SPECTRA_TOKEN environment variable instead")
    unknown = set(http) - ALLOWED_SINK_KEYS
    if unknown:
        raise RuleValidationError(
            f"sinks.http: unknown key(s): {', '.join(sorted(map(str, unknown)))} "
            f"(allowed: {', '.join(sorted(ALLOWED_SINK_KEYS))})")
    from urllib.parse import urlparse
    url = http.get("url")
    parsed = urlparse(str(url)) if url is not None else None
    if parsed is None or parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise RuleValidationError(
            f"sinks.http.url: must be an http(s) URL, got {url!r}")
    out = {"url": str(url)}
    if "batch_events" in http:
        out["batch_events"] = int(_positive_number(
            http["batch_events"], "sinks.http.batch_events", integer=True))
    if "batch_seconds" in http:
        out["batch_seconds"] = float(_positive_number(
            http["batch_seconds"], "sinks.http.batch_seconds", integer=False))
    if "queue_size" in http:
        out["queue_size"] = int(_positive_number(
            http["queue_size"], "sinks.http.queue_size", integer=True))
    if "timeout_seconds" in http:
        out["timeout_seconds"] = float(_positive_number(
            http["timeout_seconds"], "sinks.http.timeout_seconds", integer=False))
    if "ca_file" in http:
        # SEC-4: optional CA bundle for a private-CA https collector.
        if not isinstance(http["ca_file"], str) or not http["ca_file"]:
            raise RuleValidationError("sinks.http.ca_file: must be a file path")
        out["ca_file"] = http["ca_file"]
    return {"http": out}


def _parse_metrics(data):
    """Validate the optional ``metrics:`` block (SEC-3). None when absent.

    The bearer token is deliberately NOT a valid key: secrets live only in
    the SPI_METRICS_TOKEN environment variable.
    """
    if data is None:
        return None
    if not isinstance(data, dict):
        raise RuleValidationError(
            f"metrics: must be a mapping, got {type(data).__name__}")
    if "token" in data:
        raise RuleValidationError(
            "metrics.token: secrets must not be stored in rules.yaml -- "
            "put the bearer token in the SPI_METRICS_TOKEN environment "
            "variable instead")
    unknown = set(data) - ALLOWED_METRICS_KEYS
    if unknown:
        raise RuleValidationError(
            f"metrics: unknown key(s): {', '.join(sorted(map(str, unknown)))} "
            f"(allowed: {', '.join(sorted(ALLOWED_METRICS_KEYS))})")
    out = {}
    if "host" in data:
        host = data["host"]
        if not isinstance(host, str) or not host:
            raise RuleValidationError("metrics.host: must be a non-empty string")
        out["host"] = host
    if "port" in data:
        _check_port_number(data["port"], "metrics.port")
        out["port"] = int(data["port"])
    return out


def _parse_ipv6_routing_header(data):
    """Validate ``ipv6_routing_header: {allow_types: [...]}`` (SEC-5)."""
    if data is None:
        return {"allow_types": []}
    if not isinstance(data, dict):
        raise RuleValidationError(
            "ipv6_routing_header: must be a mapping with 'allow_types'")
    unknown = set(data) - ALLOWED_IPV6_RH_KEYS
    if unknown:
        raise RuleValidationError(
            "ipv6_routing_header: unknown key(s): "
            f"{', '.join(sorted(map(str, unknown)))} "
            f"(allowed: {', '.join(sorted(ALLOWED_IPV6_RH_KEYS))})")
    types = data.get("allow_types", [])
    if not isinstance(types, list):
        raise RuleValidationError(
            "ipv6_routing_header.allow_types: must be a list of header types")
    for value in types:
        if isinstance(value, bool) or not isinstance(value, int) \
                or not 0 <= value <= 255:
            raise RuleValidationError(
                f"ipv6_routing_header.allow_types: invalid type {value!r} "
                "(expected an integer 0-255)")
        if value == 0:
            raise RuleValidationError(
                "ipv6_routing_header.allow_types: type0 (RH0) can never be "
                "allowed -- RFC 5095")
        if value == 1:
            raise RuleValidationError(
                "ipv6_routing_header.allow_types: type1 (Nimrod) can never "
                "be allowed")
        if value not in ALLOWABLE_IPV6_RH_TYPES:
            raise RuleValidationError(
                f"ipv6_routing_header.allow_types: type {value} is not "
                f"configurable (only {sorted(ALLOWABLE_IPV6_RH_TYPES)})")
    return {"allow_types": sorted(set(types))}


def _parse_ipv4_source_route(value):
    """Validate ``ipv4_source_route: drop | allow`` (SEC-5, default drop)."""
    if value is None:
        return "drop"
    if not isinstance(value, str) or value.lower() not in ALLOWED_IPV4_SOURCE_ROUTE:
        raise RuleValidationError(
            f"ipv4_source_route: invalid value {value!r} "
            f"(expected one of {', '.join(ALLOWED_IPV4_SOURCE_ROUTE)})")
    return value.lower()


def _parse_limits(data) -> Limits:
    if data is None:
        return Limits()
    if isinstance(data, Limits):
        return data
    if not isinstance(data, dict):
        raise RuleValidationError(f"limits: must be a mapping, got {type(data).__name__}")
    unknown = set(data) - ALLOWED_LIMIT_KEYS
    if unknown:
        raise RuleValidationError(
            f"limits: unknown key(s): {', '.join(sorted(map(str, unknown)))} "
            f"(allowed: {', '.join(sorted(ALLOWED_LIMIT_KEYS))})")
    out = Limits()
    for key in ("max_flows", "max_half_open_per_source", "max_half_open_global"):
        if key in data:
            setattr(out, key, int(_non_negative_number(data[key], f"limits.{key}", integer=True)))
    rate_limit = data.get("rate_limit")
    if rate_limit is not None:
        if not isinstance(rate_limit, dict):
            raise RuleValidationError("limits.rate_limit: must be a mapping of rate/burst")
        unknown = set(rate_limit) - ALLOWED_RATE_KEYS
        if unknown:
            raise RuleValidationError(
                f"limits.rate_limit: unknown key(s): {', '.join(sorted(map(str, unknown)))} "
                f"(allowed: {', '.join(sorted(ALLOWED_RATE_KEYS))})")
        out.rate = float(_non_negative_number(rate_limit.get("rate", 0), "limits.rate_limit.rate", integer=False))
        out.burst = float(_non_negative_number(rate_limit.get("burst", 0), "limits.rate_limit.burst", integer=False))
        if out.rate > 0 and out.burst < 1:
            raise RuleValidationError("limits.rate_limit.burst: must be >= 1 when rate > 0")
    return out


@dataclass
class ScanConfig:
    """Port-scan detection knobs (part 3)."""
    window_seconds: float = 10.0
    distinct_ports: int = 20
    block_seconds: float = 0.0  # 0 = alert only, no blocking


def _parse_scan(data):
    """None -> defaults (alert-only), False -> disabled, dict -> validated."""
    if data is None:
        return ScanConfig()
    if data is False:
        return None
    if data is True:
        return ScanConfig()
    if not isinstance(data, dict):
        raise RuleValidationError(
            f"scan_detection: must be a mapping or false, got {type(data).__name__}")
    unknown = set(data) - ALLOWED_SCAN_KEYS
    if unknown:
        raise RuleValidationError(
            f"scan_detection: unknown key(s): {', '.join(sorted(map(str, unknown)))} "
            f"(allowed: {', '.join(sorted(ALLOWED_SCAN_KEYS))})")
    out = ScanConfig()
    if "window_seconds" in data:
        value = _non_negative_number(data["window_seconds"], "scan_detection.window_seconds", integer=False)
        if value <= 0:
            raise RuleValidationError("scan_detection.window_seconds: must be > 0")
        out.window_seconds = float(value)
    if "distinct_ports" in data:
        value = _non_negative_number(data["distinct_ports"], "scan_detection.distinct_ports", integer=True)
        if value < 1:
            raise RuleValidationError("scan_detection.distinct_ports: must be >= 1")
        out.distinct_ports = int(value)
    if "block_seconds" in data:
        out.block_seconds = float(_non_negative_number(
            data["block_seconds"], "scan_detection.block_seconds", integer=False))
    return out


class RuleEngine:
    def __init__(self, rules: Optional[Iterable[dict]] = None, default: str = "DROP",
                 internal_networks: Optional[Iterable[str]] = None, tcp_loose: bool = False,
                 limits=None, scan=None, sinks=None,
                 checksum_validation: Optional[str] = None,
                 rst_policy: Optional[str] = None, metrics=None,
                 ipv6_routing_header=None, ipv4_source_route=None):
        default_u = str(default).upper()
        if default_u not in ALLOWED_ACTIONS:
            raise RuleValidationError(
                f"default_policy: invalid policy {default!r} (expected ACCEPT or DROP)")
        self.default = default_u
        # SEC-1: validate wire checksums before any state side effect.
        # YAML 1.1 parses bare `off`/`on` as booleans -- map them to the
        # equivalent modes so `checksum_validation: off` just works.
        if isinstance(checksum_validation, bool):
            checksum_validation = "strict" if checksum_validation else "off"
        mode = "strict" if checksum_validation is None else str(checksum_validation).lower()
        if mode not in VALID_CHECKSUM_MODES:
            raise RuleValidationError(
                "checksum_validation: invalid mode "
                f"{checksum_validation!r} (expected one of {', '.join(VALID_CHECKSUM_MODES)})")
        self.checksum_validation = mode
        # SEC-1: RFC 5961 RST/SYN policy for in-window non-exact segments.
        policy = "rfc5961" if rst_policy is None else str(rst_policy).lower()
        if policy not in VALID_RST_POLICIES:
            raise RuleValidationError(
                "rst_policy: invalid policy "
                f"{rst_policy!r} (expected one of {', '.join(VALID_RST_POLICIES)})")
        self.rst_policy = policy
        rules = list(rules or [])
        # Validate with original indices, before sorting by priority.
        for i, rule in enumerate(rules):
            _validate_rule(rule, i)
        self.rules = sorted(rules, key=lambda r: int(r.get("priority", 1000)))
        # Mid-stream TCP pickup (nf_conntrack_tcp_loose), off by default (part 2.3).
        self.tcp_loose = bool(tcp_loose)
        # SYN-flood / table / rate limits (part 3), validated at load time.
        self.limits = _parse_limits(limits)
        # Port-scan detection (part 3): None disables it.
        self.scan = _parse_scan(scan)
        # Outbound event sinks (G6): None/absent keeps the sink OFF.
        self.sinks = _parse_sinks(sinks)
        # SEC-3: optional /metrics bind override (token lives in env only).
        self.metrics_config = _parse_metrics(metrics)
        # SEC-5: IPv6 extension-header policy + IPv4 source-route options.
        self.ipv6_routing_header = _parse_ipv6_routing_header(ipv6_routing_header)
        self.ipv4_source_route = _parse_ipv4_source_route(ipv4_source_route)
        # Optional metrics hook: called with the matched rule's index (part 3).
        self.on_hit = None
        # CIDRs treated as "inside" when deriving packet direction (bug 1.2).
        self.internal_networks = []
        for i, net in enumerate(internal_networks or []):
            try:
                self.internal_networks.append(ipaddress.ip_network(str(net), strict=False))
            except ValueError as exc:
                raise RuleValidationError(
                    f"internal_networks[{i}]: invalid CIDR {net!r} ({exc})") from None

    @classmethod
    def from_file(cls, path):
        path = Path(path)
        # G3: size guard runs before the file is read or parsed at all, so a
        # hostile 10 GB "rules.yaml" costs one stat() instead of a load.
        try:
            size = path.stat().st_size
        except OSError as exc:
            raise RuleValidationError(f"{path}: cannot stat rules file ({exc})") from exc
        if size > MAX_RULES_FILE_BYTES:
            raise RuleValidationError(
                f"{path}: rules file is {size} bytes, which exceeds the "
                f"5 MB limit (max_rules_file_bytes={MAX_RULES_FILE_BYTES})")
        # A3: utf-8-sig strips a Windows-editor BOM (otherwise the first
        # key decodes as "ï»¿default_policy" under cp1252); a decode
        # failure becomes a clean RuleValidationError naming the file and
        # the byte offset of the offending byte -- never a traceback.
        try:
            text = path.read_text(encoding="utf-8-sig")
        except UnicodeDecodeError as exc:
            raise RuleValidationError(
                f"{path}: not valid UTF-8 at byte offset {exc.start}: "
                f"{exc.reason}") from None
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise RuleValidationError(f"{path}: invalid YAML: {exc}") from exc
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise RuleValidationError(f"{path}: top level must be a mapping of policy keys")
        unknown = set(data) - ALLOWED_TOP_KEYS
        if unknown:
            raise RuleValidationError(
                f"{path}: unknown top-level key(s): {', '.join(sorted(map(str, unknown)))} "
                f"(allowed: {', '.join(sorted(ALLOWED_TOP_KEYS))})")
        rules = data.get("rules") or []
        if not isinstance(rules, list):
            raise RuleValidationError(f"{path}: 'rules' must be a list")
        if len(rules) > MAX_RULES:
            raise RuleValidationError(
                f"{path}: {len(rules)} rules exceeds the limit of "
                f"{MAX_RULES} rules (max_rules={MAX_RULES})")
        nets = data.get("internal_networks") or []
        if not isinstance(nets, list):
            raise RuleValidationError(f"{path}: 'internal_networks' must be a list of CIDRs")
        tcp_loose = data.get("tcp_loose", False)
        if not isinstance(tcp_loose, bool):
            raise RuleValidationError(
                f"{path}: tcp_loose must be a boolean, got {tcp_loose!r}")
        return cls(rules, data.get("default_policy", "DROP"), nets, tcp_loose,
                   data.get("limits"), data.get("scan_detection"),
                   data.get("sinks"),
                   checksum_validation=data.get("checksum_validation"),
                   rst_policy=data.get("rst_policy"),
                   metrics=data.get("metrics"),
                   ipv6_routing_header=data.get("ipv6_routing_header"),
                   ipv4_source_route=data.get("ipv4_source_route"))

    @staticmethod
    def _port_match(rule_value, actual) -> bool:
        if rule_value is None or rule_value == "any":
            return True
        if isinstance(rule_value, bool):
            return False
        if isinstance(rule_value, int):
            return actual == rule_value
        if isinstance(rule_value, str):
            if "-" in rule_value:  # explicit range "LOW-HIGH"
                lo, _, hi = rule_value.partition("-")
                return int(lo) <= actual <= int(hi)
            return actual == int(rule_value)
        if isinstance(rule_value, dict):  # explicit range {from: .., to: ..}
            return int(rule_value["from"]) <= actual <= int(rule_value["to"])
        if isinstance(rule_value, (list, tuple)):
            # A list is a SET of ports; each element may itself be an int,
            # a range string, or a {from,to} mapping (bug 1.3).
            return any(RuleEngine._port_match(item, actual) for item in rule_value)
        return False

    @staticmethod
    def _ip_match(value, actual):
        if value is None or value == "any": return True
        return ipaddress.ip_address(actual) in ipaddress.ip_network(value, strict=False)

    def evaluate(self, packet: Dict[str, Any], state: str) -> str:
        for index, rule in enumerate(self.rules):
            if str(rule.get("protocol", "any")).upper() not in ("ANY", packet.get("protocol", "").upper()): continue
            if str(rule.get("state", "any")).upper() not in ("ANY", state.upper()): continue
            if str(rule.get("direction", "any")).upper() not in ("ANY", packet.get("direction", "").upper()): continue
            if rule.get("interface") not in (None, "any", packet.get("interface")): continue
            if not self._ip_match(rule.get("src", rule.get("source", "any")), packet["src_ip"]): continue
            if not self._ip_match(rule.get("dst", rule.get("destination", "any")), packet["dst_ip"]): continue
            if not self._port_match(rule.get("src_port", "any"), int(packet.get("src_port", 0))): continue
            if not self._port_match(rule.get("dst_port", "any"), int(packet.get("dst_port", 0))): continue
            if self.on_hit is not None:
                self.on_hit(index)
            return str(rule.get("action", "DROP")).upper()
        return self.default
