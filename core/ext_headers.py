"""SEC-5: IPv6 extension-header chain policy and IPv4 source-route options.

RFC 8200 §4.1 requires hop-by-hop options directly after the IPv6 header;
RFC 5095 deprecated Routing Header type 0 (RH0) because it enables
amplification and firewall-bypass (the packet's final destination differs
from the header destination).  This module walks the extension-header
chain defensively (bounded chain count and total length) and returns a
drop reason or ``None``.

IPv4 LSRR/SSRR/Record-Route options are source-routing/record-routing and
are dropped by default with ``IPV4_SOURCE_ROUTE`` (configurable).

Rule matching always uses the IPv6 header's destination address: because
every routing header is denied by default, no post-RH destination exists;
if an operator allows type 2/3/4 via ``ipv6_routing_header.allow_types``
this implementation still matches on the header destination (it does not
emulate RH processing) -- documented in the README.
"""
from __future__ import annotations

from typing import FrozenSet, Optional

__all__ = ["check_ipv6_ext_policy", "check_ipv4_source_route"]

# Extension headers we can walk: HBH(0), routing(43), fragment(44),
# destination options(60), AH(51); ESP(50) ends the walk (encrypted).
_WALKABLE = frozenset({0, 43, 44, 51, 60})
_ESP = 50
_MAX_EXT_CHAIN = 8
_MAX_EXT_TOTAL_BYTES = 512

# IPv4 option codes: Record Route(7), Loose Source Route(131),
# Strict Source Route(137).
_IPV4_SOURCE_ROUTE_OPTIONS = frozenset({7, 131, 137})


def check_ipv6_ext_policy(raw: bytes,
                          allow_types: FrozenSet[int] = frozenset()
                          ) -> Optional[str]:
    """Walk the IPv6 extension chain; return a drop reason or None.

    * >8 headers or >512 bytes of extension headers -> IPV6_EXT_CHAIN_TOO_LONG
    * hop-by-hop not directly after the base header -> IPV6_EXT_ORDER
    * Routing Header type 0 -> IPV6_RH0 (always; RFC 5095)
    * Routing Header type 1 (Nimrod) -> IPV6_ROUTING_HEADER (always)
    * Routing Header types 2/3/4 -> IPV6_ROUTING_HEADER unless explicitly
      allowed via ipv6_routing_header.allow_types; other types -> always
      IPV6_ROUTING_HEADER (never allow-listable)
    """
    if not raw or len(raw) < 40 or raw[0] >> 4 != 6:
        return None
    next_hdr = raw[6]
    offset = 40
    chain = 0
    total = 0
    first = True
    while next_hdr in _WALKABLE:
        chain += 1
        if chain > _MAX_EXT_CHAIN:
            return "IPV6_EXT_CHAIN_TOO_LONG"
        if offset + 2 > len(raw):
            return None                      # truncated: MALFORMED owns it
        if next_hdr == 0:                    # hop-by-hop
            if not first:
                return "IPV6_EXT_ORDER"      # RFC 8200 §4.1
            length = (raw[offset + 1] + 1) * 8
        elif next_hdr == 43:                 # routing header
            if offset + 4 > len(raw):
                return None
            rh_type = raw[offset + 2]
            if rh_type == 0:
                return "IPV6_RH0"            # RFC 5095: always dropped
            if rh_type == 1:
                return "IPV6_ROUTING_HEADER"  # Nimrod: always dropped
            if rh_type in (2, 3, 4):
                if rh_type not in allow_types:
                    return "IPV6_ROUTING_HEADER"
            else:
                return "IPV6_ROUTING_HEADER"  # unassigned/future types
            length = (raw[offset + 1] + 1) * 8
        elif next_hdr == 44:                 # fragment header (fixed 8)
            length = 8
        elif next_hdr == 51:                 # AH: len in 4-octet units
            length = (raw[offset + 1] + 2) * 4
        else:                                # destination options (60)
            length = (raw[offset + 1] + 1) * 8
        if length < 2:
            return None
        total += length
        if total > _MAX_EXT_TOTAL_BYTES:
            return "IPV6_EXT_CHAIN_TOO_LONG"
        if offset + length > len(raw):
            return None                      # truncated
        next_hdr = raw[offset]
        offset += length
        first = False
        if next_hdr == _ESP:
            return None                      # encrypted: stop walking
    return None


def check_ipv4_source_route(raw: bytes) -> Optional[str]:
    """Drop IPv4 Record Route / LSRR / SSRR options (IPV4_SOURCE_ROUTE)."""
    if not raw or len(raw) < 20 or raw[0] >> 4 != 4:
        return None
    ihl = (raw[0] & 0x0F) * 4
    if ihl <= 20 or ihl > len(raw):
        return None
    i = 20
    while i < ihl:
        opt = raw[i]
        if opt == 0:                         # EOL
            break
        if opt == 1:                         # NOP
            i += 1
            continue
        if i + 1 >= ihl:
            break
        length = raw[i + 1]
        if length < 2 or i + length > ihl:
            break
        if opt in _IPV4_SOURCE_ROUTE_OPTIONS:
            return "IPV4_SOURCE_ROUTE"
        i += length
    return None
