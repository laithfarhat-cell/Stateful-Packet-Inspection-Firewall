"""Wire checksum validation on raw bytes (SEC-1 / Ptacek & Newsham insertion).

Computed with the ones-complement sum directly over the captured bytes --
no scapy rebuild, no packet mutation.  ``validate_ip_checksums`` returns
``None`` when everything checks out or the packet is not validatable here
(malformed framing, non-first fragment, encrypted ESP, ext-chain oddities
that other checks own), otherwise the protocol label of the failing
checksum for the ``spi_checksum_failures_total{protocol=...}`` counter.
"""
from __future__ import annotations

import struct
from typing import Optional

__all__ = ["internet_checksum", "validate_ip_checksums"]

_MAX_EXT_CHAIN = 8

# IPv6 extension headers we can walk to find the transport header.
_EXT_HEADERS = {0, 43, 44, 51, 60}


def _fold(total: int) -> int:
    total = (total & 0xFFFF) + (total >> 16)
    return (total & 0xFFFF) + (total >> 16)


_FMT_CACHE: dict = {}


def _fmt(n: int) -> str:
    fmt = _FMT_CACHE.get(n)
    if fmt is None:
        fmt = _FMT_CACHE[n] = f"!{n}H"
    return fmt


def internet_checksum(data) -> int:
    """RFC 1071 internet checksum over ``data`` (result to store/compare)."""
    if len(data) & 1:
        data = bytes(data) + b"\x00"      # memoryview-safe pad (rare)
    n = len(data) // 2
    s = sum(struct.unpack(_fmt(n), data)) if n else 0
    return (~_fold(s)) & 0xFFFF


def _internet_checksum_2(a, b) -> int:
    """Checksum over ``a + b`` without allocating the concatenation.

    Safe when ``a`` has even length (pseudo-headers always do), so word
    alignment carries across the boundary; an odd ``b`` is zero-padded.
    """
    if len(b) & 1:
        b = bytes(b) + b"\x00"
    na, nb = len(a) // 2, len(b) // 2
    s = (sum(struct.unpack(_fmt(na), a)) if na else 0) + \
        (sum(struct.unpack(_fmt(nb), b)) if nb else 0)
    return (~_fold(s)) & 0xFFFF


def _verify(segment_with_field) -> bool:
    """True when the embedded checksum field makes the total sum to zero."""
    return internet_checksum(segment_with_field) == 0


def _pseudo_v6(src: bytes, dst: bytes, next_hdr: int, length: int) -> bytes:
    return src + dst + struct.pack("!I", length) + b"\x00\x00\x00" + bytes([next_hdr])


def _validate_transport(segment: bytes, proto: int, pseudo: bytes,
                        udp_zero_ok: bool) -> Optional[str]:
    if proto == 6:                       # TCP
        if len(segment) < 20:
            return None
        return None if _verify(pseudo + segment) else "TCP"
    if proto == 17:                      # UDP
        if len(segment) < 8:
            return None
        if segment[6:8] == b"\x00\x00":
            # RFC 768: IPv4 zero means "not computed"; RFC 8200 §8.1: IPv6
            # zero is invalid.
            return None if udp_zero_ok else "UDP"
        return None if _verify(pseudo + segment) else "UDP"
    if proto == 1:                       # ICMPv4 (no pseudo-header)
        if len(segment) < 8:
            return None
        return None if _verify(segment) else "ICMP"
    if proto == 58:                      # ICMPv6 (pseudo-header required)
        if len(segment) < 8:
            return None
        return None if _verify(pseudo + segment) else "ICMPV6"
    return None


def _v4_source_route_final_dst(raw: bytes, ihl: int) -> bytes:
    """Pseudo-header dst for source-routed packets (SEC-5).

    When exactly one LSRR/SSRR option carries at least one address, the
    transport checksum is computed with the FINAL destination (last
    address of the option), matching RFC 793 source-routing practice and
    scapy's ``in4_pseudoheader``.  Everything else keeps the header dst.
    """
    i = 20
    found: Optional[bytes] = None
    count = 0
    while i < ihl:
        opt = raw[i]
        if opt == 0:
            break
        if opt == 1:
            i += 1
            continue
        if i + 1 >= ihl:
            break
        length = raw[i + 1]
        if length < 2 or i + length > ihl:
            break
        if opt in (131, 137) and length >= 7:   # LSRR / SSRR
            count += 1
            n = (length - 3) // 4
            if n:
                found = raw[i + 3 + 4 * (n - 1):i + 3 + 4 * n]
        i += length
    if count == 1 and found:
        return found
    return raw[16:20]


def _validate_v4(raw: bytes) -> Optional[str]:
    ihl = (raw[0] & 0x0F) * 4
    if ihl < 20 or len(raw) < ihl:
        return None                      # malformed: normalize() owns it
    if internet_checksum(memoryview(raw)[:ihl]) != 0:
        return "IPV4_HEADER"
    total_len = int.from_bytes(raw[2:4], "big")
    if total_len < ihl or total_len > len(raw):
        return None                      # odd framing: not a checksum call
    frag_offset = int.from_bytes(raw[6:8], "big") & 0x1FFF
    if frag_offset != 0:
        return None                      # non-first fragment: no L4 header
    proto = raw[9]
    if proto not in (6, 17, 1):
        return None
    segment = memoryview(raw)[ihl:total_len]   # O(1): no payload copy
    if proto == 6:                       # TCP (hottest path: pseudo + verify)
        if len(segment) < 20:
            return None
        pseudo = raw[12:16] + _v4_source_route_final_dst(raw, ihl) + \
            b"\x00\x06" + len(segment).to_bytes(2, "big")
        return None if _internet_checksum_2(pseudo, segment) == 0 else "TCP"
    if proto == 17:                      # UDP
        if len(segment) < 8:
            return None
        if segment[6:8] == b"\x00\x00":
            return None                  # RFC 768: IPv4 zero = not computed
        pseudo = raw[12:16] + _v4_source_route_final_dst(raw, ihl) + \
            b"\x00\x11" + len(segment).to_bytes(2, "big")
        return None if _internet_checksum_2(pseudo, segment) == 0 else "UDP"
    # ICMPv4: no pseudo-header
    if len(segment) < 8:
        return None
    return None if _verify(segment) else "ICMP"


def _walk_v6_ext(raw: bytes) -> Optional[tuple]:
    """Return (transport_proto, transport_offset, final_dst) or None.

    ``final_dst`` is the address the sender used for the transport
    checksum pseudo-header when a Routing Header with segments-left is
    present (last address; SRv6 type 4 uses the first), matching RFC 2460
    §8.1 practice and scapy's ``in6_pseudoheader``.  None when the header
    destination applies.
    """
    next_hdr = raw[6]
    offset = 40
    chain = 0
    final_dst: Optional[bytes] = None
    while next_hdr in _EXT_HEADERS:
        chain += 1
        if chain > _MAX_EXT_CHAIN or offset + 2 > len(raw):
            return None                  # too long / truncated: SEC-5 owns it
        nxt = raw[offset]
        if next_hdr == 44:               # fragment header (fixed 8 bytes)
            if offset + 8 > len(raw):
                return None
            frag_field = int.from_bytes(raw[offset + 2:offset + 4], "big")
            if frag_field & 0xFFF8:      # non-zero fragment offset
                return None
            offset += 8
        elif next_hdr == 43:             # routing header
            if offset + 4 > len(raw):
                return None
            length = (raw[offset + 1] + 1) * 8
            if offset + length > len(raw):
                return None
            segleft = raw[offset + 3]
            rh_type = raw[offset + 2]
            addr_count = (length - 8) // 16
            if final_dst is None and segleft and addr_count:
                if rh_type == 4:         # SRv6: first segment
                    final_dst = raw[offset + 8:offset + 24]
                else:                    # classic RH: last address
                    last = offset + 8 + 16 * (addr_count - 1)
                    final_dst = raw[last:last + 16]
            offset += length
        elif next_hdr == 51:             # AH: length in 4-octet units, +2*4
            length = (raw[offset + 1] + 2) * 4
            if offset + length > len(raw):
                return None
            offset += length
        else:                            # HBH / dst-opts: +1*8
            length = (raw[offset + 1] + 1) * 8
            if offset + length > len(raw):
                return None
            offset += length
        next_hdr = nxt
    if next_hdr == 50:                   # ESP: payload encrypted, unvalidatable
        return None
    return next_hdr, offset, final_dst


def _validate_v6(raw: bytes) -> Optional[str]:
    if len(raw) < 40:
        return None
    payload_len = int.from_bytes(raw[4:6], "big")
    if payload_len == 0 or 40 + payload_len > len(raw):
        return None                      # jumbogram / odd framing
    walked = _walk_v6_ext(raw)
    if walked is None:
        return None
    proto, offset, final_dst = walked
    if proto not in (6, 17, 58):
        return None
    segment = raw[offset:40 + payload_len]
    dst = final_dst if final_dst is not None else raw[24:40]
    pseudo = _pseudo_v6(raw[8:24], dst, proto, len(segment))
    return _validate_transport(segment, proto, pseudo, udp_zero_ok=False)


def validate_ip_checksums(raw: bytes) -> Optional[str]:
    """Validate IPv4/IPv6 + transport checksums of wire bytes.

    Returns ``None`` (valid, or not validatable here) or the protocol label
    of the first failing checksum: ``IPV4_HEADER``, ``TCP``, ``UDP``,
    ``ICMP`` or ``ICMPV6``.
    """
    if not raw or len(raw) < 20:
        return None
    version = raw[0] >> 4
    if version == 4:
        return _validate_v4(raw)
    if version == 6:
        return _validate_v6(raw)
    return None
