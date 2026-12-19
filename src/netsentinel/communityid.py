"""Community ID v1 flow hashing (https://github.com/corelight/community-id-spec).

A Community ID is a direction-independent hash of a flow tuple. NetSentinel uses it only as a
*candidate* correlation key between sources, never as a unique event or connection identity.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import struct

PROTO_NUMBERS = {"icmp": 1, "tcp": 6, "udp": 17, "icmp6": 58, "sctp": 132}

# ICMP type pairs that form a two-way exchange (request <-> reply).
_ICMP4_PAIRS = {8: 0, 0: 8, 13: 14, 14: 13, 15: 16, 16: 15, 10: 9, 9: 10, 17: 18, 18: 17}
_ICMP6_PAIRS = {128: 129, 129: 128, 133: 134, 134: 133, 135: 136, 136: 135,
                130: 131, 131: 130, 144: 145, 145: 144}


def community_id(src_ip: str, dst_ip: str, proto: str, src_port: int | None,
                 dst_port: int | None, seed: int = 0) -> str | None:
    """Return the Community ID v1 string, or None when the tuple can't be hashed."""
    pnum = PROTO_NUMBERS.get(proto)
    if pnum is None:
        return None
    try:
        saddr = ipaddress.ip_address(src_ip).packed
        daddr = ipaddress.ip_address(dst_ip).packed
    except ValueError:
        return None
    if len(saddr) != len(daddr):
        return None
    if src_port is None or dst_port is None:
        return None

    sport, dport = src_port, dst_port
    one_way = False
    if pnum in (1, 58):
        pairs = _ICMP4_PAIRS if pnum == 1 else _ICMP6_PAIRS
        icmp_type, icmp_code = src_port, dst_port
        if icmp_type in pairs:
            sport, dport = icmp_type, pairs[icmp_type]
        else:
            sport, dport = icmp_type, icmp_code
            one_way = True

    if not one_way and (saddr, sport) > (daddr, dport):
        saddr, daddr = daddr, saddr
        sport, dport = dport, sport

    data = struct.pack("!H", seed) + saddr + daddr + struct.pack("!BB", pnum, 0)
    data += struct.pack("!HH", sport, dport)
    return "1:" + base64.b64encode(hashlib.sha1(data).digest()).decode("ascii")
