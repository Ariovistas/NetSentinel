"""Reference values come from the Community ID spec / the pycommunityid reference library."""

import pytest

from netsentinel.communityid import community_id

CASES = [
    # spec baseline example
    ("128.232.110.120", "66.35.250.204", "tcp", 34855, 80, "1:LQU9qZlK+B5F3KDmev6m5PMibrg="),
    ("192.0.2.10", "198.51.100.20", "tcp", 51544, 443, "1:gZLrjjhNy2wq7hXyaKmVuWLnNTg="),
    ("198.51.100.53", "192.0.2.10", "udp", 53, 53000, "1:Tiz4i9WpzKU0NvouHWq4zEKfbhs="),
    ("2001:db8::10", "2001:db8::443", "tcp", 40000, 443, "1:uLdwK7RkcJ2Qe3+E/yPvrVBij04="),
    ("192.0.2.11", "192.0.2.1", "icmp", 8, 0, "1:PgQdGvsM8wQ4vi97Hb8hAOPuWpk="),
    ("192.0.2.11", "192.0.2.1", "icmp", 3, 1, "1:gPqv0rVtt7rdrsvYrqntzrr/KXs="),
    ("2001:db8::1", "2001:db8::2", "icmp6", 128, 0, "1:u2vMS3HiWth2lIMKHB1fjELshpQ="),
]


@pytest.mark.parametrize("src,dst,proto,sp,dp,expected", CASES)
def test_reference_vectors(src, dst, proto, sp, dp, expected):
    assert community_id(src, dst, proto, sp, dp) == expected


def test_direction_independent():
    a = community_id("192.0.2.10", "198.51.100.20", "tcp", 51544, 443)
    b = community_id("198.51.100.20", "192.0.2.10", "tcp", 443, 51544)
    assert a == b
    # echo request and reply share an ID
    assert community_id("192.0.2.1", "192.0.2.11", "icmp", 0, 0) == CASES[4][5]


def test_unhashable_tuples():
    assert community_id("192.0.2.1", "2001:db8::1", "tcp", 1, 2) is None
    assert community_id("192.0.2.1", "192.0.2.2", "gre", 1, 2) is None
    assert community_id("192.0.2.1", "192.0.2.2", "tcp", None, 2) is None
