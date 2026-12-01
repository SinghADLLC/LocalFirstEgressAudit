import ipaddress
import socket
import struct
import unittest

from egress_audit import (
    ETH_P_IP,
    ETH_P_IPV6,
    HEADER_BYTES,
    MAX_DESTINATIONS,
    PACKET_OUTGOING,
    PACKET_STATISTICS,
    SOL_PACKET,
    audit_packets,
)


def packet(address, *, direction=PACKET_OUTGOING, vlan=False):
    target = ipaddress.ip_address(address)
    if target.version == 4:
        header, ethertype = b"\x45" + bytes(15) + target.packed, ETH_P_IP
    else:
        header, ethertype = b"\x60" + bytes(23) + target.packed, ETH_P_IPV6
    if vlan:
        header = b"\x00\x2a" + ethertype.to_bytes(2, "big") + header
        ethertype = 0x8100
    return header, ("eth0", ethertype, direction, 1, b"")


class Capture:
    def __init__(self, packets, *, drops=0, unread=0):
        self.total = len(packets) + drops + unread
        self.drops = drops
        self.packets = iter(packets)

    def settimeout(self, seconds):
        pass

    def recvfrom(self, size):
        if size != HEADER_BYTES:
            raise AssertionError(size)
        entry = next(self.packets, None)
        if entry is None:
            raise socket.timeout
        return entry

    def getsockopt(self, level, option, size):
        if (level, option, size) != (SOL_PACKET, PACKET_STATISTICS, 8):
            raise AssertionError((level, option, size))
        return struct.pack("=II", self.total, self.drops)


class AuditTests(unittest.TestCase):
    allowed = [ipaddress.ip_network("192.0.2.0/24"), ipaddress.ip_network("fd00::/64")]

    def test_ignores_ingress_and_counts_allowed_ipv4_and_vlan_ipv6(self):
        source = Capture([
            packet("203.0.113.10", direction=0),
            packet("192.0.2.7"),
            packet("fd00::5", vlan=True),
        ])
        result = audit_packets(source, "eth0", 1, self.allowed)

        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["outbound_ip_packets"], 2)
        self.assertEqual(result["allowed_packets"], 2)

    def test_flags_both_address_families_and_private_subnets_outside_allowlist(self):
        source = Capture([
            packet("2001:db8::10"),
            packet("198.51.100.10"),
            packet("198.51.100.10"),
            packet("10.0.0.7"),
        ], drops=2)
        result = audit_packets(source, "eth0", 1, self.allowed)

        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["capture_drops"], 2)
        self.assertEqual(result["outside_allowlist_packets"], 4)
        self.assertEqual(result["outside_allowlist"], [
            {"address": "10.0.0.7", "packets": 1},
            {"address": "198.51.100.10", "packets": 2},
            {"address": "2001:db8::10", "packets": 1},
        ])

    def test_quiet_lost_queued_and_unreadable_captures_are_inconclusive(self):
        malformed = b"\x60", ("eth0", ETH_P_IPV6, PACKET_OUTGOING, 1, b"")
        for label, source, field, count in (
            ("quiet", Capture([]), "outbound_ip_packets", 0),
            ("dropped", Capture([packet("192.0.2.7")], drops=1), "capture_drops", 1),
            ("queued", Capture([packet("192.0.2.7")], unread=1), "capture_unread", 1),
            ("invalid", Capture([packet("192.0.2.7"), malformed]), "unreadable_headers", 1),
        ):
            with self.subTest(label=label):
                report = audit_packets(source, "eth0", 1, self.allowed)
                self.assertEqual(report["status"], "inconclusive")
                self.assertEqual(report[field], count)

    def test_bounds_the_destination_list_without_losing_violation_counts(self):
        source = Capture([packet(f"198.51.100.{i}") for i in range(1, MAX_DESTINATIONS + 2)])
        result = audit_packets(source, "eth0", 1, [])

        self.assertEqual(result["outside_allowlist_packets"], MAX_DESTINATIONS + 1)
        self.assertEqual(len(result["outside_allowlist"]), MAX_DESTINATIONS)
        self.assertEqual(result["unlisted_outside_packets"], 1)


if __name__ == "__main__":
    unittest.main()
