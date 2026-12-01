#!/usr/bin/env python3
"""Audit outbound IPv4 and IPv6 destinations on a Linux interface."""

import argparse
from collections import Counter
import ipaddress
import json
import math
import socket
import struct
import sys
import time


# EtherTypes and packet socket constants from the Linux UAPI.
ETH_P_ALL = 0x0003
ETH_P_IP = 0x0800
ETH_P_IPV6 = 0x86DD
VLAN_TYPES = {0x8100, 0x88A8}
SOL_PACKET = 263
PACKET_STATISTICS = 6
PACKET_OUTGOING = 4
HEADER_BYTES = 48  # IPv6 base header and up to two in-band VLAN tags.
MAX_DESTINATIONS = 100


def destination_address(ethertype, header):
    """Decode a destination from a cooked Linux packet socket header."""
    while ethertype in VLAN_TYPES:
        if len(header) < 4:
            raise ValueError("Incomplete VLAN header")
        ethertype = int.from_bytes(header[2:4], "big")
        header = header[4:]

    if ethertype == ETH_P_IP:
        if len(header) < 20 or header[0] >> 4 != 4 or header[0] & 0x0F < 5:
            raise ValueError("Invalid IPv4 header")
        return ipaddress.IPv4Address(header[16:20])
    if ethertype == ETH_P_IPV6:
        if len(header) < 40 or header[0] >> 4 != 6:
            raise ValueError("Invalid IPv6 header")
        return ipaddress.IPv6Address(header[24:40])
    return None


def audit_packets(receiver, interface, seconds, allowed, *, clock=time.monotonic):
    """Collect counts and a bounded list of destinations outside the allowlist."""
    outside = Counter()
    received = scanned = permitted = outside_count = malformed = 0
    end = clock() + seconds

    while (remaining := end - clock()) > 0:
        receiver.settimeout(remaining)
        try:
            header, metadata = receiver.recvfrom(HEADER_BYTES)
        except socket.timeout:
            break
        received += 1
        _, ethertype, direction, *_ = metadata
        if direction != PACKET_OUTGOING:
            continue
        try:
            destination = destination_address(ethertype, header)
        except ValueError:
            malformed += 1
            continue
        if destination is None:
            continue

        scanned += 1
        if any(destination in network for network in allowed):
            permitted += 1
            continue

        outside_count += 1
        if len(outside) < MAX_DESTINATIONS or destination in outside:
            outside[destination] += 1

    total, dropped = struct.unpack("=II", receiver.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
    # The 32-bit total includes both dropped packets and packets queued at cutoff.
    unread = (total - dropped - received) % (2 ** 32)
    status = "pass"
    if outside_count:
        status = "fail"
    elif not scanned or dropped or unread or malformed:
        status = "inconclusive"

    return {
        "status": status,
        "interface": interface,
        "seconds": seconds,
        "allow": [str(network) for network in allowed],
        "outbound_ip_packets": scanned,
        "allowed_packets": permitted,
        "outside_allowlist_packets": outside_count,
        "capture_drops": dropped,
        "capture_unread": unread,
        "unreadable_headers": malformed,
        "outside_allowlist": [
            {"address": str(address), "packets": count}
            for address, count in sorted(outside.items(), key=lambda item: (item[0].version, int(item[0])))
        ],
        "unlisted_outside_packets": outside_count - sum(outside.values()),
    }


def positive_duration(value):
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("duration must be a number of seconds") from None
    if not math.isfinite(seconds) or not 0 < seconds <= 86400:
        raise argparse.ArgumentTypeError("duration must be greater than 0 and at most 86400 seconds")
    return seconds


def allowed_network(value):
    try:
        return ipaddress.ip_network(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interface", required=True, help="Linux interface to monitor, such as eth0")
    parser.add_argument("--seconds", type=positive_duration, default=30.0, help="capture duration (default 30)")
    parser.add_argument(
        "--allow", action="append", type=allowed_network, default=[],
        metavar="ADDRESS_OR_CIDR", help="approved destination; repeat for each address or network",
    )
    args = parser.parse_args()
    if not args.interface:
        parser.error("--interface requires a named interface")

    if not sys.platform.startswith("linux") or not hasattr(socket, "AF_PACKET"):
        print("Capture requires Linux with AF_PACKET support.", file=sys.stderr)
        return 2
    try:
        # Protocol zero keeps capture inactive until bind selects the interface.
        with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0) as receiver:
            receiver.bind((args.interface, ETH_P_ALL))
            print(f"Monitoring {args.interface} for {args.seconds:g} seconds.", file=sys.stderr, flush=True)
            report = audit_packets(receiver, args.interface, args.seconds, args.allow)
    except PermissionError as error:
        print(f"Capture requires CAP_NET_RAW in the monitored network namespace ({error}).", file=sys.stderr)
        return 2
    except (OSError, OverflowError, struct.error) as error:
        print(f"Capture failed: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Capture interrupted before the observation window ended.", file=sys.stderr)
        return 2

    print(json.dumps(report, indent=2))
    return {"pass": 0, "fail": 1, "inconclusive": 2}[report["status"]]


if __name__ == "__main__":
    sys.exit(main())
