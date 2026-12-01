"""Exercise real packet capture using only a throwaway Linux network namespace."""

import json
from pathlib import Path
import socket
import subprocess
import sys


def ip(*args):
    return subprocess.check_output(["ip", *args], text=True)


def main():
    devices = json.loads(ip("-j", "link", "show"))
    if [device["ifname"] for device in devices] != ["lo"]:
        raise SystemExit("Run this test in a new network namespace: sudo unshare --net -- python3 tests/live_smoke.py")

    ip("link", "add", "scan0", "type", "veth", "peer", "name", "peer0")
    ip("-4", "addr", "add", "192.0.2.1/24", "dev", "scan0")
    ip("link", "set", "scan0", "up")
    ip("link", "set", "peer0", "up")
    peer_mac = json.loads(ip("-j", "link", "show", "dev", "peer0"))[0]["address"]
    for address in ("192.0.2.2", "192.0.2.3"):
        ip("neigh", "add", address, "lladdr", peer_mac, "dev", "scan0", "nud", "permanent")

    script = Path(__file__).resolve().parents[1] / "egress_audit.py"
    command = [
        sys.executable, str(script), "--interface", "scan0", "--seconds", "2",
        "--allow", "192.0.2.2", "--allow", "fe80::/10", "--allow", "ff02::/16",
    ]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
        ready = process.stderr.readline()
        if not ready.startswith("Monitoring scan0"):
            raise RuntimeError(ready or "Capture did not start")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.sendto(b"local test", ("192.0.2.2", 65500))
            sender.sendto(b"local test", ("192.0.2.3", 65500))
        stdout, stderr = process.communicate(timeout=5)

    report = json.loads(stdout)
    if process.returncode != 1 or report["outside_allowlist"] != [{"address": "192.0.2.3", "packets": 1}]:
        raise AssertionError(f"Expected one policy violation. Got {report!r}, stderr={stderr!r}")
    if not report["allowed_packets"]:
        raise AssertionError(f"The capture missed the allowed packet: {report!r}")
    print("Detected the disallowed destination and accepted the allowed destination in the isolated namespace.")


if __name__ == "__main__":
    main()
