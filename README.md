# Singh AD Egress Audit

Check whether a local-first service sends traffic beyond its approved networks. The scanner listens on one Linux network interface for a fixed window and produces a JSON report of outbound IPv4 and IPv6 destinations that fall outside a CIDR allowlist. It runs offline, makes no network connections, and reports destination addresses and packet counts without recording packet contents.

## Audit a workload

Use Python 3.8 or newer on Linux. The capture requires `CAP_NET_RAW` in the network namespace being monitored. Run the scanner in the guest VM or network namespace where the workload runs, or on the gateway interface where the traffic should leave. Find the interface with `ip -br address`.

```bash
sudo python3 egress_audit.py \
  --interface eth0 --seconds 60 \
  --allow 192.168.50.0/24 \
  --allow fe80::/10 --allow ff02::/16 \
  > egress-report.json
```

Use the actual interface and LAN CIDR for your installation. The IPv6 entries in this example permit link-local unicast and link-local multicast, including Neighbor Discovery. Pass `--allow` once per approved address or network. The allowlist starts empty. Add a DHCP or discovery destination explicitly if the workload is expected to use one.

Wait for the `Monitoring…` message on standard error. During the window, start the service and exercise workflows that could initiate connections, such as startup, scheduled jobs, device discovery, and update checks. Include a normal request to an approved LAN service to confirm that the scanner sees the workload's traffic. If startup and background jobs run at different times, use a window that covers both or run multiple audits.

For a Docker workload on a Linux host, this example executes the host's Python and script in the running container's network namespace. Substitute your container name, interface, and allowlist:

```bash
container_pid=$(docker inspect --format '{{.State.Pid}}' my-service)
test "$container_pid" -gt 0 && sudo nsenter --target "$container_pid" --net -- \
  python3 "$PWD/egress_audit.py" --interface eth0 --seconds 60 \
  --allow 192.168.50.10 --allow fe80::/10 --allow ff02::/16
```

## Use the result in a test

| Exit code | Status | Meaning |
| --- | --- | --- |
| `0` | `pass` | The scanner saw outbound IP traffic and every observed destination was allowed. |
| `1` | `fail` | The scanner saw at least one destination outside the allowlist. |
| `2` | `inconclusive` | No outbound IP was observed, the capture was incomplete, or an input or runtime error occurred. |

Standard output contains one JSON report after a completed capture, including packet totals, up to 100 outside destinations, and the number of outside packets beyond that list. Capture errors go to standard error. Check `capture_drops`, `capture_unread`, and `unreadable_headers` when a run is inconclusive. The capture uses Linux [packet sockets](https://man7.org/linux/man-pages/man7/packet.7.html) to observe outgoing frames.

A pass covers the selected interface and observation window. If the app can use multiple interfaces, audit each applicable path. An approved LAN DNS resolver, HTTP proxy, or tunnel can forward traffic elsewhere. Monitor the forwarding service's upstream path when it is part of the boundary. Use an outbound firewall policy when Internet egress must be blocked continuously.

## Development

Run the automated tests from the project root:

```bash
python3 -m unittest discover -s tests -v
```

On a Linux machine with `iproute2`, `unshare`, and administrative access, run the live smoke test:

```bash
sudo unshare --net -- python3 tests/live_smoke.py
```

The smoke test uses a throwaway network namespace and a virtual Ethernet pair with documentation addresses. It checks an allowed and a disallowed destination without contacting the Internet. When reporting an issue, include the scanner status and a synthetic example or sanitized report.

Copyright Singh AD LLC. Licensed under MIT.
