"""Unauthenticated host/peer discovery (rubric: the attacker must not be
told the sender's/receiver's IP beforehand -- it must find them after
joining the network, not type an address it was simply handed).

On a real multi-host LAN, after joining the Wi-Fi (see wifi_bruteforce.py),
a real attacker would first do an ARP sweep of the subnet to find which
hosts exist at all, then port-scan the live hosts it found for the
SecureVoice port range. A full ARP sweep needs raw sockets/npcap and is out
of scope; what this module does instead -- and this matters for the real
3-laptop/VM setup, not just the single-machine demo -- is derive THIS
machine's own LAN /24 (via get_local_subnet_hosts()) and TCP-connect-scan
every host in it, which finds live listeners on other physical/virtual
machines on the same LAN exactly the way a real attacker's post-ARP-sweep
port scan would, without needing raw sockets. The second step (port range
per host) is plain, unauthenticated TCP connect-scanning, the same
technique (nmap -sT) a real attacker would run against each host the
sweep turned up.
"""
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor

from securevoice.config import PORT


def get_local_subnet_hosts(include_self: bool = True) -> list[str]:
    """Returns every host address in THIS machine's own /24 LAN subnet
    (e.g. 192.168.1.1 .. 192.168.1.254), derived from the local IP the OS
    would use to reach the outside world -- no packets are actually sent by
    this lookup (UDP sockets only resolve a route on connect(), see the
    well-known no-op-UDP-connect trick below). This is what makes discovery
    work across three SEPARATE laptops/VMs on the same Wi-Fi/LAN, not just
    three windows on one machine: each laptop scans its own /24, which is
    the same /24 the other two laptops are on when they share one router/AP
    or one VM-network/NAT segment.
    Falls back to just ["127.0.0.1"] if the local IP cannot be determined
    (e.g. no network interface at all) so same-machine demos keep working."""
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("8.8.8.8", 80))
            local_ip = probe.getsockname()[0]
        finally:
            probe.close()
        network = ipaddress.ip_network(f"{local_ip}/24", strict=False)
        hosts = [str(h) for h in network.hosts()]
        if include_self and local_ip not in hosts:
            hosts.append(local_ip)
        return hosts
    except (OSError, ValueError):
        # OSError: no route/interface at all. ValueError: ipaddress.ip_network
        # rejects local_ip (e.g. an IPv6 address on a dual-stack machine where
        # the UDP probe happened to pick a v6 route) -- both are "can't
        # determine a /24 to scan", same fallback either way.
        return ["127.0.0.1"]


def discover_voice_peers(subnet_hosts: list[str] | None = None,
                          port_range: tuple[int, int] = (PORT - 2, PORT + 5),
                          timeout: float = 0.2,
                          max_workers: int = 64) -> list[tuple[str, int]]:
    """For each host in `subnet_hosts` (default: this machine's own LAN /24
    via get_local_subnet_hosts(), which also covers the same-machine demo
    since 127.0.0.1 keeps working there too), tries a quick raw TCP connect
    to every port in `port_range` (inclusive). A port that accepts the
    connection (connect_ex returns 0) is assumed to be a live SecureVoice
    listener; the probe socket is closed immediately afterward without
    sending any protocol bytes, so it never collides with or disrupts a
    real handshake in progress. Host x port probes run concurrently (a /24
    sweep is up to 254 hosts x up to 8 ports = ~2000 probes; done serially
    at timeout=0.2s that would take minutes, so a thread pool is used to
    keep a full-subnet scan under a few seconds). Returns the list of
    (host, port) pairs that responded, host order preserved, lowest port
    first within each host."""
    hosts = subnet_hosts if subnet_hosts is not None else get_local_subnet_hosts()
    lo, hi = port_range
    targets = [(host, port) for host in hosts for port in range(lo, hi + 1)]

    def _probe(target: tuple[str, int]) -> tuple[str, int] | None:
        host, port = target
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            if sock.connect_ex((host, port)) == 0:
                return (host, port)
        except OSError:
            pass
        finally:
            sock.close()
        return None

    found: list[tuple[str, int]] = []
    if not targets:
        return found
    with ThreadPoolExecutor(max_workers=min(max_workers, len(targets))) as pool:
        for result in pool.map(_probe, targets):
            if result is not None:
                found.append(result)
    host_order = {host: i for i, host in enumerate(hosts)}
    found.sort(key=lambda hp: (host_order.get(hp[0], len(hosts)), hp[1]))
    return found


if __name__ == "__main__":
    print("scanning the local LAN subnet for live SecureVoice listeners ...")
    peers = discover_voice_peers()
    if peers:
        for host, port in peers:
            print(f"  found live listener: {host}:{port}")
    else:
        print("  no live listeners found (start a Sender/Receiver/MITM first)")
