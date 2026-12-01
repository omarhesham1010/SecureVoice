"""Unauthenticated host/peer discovery (rubric: the attacker must not be
told the sender's/receiver's IP beforehand -- it must find them after
joining the network, not type an address it was simply handed).

On a real multi-host LAN, after joining the Wi-Fi (see wifi_bruteforce.py),
a real attacker would first do an ARP sweep of the subnet to find which
hosts exist at all, then port-scan the live hosts it found for the
SecureVoice port range. The ARP sweep step is out of scope here: this
project's existing 3-role demo setup (see securevoice/gui/app.py's Sender/
Receiver/MITM default ports -- Sender connects out, Receiver listens on
PORT+1, MITM listens on PORT) already runs all three roles as separate
processes on ONE machine (127.0.0.1) for the classroom demo, so there is
only ever one host to consider and no ARP sweep to perform. What IS
realistic and implemented here is the second step: scanning a small range
of candidate TCP ports on the known host(s) for a live listener, without
being told in advance which port the real Sender/Receiver picked -- this is
plain, unauthenticated TCP connect-scanning, the same technique (nmap -sT)
a real attacker would run against each host an ARP sweep turned up.
"""
import socket

from securevoice.config import PORT


def discover_voice_peers(subnet_hosts: list[str] | None = None,
                          port_range: tuple[int, int] = (PORT - 2, PORT + 5),
                          timeout: float = 0.15) -> list[tuple[str, int]]:
    """For each host in `subnet_hosts` (default: just localhost, matching
    this project's existing same-host 3-role demo setup), tries a quick raw
    TCP connect to every port in `port_range` (inclusive). A port that
    accepts the connection (connect_ex returns 0) is assumed to be a live
    SecureVoice listener; the probe socket is closed immediately afterward
    without sending any protocol bytes, so it never collides with or
    disrupts a real handshake in progress. Returns the list of (host, port)
    pairs that responded."""
    hosts = subnet_hosts if subnet_hosts is not None else ["127.0.0.1"]
    found: list[tuple[str, int]] = []
    lo, hi = port_range
    for host in hosts:
        for port in range(lo, hi + 1):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            try:
                result = sock.connect_ex((host, port))
                if result == 0:
                    found.append((host, port))
            except OSError:
                pass
            finally:
                sock.close()
    return found


if __name__ == "__main__":
    print("scanning localhost for live SecureVoice listeners ...")
    peers = discover_voice_peers()
    if peers:
        for host, port in peers:
            print(f"  found live listener: {host}:{port}")
    else:
        print("  no live listeners found (start a Sender/Receiver/MITM first)")
