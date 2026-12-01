"""Unit tests for the post-brute-force peer discovery step (rubric requirement 2:
attacker must not be told the IP/port beforehand)."""
import os
import socket
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from securevoice.attacks.network_discovery import discover_voice_peers


class TestNetworkDiscovery(unittest.TestCase):
    def test_finds_a_real_listening_socket(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(1)
        try:
            peers = discover_voice_peers(subnet_hosts=["127.0.0.1"], port_range=(port, port))
            self.assertIn(("127.0.0.1", port), peers)
        finally:
            srv.close()

    def test_does_not_falsely_report_a_closed_port(self):
        # Find a free port, then immediately close it so nothing is listening.
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        free_port = probe.getsockname()[1]
        probe.close()

        peers = discover_voice_peers(subnet_hosts=["127.0.0.1"], port_range=(free_port, free_port))
        self.assertNotIn(("127.0.0.1", free_port), peers)

    def test_scans_a_small_range_and_returns_only_live_ports(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(1)
        try:
            peers = discover_voice_peers(subnet_hosts=["127.0.0.1"], port_range=(port - 2, port + 2))
            self.assertEqual(peers, [("127.0.0.1", port)])
        finally:
            srv.close()


if __name__ == "__main__":
    unittest.main()
