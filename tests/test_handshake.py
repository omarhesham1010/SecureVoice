"""Unit tests, Part 2: framing + the full handshake/session, run over a
real loopback TCP socket pair (socket.socketpair()) so this exercises the
exact send_msg/recv_msg + PeerSession code the live demo uses -- just
without needing two separate laptops."""
import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from Crypto.PublicKey import RSA

from securevoice.config import MODE_HARDENED, MODE_INSECURE
from securevoice.net.framing import send_msg, recv_msg
from securevoice.net.peer_session import PeerSession


def _fresh_identity():
    priv = RSA.generate(2048)
    pub_pem = priv.public_key().export_key().decode()
    return priv, pub_pem


def _always_trust(_name, _fp):
    return True


class TestFraming(unittest.TestCase):
    def test_send_recv_roundtrip(self):
        a, b = socket.socketpair()
        try:
            send_msg(a, {"type": "HELLO", "x": 123, "s": "hello world"})
            msg = recv_msg(b)
            self.assertEqual(msg, {"type": "HELLO", "x": 123, "s": "hello world"})
        finally:
            a.close(); b.close()

    def test_multiple_messages_in_order(self):
        a, b = socket.socketpair()
        try:
            for i in range(5):
                send_msg(a, {"type": "CHUNK", "seq": i})
            for i in range(5):
                self.assertEqual(recv_msg(b)["seq"], i)
        finally:
            a.close(); b.close()


class TestHandshakeAndAudioStream(unittest.TestCase):
    def _run_pair(self, mode, pin="4821"):
        sock_a, sock_b = socket.socketpair()
        alice_priv, alice_pub = _fresh_identity()
        bob_priv, bob_pub = _fresh_identity()

        session_a = PeerSession("alice", "bob", mode, alice_priv, alice_pub, pin=pin, on_fingerprint=_always_trust)
        session_b = PeerSession("bob", "alice", mode, bob_priv, bob_pub, pin=pin, on_fingerprint=_always_trust)

        result = {}

        def _initiator():
            result["a_keys"] = session_a.handshake_as_initiator(sock_a)

        t = threading.Thread(target=_initiator)
        t.start()
        result["b_keys"] = session_b.handshake_as_responder(sock_b)
        t.join()
        return sock_a, sock_b, session_a, session_b, result

    def test_hardened_handshake_shares_identical_keys(self):
        sock_a, sock_b, session_a, session_b, result = self._run_pair(MODE_HARDENED)
        try:
            self.assertEqual(result["a_keys"].aes_key, result["b_keys"].aes_key)
            self.assertEqual(result["a_keys"].des_key, result["b_keys"].des_key)
            self.assertEqual(result["a_keys"].hmac_key, result["b_keys"].hmac_key)
            self.assertTrue(session_a.fingerprint_trusted)
            self.assertTrue(session_b.fingerprint_trusted)
        finally:
            sock_a.close(); sock_b.close()

    def test_insecure_handshake_shares_identical_keys_via_shared_pin(self):
        sock_a, sock_b, session_a, session_b, result = self._run_pair(MODE_INSECURE, pin="7777")
        try:
            self.assertEqual(result["a_keys"].aes_key, result["b_keys"].aes_key)
            self.assertEqual(result["a_keys"].des_key, result["b_keys"].des_key)
        finally:
            sock_a.close(); sock_b.close()

    def test_full_duplex_chunk_exchange(self):
        sock_a, sock_b, session_a, session_b, _ = self._run_pair(MODE_HARDENED)
        try:
            pcm = os.urandom(6400)
            session_a.send_chunk(sock_a, pcm)
            seq, recovered = session_b.recv_chunk(sock_b)
            self.assertEqual(seq, 0)
            self.assertEqual(recovered, pcm)

            pcm2 = os.urandom(6400)
            session_b.send_chunk(sock_b, pcm2)
            seq2, recovered2 = session_a.recv_chunk(sock_a)
            self.assertEqual(seq2, 0)   # each direction has its own seq counter
            self.assertEqual(recovered2, pcm2)
        finally:
            sock_a.close(); sock_b.close()

    def test_mismatched_fingerprint_callback_is_invoked(self):
        sock_a, sock_b = socket.socketpair()
        alice_priv, alice_pub = _fresh_identity()
        bob_priv, bob_pub = _fresh_identity()
        seen = {}

        def _capture(name, fp):
            seen["name"] = name
            seen["fp"] = fp
            return False   # simulate: user says "fingerprint does NOT match"

        session_a = PeerSession("alice", "bob", MODE_HARDENED, alice_priv, alice_pub, on_fingerprint=_always_trust)
        session_b = PeerSession("bob", "alice", MODE_HARDENED, bob_priv, bob_pub, on_fingerprint=_capture)

        t = threading.Thread(target=session_a.handshake_as_initiator, args=(sock_a,))
        t.start()
        session_b.handshake_as_responder(sock_b)
        t.join()

        self.assertEqual(seen["name"], "alice")
        self.assertFalse(session_b.fingerprint_trusted)
        sock_a.close(); sock_b.close()


if __name__ == "__main__":
    unittest.main()
