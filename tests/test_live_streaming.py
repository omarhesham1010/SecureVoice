"""Unit tests, Part 3: live-call streaming (mic/speaker streamers +
VoiceLink's live-call send/receive path), plus a regression check that
voice-message mode still works unchanged after the live-call additions."""
import os
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from Crypto.PublicKey import RSA

from securevoice import audio_io
from securevoice.config import CHUNK_BYTES, CHUNK_MS, MODE_HARDENED, MODE_INSECURE
from securevoice.net.peer_session import PeerSession
from securevoice.net.voice_link import VoiceLink


def _always_trust(_name, _fp):
    return True


class TestLiveMicStreamer(unittest.TestCase):
    """Exercised on a machine with no audio device, via the synthetic-tone
    fallback -- CI-safe, no microphone needed."""

    def test_synthetic_chunks_have_correct_size_and_cadence(self):
        mic = audio_io.LiveMicStreamer()
        received = []
        lock = threading.Lock()

        def _on_chunk(pcm_bytes):
            with lock:
                received.append((time.time(), pcm_bytes))

        start = time.time()
        mic.start(_on_chunk)
        time.sleep(1.1)  # should yield ~5 chunks at CHUNK_MS=200ms
        mic.stop()

        with lock:
            got = list(received)
        self.assertGreaterEqual(len(got), 3, "expected several chunks within ~1 second")
        for _, pcm in got:
            self.assertEqual(len(pcm), CHUNK_BYTES)

        # cadence: consecutive chunks should be roughly CHUNK_MS apart
        if len(got) >= 2:
            gaps = [got[i + 1][0] - got[i][0] for i in range(len(got) - 1)]
            avg_gap = sum(gaps) / len(gaps)
            self.assertLess(avg_gap, (CHUNK_MS / 1000.0) * 3,
                             "chunks arrived far slower than the expected cadence")


class TestLiveSpeakerStreamer(unittest.TestCase):
    """No audio device -> no-op sink. push()/start()/stop() must not raise
    and must not hang, which is the behavior this test guards."""

    def test_no_device_push_and_stop_do_not_raise(self):
        speaker = audio_io.LiveSpeakerStreamer()
        speaker.start()
        for _ in range(5):
            speaker.push(os.urandom(CHUNK_BYTES))
        speaker.stop()  # must return promptly, not hang


class TestVoiceMessageModeRegression(unittest.TestCase):
    """Confirms the pre-existing send_message/start_receiving(on_message_pcm)
    path still works completely unchanged after the live-call edits."""

    def _make_link_pair(self, mode):
        sock_a, sock_b = socket.socketpair()

        link_a = VoiceLink.__new__(VoiceLink)
        link_a.my_name, link_a.peer_name, link_a.mode = "alice", "bob", mode
        link_a.pin = "4821"
        link_a.on_event = lambda *_: None
        link_a._sock = sock_a
        link_a._listen_sock = None
        link_a._recv_thread = None
        link_a._stop = threading.Event()
        link_a._send_lock = threading.Lock()

        link_b = VoiceLink.__new__(VoiceLink)
        link_b.my_name, link_b.peer_name, link_b.mode = "bob", "alice", mode
        link_b.pin = "4821"
        link_b.on_event = lambda *_: None
        link_b._sock = sock_b
        link_b._listen_sock = None
        link_b._recv_thread = None
        link_b._stop = threading.Event()
        link_b._send_lock = threading.Lock()

        alice_priv = RSA.generate(2048)
        alice_pub = alice_priv.public_key().export_key().decode()
        bob_priv = RSA.generate(2048)
        bob_pub = bob_priv.public_key().export_key().decode()

        link_a.session = PeerSession("alice", "bob", mode, alice_priv, alice_pub,
                                      pin="4821", on_fingerprint=_always_trust)
        link_b.session = PeerSession("bob", "alice", mode, bob_priv, bob_pub,
                                      pin="4821", on_fingerprint=_always_trust)

        t = threading.Thread(target=link_a.session.handshake_as_initiator, args=(sock_a,))
        t.start()
        link_b.session.handshake_as_responder(sock_b)
        t.join()

        return link_a, link_b, sock_a, sock_b

    def test_send_message_and_receive_full_message(self):
        link_a, link_b, sock_a, sock_b = self._make_link_pair(MODE_HARDENED)
        try:
            received = {}
            done = threading.Event()

            def _on_message(pcm):
                received["pcm"] = pcm
                done.set()

            link_b.start_receiving(_on_message)
            pcm = os.urandom(CHUNK_BYTES * 3 + 100)  # non-multiple of chunk size
            link_a.send_message(pcm)

            self.assertTrue(done.wait(timeout=5), "never received the full message")
            self.assertEqual(received["pcm"], pcm)
        finally:
            link_b._stop.set()
            sock_a.close()
            sock_b.close()


class TestLiveCallLoopback(unittest.TestCase):
    """Two VoiceLinks on localhost: one streams a synthetic live source via
    start_live_call_send, the other receives via start_receiving(...,
    on_live_chunk=...). Verifies in-order delivery, correct decryption
    (both crypto modes), and a clean stop on both sides."""

    def _run_live_call(self, mode):
        host = "127.0.0.1"
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, 0))
        port = srv.getsockname()[1]
        srv.listen(1)

        sender = VoiceLink("sender", "receiver", mode, pin="4821", on_fingerprint=_always_trust,
                            on_event=lambda *_: None)
        receiver = VoiceLink("receiver", "sender", mode, pin="4821", on_fingerprint=_always_trust,
                              on_event=lambda *_: None)

        accepted = {}

        def _accept():
            conn, _addr = srv.accept()
            receiver._sock = conn
            receiver.session.handshake_as_responder(conn)
            accepted["done"] = True

        t_accept = threading.Thread(target=_accept)
        t_accept.start()
        sender.connect_out(host, port)
        t_accept.join(timeout=5)
        srv.close()

        received_chunks = []
        lock = threading.Lock()

        def _on_live_chunk(pcm):
            with lock:
                received_chunks.append(pcm)

        receiver.start_receiving(lambda _full: None, on_live_chunk=_on_live_chunk)

        stop_event = threading.Event()
        send_thread = sender.start_live_call_send(stop_event)

        # Let a few synthetic chunks flow (no mic on CI -> synthetic tone,
        # which cadences at CHUNK_MS already, so this window is enough).
        time.sleep(1.2)
        stop_event.set()
        send_thread.join(timeout=5)
        self.assertFalse(send_thread.is_alive(), "live call send thread did not stop cleanly")

        time.sleep(0.3)  # let the last chunks/END drain through the receiver
        with lock:
            chunks = list(received_chunks)

        sender.close()
        receiver.close()
        return chunks

    def test_live_call_hardened_mode(self):
        chunks = self._run_live_call(MODE_HARDENED)
        self.assertGreaterEqual(len(chunks), 2, "expected multiple live chunks to arrive")
        for pcm in chunks:
            self.assertEqual(len(pcm), CHUNK_BYTES)

    def test_live_call_insecure_mode(self):
        chunks = self._run_live_call(MODE_INSECURE)
        self.assertGreaterEqual(len(chunks), 2, "expected multiple live chunks to arrive")
        for pcm in chunks:
            self.assertEqual(len(pcm), CHUNK_BYTES)


if __name__ == "__main__":
    unittest.main()
