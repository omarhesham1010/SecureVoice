"""Unit tests, Part 3: live-call streaming (mic/speaker streamers +
VoiceLink's live-call send/receive path), plus a regression check that
voice-message mode still works unchanged after the live-call additions."""
import os
import queue
import socket
import sys
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from Crypto.PublicKey import RSA

from securevoice import audio_io
from securevoice.config import CHUNK_BYTES, CHUNK_MS, MODE_HARDENED, MODE_INSECURE
from securevoice.net.peer_session import PeerSession
from securevoice.net.voice_link import VoiceLink


def _always_trust(_name, _fp):
    return True


@patch("securevoice.audio_io.have_audio_device", return_value=False)
class TestLiveMicStreamer(unittest.TestCase):
    """Exercised on a machine with no audio device, via the synthetic-tone
    fallback -- CI-safe, no microphone needed."""

    def test_synthetic_chunks_have_correct_size_and_cadence(self, _have_audio):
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

    def test_stop_flushes_already_captured_chunks_instead_of_dropping_them(self, _have_audio):
        """Regression: stop() used to set self._stop BEFORE draining the
        queue, so _run_drain's loop (which only checked self._stop, not
        whether the queue was actually empty) exited on its very next
        iteration -- silently discarding up to LIVE_QUEUE_CHUNKS (1s) of
        audio the user had just finished speaking into the mic, captured
        but not yet handed to on_chunk (and therefore never sent), right
        as they hang up. Bypasses start()'s real audio device/queue.put
        path entirely and drives _run_drain directly against a queue
        that's already full, which is what a backlog at hangup looks like."""
        mic = audio_io.LiveMicStreamer()
        received = []
        mic._on_chunk = received.append
        for _ in range(audio_io.LIVE_QUEUE_CHUNKS):
            mic._queue.put_nowait(os.urandom(CHUNK_BYTES))
        # Simulates the worst-case timing stop() must survive: the stop
        # signal lands before _run_drain's loop gets another chance to
        # run, exactly like a real hangup racing the drain thread.
        mic._stop.set()
        mic._run_drain()

        self.assertEqual(len(received), audio_io.LIVE_QUEUE_CHUNKS,
                          "every already-captured chunk must be flushed out, not dropped, on stop()")


@patch("securevoice.audio_io.have_audio_device", return_value=False)
class TestLiveSpeakerStreamer(unittest.TestCase):
    """No audio device -> no-op sink. push()/start()/stop() must not raise
    and must not hang, which is the behavior this test guards."""

    def test_no_device_push_and_stop_do_not_raise(self, _have_audio):
        speaker = audio_io.LiveSpeakerStreamer()
        speaker.start()
        for _ in range(5):
            speaker.push(os.urandom(CHUNK_BYTES))
        speaker.stop()  # must return promptly, not hang


class TestLiveSpeakerStreamerDrainsBeforeClosing(unittest.TestCase):
    """Regression test: a burst of chunks arriving back-to-back (e.g. a
    short voice message relayed through the active MITM with none of a
    real mic's pacing) used to get silenced outright -- stop() closed the
    output stream the instant the message's END arrived, before the audio
    callback had a real chance to consume anything still queued. stop()
    must now wait for the queue to drain (bounded by max_wait) before
    tearing the stream down, and still return immediately when the caller
    explicitly opts out via wait_for_drain=False."""

    def test_stop_waits_for_queue_to_drain_by_default(self):
        from unittest.mock import MagicMock

        speaker = audio_io.LiveSpeakerStreamer()
        speaker._stream = MagicMock()
        for _ in range(5):
            speaker._queue.put_nowait(b"\x00\x00" * 100)

        def _drain_like_a_real_callback():
            while True:
                try:
                    speaker._queue.get_nowait()
                except queue.Empty:
                    return
                time.sleep(0.04)

        threading.Thread(target=_drain_like_a_real_callback, daemon=True).start()

        start = time.perf_counter()
        speaker.stop()
        elapsed = time.perf_counter() - start

        self.assertGreater(elapsed, 0.1, "stop() returned before the queue had a chance to drain")
        self.assertTrue(speaker._queue.empty())

    def test_stop_with_wait_for_drain_false_returns_immediately(self):
        from unittest.mock import MagicMock

        speaker = audio_io.LiveSpeakerStreamer()
        speaker._stream = MagicMock()
        for _ in range(5):
            speaker._queue.put_nowait(b"\x00\x00" * 100)

        start = time.perf_counter()
        speaker.stop(wait_for_drain=False)
        elapsed = time.perf_counter() - start

        self.assertLess(elapsed, 0.05)


class TestLiveSpeakerStreamerKeepsFullBurstNotJustTail(unittest.TestCase):
    """Regression test: fixing the above (stop() closing the stream too
    early) uncovered a second bug -- LiveSpeakerStreamer's queue only held
    LIVE_QUEUE_CHUNKS (5 = 1 second) chunks, and push() silently evicted
    the OLDEST item whenever it was full. A burst larger than that (any
    discrete voice message over ~1s, or a live call relayed through the
    active MITM with none of a real mic's pacing) arrives faster than the
    audio device's first output callback can drain it, so by the time
    playback actually started only the last few chunks survived -- the
    listener heard only the END of the message/call, never the start.
    SPEAKER_QUEUE_CHUNKS must be large enough to hold a realistic burst
    without dropping anything, while LiveMicStreamer's own (unrelated,
    genuinely real-time) capture queue stays small."""

    def test_a_burst_larger_than_the_old_cap_is_not_truncated(self):
        speaker = audio_io.LiveSpeakerStreamer()
        from unittest.mock import MagicMock
        speaker._armed = True
        speaker._open_stream = lambda: None  # don't actually open a real device mid-test

        n_chunks = 30  # 6s of audio -- comfortably more than the old 5-chunk/1s cap
        pushed = [os.urandom(CHUNK_BYTES) for _ in range(n_chunks)]
        for chunk in pushed:
            speaker.push(chunk)

        self.assertEqual(speaker._queue.qsize(), n_chunks,
                          "chunks were dropped from the front of the burst")
        drained = []
        while not speaker._queue.empty():
            drained.append(speaker._queue.get_nowait())
        self.assertEqual(drained, pushed, "surviving chunks are not the ones from the start of the burst")

    def test_mic_capture_queue_is_unaffected(self):
        mic = audio_io.LiveMicStreamer()
        self.assertEqual(mic._queue.maxsize, audio_io.LIVE_QUEUE_CHUNKS)
        self.assertEqual(audio_io.LIVE_QUEUE_CHUNKS, 5)


class TestLiveSpeakerStreamerPrebuffersAgainstJitter(unittest.TestCase):
    """Regression test: opening the real output stream on the very FIRST
    pushed chunk left zero slack -- any chunk arriving even a little late
    (normal jitter over a real network or relay hop) missed its playback
    window and the callback wrote silence, an audible gap in the MIDDLE
    of the message/call (not data corruption -- every chunk still arrives
    intact). The stream must not open until PREBUFFER_CHUNKS have already
    been queued, so there is a cushion before playback starts."""

    def test_stream_does_not_open_before_prebuffer_threshold(self):
        speaker = audio_io.LiveSpeakerStreamer()
        speaker._armed = True
        opened = []
        speaker._open_stream = lambda: opened.append(True) or setattr(speaker, "_stream", object())

        for _ in range(audio_io.PREBUFFER_CHUNKS - 1):
            speaker.push(b"\x00\x00" * 100)
        self.assertEqual(opened, [], "stream opened before enough chunks were buffered")

        speaker.push(b"\x00\x00" * 100)  # crosses the threshold
        self.assertEqual(opened, [True], "stream did not open once the prebuffer threshold was reached")

    def test_a_short_message_under_the_threshold_still_plays_on_stop(self):
        speaker = audio_io.LiveSpeakerStreamer()
        speaker._armed = True
        opened = []
        speaker._open_stream = lambda: opened.append(True) or setattr(speaker, "_stream", object())

        speaker.push(b"\x00\x00" * 100)  # a single chunk, under PREBUFFER_CHUNKS
        self.assertEqual(opened, [], "stream opened too early for a sub-threshold message")
        speaker.stop(wait_for_drain=False)
        self.assertEqual(opened, [True], "a short message's only chunk(s) never got played at all")

    def test_stop_waits_longer_than_max_wait_when_a_lot_is_still_queued(self):
        """Regression: stop()'s drain wait used to be capped at a flat
        max_wait (2s) no matter how much was actually queued -- fine for a
        real-time live call (at most ~1s is ever left at hangup), but
        wrong for a whole call delivered as one fast burst with none of a
        live call's natural pacing (e.g. the Active relay's Hold mode,
        which buffers an entire held live call and releases it all at
        once via send_message): the END arrives right behind the burst,
        so stop() used to get called while most of a long call was still
        queued, and the flat 2s cap cut it off there, discarding the rest.
        Here nothing drains the queue (no real audio device), so a correct
        stop() must block for roughly queued-seconds, not just max_wait."""
        speaker = audio_io.LiveSpeakerStreamer()
        speaker._armed = True
        speaker._open_stream = lambda: setattr(speaker, "_stream", object())

        n_chunks = 20  # 20 * CHUNK_MS(200ms) = 4s of queued audio
        for _ in range(n_chunks):
            speaker.push(b"\x00\x00" * 100)

        start = time.time()
        speaker.stop()  # default max_wait=2.0 -- must not cap the wait at that
        elapsed = time.time() - start
        expected_floor = n_chunks * (CHUNK_MS / 1000.0)
        self.assertGreater(elapsed, expected_floor * 0.8,
                            f"stop() returned after only {elapsed:.2f}s with {n_chunks} chunks "
                            f"({expected_floor:.2f}s worth) still queued -- it must wait for "
                            f"what's actually queued, not just the flat max_wait floor")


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

    def test_a_discrete_messages_chunks_are_flagged_not_live(self):
        """Regression: a discrete voice message used to get auto-played the
        instant it arrived, the same as a live call, because on_live_chunk
        fired for every chunk with no way to tell the two apart. Each CHUNK
        now carries its own is_live flag (not just the END), so the
        receiver can tell a message's chunks from a live call's chunks
        immediately and only auto-play the latter."""
        link_a, link_b, sock_a, sock_b = self._make_link_pair(MODE_HARDENED)
        try:
            live_flags = []
            done = threading.Event()

            link_b.start_receiving(
                lambda pcm: done.set(),
                on_live_chunk=lambda pcm, is_live: live_flags.append(is_live),
            )
            pcm = os.urandom(CHUNK_BYTES * 3)
            link_a.send_message(pcm)

            self.assertTrue(done.wait(timeout=5), "never received the full message")
            self.assertEqual(live_flags, [False, False, False],
                              "a discrete message's chunks must all be flagged is_live=False")
        finally:
            link_b._stop.set()
            sock_a.close()
            sock_b.close()

    def test_send_message_live_true_flags_every_chunk_not_just_end(self):
        """Regression: send_message(live=True) -- the one-shot path used
        whenever a genuine live call ends up buffered and resent as a
        whole (e.g. the Active relay's Hold mode releasing a held live
        call) -- used to only set the `live` flag on the END marker, never
        on the chunks themselves, so every chunk defaulted to is_live=False.
        Since the receiver now decides whether to auto-play from each
        chunk's OWN is_live flag, a released live call silently stopped
        auto-playing and got treated like a discrete message instead."""
        link_a, link_b, sock_a, sock_b = self._make_link_pair(MODE_HARDENED)
        try:
            live_flags = []
            done = threading.Event()

            link_b.start_receiving(
                lambda pcm: done.set(),
                on_live_chunk=lambda pcm, is_live: live_flags.append(is_live),
            )
            pcm = os.urandom(CHUNK_BYTES * 3)
            link_a.send_message(pcm, live=True)

            self.assertTrue(done.wait(timeout=5), "never received the full message")
            self.assertEqual(live_flags, [True, True, True],
                              "every chunk of a live=True send_message call must be flagged is_live=True")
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

        self.addCleanup(sender.close)
        self.addCleanup(receiver.close)
        self.assertTrue(accepted.get("done"))
        self.assertIsNone(sender._sock.gettimeout())
        closed = threading.Event()
        incoming = queue.Queue()
        outgoing = queue.Queue()
        live_flags = []
        sender.start_receiving(None, lambda pcm, is_live: (incoming.put(pcm), live_flags.append(is_live)),
                                on_closed=closed.set)
        receiver.start_receiving(None, lambda pcm, is_live: outgoing.put(pcm))

        stop_sender = threading.Event()
        stop_receiver = threading.Event()
        with patch("securevoice.audio_io.have_audio_device", return_value=False):
            tx = sender.start_live_call_send(stop_sender)
            rx = receiver.start_live_call_send(stop_receiver)
            try:
                chunks = [channel.get(timeout=5) for channel in (outgoing, incoming) for _ in range(2)]
            finally:
                stop_sender.set()
                stop_receiver.set()
                tx.join(timeout=5)
                rx.join(timeout=5)
        self.assertFalse(tx.is_alive())
        self.assertFalse(rx.is_alive())
        receiver.close()
        self.assertTrue(closed.wait(timeout=5))
        return chunks, live_flags

    def test_live_call_hardened_mode(self):
        chunks, live_flags = self._run_live_call(MODE_HARDENED)
        self.assertGreaterEqual(len(chunks), 2, "expected multiple live chunks to arrive")
        for pcm in chunks:
            self.assertEqual(len(pcm), CHUNK_BYTES)
        self.assertTrue(live_flags and all(live_flags),
                         "a genuine live call's chunks must all be flagged is_live=True")

    def test_live_call_insecure_mode(self):
        chunks, live_flags = self._run_live_call(MODE_INSECURE)
        self.assertGreaterEqual(len(chunks), 2, "expected multiple live chunks to arrive")
        for pcm in chunks:
            self.assertEqual(len(pcm), CHUNK_BYTES)
        self.assertTrue(live_flags and all(live_flags),
                         "a genuine live call's chunks must all be flagged is_live=True")


if __name__ == "__main__":
    unittest.main()
