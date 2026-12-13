"""Unit tests, Part 3: the attack/cryptanalysis tooling itself, so the
demo scripts used live in the discussion are not untested code."""
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from Crypto.Cipher import DES

from securevoice.attacks.bruteforce import brute_force_weak_pin, estimate_real_des_time
from securevoice.attacks.passive import (
    load_capture, key_exposure_scan, entropy_report, ecb_pattern_scan, traffic_analysis_report,
    decrypt_captured_message, list_capture_items,
)
from securevoice.crypto.kdf import derive_weak_des_key
from securevoice.net.framing import b64e
from securevoice.net.relay_active import ActiveKeySubRelay
from securevoice.net.relay_transparent import TransparentRelay
from securevoice.net.voice_link import VoiceLink
from securevoice.config import CHUNK_BYTES, MODE_HARDENED, MODE_INSECURE


def _always_trust(_name, _fp):
    return True


def _free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class TestBruteForce(unittest.TestCase):
    def test_finds_known_pin_quickly(self):
        pin = "0931"
        block = b"VOICEMSG"
        ct = DES.new(derive_weak_des_key(pin), DES.MODE_ECB).encrypt(block)
        result = brute_force_weak_pin(ct, known_plaintext_prefix=b"VOICE")
        self.assertTrue(result.found)
        self.assertEqual(result.pin, pin)
        self.assertLess(result.seconds, 5.0)

    def test_extrapolation_is_much_larger_than_demo(self):
        extrap = estimate_real_des_time(keys_per_second=50_000)
        self.assertGreater(extrap["real_des_keyspace"], 10_000)       # the demo keyspace
        self.assertGreater(extrap["single_core_years"], 1000)          # real DES is not feasible on one core

    def test_verify_callback_rejects_a_false_positive_and_keeps_searching(self):
        """Regression test: the known-plaintext prefix used throughout this
        project (b"\\x00\\x00", 2 bytes of leading silence) only rules out 1
        in 65536 wrong keys. Across a 10**WEAK_PIN_DIGITS search, some wrong
        PIN earlier than the real one matching those same 2 bytes by pure
        chance is expected a meaningful fraction of the time -- without a
        way to reject it, the caller would wrongly stop on that false
        positive instead of the real pin. `verify` must reject it and keep
        searching until it finds a pin that ALSO passes verification."""
        real_pin = "0931"
        block = b"VOICEMSG"
        ct = DES.new(derive_weak_des_key(real_pin), DES.MODE_ECB).encrypt(block)

        # A verify that only accepts the real pin -- simulates every wrong
        # candidate whose first 2 bytes happen to coincidentally match
        # being rejected by a deeper check (e.g. full-message unpad).
        result = brute_force_weak_pin(ct, known_plaintext_prefix=b"VO", verify=lambda pin: pin == real_pin)
        self.assertTrue(result.found)
        self.assertEqual(result.pin, real_pin)

    def test_verify_callback_returning_always_false_means_not_found(self):
        pin = "0931"
        ct = DES.new(derive_weak_des_key(pin), DES.MODE_ECB).encrypt(b"VOICEMSG")
        result = brute_force_weak_pin(ct, known_plaintext_prefix=b"VO", verify=lambda _pin: False)
        self.assertFalse(result.found)


class TestPassiveAnalysis(unittest.TestCase):
    def _write_capture(self, records):
        fd, path = tempfile.mkstemp(suffix=".jsonl")
        os.close(fd)
        with open(path, "w", encoding="utf-8") as f:
            for r in records:
                f.write(json.dumps(r) + "\n")
        return path

    def test_key_exposure_found_in_insecure_capture(self):
        records = [{"type": "KEYX", "mode": "insecure", "dir": "a2b", "t": 0.0, "aes_key": b64e(b"x" * 32)}]
        path = self._write_capture(records)
        try:
            loaded = load_capture(path)
            findings = key_exposure_scan(loaded)
            self.assertEqual(len(findings), 1)
        finally:
            os.remove(path)

    def test_no_key_exposure_in_hardened_capture(self):
        records = [{"type": "KEYX", "mode": "hardened", "dir": "a2b", "t": 0.0, "wrapped": "abc==", "sig": "def=="}]
        path = self._write_capture(records)
        try:
            findings = key_exposure_scan(load_capture(path))
            self.assertEqual(len(findings), 0)
        finally:
            os.remove(path)

    def test_ecb_mode_shows_repeated_blocks_for_silence(self):
        silence_block = b"\x00" * 16
        ct_records = [{"type": "CHUNK", "dir": "a2b", "ct": b64e(silence_block * 4)} for _ in range(20)]
        path = self._write_capture(ct_records)
        try:
            scan = ecb_pattern_scan(load_capture(path), direction="a2b")
            self.assertGreater(scan["repeat_ratio"], 0.9)  # every block is identical -> almost all "repeated"
        finally:
            os.remove(path)

    def test_cbc_random_blocks_show_no_repeats(self):
        import os as _os
        ct_records = [{"type": "CHUNK", "dir": "a2b", "ct": b64e(_os.urandom(64))} for _ in range(20)]
        path = self._write_capture(ct_records)
        try:
            scan = ecb_pattern_scan(load_capture(path), direction="a2b")
            self.assertLess(scan["repeat_ratio"], 0.05)
        finally:
            os.remove(path)

    def test_entropy_of_random_bytes_is_high(self):
        import os as _os
        ct_records = [{"type": "CHUNK", "dir": "a2b", "ct": b64e(_os.urandom(256))} for _ in range(10)]
        path = self._write_capture(ct_records)
        try:
            report = entropy_report(load_capture(path), direction="a2b")
            self.assertGreater(report.mean_entropy, 7.0)  # close to the max of 8.0 bits/byte
        finally:
            os.remove(path)

    def test_traffic_analysis_recovers_message_count_and_duration_without_decrypting(self):
        # Two messages on a2b: 5 chunks (=1.0s at CHUNK_MS=200) then 10 chunks (=2.0s),
        # with a 3s gap between them -- none of this needs the ciphertext at all.
        records = (
            [{"type": "CHUNK", "dir": "a2b", "t": float(i)} for i in range(5)]
            + [{"type": "END", "dir": "a2b", "t": 5.0}]
            + [{"type": "CHUNK", "dir": "a2b", "t": 8.0 + i} for i in range(10)]
            + [{"type": "END", "dir": "a2b", "t": 18.0}]
        )
        path = self._write_capture(records)
        try:
            report = traffic_analysis_report(load_capture(path), direction="a2b")
            self.assertEqual(report.n_messages, 2)
            self.assertAlmostEqual(report.message_durations_s[0], 1.0, places=3)
            self.assertAlmostEqual(report.message_durations_s[1], 2.0, places=3)
            self.assertEqual(len(report.inter_message_gaps_s), 1)
            self.assertAlmostEqual(report.inter_message_gaps_s[0], 13.0, places=3)
        finally:
            os.remove(path)

    def test_traffic_analysis_ignores_other_direction(self):
        records = [{"type": "CHUNK", "dir": "b2a", "t": 0.0}, {"type": "END", "dir": "b2a", "t": 1.0}]
        path = self._write_capture(records)
        try:
            report = traffic_analysis_report(load_capture(path), direction="a2b")
            self.assertEqual(report.n_messages, 0)
        finally:
            os.remove(path)


class TestMitmListenButton(unittest.TestCase):
    """ActiveKeySubRelay.play_last() -- no sockets needed, the constructor
    doesn't open any network connection until .run() is called."""

    def test_play_last_false_when_nothing_intercepted_yet(self):
        relay = ActiveKeySubRelay("127.0.0.1", 0, 0, MODE_HARDENED, on_event=lambda *a: None)
        self.assertIsNone(relay.last_pcm)
        self.assertFalse(relay.play_last())

    def test_play_last_true_after_a_message_was_decrypted(self):
        relay = ActiveKeySubRelay("127.0.0.1", 0, 0, MODE_HARDENED, on_event=lambda *a: None)
        relay.last_pcm = b"\x00\x01" * 100
        relay.last_label = "A->B"
        self.assertTrue(relay.play_last())  # headless CI: play_pcm() is a safe no-op, listening works on real audio HW


class TestActiveRelayForwardsRealVoice(unittest.TestCase):
    """Requirement 3: with substitute_path=None (default), the receiver must
    get the sender's REAL decrypted audio, not substituted/garbled audio."""

    def test_default_active_relay_forwards_unmodified_real_audio(self):
        mode = MODE_HARDENED
        receiver_port = _free_port()
        relay_listen_port = _free_port()

        receiver = VoiceLink("recv_e2e", "mitm", mode, on_fingerprint=_always_trust, on_event=lambda *_: None)
        received = {}
        done = threading.Event()

        def _accept_and_receive():
            receiver.listen_and_accept("127.0.0.1", receiver_port)
            receiver.start_receiving(lambda pcm: (received.setdefault("pcm", pcm), done.set()))

        t_recv = threading.Thread(target=_accept_and_receive, daemon=True)
        t_recv.start()
        import time
        time.sleep(0.2)  # let the receiver's listen socket bind before the relay dials out to it

        relay = ActiveKeySubRelay("127.0.0.1", receiver_port, relay_listen_port, mode,
                                   on_event=lambda *_: None, on_fingerprint=lambda *_: True)
        self.assertIsNone(relay.substitute_path)  # default: no substitution
        t_relay = threading.Thread(target=relay.run, daemon=True)
        t_relay.start()

        sender = VoiceLink("send_e2e", "mitm", mode, on_fingerprint=_always_trust, on_event=lambda *_: None)
        # give the relay a moment to start listening before the sender dials in
        import time
        time.sleep(0.5)
        sender.connect_out("127.0.0.1", relay_listen_port)

        original_pcm = os.urandom(CHUNK_BYTES * 2 + 37)
        sender.send_message(original_pcm)

        self.assertTrue(done.wait(timeout=10), "receiver never got the message through the active relay")
        self.assertEqual(received["pcm"], original_pcm,
                          "receiver must hear the sender's REAL voice unmodified by default")

        sender.close()
        receiver.close()
        relay.close()


class TestActiveRelayLiveCallIsRealTime(unittest.TestCase):
    """Bug fix: the active relay used to only hook on_message_pcm, so a
    live call (chunks sent with no END until hangup) sat completely
    silent through the relay until the very end. Proves chunks now reach
    the far side (via on_live_chunk) WHILE the call is still in progress,
    before any END has been sent at all."""

    def test_live_chunks_arrive_before_end_is_sent(self):
        import time

        mode = MODE_HARDENED
        receiver_port = _free_port()
        relay_listen_port = _free_port()

        receiver = VoiceLink("recv_live", "mitm", mode, on_fingerprint=_always_trust, on_event=lambda *_: None)
        live_chunks_received = []

        def _accept_and_receive():
            receiver.listen_and_accept("127.0.0.1", receiver_port)
            receiver.start_receiving(None, on_live_chunk=lambda pcm, is_live: live_chunks_received.append(pcm))

        t_recv = threading.Thread(target=_accept_and_receive, daemon=True)
        t_recv.start()
        time.sleep(0.2)

        relay = ActiveKeySubRelay("127.0.0.1", receiver_port, relay_listen_port, mode,
                                   on_event=lambda *_: None, on_fingerprint=lambda *_: True)
        t_relay = threading.Thread(target=relay.run, daemon=True)
        t_relay.start()

        sender = VoiceLink("send_live", "mitm", mode, on_fingerprint=_always_trust, on_event=lambda *_: None)
        time.sleep(0.5)
        sender.connect_out("127.0.0.1", relay_listen_port)

        first_chunk = os.urandom(CHUNK_BYTES)
        second_chunk = os.urandom(CHUNK_BYTES)
        sender.send_chunk(first_chunk)

        # The whole point of the fix: this chunk must show up on the far
        # side WITHOUT an END ever being sent -- i.e. while the "call" is
        # still ongoing, not buffered until hangup.
        deadline = time.time() + 5
        while time.time() < deadline and not live_chunks_received:
            time.sleep(0.02)
        self.assertEqual(live_chunks_received, [first_chunk],
                          "first live chunk must be relayed in real time, before any END is sent")

        sender.send_chunk(second_chunk)
        deadline = time.time() + 5
        while time.time() < deadline and len(live_chunks_received) < 2:
            time.sleep(0.02)
        self.assertEqual(live_chunks_received, [first_chunk, second_chunk])

        sender.send_end(total_bytes=len(first_chunk) + len(second_chunk))

        sender.close()
        receiver.close()
        relay.close()


class TestDecryptCapturedMessage(unittest.TestCase):
    """Requirement 4: passive capture in insecure mode must yield the real
    decrypted audio, not just statistics, by chaining key_exposure_scan +
    brute_force_weak_pin + the real layered crypto's decrypt order."""

    def _run_message_through_transparent_relay(self, mode, pcm):
        receiver_port = _free_port()
        relay_listen_port = _free_port()

        relay = TransparentRelay(relay_listen_port, "127.0.0.1", receiver_port, on_event=lambda *_: None)
        relay.capture_passive = True
        t_relay = threading.Thread(target=relay.run_forever, daemon=True)
        t_relay.start()

        receiver = VoiceLink("recv_passive", "sender", mode, on_fingerprint=_always_trust, on_event=lambda *_: None)
        received_done = threading.Event()
        received = {}

        def _accept_and_receive():
            receiver.listen_and_accept("127.0.0.1", receiver_port)
            receiver.start_receiving(lambda full: (received.setdefault("pcm", full), received_done.set()))

        t_recv = threading.Thread(target=_accept_and_receive, daemon=True)
        t_recv.start()

        import time
        time.sleep(0.5)
        sender = VoiceLink("send_passive", "receiver", mode, on_fingerprint=_always_trust, on_event=lambda *_: None)
        sender.connect_out("127.0.0.1", relay_listen_port)
        sender.send_message(pcm)

        self.assertTrue(received_done.wait(timeout=10), "message never arrived at the real receiver")
        self.assertEqual(received["pcm"], pcm)  # sanity: the relay itself didn't corrupt anything

        time.sleep(0.3)  # let the capture file flush the trailing END record
        capture_path = relay._capture_path
        sender.close()
        receiver.close()
        relay.stop()
        return capture_path

    def test_decrypts_exact_original_pcm_in_insecure_mode(self):
        pcm = b"\x00\x00" + os.urandom(CHUNK_BYTES - 2)  # leading silence = the known-plaintext assumption
        capture_path = self._run_message_through_transparent_relay(MODE_INSECURE, pcm)
        try:
            recovered = decrypt_captured_message(capture_path, direction="a2b")
            self.assertIsNotNone(recovered, "should have decrypted real audio, not declined")
            self.assertEqual(recovered, pcm, "must recover the EXACT original PCM bytes, not noise")
        finally:
            if os.path.exists(capture_path):
                os.remove(capture_path)

    def test_declines_in_hardened_mode(self):
        pcm = b"\x00\x00" + os.urandom(CHUNK_BYTES - 2)
        capture_path = self._run_message_through_transparent_relay(MODE_HARDENED, pcm)
        try:
            recovered = decrypt_captured_message(capture_path, direction="a2b")
            self.assertIsNone(recovered, "hardened mode must decline, never produce garbage")
        finally:
            if os.path.exists(capture_path):
                os.remove(capture_path)

    def test_declines_on_corrupted_chunk_instead_of_crashing(self):
        """A capture with an exposed key but garbage ciphertext (truncated
        write, stale capture file, etc.) must make this function decline
        (None), same as the hardened-mode case, not raise an uncaught
        ValueError out of unpad() into the caller."""
        import base64
        import json
        import tempfile

        key_b64 = base64.b64encode(os.urandom(32)).decode()
        fd, path = tempfile.mkstemp(suffix=".jsonl")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(json.dumps({"type": "KEYX", "mode": "insecure", "dir": "a2b", "t": 0,
                                     "aes_key": key_b64}) + "\n")
                f.write(json.dumps({"type": "CHUNK", "dir": "a2b",
                                     "ct": base64.b64encode(os.urandom(16)).decode()}) + "\n")
            recovered = decrypt_captured_message(path, direction="a2b")
            self.assertIsNone(recovered)
        finally:
            os.remove(path)


class TestListenLive(unittest.TestCase):
    """New feature: TransparentRelay.listen_live decrypts+plays each chunk
    in real time WHILE it is being relayed (not just a saved-capture button
    afterward), and still forwards the untouched ciphertext either way."""

    def _run_message_through_relay(self, mode, pcm, listen_live=True):
        receiver_port = _free_port()
        relay_listen_port = _free_port()

        relay = TransparentRelay(relay_listen_port, "127.0.0.1", receiver_port, on_event=lambda *_: None)
        relay.listen_live = listen_live
        t_relay = threading.Thread(target=relay.run_forever, daemon=True)
        t_relay.start()

        receiver = VoiceLink("recv_live2", "sender", mode, on_fingerprint=_always_trust, on_event=lambda *_: None)
        received_done = threading.Event()
        received = {}

        def _accept_and_receive():
            receiver.listen_and_accept("127.0.0.1", receiver_port)
            receiver.start_receiving(lambda full: (received.setdefault("pcm", full), received_done.set()))

        t_recv = threading.Thread(target=_accept_and_receive, daemon=True)
        t_recv.start()
        time.sleep(0.5)

        sender = VoiceLink("send_live2", "receiver", mode, on_fingerprint=_always_trust, on_event=lambda *_: None)
        sender.connect_out("127.0.0.1", relay_listen_port)
        sender.send_message(pcm)

        self.assertTrue(received_done.wait(timeout=10), "message never arrived at the real receiver")
        self.assertEqual(received["pcm"], pcm,
                          "relay must still forward the untouched ciphertext regardless of listen_live")

        time.sleep(0.3)  # let the live-listen decode catch up with the last chunk(s)
        sender.close()
        receiver.close()
        relay.stop()
        return relay

    def test_insecure_mode_live_listen_recovers_real_pcm_while_relaying(self):
        pcm = b"\x00\x00" + os.urandom(CHUNK_BYTES - 2)  # leading silence = known-plaintext assumption
        relay = self._run_message_through_relay(MODE_INSECURE, pcm, listen_live=True)
        self.assertIsNotNone(relay._live_des_key["a2b"], "should have recovered the PIN-derived DES key live")
        self.assertEqual(relay.live_listen_pcm_played, len(pcm),
                          "every byte of the message should have been decrypted and pushed to the speaker "
                          "live, not just counted/logged")

    def test_hardened_mode_live_listen_is_an_honest_no_op(self):
        pcm = b"\x00\x00" + os.urandom(CHUNK_BYTES - 2)
        relay = self._run_message_through_relay(MODE_HARDENED, pcm, listen_live=True)
        self.assertIsNone(relay._live_aes_key["a2b"], "hardened KEYX never exposes a key to decrypt with")
        self.assertEqual(relay.live_listen_pcm_played, 0,
                          "must never produce fake/garbage audio in hardened mode")

    def test_listen_live_off_by_default_and_toggle_needs_no_reconnect(self):
        """The toggle must be changeable on a relay object already mid-run,
        the same way _sync_relay_options flips tamper/replay/drop live in
        the GUI -- no new relay/socket needed."""
        relay = TransparentRelay(0, "127.0.0.1", 0, on_event=lambda *_: None)
        self.assertFalse(relay.listen_live)
        relay.listen_live = True
        self.assertTrue(relay.listen_live)  # same object, no reconnect, no new relay instance


class TestCaptureFileConcurrentWritesDontCorrupt(unittest.TestCase):
    """Regression test: _pump() runs once per direction, each on its own
    thread, and both directions' _log_capture() calls write to the SAME
    shared capture file. Without a lock, two concurrent write() calls can
    interleave their bytes -- a buffered text stream's write() is not
    atomic across threads -- corrupting the JSONL (one line ending up as
    fragments of two different records glued together). That silently
    broke the known-plaintext DES-PIN brute force whenever it landed on a
    corrupted KEYX or CHUNK record: the intermittent "DES brute force just
    fails sometimes" flake."""

    def test_two_threads_logging_concurrently_produce_valid_jsonl(self):
        relay = TransparentRelay(0, "127.0.0.1", 0, on_event=lambda *_: None)
        path = relay._capture_path = tempfile.mktemp(suffix=".jsonl")
        relay._capture_file = open(path, "a", encoding="utf-8")
        try:
            n_per_thread = 200

            def _write_many(direction):
                for i in range(n_per_thread):
                    relay._log_capture(direction, {"type": "CHUNK", "seq": i, "ct": "x" * 200})

            t1 = threading.Thread(target=_write_many, args=("a2b",))
            t2 = threading.Thread(target=_write_many, args=("b2a",))
            t1.start(); t2.start()
            t1.join(); t2.join()
            relay._capture_file.close()

            with open(path, encoding="utf-8") as f:
                lines = f.readlines()
            self.assertEqual(len(lines), 2 * n_per_thread, "a write went missing or two writes merged into one line")
            for line in lines:
                json.loads(line)  # raises if a line is corrupted/interleaved
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_two_relays_built_in_the_same_second_get_different_capture_paths(self):
        relay1 = TransparentRelay(0, "127.0.0.1", 0, on_event=lambda *_: None)
        relay2 = TransparentRelay(0, "127.0.0.1", 0, on_event=lambda *_: None)
        self.assertNotEqual(relay1._capture_path, relay2._capture_path)


class TestPassiveCapturedItemsList(unittest.TestCase):
    """Ask #2: the passive-capture list must contain every relayed message
    AND live call, each independently playable (decrypt-if-possible), with
    honest "no key recovered" reporting in hardened mode -- not just the
    single "latest capture" button."""

    def _run_messages_through_relay(self, mode, pcms):
        receiver_port = _free_port()
        relay_listen_port = _free_port()

        relay = TransparentRelay(relay_listen_port, "127.0.0.1", receiver_port, on_event=lambda *_: None)
        relay.capture_passive = True
        t_relay = threading.Thread(target=relay.run_forever, daemon=True)
        t_relay.start()

        receiver = VoiceLink("recv_items", "sender", mode, on_fingerprint=_always_trust, on_event=lambda *_: None)
        received = []
        got = threading.Event()

        def _on_msg(full):
            received.append(full)
            if len(received) == len(pcms):
                got.set()

        def _accept_and_receive():
            receiver.listen_and_accept("127.0.0.1", receiver_port)
            receiver.start_receiving(_on_msg)

        t_recv = threading.Thread(target=_accept_and_receive, daemon=True)
        t_recv.start()
        time.sleep(0.5)

        sender = VoiceLink("send_items", "receiver", mode, on_fingerprint=_always_trust, on_event=lambda *_: None)
        sender.connect_out("127.0.0.1", relay_listen_port)
        for i, pcm in enumerate(pcms):
            sender.send_message(pcm)
            # Wait for THIS message's item to actually finalize (rather than a
            # fixed sleep) before sending the next one -- avoids flakiness
            # under system load, where a short fixed delay isn't always
            # enough for the relay thread to process the END and decrypt.
            deadline = time.time() + 10
            while time.time() < deadline and len(relay.captured_items) <= i:
                time.sleep(0.02)

        self.assertTrue(got.wait(timeout=10), "not every message arrived at the real receiver")
        time.sleep(0.3)

        sender.close()
        receiver.close()
        relay.stop()
        return relay

    def test_live_session_list_contains_every_message_and_is_playable_in_insecure_mode(self):
        pcm1 = b"\x00\x00" + os.urandom(CHUNK_BYTES - 2)
        pcm2 = b"\x00\x00" + os.urandom(CHUNK_BYTES * 2 - 2)
        relay = self._run_messages_through_relay(MODE_INSECURE, [pcm1, pcm2])
        items = relay.list_items()
        self.assertEqual(len(items), 2, "list must contain every relayed message, not just the latest")
        for it, expected in zip(items, [pcm1, pcm2]):
            self.assertTrue(it["decryptable"])
            self.assertEqual(relay.get_item_pcm(it["id"]), expected,
                              "selecting+playing item N must return item N's own decrypted PCM")

    def test_live_session_list_honestly_locked_in_hardened_mode(self):
        pcm = b"\x00\x00" + os.urandom(CHUNK_BYTES - 2)
        relay = self._run_messages_through_relay(MODE_HARDENED, [pcm])
        items = relay.list_items()
        self.assertEqual(len(items), 1)
        self.assertFalse(items[0]["decryptable"])
        self.assertIsNotNone(items[0]["reason"])
        self.assertIsNone(relay.get_item_pcm(items[0]["id"]), "must never fake playback in hardened mode")
        self.assertFalse(relay.play_item(items[0]["id"]))

    def test_disk_capture_file_items_match_decrypt_captured_message(self):
        """Browsing a PAST session's .jsonl file must recover the same exact
        audio decrypt_captured_message already proves correct for the
        'latest capture' button -- same crypto, just grouped per message."""
        pcm = b"\x00\x00" + os.urandom(CHUNK_BYTES - 2)
        relay = self._run_messages_through_relay(MODE_INSECURE, [pcm])
        capture_path = relay._capture_path
        try:
            items = list_capture_items(capture_path)
            self.assertEqual(len(items), 1)
            self.assertTrue(items[0]["decryptable"])
            self.assertEqual(items[0]["pcm"], pcm)
            self.assertEqual(items[0]["pcm"], decrypt_captured_message(capture_path, direction="a2b"))
        finally:
            if os.path.exists(capture_path):
                os.remove(capture_path)


class TestActiveRelayInterceptedItemsAndSubstitutionChoice(unittest.TestCase):
    """Ask #3: every intercepted message must be listed and playable on
    demand (always decryptable here, by design), and the per-message
    substitute_once mechanism must actually change what the receiver gets
    for exactly the next message, then revert to passthrough -- all live,
    no new connection/handshake."""

    def _wire_up(self, mode):
        receiver_port = _free_port()
        relay_listen_port = _free_port()

        receiver = VoiceLink("recv_sub", "mitm", mode, on_fingerprint=_always_trust, on_event=lambda *_: None)
        received = []
        got = threading.Event()

        def _on_msg(full):
            received.append(full)
            got.set()

        def _accept_and_receive():
            receiver.listen_and_accept("127.0.0.1", receiver_port)
            receiver.start_receiving(_on_msg)

        t_recv = threading.Thread(target=_accept_and_receive, daemon=True)
        t_recv.start()
        time.sleep(0.2)

        relay = ActiveKeySubRelay("127.0.0.1", receiver_port, relay_listen_port, mode,
                                   on_event=lambda *_: None, on_fingerprint=lambda *_: True)
        t_relay = threading.Thread(target=relay.run, daemon=True)
        t_relay.start()

        sender = VoiceLink("send_sub", "mitm", mode, on_fingerprint=_always_trust, on_event=lambda *_: None)
        time.sleep(0.5)
        sender.connect_out("127.0.0.1", relay_listen_port)
        return relay, sender, receiver, received, got

    def test_intercepted_items_list_grows_and_each_is_playable_on_demand(self):
        relay, sender, receiver, received, got = self._wire_up(MODE_HARDENED)
        pcm1 = os.urandom(CHUNK_BYTES + 12)
        sender.send_message(pcm1)
        self.assertTrue(got.wait(timeout=10))
        got.clear()

        items = relay.list_items()
        self.assertEqual(len(items), 1)
        self.assertEqual(relay.get_item_pcm(items[0]["id"]), pcm1,
                          "operator must be able to fetch the REAL original audio for a given intercepted item")
        self.assertTrue(relay.play_item(items[0]["id"]))

        pcm2 = os.urandom(CHUNK_BYTES + 22)
        sender.send_message(pcm2)
        self.assertTrue(got.wait(timeout=10))
        self.assertEqual(len(relay.list_items()), 2, "list must grow with every new intercepted message")

        sender.close(); receiver.close(); relay.close()

    def test_substitute_once_changes_only_the_next_message_then_reverts(self):
        import tempfile as _tempfile
        from securevoice import audio_io as _audio_io

        relay, sender, receiver, received, got = self._wire_up(MODE_HARDENED)

        fd, wav_path = _tempfile.mkstemp(suffix=".wav")
        os.close(fd)
        substitute_pcm = os.urandom(4000)
        _audio_io.save_wav(wav_path, substitute_pcm)
        try:
            # Choice (c): arm a pre-recorded wav for exactly the next message.
            relay.substitute_path = wav_path
            relay.substitute_once = True

            real_pcm_1 = os.urandom(CHUNK_BYTES + 5)
            sender.send_message(real_pcm_1)
            self.assertTrue(got.wait(timeout=10))
            got.clear()
            self.assertEqual(received[-1], substitute_pcm,
                              "receiver must get the substitute, not the real message, while armed")
            self.assertIsNone(relay.substitute_path, "one-shot substitution must disarm itself after one message")
            self.assertFalse(relay.substitute_once)

            # Choice (a): next message, with no connection/handshake, is unmodified again.
            real_pcm_2 = os.urandom(CHUNK_BYTES + 6)
            sender.send_message(real_pcm_2)
            self.assertTrue(got.wait(timeout=10))
            self.assertEqual(received[-1], real_pcm_2, "after the one-shot is consumed, must forward real audio")

            # The intercepted-items list keeps the real original for both messages,
            # even the one that was substituted -- the operator can still listen to it.
            items = relay.list_items()
            self.assertEqual(len(items), 2)
            self.assertEqual(relay.get_item_pcm(items[0]["id"]), real_pcm_1,
                              "the ORIGINAL must remain listenable even though it was substituted on the wire")
        finally:
            os.remove(wav_path)
            sender.close(); receiver.close(); relay.close()


if __name__ == "__main__":
    unittest.main()
