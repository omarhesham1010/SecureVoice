"""Transparent (byte/message-level) MITM relay.

The real Sender is told to connect to *this* laptop's IP instead of the
real Receiver's; this relay then opens its own outgoing connection to the
real Receiver and shuttles messages between the two sockets. It never
touches the cryptography -- which is exactly how a network-layer attacker
(a rogue Wi-Fi AP, ARP spoofing, a compromised router) behaves in real
life: it sees framed JSON messages going past, not plaintext audio.

Three attack hooks are provided, each toggled independently so the demo
can show one at a time, and each is logged with WARNING/INFO so the log
file becomes the evidence for the "Results" section of the paper:

  capture_passive   -- never modifies anything; just writes every CHUNK's
                        raw fields to captures/*.jsonl for offline analysis
                        by attacks/passive.py (entropy, ECB pattern leak,
                        and -- insecure mode only -- reading the AES key
                        straight out of the KEYX message).
  tamper_every_nth   -- flips one bit inside the ciphertext of every Nth
                        CHUNK before forwarding it (active attack: data
                        corruption / integrity attack).
  replay_last_message-- after a complete message (END) has passed through,
                        waits `replay_delay` seconds and re-sends every
                        chunk of that same message again, unchanged,
                        down the same direction (active attack: replay).
  drop_every_nth      -- silently discards (never forwards) every Nth CHUNK
                        instead of sending it on (active attack: denial of
                        service). Unlike tamper_every_nth this is not an
                        integrity attack: the chunk is simply never
                        delivered, so there is nothing for the HMAC to
                        reject -- it demonstrates that confidentiality and
                        integrity mechanisms do not, by themselves, protect
                        *availability* (Stallings' 4th classical active
                        attack category, alongside masquerade/replay/
                        modification, which the other three hooks already
                        cover).
  inject_noise_every_nth -- replaces the ENTIRE ciphertext of every Nth CHUNK
                        with random bytes of the same length (not just one
                        flipped bit, like tamper_every_nth) before forwarding
                        it, so the chunk decrypts -- when it decrypts at all
                        -- into audible static/garbage rather than a mostly-
                        unnoticeable click. This is the demo's proof-of-
                        impact hook for the professor: a relay that only
                        set out to passively listen is already sitting
                        on the wire with write access to every message, so
                        it can blast a real call into noise at will, with
                        nothing about being "merely passive" stopping it.
  listen_live         -- plays the plaintext through THIS laptop's speakers
                        AS IT FLOWS PAST, in real time, in addition to still
                        relaying the untouched ciphertext onward. Only ever
                        possible in INSECURE mode: the AES key travels
                        unwrapped in KEYX (same exposure capture_passive's
                        key-exposure warning already reports), and the
                        PIN-derived DES key underneath it is recovered with
                        the same known-plaintext-prefix brute force
                        attacks/bruteforce.py uses offline (the leading
                        ~silence of a real recording/call), just run live on
                        the very first chunk of each message instead of
                        after the fact on a saved file. In HARDENED mode the
                        relay only ever sees ciphertext through this path --
                        turning the toggle on there is a correct, honest
                        no-op (logged once), never a crypto break this
                        project doesn't actually have.
"""
import itertools
import json
import os
import socket
import threading
import time

from Crypto.Cipher import AES, DES
from Crypto.Util.Padding import pad, unpad

from securevoice.attacks.bruteforce import brute_force_weak_pin
from securevoice.audio_io import save_wav
from securevoice.config import CAPTURE_DIR
from securevoice.crypto.kdf import derive_weak_des_key
from securevoice.net.framing import send_msg, recv_msg, b64d, b64e

_capture_path_counter = itertools.count()

# Leading silence assumption for the live known-plaintext PIN brute force --
# identical to attacks/passive.decrypt_captured_message's default, since a
# real recording/live call almost always starts with a brief silent frame
# (16-bit PCM silence is 0x0000).
_SILENCE_PREFIX = b"\x00\x00"


class TransparentRelay:
    def __init__(self, listen_port: int, upstream_host: str, upstream_port: int, on_event=print):
        self.listen_port = listen_port
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.on_event = on_event

        self.capture_passive = False
        self.tamper_every_nth = 0          # 0 = off; e.g. 5 = flip a bit in every 5th chunk
        self.replay_last_message = False
        self.replay_delay = 3.0
        self.drop_every_nth = 0            # 0 = off; e.g. 4 = silently drop every 4th chunk (DoS)
        self.inject_noise_every_nth = 0    # 0 = off; e.g. 3 = replace every 3rd chunk's ciphertext with noise
        self.listen_live = False           # live decrypt+play while relaying (insecure mode only)

        self.connected = False             # both real peers linked through this relay
        self.chunks_relayed = 0
        self.tampered_count = 0
        self.replayed_count = 0
        self.dropped_count = 0
        self.noise_injected_count = 0

        # Second-resolution timestamps collide whenever two relays are
        # constructed within the same wall-clock second (routine in a fast
        # test suite, or two relay sessions started back-to-back) -- two
        # instances would then open the SAME capture file in append mode,
        # mixing one session's KEYX/CHUNK/END records into the other's.
        # Reading that back groups chunks from two different sessions (two
        # different aes_keys) into one "message", so decrypt intermittently
        # fails depending purely on how the wall clock happened to land.
        # A counter is simpler and more robust than finer time resolution
        # (still collidable) or a random suffix (theoretically collidable).
        self._capture_lock = threading.Lock()
        self._capture_path = os.path.join(
            CAPTURE_DIR, f"relay_capture_{time.strftime('%Y%m%d_%H%M%S')}_{next(_capture_path_counter)}.jsonl")
        self._capture_file = None
        self._stop = threading.Event()
        self._chunk_counts = {"a2b": 0, "b2a": 0}
        self._message_buffers = {"a2b": [], "b2a": []}
        self._client_sock: socket.socket | None = None
        self._upstream_sock: socket.socket | None = None

        # live-listen state, reset per direction whenever a fresh KEYX is seen
        self._live_aes_key = {"a2b": None, "b2a": None}
        self._live_des_key = {"a2b": None, "b2a": None}
        self._live_speaker = None           # lazily-started LiveSpeakerStreamer
        self._warned_hardened_live_listen = False
        self.live_listen_pcm_played = 0     # bytes actually played live -- real evidence, for tests/report

        # Browsable passive-capture list ("ask #2"): every message AND live
        # call this relay has seen this run, independent of listen_live --
        # only capture_passive gates this, so the list is always populated
        # whenever the operator wants evidence, not only while actively
        # listening live. Each item: {id, dir, t, n_chunks, decryptable,
        # pcm, reason}; pcm is None (and reason explains why) whenever the
        # message can't actually be decrypted, same honest distinction
        # _listen_live_handle already draws for the live-listen toggle.
        self.captured_items: list[dict] = []
        self._item_seq = 0

    def run_forever(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", self.listen_port))
        srv.listen(1)
        self.on_event("INFO", f"MITM listening on 0.0.0.0:{self.listen_port}, "
                               f"will relay to real peer at {self.upstream_host}:{self.upstream_port}")
        client, addr = srv.accept()
        self.on_event("INFO", f"Sender/client connected from {addr[0]}:{addr[1]}")
        self._client_sock = client

        upstream = socket.create_connection((self.upstream_host, self.upstream_port), timeout=10)
        self.on_event("INFO", f"connected onward to real peer at {self.upstream_host}:{self.upstream_port}")
        self._upstream_sock = upstream
        self.connected = True

        if self.capture_passive:
            self._capture_file = open(self._capture_path, "a", encoding="utf-8")
            self.on_event("INFO", f"passive capture -> {self._capture_path}")

        t1 = threading.Thread(target=self._pump, args=(client, upstream, "a2b"), daemon=True)
        t2 = threading.Thread(target=self._pump, args=(upstream, client, "b2a"), daemon=True)
        t1.start(); t2.start()
        t1.join(); t2.join()
        if self._capture_file:
            self._capture_file.close()

    def stop(self) -> None:
        self._stop.set()
        if self._live_speaker is not None:
            self._live_speaker.stop()
        for s in (self._client_sock, self._upstream_sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass

    def _pump(self, src: socket.socket, dst: socket.socket, direction: str) -> None:
        while not self._stop.is_set():
            try:
                msg = recv_msg(src)
            except (ConnectionError, OSError):
                self.on_event("INFO", f"[{direction}] connection closed")
                return

            if self.capture_passive:
                self._log_capture(direction, msg)
                if msg["type"] == "KEYX" and msg.get("mode") == "insecure":
                    self.on_event("WARNING", f"[{direction}] PASSIVE CAPTURE: insecure KEYX exposes "
                                              f"aes_key in the clear -> {msg['aes_key'][:24]}...")

            if msg["type"] == "KEYX":
                self._track_live_keys(direction, msg)

            if msg["type"] == "CHUNK" and self.listen_live:
                self._listen_live_handle(direction, msg)

            if msg["type"] == "CHUNK":
                self._chunk_counts[direction] += 1
                self.chunks_relayed += 1
                self._message_buffers[direction].append(msg)
                if self.drop_every_nth and self._chunk_counts[direction] % self.drop_every_nth == 0:
                    self.dropped_count += 1
                    self.on_event("WARNING", f"[{direction}] ACTIVE ATTACK (DoS): silently dropped seq="
                                              f"{msg.get('seq')} -- chunk never reaches the real peer, and "
                                              f"there is no ciphertext for an HMAC check to reject, since "
                                              f"nothing was delivered at all")
                    continue
                if self.tamper_every_nth and self._chunk_counts[direction] % self.tamper_every_nth == 0:
                    msg = self._tamper(msg, direction)
                    self.tampered_count += 1
                if self.inject_noise_every_nth and self._chunk_counts[direction] % self.inject_noise_every_nth == 0:
                    msg = self._inject_noise(msg, direction)
                    self.noise_injected_count += 1

            if msg["type"] == "END" and self.capture_passive and self._message_buffers[direction]:
                self._finalize_captured_item(direction, list(self._message_buffers[direction]))

            if msg["type"] == "END" and self.replay_last_message and self._message_buffers[direction]:
                buffered = list(self._message_buffers[direction])
                self._message_buffers[direction] = []
                threading.Thread(target=self._replay_later, args=(dst, direction, buffered), daemon=True).start()
            elif msg["type"] == "END":
                self._message_buffers[direction] = []

            try:
                send_msg(dst, msg)
            except (ConnectionError, OSError):
                self.on_event("INFO", f"[{direction}] forward failed, peer gone")
                return

    def _tamper(self, msg: dict, direction: str) -> dict:
        ct = bytearray(b64d(msg["ct"]))
        ct[0] ^= 0x01
        msg = dict(msg)
        msg["ct"] = b64e(bytes(ct))
        self.on_event("WARNING", f"[{direction}] ACTIVE ATTACK: flipped one bit of seq={msg.get('seq')} ciphertext before forwarding")
        return msg

    def _inject_noise(self, msg: dict, direction: str) -> dict:
        """Full-chunk noise injection -- the demo's proof-of-impact hook.
        Unlike _tamper (one flipped bit, barely audible), this replaces the
        WHOLE plaintext with random noise of the same length.

        Naively swapping the ciphertext for random bytes sounds right but
        isn't: both cipher layers use PKCS7 padding, so random bytes almost
        never unpad cleanly and the receiver just raises and drops the
        connection outright -- real, but a connection kill, not the
        audible static this hook is named for. So whenever this relay
        already has (or can recover) the real key material -- exactly the
        same insecure-mode exposure listen_live/_finalize_captured_item
        already rely on -- it decrypts, swaps in random-noise PCM of the
        SAME length, and re-encrypts with those same keys, producing a
        ciphertext the receiver decrypts into genuine garbled audio
        instead of killing the call. Only when that key material truly
        isn't available (hardened mode, or no chunk has exposed the
        silence prefix yet) does it fall back to raw random bytes, which
        is an honest cruder DoS (the call just dies) rather than a faked
        'we hear noise' that this project's crypto can't actually produce
        there."""
        ct = b64d(msg["ct"])
        msg = dict(msg)
        aes_key = self._live_aes_key[direction]
        des_key = self._live_des_key[direction]
        if aes_key is not None and des_key is None:
            try:
                layer1_probe = unpad(AES.new(aes_key, AES.MODE_ECB).decrypt(ct), AES.block_size)

                def _verify(pin: str) -> bool:
                    try:
                        unpad(DES.new(derive_weak_des_key(pin), DES.MODE_ECB).decrypt(layer1_probe), DES.block_size)
                        return True
                    except ValueError:
                        return False

                result = brute_force_weak_pin(layer1_probe[:DES.block_size], _SILENCE_PREFIX, verify=_verify)
                if result.found:
                    des_key = derive_weak_des_key(result.pin)
                    self._live_des_key[direction] = des_key
            except (ValueError, KeyError):
                pass
        if aes_key is not None and des_key is not None:
            try:
                layer1 = unpad(AES.new(aes_key, AES.MODE_ECB).decrypt(ct), AES.block_size)
                real_pcm_len = len(unpad(DES.new(des_key, DES.MODE_ECB).decrypt(layer1), DES.block_size))
                noise_pcm = os.urandom(real_pcm_len)
                noise_layer1 = DES.new(des_key, DES.MODE_ECB).encrypt(pad(noise_pcm, DES.block_size))
                new_ct = AES.new(aes_key, AES.MODE_ECB).encrypt(pad(noise_layer1, AES.block_size))
                msg["ct"] = b64e(new_ct)
                self.on_event("WARNING", f"[{direction}] ACTIVE ATTACK (proof-of-impact): forged seq="
                                          f"{msg.get('seq')} into {real_pcm_len} bytes of pure random noise, "
                                          f"re-encrypted so it decrypts cleanly -- the receiver will play real "
                                          f"static, not just drop the call")
                return msg
            except (ValueError, KeyError):
                pass  # couldn't decrypt this specific chunk -- fall through to the honest cruder path below
        msg["ct"] = b64e(os.urandom(len(ct)))
        self.on_event("WARNING", f"[{direction}] ACTIVE ATTACK (proof-of-impact): no key material available "
                                  f"to forge valid noise here (hardened mode, or key not yet exposed) -- "
                                  f"replaced seq={msg.get('seq')}'s raw ciphertext instead, which will make "
                                  f"the receiver's decrypt fail and the call drop: a cruder, but still real, "
                                  f"denial of service")
        return msg

    def _replay_later(self, dst: socket.socket, direction: str, buffered_chunks: list) -> None:
        time.sleep(self.replay_delay)
        self.on_event("WARNING", f"[{direction}] ACTIVE ATTACK: replaying {len(buffered_chunks)} old chunks "
                                  f"from the previous message")
        try:
            for msg in buffered_chunks:
                send_msg(dst, msg)
            send_msg(dst, {"type": "END"})
            self.replayed_count += 1
        except (ConnectionError, OSError):
            self.on_event("INFO", f"[{direction}] replay failed, peer gone")

    def _log_capture(self, direction: str, msg: dict) -> None:
        record = {"t": time.time(), "dir": direction, **msg}
        line = json.dumps(record) + "\n"
        # _pump runs once per direction, each on its own thread, and both
        # share this one file object -- without a lock, two concurrent
        # write() calls can interleave their bytes (a buffered text stream's
        # write() isn't atomic across threads), corrupting the JSONL: one
        # line ends up containing fragments of two different records glued
        # together. That silently broke the known-plaintext DES-PIN brute
        # force whenever it landed on a corrupted KEYX/CHUNK, which is
        # exactly the "DES brute force sometimes just fails" flake.
        with self._capture_lock:
            self._capture_file.write(line)
            self._capture_file.flush()

    def _track_live_keys(self, direction: str, msg: dict) -> None:
        """Runs on EVERY KEYX regardless of capture_passive, so toggling
        listen_live on mid-session still works once the next session/
        message starts a fresh handshake. In hardened mode the KEYX never
        carries aes_key, so the state simply stays None for that direction
        -- listen_live then stays a correct, honest no-op there (see
        _listen_live_handle)."""
        self._live_des_key[direction] = None
        if msg.get("mode") == "insecure" and isinstance(msg.get("aes_key"), str):
            self._live_aes_key[direction] = b64d(msg["aes_key"])
        else:
            self._live_aes_key[direction] = None

    def _listen_live_handle(self, direction: str, msg: dict) -> None:
        """Decrypts ONE chunk live (if the keys are known/recoverable) and
        pushes it to this laptop's own speakers -- the relay still forwards
        the original, untouched ciphertext to the real destination either
        way (this method never mutates `msg`)."""
        aes_key = self._live_aes_key[direction]
        if aes_key is None:
            if not self._warned_hardened_live_listen:
                self._warned_hardened_live_listen = True
                self.on_event("INFO", "listen_live is on, but no insecure-mode KEYX has been seen yet "
                                       "on this relay (hardened mode never exposes a key through a "
                                       "transparent relay -- this is correct and expected, not a bug)")
            return
        try:
            ct = b64d(msg["ct"])
            layer1 = unpad(AES.new(aes_key, AES.MODE_ECB).decrypt(ct), AES.block_size)
        except (ValueError, KeyError):
            return  # not a clean AES-ECB block under this key -- stale/wrong key, skip this chunk

        des_key = self._live_des_key[direction]
        if des_key is None:
            def _verify(pin: str) -> bool:
                try:
                    unpad(DES.new(derive_weak_des_key(pin), DES.MODE_ECB).decrypt(layer1), DES.block_size)
                    return True
                except ValueError:
                    return False

            result = brute_force_weak_pin(layer1[:DES.block_size], _SILENCE_PREFIX, verify=_verify)
            if not result.found:
                return  # this chunk's first block wasn't silence (mid-message); try again next chunk
            des_key = derive_weak_des_key(result.pin)
            self._live_des_key[direction] = des_key
            self.on_event("WARNING", f"[{direction}] LIVE LISTEN: recovered PIN={result.pin} from the "
                                      f"leading silence in {result.seconds:.3f}s -- now decrypting and "
                                      f"playing this message live as it is relayed")
        try:
            pcm = unpad(DES.new(des_key, DES.MODE_ECB).decrypt(layer1), DES.block_size)
        except ValueError:
            return

        if self._live_speaker is None:
            from securevoice.audio_io import LiveSpeakerStreamer
            self._live_speaker = LiveSpeakerStreamer()
            self._live_speaker.start()
        self._live_speaker.push(pcm)
        self.live_listen_pcm_played += len(pcm)

    def _finalize_captured_item(self, direction: str, chunks: list[dict]) -> None:
        """Turns one just-completed message/live-call (a KEYX-to-END run of
        CHUNKs on `direction`) into one browsable list entry. Reuses the
        same key material _listen_live_handle tracks (aes_key exposed only
        in insecure-mode KEYX; DES key recovered via the known-plaintext PIN
        brute force on the item's own first chunk) -- but, unlike
        listen_live, this runs for EVERY captured item regardless of the
        listen_live toggle, so the list is always complete whenever
        capture_passive is on. Honestly marks the item as locked when the
        key isn't available (hardened mode) rather than faking playback."""
        self._item_seq += 1
        item = {
            "id": self._item_seq, "dir": direction, "t": time.time(),
            "n_chunks": len(chunks), "decryptable": False, "pcm": None,
            "reason": "🔒 encrypted, no key recovered (hardened mode, or key not exposed)",
        }
        aes_key = self._live_aes_key[direction]
        if aes_key is not None:
            try:
                des_key = self._live_des_key[direction]
                cts = [b64d(m["ct"]) for m in chunks]
                if des_key is None:
                    layer1_first = unpad(AES.new(aes_key, AES.MODE_ECB).decrypt(cts[0]), AES.block_size)

                    def _verify(pin: str) -> bool:
                        # Stronger than the 2-byte prefix match: a wrong PIN
                        # that happens to match those 2 bytes by chance will
                        # almost certainly fail to unpad EVERY chunk validly.
                        try:
                            key = derive_weak_des_key(pin)
                            for ct in cts:
                                layer1 = unpad(AES.new(aes_key, AES.MODE_ECB).decrypt(ct), AES.block_size)
                                unpad(DES.new(key, DES.MODE_ECB).decrypt(layer1), DES.block_size)
                            return True
                        except ValueError:
                            return False

                    result = brute_force_weak_pin(layer1_first[:DES.block_size], _SILENCE_PREFIX, verify=_verify)
                    if result.found:
                        des_key = derive_weak_des_key(result.pin)
                        self._live_des_key[direction] = des_key
                if des_key is not None:
                    pcm_chunks = []
                    for ct in cts:
                        layer1 = unpad(AES.new(aes_key, AES.MODE_ECB).decrypt(ct), AES.block_size)
                        pcm_chunks.append(unpad(DES.new(des_key, DES.MODE_ECB).decrypt(layer1), DES.block_size))
                    item["pcm"] = b"".join(pcm_chunks)
                    item["decryptable"] = True
                    item["reason"] = None
            except (ValueError, KeyError):
                item["reason"] = "🔒 encrypted, no key recovered (decrypt attempt failed)"
        if item["decryptable"]:
            # Mirrors what the Active relay already does for every item it
            # decrypts -- a saved .wav on disk, plus a loud log line, is
            # tangible proof (for a demo/professor) that a purely passive
            # eavesdropper recovers the exact same plaintext an active MITM
            # does whenever the session is in insecure mode; nothing here
            # changes what gets relayed (this listener never touches the
            # wire), only what's shown/kept about what it overheard.
            # Saved on a background thread, not here: this runs on the
            # relay's own _pump loop, which also has to turn around and
            # forward this same END to the real peer -- a blocking disk
            # write here delays that forwarding and was observed to
            # occasionally starve/destabilize the DES-PIN brute-force
            # timing in other passive-capture tests running right after.
            stamp = time.strftime("%Y%m%d_%H%M%S")
            path = os.path.join(CAPTURE_DIR, f"passive_intercepted_{direction}_{stamp}_{item['id']}.wav")
            item["saved_path"] = path
            pcm_to_save = item["pcm"]
            threading.Thread(target=save_wav, args=(path, pcm_to_save), daemon=True).start()
            self.on_event("WARNING", f"PASSIVE CAPTURE: fully decrypted a {direction} message "
                                      f"({len(pcm_to_save)} bytes of raw audio) -> saving to {path} "
                                      f"-- a silent eavesdropper reads this just as easily as an active MITM would")
        self.captured_items.append(item)

    def list_items(self) -> list[dict]:
        """Metadata only (no pcm) for the GUI's passive-capture Listbox."""
        return [{k: v for k, v in it.items() if k != "pcm"} for it in self.captured_items]

    def get_item_pcm(self, item_id: int) -> bytes | None:
        for it in self.captured_items:
            if it["id"] == item_id:
                return it["pcm"]
        return None

    def play_item(self, item_id: int) -> bool:
        pcm = self.get_item_pcm(item_id)
        if not pcm:
            return False
        from securevoice.audio_io import play_pcm
        play_pcm(pcm)
        self.on_event("WARNING", f"PASSIVE CAPTURE: operator played back captured item #{item_id}")
        return True
