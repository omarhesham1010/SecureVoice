"""A full-duplex encrypted voice link over one TCP socket.

Both the Sender laptop and the Receiver laptop use this exact same class --
one of them calls connect_out(), the other calls listen_and_accept(), and
after that both sides can send_message() and receive_forever() at the same
time on two threads, which is what the rubric's "two directions" /
full-duplex requirement means in practice. The MITM relay (net/relay_active)
also uses two of these internally, one per real peer, which is what lets it
fully terminate and re-originate the crypto on each side.
"""
import socket
import threading

from securevoice.config import PORT, CONNECT_TIMEOUT, CHUNK_BYTES, CHUNK_MS, MAX_MESSAGE_SECONDS, MODE_HARDENED
from securevoice.crypto.layered import IntegrityError, ReplayError
from securevoice.crypto import keys as keymod
from securevoice.net.peer_session import PeerSession


def _enable_keepalive(sock: socket.socket) -> None:
    """A real laptop-to-laptop demo sits on Wi-Fi, and Windows's default
    power-saving setting for a Wi-Fi adapter ("Allow the computer to turn
    off this device to save power") plus most home-router NAT tables will
    silently drop an idle TCP connection with no FIN/RST either side ever
    sees -- the next send/recv on it then just fails outright ("connection
    closed in the middle" with nothing wrong in the app). Turning on
    SO_KEEPALIVE makes the OS itself probe an idle connection and notice a
    truly-dead peer (or NAT-dropped mapping) proactively, and on
    Windows/Linux/macOS tightens the probe interval below each OS's very
    long default (2 hours) so a demo-length idle gap is actually covered.
    Never raises -- a platform without one of these knobs just keeps the
    OS default keepalive timing instead of failing to connect at all."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError:
        return
    try:
        if hasattr(socket, "SIO_KEEPALIVE_VALS"):  # Windows
            sock.ioctl(socket.SIO_KEEPALIVE_VALS, (1, 20_000, 5_000))  # on, 20s idle, 5s interval
        else:  # Linux/macOS
            for opt, value in (
                (getattr(socket, "TCP_KEEPIDLE", None), 20),
                (getattr(socket, "TCP_KEEPINTVL", None), 5),
                (getattr(socket, "TCP_KEEPCNT", None), 4),
            ):
                if opt is not None:
                    sock.setsockopt(socket.IPPROTO_TCP, opt, value)
    except OSError:
        pass  # best-effort tuning only -- SO_KEEPALIVE above is already on


class VoiceLink:
    def __init__(self, my_name: str, peer_name: str, mode: str, pin: str = "4821",
                 on_fingerprint=None, on_event=print):
        self.my_name = my_name
        self.peer_name = peer_name
        self.mode = mode
        self.pin = pin
        self.on_event = on_event          # on_event(level: str, message: str)
        self._sock: socket.socket | None = None
        self._listen_sock: socket.socket | None = None
        self._recv_thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._send_lock = threading.Lock()
        # Set on every END this link receives, straight from the sender's
        # own explicit declaration (see send_message/send_chunk+send_end
        # and start_live_call_send below) -- callers read it right when
        # on_message_pcm/on_end fires for that same END, instead of trying
        # to GUESS live-vs-discrete from chunk arrival timing, which is
        # unreliable once a relay (extra latency/jitter) sits in between.
        self.last_recv_was_live: bool = False

        self.own_priv_key, self.own_pub_pem = keymod.load_or_create_identity(my_name)
        kwargs = dict(
            my_name=my_name, peer_name=peer_name, mode=mode, pin=pin,
            own_priv_key=self.own_priv_key, own_pub_pem=self.own_pub_pem,
        )
        if on_fingerprint is not None:
            kwargs["on_fingerprint"] = on_fingerprint
        self.session = PeerSession(**kwargs)

    # -- establishing the link -------------------------------------------
    def connect_out(self, host: str, port: int = PORT) -> None:
        self.on_event("INFO", f"connecting to {self.peer_name} at {host}:{port} ...")
        s = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
        self._sock = s
        try:
            if self._stop.is_set():
                raise ConnectionError("connection cancelled")
            self.session.handshake_as_initiator(s)
            s.settimeout(None)
            _enable_keepalive(s)
            self._after_handshake()
        except Exception:
            self.close()
            raise

    def listen_and_accept(self, bind_host: str = "0.0.0.0", port: int = PORT) -> None:
        self.on_event("INFO", f"listening on {bind_host}:{port} for {self.peer_name} ...")
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listen_sock = srv
        if self._stop.is_set():
            srv.close()
            return
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((bind_host, port))
        srv.listen(1)
        # A stray TCP connect that never completes the handshake (a port
        # scan, a health-check probe, a peer discovery sweep) must not kill
        # the whole listener -- only a connection that actually completes
        # the handshake counts as "the real peer". Keep accepting until
        # one does, or until close() stops us.
        while not self._stop.is_set():
            try:
                conn, addr = srv.accept()
            except OSError:
                if self._stop.is_set():
                    return
                raise
            try:
                self._sock = conn
                if self._stop.is_set():
                    conn.close()
                    return
                conn.settimeout(CONNECT_TIMEOUT)
                self.on_event("INFO", f"connection from {addr[0]}:{addr[1]}, attempting handshake ...")
                self.session.handshake_as_responder(conn)
                conn.settimeout(None)
                _enable_keepalive(conn)
            except (ConnectionError, OSError, ValueError, KeyError, TypeError, EOFError) as e:
                if not self._stop.is_set():
                    self.on_event("WARNING", f"handshake with {addr[0]}:{addr[1]} failed: {e}; still listening")
                try:
                    conn.close()
                except OSError:
                    pass
                continue
            if self._stop.is_set():
                return
            self.on_event("INFO", f"{self.peer_name} connected from {addr[0]}:{addr[1]}")
            srv.close()
            self._after_handshake()
            return

    def _after_handshake(self) -> None:
        if self.mode == MODE_HARDENED:
            self.on_event("INFO", f"{self.peer_name} fingerprint accepted: {self.session.peer_fingerprint}")

    # -- sending ------------------------------------------------------------
    def send_message(self, pcm_bytes: bytes, *, live: bool = False) -> int:
        """Bug fix: this used to send every chunk with no `live` flag at
        all (defaulting to False), only ever setting it on the END marker
        -- harmless for a genuinely discrete message (correctly False
        either way), but wrong whenever a LIVE call ends up going through
        this one-shot path instead of being streamed chunk-by-chunk live
        (e.g. the Active relay's Hold mode, which buffers a held live
        call's audio and forwards the whole thing via send_message once
        the operator releases it): the receiver now decides whether to
        auto-play a chunk from its OWN is_live flag (see on_live_chunk),
        so every chunk here must carry the same `live` value as the END,
        not just the END -- otherwise a released live call silently stops
        auto-playing and gets treated like a discrete message instead."""
        from securevoice.audio_io import chunk_pcm
        n = 0
        with self._send_lock:
            for piece in chunk_pcm(pcm_bytes):
                self.session.send_chunk(self._sock, piece, live=live)
                n += 1
            self.session.send_end(self._sock, total_bytes=len(pcm_bytes), live=live)
        self.on_event("INFO", f"sent 1 message ({n} chunks, {len(pcm_bytes)} bytes of audio) to {self.peer_name}")
        return n

    def send_chunk(self, pcm_bytes: bytes, *, live: bool = False) -> None:
        """Sends exactly one already-chunk-sized piece of raw PCM right now,
        without an END marker -- the low-level primitive `send_message` and
        `start_live_call_send` both build on. Exposed publicly so a relay
        (ActiveKeySubRelay) can forward each decrypted chunk to the other
        side AS IT ARRIVES instead of buffering a whole message/call first,
        which is what makes a live call through the active MITM feel live
        instead of silent-then-one-big-burst at hangup. `live` tells the
        receiver (and any relay forwarding this chunk onward) whether this
        chunk belongs to a genuine live call or a discrete push-to-talk
        message -- see on_live_chunk's is_live parameter in start_receiving."""
        with self._send_lock:
            self.session.send_chunk(self._sock, pcm_bytes, live=live)

    def send_end(self, total_bytes: int | None = None, *, live: bool = False) -> None:
        """Sends the END marker that closes out a message/call segment,
        without re-sending any chunks (see send_chunk)."""
        with self._send_lock:
            self.session.send_end(self._sock, total_bytes=total_bytes, live=live)

    # -- receiving (background thread) ---------------------------------------
    def start_receiving(self, on_message_pcm, on_live_chunk=None, *, on_closed=None, on_end=None, on_raw_chunk=None) -> None:
        """on_message_pcm(pcm_bytes) is called once per complete message
        (i.e. once an END marker is seen), with all accepted chunks
        concatenated in order -- but only if the message fit under the
        MAX_MESSAGE_SECONDS buffering cap (see `overflow` below); a call
        longer than that cap never calls on_message_pcm at all (by design,
        for the plain Sender/Receiver, where "message" mode is capped
        anyway). If `on_live_chunk` is given, it is called as
        on_live_chunk(pcm_bytes, is_live) immediately with every chunk's raw
        PCM as soon as it is received, plus whether the SENDER declared this
        particular chunk part of a genuine live call (vs. a discrete
        push-to-talk message) -- used by live-call mode for near-instant
        playback, specifically of chunks where is_live is True, since a
        discrete message's chunks must NOT be played automatically as they
        arrive (only on an explicit Play click once the message is fully
        received). Both callbacks can coexist safely, each in addition to
        the other. `on_raw_chunk`
        (optional), if given, is called with the chunk's raw CIPHERTEXT
        bytes (chunk.ct, straight off the wire, before decrypt_chunk() ever
        touches it) -- this is what lets a MITM demo play/compare "before
        decrypt" (noise) against "after decrypt" (plaintext) for the same
        chunk, instead of only ever having access to the decrypted side.
        `on_end(total_bytes)`
        (optional) fires on EVERY END marker regardless of the overflow cap
        -- unlike on_message_pcm it never buffers anything, so it is the
        right hook for something that must always know a message/call
        ended even past the cap (e.g. ActiveKeySubRelay forwarding the END
        of a long live call it has already been relaying chunk-by-chunk)."""
        def _receive():
            buf = []
            buffered_bytes = 0
            overflow = False
            max_bytes = (MAX_MESSAGE_SECONDS * 1000 // CHUNK_MS) * CHUNK_BYTES
            while not self._stop.is_set():
                try:
                    seq, pcm = self.session.recv_chunk(self._sock)
                except (IntegrityError, ReplayError) as e:
                    self.on_event("WARNING", f"ATTACK DETECTED and dropped ({type(e).__name__}): {e}")
                    continue
                except (ConnectionError, OSError, ValueError, KeyError, TypeError, OverflowError) as exc:
                    if not self._stop.is_set():
                        self.on_event("INFO", f"connection closed: {exc}")
                    return
                if seq == "END":
                    total_bytes = pcm  # recv_chunk returns ("END", total_bytes)
                    self.last_recv_was_live = self.session.last_recv_was_live
                    if buf and not overflow:
                        full = b"".join(buf)
                        if isinstance(total_bytes, int) and 0 <= total_bytes <= len(full):
                            full = full[:total_bytes]
                        on_message_pcm(full)
                    if on_end is not None:
                        on_end(total_bytes)
                    buf.clear()
                    buffered_bytes = 0
                    overflow = False
                    continue
                if seq == "ERROR":
                    self.on_event("WARNING", f"protocol error: {pcm}")
                    continue
                if on_raw_chunk is not None and self.session.last_recv_ct is not None:
                    on_raw_chunk(self.session.last_recv_ct)
                if on_live_chunk is not None:
                    on_live_chunk(pcm, self.session.last_recv_chunk_live)
                if on_message_pcm is not None and not overflow:
                    buffered_bytes += len(pcm)
                    if buffered_bytes > max_bytes:
                        buf.clear()
                        overflow = True
                        self.on_event("WARNING", "received voice message exceeds duration limit")
                    else:
                        buf.append(pcm)

        def _loop():
            try:
                _receive()
            finally:
                peer_closed = not self._stop.is_set()
                self.close()
                if peer_closed and on_closed is not None:
                    on_closed()
        self._recv_thread = threading.Thread(target=_loop, daemon=True)
        self._recv_thread.start()

    # -- live call sending (background thread) --------------------------------
    def start_live_call_send(self, stop_event: threading.Event, on_sent_audio=None) -> threading.Thread:
        """Starts a live microphone capture and streams chunks to the peer
        in real time as they're captured, reusing the exact same per-chunk
        send path (`self.session.send_chunk` under `self._send_lock`) that
        `send_message` uses -- just invoked chunk-by-chunk live instead of
        all at once from a pre-recorded buffer. Runs until `stop_event` is
        set, then sends a single END marker and returns. Returns the
        background thread so the caller (the GUI) can track/join it.

        `on_sent_audio`, if given, is called once at the end with the full
        reassembled PCM bytes that were actually streamed out -- so the GUI
        can save/show the sent side of a live call the same way it already
        does for a discrete recorded message (the per-chunk send path above
        never buffers the whole call, so without this the caller has no way
        to replay a live call it sent)."""
        from securevoice.audio_io import LiveMicStreamer

        def _run():
            mic = LiveMicStreamer()
            total_bytes = 0
            sent_chunks = []
            send_failed = threading.Event()

            def _on_chunk(pcm_bytes: bytes) -> None:
                nonlocal total_bytes
                if stop_event.is_set() or self._stop.is_set():
                    return
                try:
                    with self._send_lock:
                        self.session.send_chunk(self._sock, pcm_bytes, live=True)
                except OSError as exc:
                    self.on_event("WARNING", f"live send failed: {exc}")
                    send_failed.set()
                    return
                total_bytes += len(pcm_bytes)
                if on_sent_audio is not None:
                    sent_chunks.append(pcm_bytes)

            try:
                mic.start(_on_chunk)
                while not (self._stop.is_set() or send_failed.is_set() or stop_event.wait(0.05)):
                    pass
            except Exception as exc:
                self.on_event("WARNING", f"live audio failed: {exc}")
            finally:
                mic.stop()
            if not self._stop.is_set() and not send_failed.is_set():
                try:
                    with self._send_lock:
                        self.session.send_end(self._sock, total_bytes=total_bytes, live=True)
                except OSError as exc:
                    self.on_event("WARNING", f"live END failed: {exc}")
                self.on_event("INFO", f"live call send ended ({total_bytes} bytes of audio) to {self.peer_name}")
            if on_sent_audio is not None and sent_chunks:
                on_sent_audio(b"".join(sent_chunks))

        t = threading.Thread(target=_run, daemon=True)
        t.start()
        return t

    def close(self) -> None:
        self._stop.set()
        for s in (self._sock, self._listen_sock):
            if s is not None:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    s.close()
                except OSError:
                    pass
