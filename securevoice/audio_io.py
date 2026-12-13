"""Microphone/speaker I/O using sounddevice (no PyAudio/portaudio compiler
dependency needed -- it ships prebuilt wheels for Windows). Falls back to a
synthetic tone and to a no-op player when no audio device is present, so
the whole pipeline (and the automated tests) still run on a machine with
no microphone, e.g. in CI or a headless VM.

Audio format throughout: 16 kHz, mono, 16-bit signed PCM -- i.e. exactly
the raw bytes that go into the encryption layers. WAV files (for saving a
received message to disk for the UAT log) are plain PCM WAV, read/written
with the stdlib `wave` module.
"""
import wave
import io
import queue
import threading
import time

import numpy as np

from securevoice.config import (
    SAMPLE_RATE, SAMPLE_WIDTH, CHANNELS, CHUNK_BYTES, CHUNK_MS, MAX_MESSAGE_SECONDS,
)

LIVE_QUEUE_CHUNKS = 5

# LiveSpeakerStreamer's own queue needs to be much bigger than the mic
# capture queue above: a genuinely real-time, mic-paced call keeps
# LIVE_QUEUE_CHUNKS (1s) nearly empty anyway, since chunks are consumed as
# fast as they arrive -- but a BURST of chunks delivered back-to-back with
# no real-time pacing (a discrete push-to-talk message, or any relay/MITM
# hop that doesn't stream in real time) can hand over dozens of chunks
# before the audio device's first output callback even fires. With only
# LIVE_QUEUE_CHUNKS of headroom, push()'s drop-oldest-on-full policy
# silently discarded everything except the last ~1 second -- so the
# listener heard only the tail of the message/call, not silence (that was
# the earlier bug) and not the whole thing either. Sized to comfortably
# hold an entire max-length voice message without ever dropping a single
# real chunk; a live call that somehow runs this far behind real time is
# a genuinely degenerate case, where falling behind gracefully (instead of
# growing memory without bound) is still the right tradeoff.
SPEAKER_QUEUE_CHUNKS = (MAX_MESSAGE_SECONDS * 1000) // CHUNK_MS

# LiveSpeakerStreamer used to open the real output stream on the very
# FIRST pushed chunk, with nothing else queued ahead of it -- zero slack
# against jitter. Any chunk that arrived even a little late (normal over a
# real network, or through a relay hop) missed its 200ms playback window
# entirely: the audio callback found the queue empty and wrote silence,
# an audible gap in the MIDDLE of the message/call, not corruption of the
# data itself (every chunk still arrives intact, just occasionally a
# little late). Buffering a couple of chunks ahead before the stream
# actually starts playing absorbs that normal jitter at the cost of a
# small, fixed startup delay -- the same prebuffering tradeoff any real
# streaming player makes.
PREBUFFER_CHUNKS = 2

try:
    import sounddevice as sd
    _HAVE_AUDIO = True
except Exception:   # pragma: no cover - exercised only on machines without PortAudio
    _HAVE_AUDIO = False


def have_audio_device() -> bool:
    if not _HAVE_AUDIO:
        return False
    try:
        sd.query_devices()
        return True
    except Exception:
        return False


def record_pcm(max_seconds: float = MAX_MESSAGE_SECONDS, stop_event=None) -> bytes:
    """Blocks while recording from the default microphone. If `stop_event`
    (a threading.Event) is given, recording stops early when it is set
    (used by the GUI's push-to-talk "Stop" button)."""
    if not have_audio_device():
        return _synthetic_tone_pcm(min(max_seconds, 2.0))

    frames = []

    def _cb(indata, _frames, _time, _status):
        frames.append(indata.copy())

    with sd.InputStream(samplerate=SAMPLE_RATE, channels=CHANNELS, dtype="int16", callback=_cb):
        start = time.time()
        while time.time() - start < max_seconds:
            if stop_event is not None and stop_event.is_set():
                break
            time.sleep(0.05)

    if not frames:
        return b""
    audio = np.concatenate(frames, axis=0)
    return audio.astype("<i2").tobytes()


def play_pcm(pcm_bytes: bytes) -> bool:
    """Returns True if playback was actually started, False if there was
    nothing to play or no usable output device -- the caller must check
    this and tell the user, since a silent no-op here is indistinguishable
    from "played but you didn't hear it" otherwise."""
    if not pcm_bytes:
        return False
    if not have_audio_device():
        return False
    audio = np.frombuffer(pcm_bytes, dtype="<i2")
    sd.play(audio, samplerate=SAMPLE_RATE, blocking=False)
    return True


def stop_playback() -> None:
    """Stops whatever play_pcm()/play_raw_bytes_as_noise() is currently
    playing. A no-op (not an error) if nothing is playing or there's no
    audio device -- callers don't need to check have_audio_device() first."""
    if not _HAVE_AUDIO:
        return
    sd.stop()


def play_raw_bytes_as_noise(raw_bytes: bytes) -> None:
    """Plays arbitrary bytes (ciphertext, not real PCM) as 16-bit audio, for
    the 'before decrypt' side of a MITM demo -- the point is exactly that it
    sounds like unintelligible static, proving the wire bytes aren't usable
    audio, in contrast with play_pcm() on the same chunk's decrypted output.
    Unlike real PCM, ciphertext length isn't guaranteed even (block-cipher
    padding can land on an odd byte count), so this trims one trailing byte
    rather than letting np.frombuffer raise on an odd-length buffer."""
    if not raw_bytes:
        return
    if not have_audio_device():
        return
    if len(raw_bytes) % 2:
        raw_bytes = raw_bytes[:-1]
    if not raw_bytes:
        return
    audio = np.frombuffer(raw_bytes, dtype="<i2")
    sd.play(audio, samplerate=SAMPLE_RATE, blocking=False)


def _synthetic_tone_pcm(seconds: float) -> bytes:
    """Used only when there is no microphone (e.g. a lab VM): a short tone
    so the rest of the pipeline (chunking/encryption/network) still has
    real bytes to carry, for development/testing without hardware."""
    n = int(SAMPLE_RATE * seconds)
    t = np.linspace(0, seconds, n, endpoint=False)
    tone = (np.sin(2 * np.pi * 440 * t) * 8000).astype("<i2")
    return tone.tobytes()


def chunk_pcm(pcm_bytes: bytes, chunk_size: int = CHUNK_BYTES):
    """Yields fixed-size chunks; the last one is zero-padded to a full
    chunk so every chunk is the same number of audio samples."""
    for i in range(0, len(pcm_bytes), chunk_size):
        piece = pcm_bytes[i:i + chunk_size]
        if len(piece) < chunk_size:
            piece = piece + b"\x00" * (chunk_size - len(piece))
        yield piece


def pcm_to_wav_bytes(pcm_bytes: bytes) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(CHANNELS)
        w.setsampwidth(SAMPLE_WIDTH)
        w.setframerate(SAMPLE_RATE)
        w.writeframes(pcm_bytes)
    return buf.getvalue()


def save_wav(path: str, pcm_bytes: bytes) -> None:
    with open(path, "wb") as f:
        f.write(pcm_to_wav_bytes(pcm_bytes))


def load_wav_pcm(path: str) -> bytes:
    """Raises OSError on anything wrong with the file (missing, not a WAV,
    truncated/corrupt) -- callers (e.g. relay_active.py's substitute-file
    loader) already catch OSError, but wave.Error/EOFError are NOT OSError
    subclasses, so a corrupt file would otherwise escape that catch and
    crash the caller. Normalized to OSError here instead."""
    try:
        with wave.open(path, "rb") as w:
            return w.readframes(w.getnframes())
    except (wave.Error, EOFError) as e:
        raise OSError(f"not a readable WAV file: {path} ({e})") from e


# -- Live call streaming -----------------------------------------------------
# Number of samples in one CHUNK_MS chunk -- used as the InputStream's
# blocksize so each callback invocation hands us exactly one full chunk's
# worth of audio (CHUNK_BYTES bytes once converted to int16).
_BLOCK_SAMPLES = SAMPLE_RATE * CHUNK_MS // 1000


class LiveMicStreamer:
    """Continuously captures microphone audio in CHUNK_MS-sized pieces and
    hands each one to `on_chunk` as raw <i2 PCM bytes, in near-real-time.

    The sounddevice audio callback must never block (no crypto/network I/O
    in it), so it only pushes onto an internal queue; a separate plain
    thread drains that queue and calls the real `on_chunk` there. On a
    machine with no audio device, falls back to synthesizing a continuous
    440Hz tone at the correct CHUNK_MS cadence on a plain thread, so the
    rest of the pipeline is still exercisable without a microphone."""

    def __init__(self):
        self._stream = None
        self._queue: "queue.Queue[bytes]" = queue.Queue(maxsize=LIVE_QUEUE_CHUNKS)
        self._drain_thread: threading.Thread | None = None
        self._synthetic_thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._on_chunk = None

    def start(self, on_chunk) -> None:
        self._on_chunk = on_chunk
        self._stop.clear()

        if not have_audio_device():
            self._synthetic_thread = threading.Thread(target=self._run_synthetic, daemon=True)
            self._synthetic_thread.start()
            return

        def _audio_cb(indata, _frames, _time, _status):
            # Runs on sounddevice's own audio thread -- must stay fast.
            try:
                self._queue.put_nowait(indata.astype("<i2").tobytes())
            except queue.Full:
                pass

        self._stream = sd.InputStream(
            samplerate=SAMPLE_RATE, channels=CHANNELS, dtype="int16",
            blocksize=_BLOCK_SAMPLES, callback=_audio_cb,
        )
        self._stream.start()

        self._drain_thread = threading.Thread(target=self._run_drain, daemon=True)
        self._drain_thread.start()

    def _run_drain(self) -> None:
        # Keeps draining even after stop() requests a shutdown, until the
        # queue is actually empty -- see stop()'s docstring for why: the
        # queue can hold up to LIVE_QUEUE_CHUNKS (1s) of audio the user
        # just finished speaking, captured but not yet handed to on_chunk
        # (and therefore not yet sent), right as they hang up.
        while not self._stop.is_set() or not self._queue.empty():
            try:
                chunk = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue
            self._on_chunk(chunk)

    def _run_synthetic(self) -> None:
        seconds_per_chunk = CHUNK_MS / 1000.0
        while not self._stop.is_set():
            start = time.time()
            self._on_chunk(_synthetic_tone_pcm(seconds_per_chunk))
            elapsed = time.time() - start
            remaining = seconds_per_chunk - elapsed
            if remaining > 0:
                time.sleep(remaining)

    def stop(self) -> None:
        """Bug fix: used to set self._stop BEFORE draining the queue, so
        _run_drain's loop (which only checked self._stop, not whether the
        queue was actually empty) exited on its very next iteration --
        silently discarding up to LIVE_QUEUE_CHUNKS (1s) of audio the user
        had just finished speaking into the mic, captured but not yet
        handed to on_chunk (and therefore never sent), right as they hang
        up. Close the input device FIRST (so no new audio is captured),
        THEN signal stop -- _run_drain (see above) keeps flushing whatever
        was already queued until it's actually empty before exiting, and
        join() here waits for that flush to finish before returning."""
        if self._stream is not None:
            try:
                self._stream.stop()
                self._stream.close()
            except Exception:
                pass
            self._stream = None
        self._stop.set()
        if self._drain_thread is not None:
            self._drain_thread.join(timeout=2.0)
            self._drain_thread = None
        if self._synthetic_thread is not None:
            self._synthetic_thread.join(timeout=1.0)
            self._synthetic_thread = None


class LiveSpeakerStreamer:
    """Continuous playback sink for a live call: `push(pcm_bytes)` feeds
    received chunks in; an output-stream callback plays them back-to-back,
    writing silence on underrun (rather than blocking) since jitter over a
    real network link is expected. On a machine with no audio device this
    is a no-op sink -- pushed chunks are simply dropped -- so the rest of
    the pipeline keeps running without a speaker.

    The real sd.OutputStream isn't opened by start() itself -- only once
    PREBUFFER_CHUNKS have actually been pushed (see push()/_open_stream()).
    Opening it immediately on the very first chunk, with nothing else
    queued ahead, left zero slack: a chunk arriving even slightly late
    (normal over a real network or through a relay hop) missed its 200ms
    playback window, and the audio callback found the queue empty and
    wrote silence -- an audible gap in the middle of the message/call, not
    data corruption (every chunk still arrives intact, just occasionally
    a little late). A couple of chunks of head start absorbs that."""

    def __init__(self):
        self._stream = None
        self._armed = False
        self._queue: "queue.Queue[bytes]" = queue.Queue(maxsize=SPEAKER_QUEUE_CHUNKS)

    def start(self) -> None:
        self._armed = have_audio_device()  # push() will just drop chunks otherwise

    def _open_stream(self) -> None:
        def _audio_cb(outdata, frames, _time, _status):
            try:
                chunk = self._queue.get_nowait()
            except queue.Empty:
                outdata[:] = 0
                return
            audio = np.frombuffer(chunk, dtype="<i2")
            n = min(len(audio), frames)
            outdata[:n, 0] = audio[:n]
            if n < frames:
                outdata[n:, 0] = 0

        self._stream = sd.OutputStream(
            samplerate=SAMPLE_RATE, channels=CHANNELS, dtype="int16",
            blocksize=_BLOCK_SAMPLES, callback=_audio_cb,
        )
        self._stream.start()

    def push(self, pcm_bytes: bytes) -> None:
        if not self._armed:
            return  # no audio device: drop silently, pipeline still runs
        try:
            self._queue.put_nowait(pcm_bytes)
        except queue.Full:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                pass
            try:
                self._queue.put_nowait(pcm_bytes)
            except queue.Full:
                pass
        if self._stream is None and self._queue.qsize() >= PREBUFFER_CHUNKS:
            self._open_stream()

    def stop(self, wait_for_drain: bool = True, max_wait: float = 2.0) -> None:
        """Stops playback. By default waits for whatever is still queued
        to actually reach the speaker first -- without this, a short
        message/call that just ended (its last chunks queued only
        milliseconds before this is called) got silenced before a single
        sample ever played: sounddevice's very first output callback can
        take tens of ms to fire, and a batch of chunks delivered faster
        than that -- e.g. forwarded back-to-back through the active MITM
        relay with none of a real mic's natural pacing between them --
        used to all sit in the queue and then get discarded here, unheard.
        Pass wait_for_drain=False for an immediate hard stop (e.g. the app
        closing).

        Bug fix: max_wait used to be a flat ceiling no matter how much was
        actually queued -- fine for a real-time live call (at most ~1s is
        ever left queued by the time it ends), but wrong whenever a whole
        call arrives as one fast burst with none of a live call's natural
        pacing (e.g. the Active relay's Hold mode, which buffers an entire
        held live call and releases it all at once via send_message): the
        full call could still be sitting in the queue when stop() is
        called right after the burst's END arrives, and the flat 2s cap
        cut playback off after only ~2 seconds, discarding the rest.
        max_wait is now a floor, not a ceiling -- the wait scales with
        however much is actually queued."""
        if self._stream is None and self._armed and not self._queue.empty():
            # A message shorter than PREBUFFER_CHUNKS (e.g. a single
            # chunk) never crossed the threshold to open the stream at
            # all -- open it now so what little there is still plays,
            # rather than silently discarding it below.
            self._open_stream()
        if self._stream is not None and wait_for_drain:
            needed = self._queue.qsize() * (CHUNK_MS / 1000.0)
            deadline = time.time() + max(max_wait, needed + 0.5)
            while not self._queue.empty() and time.time() < deadline:
                time.sleep(0.02)
            # the callback may have just pulled the last chunk off the
            # queue but not finished handing it to the audio device yet --
            # give it one more block's worth of time to actually render.
            time.sleep(_BLOCK_SAMPLES / SAMPLE_RATE + 0.05)
        if self._stream is not None:
            try:
                self._stream.stop()
                self._stream.close()
            except Exception:
                pass
            self._stream = None
        # drain any leftover queued chunks
        while True:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break
