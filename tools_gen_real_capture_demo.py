"""One-off, real (not simulated-on-paper) generator for the passive-attack
numbers quoted in docs/IEEE_Paper_Outline.md Section V-A/V-B.

Runs an actual Sender<->Receiver call over loopback TCP, through an actual
TransparentRelay with capture_passive=True, once in insecure mode and once
in hardened mode, using the SAME payload shape in both (long runs of
all-zero bytes = "silence", plus some random bytes = "speech") so the two
resulting captures/*.jsonl files are a fair apples-to-apples comparison.
Then runs attacks/passive.py's real analysis functions on both real
captures and prints the real numbers to paste into the paper.

Not part of the automated test suite; not part of the GUI. Run directly:
    python tools_gen_real_capture_demo.py
"""
import os
import sys
import time
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from securevoice.config import MODE_HARDENED, MODE_INSECURE
from securevoice.net.voice_link import VoiceLink
from securevoice.net.relay_transparent import TransparentRelay
from securevoice.attacks.passive import load_capture, key_exposure_scan, entropy_report, ecb_pattern_scan


def _silent_event(level, msg):
    pass


def run_capture(mode, mitm_port, upstream_port, tag):
    received = {}
    recv_link = VoiceLink("receiver", "sender", mode, on_fingerprint=lambda *_: True, on_event=_silent_event)

    def _serve():
        recv_link.listen_and_accept("127.0.0.1", upstream_port)
        recv_link.start_receiving(lambda pcm: received.setdefault("pcm", pcm))

    threading.Thread(target=_serve, daemon=True).start()
    time.sleep(0.3)

    relay = TransparentRelay(mitm_port, "127.0.0.1", upstream_port, on_event=_silent_event)
    relay.capture_passive = True
    threading.Thread(target=relay.run_forever, daemon=True).start()
    time.sleep(0.3)

    send_link = VoiceLink("sender", "receiver", mode, on_fingerprint=lambda *_: True, on_event=_silent_event)
    send_link.connect_out("127.0.0.1", mitm_port)

    # ~1s of "voice": alternating blocks of silence (all-zero, triggers ECB
    # repeats in insecure/ECB mode) and real-looking random "speech" bytes.
    silence_block = b"\x00" * 1600
    speech_block = os.urandom(1600)
    payload = (silence_block + speech_block) * 20  # 20 * 3200 = 64000 bytes =~ 2s @16kHz/16-bit mono
    send_link.send_message(payload)
    time.sleep(1.0)

    ok = received.get("pcm") == payload
    print(f"[{tag}] delivered correctly: {ok}, capture file: {relay._capture_path}")
    relay.stop(); send_link.close(); recv_link.close()
    time.sleep(0.2)
    return relay._capture_path


def report(path, mode_label):
    recs = load_capture(path)
    ent = entropy_report(recs, direction="a2b")
    ecb = ecb_pattern_scan(recs, direction="a2b")
    ke = key_exposure_scan(recs)
    print(f"\n=== {mode_label} ({os.path.basename(path)}) ===")
    print(f"  chunks analyzed (a2b): {ent.n_chunks}")
    print(f"  mean ciphertext entropy: {ent.mean_entropy:.4f} bits/byte (max 8.0)  [min {ent.min_entropy:.4f}, max {ent.max_entropy:.4f}]")
    print(f"  ECB repeat ratio: {ecb['repeat_ratio']*100:.2f}%  ({ecb['total_blocks']-ecb['distinct_blocks']} repeats / {ecb['total_blocks']} blocks)")
    print(f"  AES key exposed in capture: {'YES -> ' + str(ke[0]['exposed_aes_key_b64'][:24]) + '...' if ke else 'no'}")


def main():
    p_insecure = run_capture(MODE_INSECURE, 15101, 15102, "insecure")
    p_hardened = run_capture(MODE_HARDENED, 15111, 15112, "hardened")
    report(p_insecure, "INSECURE mode (ECB, key sent unwrapped)")
    report(p_hardened, "HARDENED mode (CBC + random IV, RSA-wrapped key)")


if __name__ == "__main__":
    main()
