"""One-off, real (not simulated-on-paper) generator for the two NEW
cryptanalysis numbers added to complete Stallings' passive/active taxonomy:

  1. Traffic analysis (passive) -- sends two real messages of different,
     known lengths with a known gap between them through a real
     TransparentRelay (capture_passive=True), then runs
     attacks/passive.traffic_analysis_report() on the real capture and
     confirms the recovered durations/gap match what was actually sent,
     all without decrypting a single byte.

  2. DoS packet-dropping (active) -- sends a real message through a real
     TransparentRelay with drop_every_nth=3 in both modes and reports the
     real delivered/dropped chunk counts, showing the attack's effect is
     identical in hardened mode (HMAC has nothing to do with availability).

Not part of the automated test suite; not part of the GUI. Run directly:
    python tools_gen_traffic_and_dos_demo.py
"""
import os
import sys
import time
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from securevoice.config import MODE_HARDENED, MODE_INSECURE
from securevoice.net.voice_link import VoiceLink
from securevoice.net.relay_transparent import TransparentRelay
from securevoice.attacks.passive import load_capture, traffic_analysis_report


def _silent_event(level, msg):
    pass


def run_traffic_demo():
    mitm_port, upstream_port = 15201, 15202
    received = {"n": 0}
    recv_link = VoiceLink("receiver", "sender", MODE_HARDENED, on_fingerprint=lambda *_: True, on_event=_silent_event)

    def _serve():
        recv_link.listen_and_accept("127.0.0.1", upstream_port)
        recv_link.start_receiving(lambda pcm: received.__setitem__("n", received["n"] + 1))

    threading.Thread(target=_serve, daemon=True).start()
    time.sleep(0.3)

    relay = TransparentRelay(mitm_port, "127.0.0.1", upstream_port, on_event=_silent_event)
    relay.capture_passive = True
    threading.Thread(target=relay.run_forever, daemon=True).start()
    time.sleep(0.3)

    send_link = VoiceLink("sender", "receiver", MODE_HARDENED, on_fingerprint=lambda *_: True, on_event=_silent_event)
    send_link.connect_out("127.0.0.1", mitm_port)

    # Message 1: "short" ~1s message (5 chunks @ 200ms)
    send_link.send_message(os.urandom(6400 * 5))
    time.sleep(3.0)   # known, deliberate silence gap before the next message
    # Message 2: "long" ~3s message (15 chunks @ 200ms)
    send_link.send_message(os.urandom(6400 * 15))
    time.sleep(1.0)

    relay.stop(); send_link.close(); recv_link.close()
    time.sleep(0.2)

    records = load_capture(relay._capture_path)
    report = traffic_analysis_report(records, direction="a2b")
    print("=== Traffic analysis (passive, no decryption) ===")
    print(f"capture: {relay._capture_path}")
    print(f"messages detected: {report.n_messages}")
    print(f"message durations (s): {[round(d, 2) for d in report.message_durations_s]}  "
          f"(sent: ~1.0s, ~3.0s)")
    print(f"inter-message gap (s): {[round(g, 2) for g in report.inter_message_gaps_s]}  (sent: ~3.0s)")


def run_dos_demo(mode, mitm_port, upstream_port):
    received = {"messages": []}
    recv_link = VoiceLink("receiver", "sender", mode, on_fingerprint=lambda *_: True, on_event=_silent_event)

    def _serve():
        recv_link.listen_and_accept("127.0.0.1", upstream_port)
        recv_link.start_receiving(lambda pcm: received["messages"].append(pcm))

    threading.Thread(target=_serve, daemon=True).start()
    time.sleep(0.3)

    relay = TransparentRelay(mitm_port, "127.0.0.1", upstream_port, on_event=_silent_event)
    relay.drop_every_nth = 3   # drop 1 in every 3 chunks
    threading.Thread(target=relay.run_forever, daemon=True).start()
    time.sleep(0.3)

    send_link = VoiceLink("sender", "receiver", mode, on_fingerprint=lambda *_: True, on_event=_silent_event)
    send_link.connect_out("127.0.0.1", mitm_port)
    n_chunks_sent = 12
    payload = os.urandom(6400 * n_chunks_sent)
    send_link.send_message(payload)
    time.sleep(0.6)

    delivered = relay.chunks_relayed - relay.dropped_count
    intact = len(received["messages"]) == 1 and received["messages"][0] == payload
    print(f"=== DoS packet-dropping, mode={mode} ===")
    print(f"chunks sent: {n_chunks_sent}  |  dropped: {relay.dropped_count}  |  delivered: {delivered}  |  "
          f"callbacks fired: {len(received['messages'])}  |  byte-for-byte intact: {intact}")
    print("(intact=False in both modes -- dropping chunks shortens/corrupts the reassembled PCM "
          "below what was sent; the HMAC check, where present, never runs on the missing bytes, "
          "because they never arrived to be checked -- confidentiality/integrity say nothing "
          "about availability)")

    relay.stop(); send_link.close(); recv_link.close()
    time.sleep(0.2)


if __name__ == "__main__":
    run_traffic_demo()
    print()
    run_dos_demo(MODE_HARDENED, 15211, 15212)
    print()
    run_dos_demo(MODE_INSECURE, 15213, 15214)
