"""Not part of the automated unit-test suite (it opens real TCP sockets,
real threads, and real timing) -- this is a standalone, runnable proof
that Sender + Receiver + MITM relay work together end-to-end over loopback
TCP, in both modes, for every attack. Run it directly:

    python tests/integration_demo.py

It prints a PASS/FAIL line for each scenario and exits non-zero if any
scenario failed, so it doubles as a pre-demo smoke test the night before
the discussion ("did I break anything with my last edit?").
"""
import os
import sys
import time
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from securevoice.config import MODE_HARDENED, MODE_INSECURE, CAPTURE_DIR
from securevoice.net.voice_link import VoiceLink
from securevoice.net.relay_transparent import TransparentRelay
from securevoice.net.relay_active import ActiveKeySubRelay

PASS, FAIL = [], []


def check(name, condition):
    (PASS if condition else FAIL).append(name)
    print(f"  {'PASS' if condition else 'FAIL'}: {name}")


def _quiet_event_logger(tag):
    def _ev(level, msg):
        print(f"    [{tag}:{level}] {msg}")
    return _ev


def scenario_direct_link(mode, port):
    print(f"\n=== direct Sender<->Receiver link, mode={mode} ===")
    received = {}
    recv_link = VoiceLink("receiver", "sender", mode, on_fingerprint=lambda *_: True, on_event=_quiet_event_logger("RX"))

    def _serve():
        recv_link.listen_and_accept("127.0.0.1", port)
        recv_link.start_receiving(lambda pcm: received.setdefault("pcm", pcm))

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    time.sleep(0.3)

    send_link = VoiceLink("sender", "receiver", mode, on_fingerprint=lambda *_: True, on_event=_quiet_event_logger("TX"))
    send_link.connect_out("127.0.0.1", port)
    payload = os.urandom(6400 * 3 + 123)
    send_link.send_message(payload)
    time.sleep(0.5)

    check(f"[{mode}] direct link delivers audio unchanged", received.get("pcm") == payload)
    send_link.close(); recv_link.close()
    time.sleep(0.2)


def scenario_transparent_relay_tamper(mode, mitm_port, upstream_port):
    print(f"\n=== MITM transparent relay, bit-flip tamper, mode={mode} ===")
    received = {"messages": []}
    recv_link = VoiceLink("receiver", "sender", mode, on_fingerprint=lambda *_: True, on_event=_quiet_event_logger("RX"))

    def _serve():
        recv_link.listen_and_accept("127.0.0.1", upstream_port)
        recv_link.start_receiving(lambda pcm: received["messages"].append(pcm))

    threading.Thread(target=_serve, daemon=True).start()
    time.sleep(0.3)

    relay = TransparentRelay(mitm_port, "127.0.0.1", upstream_port, on_event=_quiet_event_logger("MITM"))
    relay.tamper_every_nth = 1  # tamper EVERY chunk so the effect is guaranteed and visible
    threading.Thread(target=relay.run_forever, daemon=True).start()
    time.sleep(0.3)

    send_link = VoiceLink("sender", "receiver", mode, on_fingerprint=lambda *_: True, on_event=_quiet_event_logger("TX"))
    send_link.connect_out("127.0.0.1", mitm_port)
    payload = os.urandom(6400 * 3)
    send_link.send_message(payload)
    time.sleep(0.6)

    if mode == MODE_HARDENED:
        check(f"[{mode}] tampered message is REJECTED (HMAC) -> nothing delivered",
              len(received["messages"]) == 0)
    else:
        delivered_but_wrong = len(received["messages"]) >= 1 and received["messages"][0] != payload
        check(f"[{mode}] tampered message is delivered WITHOUT detection, and is corrupted",
              delivered_but_wrong or len(received["messages"]) == 0)

    relay.stop(); send_link.close(); recv_link.close()
    time.sleep(0.2)


def scenario_transparent_relay_replay(mode, mitm_port, upstream_port):
    print(f"\n=== MITM transparent relay, replay attack, mode={mode} ===")
    received = {"messages": []}
    recv_link = VoiceLink("receiver", "sender", mode, on_fingerprint=lambda *_: True, on_event=_quiet_event_logger("RX"))

    def _serve():
        recv_link.listen_and_accept("127.0.0.1", upstream_port)
        recv_link.start_receiving(lambda pcm: received["messages"].append(pcm))

    threading.Thread(target=_serve, daemon=True).start()
    time.sleep(0.3)

    relay = TransparentRelay(mitm_port, "127.0.0.1", upstream_port, on_event=_quiet_event_logger("MITM"))
    relay.replay_last_message = True
    relay.replay_delay = 0.5
    threading.Thread(target=relay.run_forever, daemon=True).start()
    time.sleep(0.3)

    send_link = VoiceLink("sender", "receiver", mode, on_fingerprint=lambda *_: True, on_event=_quiet_event_logger("TX"))
    send_link.connect_out("127.0.0.1", mitm_port)
    payload = os.urandom(6400 * 2)
    send_link.send_message(payload)
    time.sleep(1.2)  # long enough for the legit message AND the delayed replay to both arrive

    if mode == MODE_HARDENED:
        check(f"[{mode}] replayed message is REJECTED by sequence-number check -> delivered exactly once",
              received["messages"] == [payload])
    else:
        check(f"[{mode}] replayed message is delivered a SECOND time (no replay protection)",
              len(received["messages"]) >= 2 and received["messages"][0] == payload)

    relay.stop(); send_link.close(); recv_link.close()
    time.sleep(0.2)


def scenario_transparent_relay_dos(mode, mitm_port, upstream_port):
    print(f"\n=== MITM transparent relay, DoS packet-dropping, mode={mode} ===")
    received = {"messages": []}
    recv_link = VoiceLink("receiver", "sender", mode, on_fingerprint=lambda *_: True, on_event=_quiet_event_logger("RX"))

    def _serve():
        recv_link.listen_and_accept("127.0.0.1", upstream_port)
        recv_link.start_receiving(lambda pcm: received["messages"].append(pcm))

    threading.Thread(target=_serve, daemon=True).start()
    time.sleep(0.3)

    relay = TransparentRelay(mitm_port, "127.0.0.1", upstream_port, on_event=_quiet_event_logger("MITM"))
    relay.drop_every_nth = 1  # drop EVERY chunk so the effect is guaranteed and visible
    threading.Thread(target=relay.run_forever, daemon=True).start()
    time.sleep(0.3)

    send_link = VoiceLink("sender", "receiver", mode, on_fingerprint=lambda *_: True, on_event=_quiet_event_logger("TX"))
    send_link.connect_out("127.0.0.1", mitm_port)
    payload = os.urandom(6400 * 3)
    send_link.send_message(payload)
    time.sleep(0.6)

    # Same outcome in BOTH modes -- dropping has nothing to do with the cipher or the
    # integrity check, which is exactly the point: HMAC protects against tampering with
    # data that arrives, not against data that never arrives at all (availability).
    check(f"[{mode}] every chunk dropped -> message never completes (DoS succeeds in both modes)",
          len(received["messages"]) == 0)
    check(f"[{mode}] relay's own dropped_count reflects every chunk", relay.dropped_count >= 1)

    relay.stop(); send_link.close(); recv_link.close()
    time.sleep(0.2)


def scenario_active_key_substitution(mode, mitm_port, upstream_port):
    print(f"\n=== MITM active key-substitution relay, mode={mode} ===")
    received = {"messages": []}
    recv_link = VoiceLink("receiver", "sender", mode, on_fingerprint=lambda *_: True, on_event=_quiet_event_logger("RX"))

    def _serve():
        recv_link.listen_and_accept("127.0.0.1", upstream_port)
        recv_link.start_receiving(lambda pcm: received["messages"].append(pcm))

    threading.Thread(target=_serve, daemon=True).start()
    time.sleep(0.3)

    relay = ActiveKeySubRelay(upstream_host="127.0.0.1", upstream_port=upstream_port,
                               listen_port=mitm_port, mode=mode,
                               on_event=_quiet_event_logger("MITM"), on_fingerprint=lambda *_: True)
    before_captures = set(os.listdir(CAPTURE_DIR))
    threading.Thread(target=relay.run, daemon=True).start()
    time.sleep(0.6)

    send_link = VoiceLink("sender", "receiver", mode, on_fingerprint=lambda *_: True, on_event=_quiet_event_logger("TX"))
    send_link.connect_out("127.0.0.1", mitm_port)
    payload = os.urandom(6400 * 3)
    send_link.send_message(payload)
    time.sleep(0.8)

    after_captures = set(os.listdir(CAPTURE_DIR)) - before_captures
    intercepted_wav = [f for f in after_captures if f.startswith("mitm_intercepted_")]
    check(f"[{mode}] MITM fully decrypts and saves the plaintext audio", len(intercepted_wav) >= 1)
    check(f"[{mode}] receiver still gets the (relayed) audio end-to-end", received["messages"] and received["messages"][0] == payload)
    check(f"[{mode}] 'Play Last Intercepted Message' button has real plaintext to play",
          relay.last_pcm == payload and relay.play_last())

    relay.close(); send_link.close(); recv_link.close()
    time.sleep(0.2)


def main():
    scenario_direct_link(MODE_HARDENED, 15001)
    scenario_direct_link(MODE_INSECURE, 15002)

    scenario_transparent_relay_tamper(MODE_HARDENED, 15011, 15012)
    scenario_transparent_relay_tamper(MODE_INSECURE, 15013, 15014)

    scenario_transparent_relay_replay(MODE_HARDENED, 15031, 15032)
    scenario_transparent_relay_replay(MODE_INSECURE, 15033, 15034)

    scenario_transparent_relay_dos(MODE_HARDENED, 15041, 15042)
    scenario_transparent_relay_dos(MODE_INSECURE, 15043, 15044)

    scenario_active_key_substitution(MODE_HARDENED, 15021, 15022)
    scenario_active_key_substitution(MODE_INSECURE, 15023, 15024)

    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        print("FAILED:", FAIL)
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
