# SecureVoice — CS401 Computer Security course project

Three-layer sequential cryptography (**DES → AES-256 → RSA key exchange +
HMAC-SHA256 integrity**) protecting a two-way voice-message link between
three laptops — **Sender**, **Receiver**, and a **Man-in-the-Middle (MITM)**
sitting on the path between them — plus a full set of passive and active
cryptanalysis attacks against it, run in two modes (**insecure** vs
**hardened**) so every attack can be shown both succeeding and being
defeated.

Built for: Dr. Samir M Hassan, Fall 2026, "Using combination of 3
cryptography algorithms in sequential layers and Cryptoanalysis
techniques" (20 marks, team of 2 + 1 guest laptop for the MITM/receiver
role in the live test).

As extra breadth on top of the three required algorithms, the GUI also
has a **Classical Ciphers Lab** tab implementing five more ciphers from
the rubric's example list (Affine, Monoalphabetic Substitution, Playfair,
Row Transposition, Autokey) — see §8 below.

> **Before the discussion, read `docs/Study_Guide_QA.md`.** The lecturer
> allows AI-assisted work only if both of you can explain every part — the
> comments in the code and this study guide exist so you actually can.

---

## 1. What is in this folder

```
securevoice/
  config.py            all constants (port, audio format, key sizes, ...)
  crypto/
    layered.py          DES -> AES -> HMAC pipeline + RSA wrap/sign (Layers 1-3 + key exchange)
    keys.py              RSA identity, fingerprints, trust-on-first-use pinning
    kdf.py               session-key generation + the deliberately weak PIN-derived DES key
    classical.py          bonus: Affine, Monoalphabetic, Playfair, Row Transposition, Autokey
  net/
    framing.py           length-prefixed JSON messages over a TCP socket
    peer_session.py      the HELLO + key-exchange handshake, one chunk encrypt/decrypt
    voice_link.py        full-duplex link used identically by Sender and Receiver
    relay_transparent.py MITM: dumb byte-level relay + passive capture + tamper + replay hooks
    relay_active.py      MITM: full key-substitution relay (own identity on both sides)
  attacks/
    passive.py            offline analysis of a capture: entropy, ECB block-repeat scan, key exposure
    bruteforce.py          brute force of the weak PIN-derived DES key + extrapolation to real DES
  audio_io.py             mic/speaker I/O (sounddevice) + WAV + chunking
  gui/app.py              the one GUI used by all three laptops (4 tabs: Call, MITM, Ciphers Lab, Log)
tests/                    42 automated unit tests + one 10-scenario end-to-end integration script
docs/                     IEEE paper outline, slide outline, UAT test plan, weekly plan, Q&A study guide
run_sender.py / .bat       \  double-click one of these three on each laptop
run_receiver.py / .bat      >
run_mitm.py / .bat         /
setup.bat                  one-time environment setup (Windows)
requirements.txt           pycryptodome, sounddevice, numpy
```

## 2. One-time setup (every laptop, including the guest's)

1. Install Python 3.12 from python.org (check "Add to PATH"). The minimum
   supported version is Python 3.10.
   Avoid 3.13+/3.14 for now — `sounddevice` wheels sometimes lag behind.
2. Copy this whole `SecureVoice` folder to the laptop (USB stick / zip is fine).
3. Double-click **`setup.bat`**. It creates `.venv` and installs the 3
   dependencies listed in `requirements.txt`. Nothing else on the laptop
   is touched.

If a laptop has no working microphone/speaker (e.g. a lab VM), the app
still runs: `audio_io.py` falls back to a short synthetic tone for
recording and silently skips playback, so the network/crypto/attack demo
still works — only real voice is unavailable.

## 3. Network setup (the 3-laptop test)

Same idea as the course's setup guide: plain TCP sockets, port **12347**
by default. Put all three laptops on **the same Wi-Fi network** (a phone
hotspot works well and avoids any "AP/client isolation" setting a campus
router might have enabled, which silently blocks laptop-to-laptop
traffic).

1. On each laptop, find its IP: `ipconfig` (Windows), look for
   "IPv4 Address" under the Wi-Fi adapter.
2. **Windows Firewall**: the first time you run any role, Windows will ask
   to allow Python through the firewall for Private networks — click
   **Allow**. If you miss it: Control Panel → Windows Defender Firewall →
   "Allow an app" → add python.exe (the one inside `.venv\Scripts\`).
3. Topology used for the live test (A = Sender, B = Receiver, M = guest):

   ```
   A  --(connects to M's IP, port 12347)-->  M  --(connects out to B's IP, port 12348)-->  B
   ```

   - On **M** (guest laptop): Role = MITM, "Listen on port" = 12347,
     "Real receiver IP" = B's IP, "port" = 12348.
   - On **B** (Receiver): Role = Receiver, "Listen on port" = 12348.
   - On **A** (Sender): Role = Sender, "Connect to IP" = **M's** IP,
     port = 12347 (A always thinks it is talking directly to B — that is
     the whole point of a MITM).
   - Start them in this order: **B first**, then **M**, then **A last**.
4. To test the **direct** link (no MITM) first — do this before adding M,
   it is the easiest way to prove the baseline crypto/network works —
   just point A's "Connect to IP" straight at B's IP on port 12347 and
   skip M entirely.

## 4. Running a scenario

Every laptop runs the exact same GUI (`run_sender.bat` / `run_receiver.bat`
/ `run_mitm.bat` just pre-select the Role dropdown — you can still change
it on screen). Steps, direct link:

1. **Receiver**: pick Mode (hardened/insecure), click **Listen**.
2. **Sender**: same Mode, type Receiver's IP, click **Connect**.
   - In hardened mode both sides check the peer's fingerprint and run the
     RSA-OAEP + RSA-PSS key exchange. In insecure mode they derive the
     DES key from the shared PIN field (both sides must use the *same*
     PIN — that is the "pre-shared secret" the course's setup guide
     mentions) and the AES key travels in the clear.
3. Click **● Start recording** on the Sender, speak for up to a minute,
   click **■ Stop & send**. The Receiver plays it automatically and saves
   a copy under `received/`.
4. Do it from the Receiver side too (same two buttons) — that is the
   "two directions" requirement.

For a direct live call, select **Live Call** on both endpoints before
connecting and click **Start call** on each end to stream both microphones.
**End call** stops your microphone stream. **Disconnect** closes the link
and stops playback on both endpoints.

With the MITM in the path, do the same from A and B, but first on **M**
pick a relay type and attack toggles, then click **Start relay**:

- **Transparent relay**: tick *Passive capture* to log everything for
  `attacks/passive.py`; tick *Tamper every Nth chunk* to flip a bit before
  forwarding (hardened mode: Receiver logs "ATTACK DETECTED... HMAC
  mismatch" and drops it; insecure mode: it plays back corrupted,
  undetected); tick *Replay last message* to automatically resend the
  previous message a few seconds after it finished (hardened: rejected by
  the sequence-number check; insecure: played twice).
- **Active key-substitution**: M presents its own identity to both real
  peers. In hardened mode, each real peer's GUI shows M's fingerprint, not
  the real peer's — if you actually compare fingerprints out loud between
  A and B's screens during the demo, you will **see they don't match**,
  which is the live proof of the attack and the explanation of why the
  defense is a human check, not an algorithm. If you click "trust anyway"
  on the mismatch dialog (or just ignore the fingerprint panel, as most
  real users do), the call proceeds and M can fully decrypt it — a copy of
  every intercepted message is saved to `captures/mitm_intercepted_*.wav`,
  which you can literally play back during the discussion.

M's two extra buttons work any time, no live network needed:

- **Run passive analysis on latest capture** — entropy + ECB block-repeat
  report over the most recent `captures/relay_capture_*.jsonl`.
- **Run brute-force demo** — cracks the PIN-derived DES key live and
  prints the measured keys/second, extrapolated to real DES's 2^56
  keyspace (see `docs/IEEE_Paper_Outline.md` §V for the numbers to quote).

## 5. Automated tests (run this before every demo/rehearsal)

```
.venv\Scripts\activate
python -m unittest discover -s tests -v   # 42 unit tests: KAT vectors, handshake, attacks, classical ciphers
python tests\integration_demo.py          # 10 end-to-end scenarios over real loopback TCP
```

Both must print `OK` / `0 failed`. If either fails after you changed
something, you changed something that broke the project — fix it before
touching the real laptops.

## 6. Two modes, on purpose

Update both endpoints before testing Hardened mode. Its audio end marker
now carries an authentication tag and sequence number. Select the same
security mode and audio mode on both laptops before connecting.

Live playback continues throughout the call. The GUI keeps the most recent
60 seconds of incoming audio for the history file it writes on disconnect.

The MITM tab's Wi-Fi password simulation compares eight-digit guesses
locally. Join the demo network through Windows using its known password.

| | **insecure** | **hardened** |
|---|---|---|
| Block mode | ECB (same plaintext block -> same ciphertext, every time) | CBC with a fresh random IV per chunk |
| Key exchange | AES key sent **unwrapped**, DES key = SHA-1(4-digit PIN) | RSA-OAEP-wrapped bundle, signed with RSA-PSS |
| Identity check | none | fingerprint computed from the received key, pinned on first use, and rejected when the user declines a change |
| Integrity | none | HMAC-SHA256, encrypt-then-MAC |
| Replay protection | none | strictly increasing sequence number |
| Result of every attack in `docs/UAT_Test_Plan.md` | succeeds | detected and/or rejected (except: a human who ignores a fingerprint-mismatch warning is still compromised — no algorithm fixes that, see §4) |

## 7. The Classical Ciphers Lab tab (bonus, any laptop, no network needed)

A standalone sandbox for the five extra ciphers from the rubric's example
list, independent of the Sender/Receiver/MITM roles above: pick a cipher,
type or keep the example key, type plaintext or ciphertext, click
**Encrypt** or **Decrypt**. For the Monoalphabetic Substitution cipher,
**Frequency analysis** runs the classic "count the letters, compare with
E-T-A-O-I-N-..." statistical attack on whatever is currently in the
Result box — a second, independent cryptanalysis demonstration you can
show live with nothing but the laptop in front of you.

## 8. Troubleshooting

- **"connect failed" / connection refused**: start the Receiver (or M)
  *before* the Sender; check the IP and port; check the firewall prompt.
- **No sound recorded**: the default microphone may be muted or a
  different device — check Windows Sound settings. The app still runs
  without one (see §2).
- **`ModuleNotFoundError`**: you forgot to `call .venv\Scripts\activate.bat`
  before `python run_*.py`, or didn't run `setup.bat` on that laptop.
- **Windows asks for firewall permission mid-demo**: click Allow — do a
  dry run on each laptop at least once *before* the discussion so this
  never happens live.
