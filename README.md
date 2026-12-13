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
setup_linux.sh              one-time environment setup (Linux/Kali, only needed for the REAL Wi-Fi attack laptop)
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

## 9. Review pass (2026-12-02): bug fixes + mid-connection flexibility

Three real bugs found and fixed, all with a passing automated test
(66/66 unit tests pass: `.venv\Scripts\python -m pytest tests\ -q`):

1. **"Discover devices on network" only ever found localhost.**
   `attacks/network_discovery.py`'s default scan target was hardcoded to
   `["127.0.0.1"]` — correct for testing all three roles on one laptop,
   but it meant the Discover button in the MITM tab could never find the
   real Sender/Receiver when they are genuinely on separate laptops/VMs,
   exactly the 3-laptop setup in §3. Fixed: it now derives THIS machine's
   own LAN `/24` (`get_local_subnet_hosts()`, no packets sent — it's the
   standard "open a UDP socket toward 8.8.8.8, read back the local
   address the OS picked" trick) and port-scans every host in it
   concurrently (a 254-host sweep finishes in a couple of seconds, not
   minutes). Typing the real IP manually (§3) still always works and
   still needs no discovery at all — this only fixes the optional
   "discover it for me" button for the real multi-machine case.
2. **A live call through the Active key-substitution relay was silent
   until hangup, then played back as one huge burst — and anything past
   60 seconds was silently dropped.** `net/relay_active.py` only hooked
   `on_message_pcm` (fires once, on END), so for a live call (no END
   until "End call" is pressed) nothing reached the other side until the
   call ended, and `voice_link.py`'s own `MAX_MESSAGE_SECONDS` buffering
   cap discarded everything if the call ran past 60s. Fixed: each
   decrypted chunk is now relayed to the other side the instant it
   arrives (`VoiceLink.send_chunk`, a new public one-chunk send primitive;
   see `tests/test_attacks.py::TestActiveRelayLiveCallIsRealTime`), with
   the discrete "replace this message with a .wav" substitution feature
   (which fundamentally needs the whole message before deciding) kept
   working exactly as before by falling back to the old buffer-then-send
   behavior only while that checkbox is armed. A matching fix in
   `voice_link.py` (`on_end` callback) makes sure the END marker still
   gets forwarded even for a call that ran past the 60s buffering cap.
3. **Switching between Voice message and Live call required a full
   disconnect/reconnect**, even though the wire protocol never actually
   required the two sides to agree on it beforehand — both just send
   chunks + an END marker either way. Fixed (this is also the
   "flexibility" ask): the Receiver now always listens for BOTH kinds at
   once and the two radio buttons are only locked while a
   recording/call is actually in progress, not for the whole connection
   — so either side can freely alternate between a quick voice message
   and a live call, mid-connection, with no reconnect. Playback
   deduplicates correctly either way (a message that arrived as live
   chunks is not played a second time once reassembled).

**Already flexible, unchanged (confirmed working, not newly added):** the
MITM tab's attack toggles (tamper/replay/drop/capture N, substitution)
already applied live to a running relay without a restart
(`_sync_relay_options`, wired to every checkbox/entry via `trace_add`) —
this was already correct before this pass.

**Deliberately NOT made changeable without reconnecting:** the Mode
(hardened/insecure) and the PIN. Both are baked into the one-time key
exchange (RSA handshake or PIN-derived DES key) — changing either mid-
session is cryptographically equivalent to re-keying, which this project
treats as a new handshake on purpose (so the security story stays simple
to explain in the discussion). If you want this for a future pass, the
clean way is an in-band `RENEGOTIATE` control message (framing.py already
supports arbitrary message types) that re-runs just the KEYX step over
the *same* TCP socket instead of closing and reconnecting it — a
real middle ground between "reconnect" and "change anything for free".

## 10. Review pass (2026-12-03): live-listen while relaying

Omar asked for three things building on the existing MITM relay. Two of them
turned out to already exist from the previous pass -- checked, confirmed
working, and left alone rather than rebuilt:

- **"Play back a saved capture"**: already there as the MITM tab's
  "\U0001F513 Decrypt & play last passive capture (insecure mode only)" button
  (`attacks/passive.decrypt_captured_message`) -- disabled with an honest
  explanation in hardened mode, decrypts and plays real audio in insecure mode.
- **"Record a fresh message and substitute it"**: already there as the Active
  attack section's "\U0001F3A4 Record a substitute message" button -- records
  from the MITM operator's own mic (falls back to the usual synthetic tone with
  no hardware), saves it, and arms it as the substitution exactly like a
  pre-chosen .wav file would be.

**What was genuinely missing and is new this pass: listening LIVE while a
message/call is still being relayed**, not only via a button afterward.
`TransparentRelay.listen_live` (new checkbox: "\U0001F3A7 Listen live as
messages are relayed (real time, INSECURE mode only)") decrypts each chunk
the instant it passes through and plays it on the MITM laptop's own speakers,
*in addition to* still forwarding the original, untouched ciphertext onward
unmodified -- it never breaks the relay.

**How this differs between the two modes, and why (important for the
discussion -- "can the MITM always hear everything?" is a natural question,
and the honest answer is NO):**
- **Insecure mode**: the AES key is sent unwrapped in KEYX (same exposure the
  existing passive-capture warning already reports), and the PIN-derived DES
  key underneath it is recovered live via the SAME known-plaintext brute force
  `attacks/bruteforce.py` already uses offline (assuming a message starts with
  a brief silent frame) -- just run on the very first chunk of each message
  instead of after the fact on a saved file. Once both keys are known for a
  direction, every subsequent chunk of that session decrypts in real time.
- **Hardened mode**: KEYX never carries a usable key (the bundle is
  RSA-OAEP-wrapped), so a transparent relay -- which never runs its own
  handshake, by definition -- has nothing to decrypt with. Turning
  `listen_live` on there is a correct, honest no-op (logged once), never a
  fake "we broke the crypto" result.

**Verified** (`tests/test_attacks.py::TestListenLive`, 3 new tests, real
sockets + real crypto, no mocking): in insecure mode, every byte of a real
message sent end-to-end through the relay was decrypted and pushed to the
live-listen path (`relay.live_listen_pcm_played == len(pcm)`) while the
receiver still got the untouched original bytes; in hardened mode, zero bytes
were ever "played" (no fake success); toggling `listen_live` on an
already-running relay object needs no new relay/socket, consistent with how
`_sync_relay_options` already applies every other toggle live. Full suite:
69/69 pass (was 66; +3). **Still needs a human**: actually hearing real
audio come out of real speakers during a live demo -- no test here can judge
whether playback *sounds* right, only that the correct PCM bytes were
produced and handed to the speaker.

**Ideas for Omar/Lekaa to consider, not implemented here:**
- A visual "chunk sequence diagram" tab showing live seq numbers
  flowing A→M→B in real time — would make the replay/drop/tamper attacks
  even more obvious to a non-technical audience in the demo.
- `get_local_subnet_hosts()` (new in this pass) could also back a
  "confirm which laptop is which" step: show each discovered host's
  round-trip latency so the operator can visually tell the three laptops
  apart on the network before typing which is which.
- The 60-second `MAX_MESSAGE_SECONDS` cap is only enforced on the
  receiving side's buffering; consider also capping `record_pcm`/the
  "Voice message" button at exactly 60s with a visible countdown (the
  live call path already has no cap, by design).
- `_end_mac`'s replay/integrity protection is per-message (seq resets
  conceptually at session level, not simply monotonic across
  reconnects) — worth one paragraph in the IEEE writeup explicitly
  stating the threat model boundary (a reconnect resets sequence state)

## 11. Review pass (2026-12-03): browsable message lists in both MITM sections

**Tab-by-tab status check (as asked: "review the state of recorded messages
and live call in every tab, especially the MITM one")** — everything was
found genuinely working, nothing was broken:
- **Call tab**: push-to-talk messages and live calls both work; a finished
  live call is already reassembled into one WAV and added to
  "Received messages (play again anytime)" via `_stop_live_speaker
  (save_history=True)` — this is the exact pattern the two new lists below
  copy for the MITM tab.
- **MITM tab**: the transparent relay's passive capture and the active
  relay's key substitution both still work exactly as section 10 described.
  The one real gap (not a bug, a missing feature) was that both sections
  could only ever show the *single latest* item, one button at a time —
  that is what this pass adds.
- **Ciphers Lab / Log tabs**: unaffected by this pass, still work as before.

**Ask #2 — a real browsable list in the passive section.** The "Passive +
active hooks" box now has a Listbox, "Captured messages & live calls",
instead of only the old one-shot "Decrypt & play last passive capture"
button (kept working, unchanged, for anyone used to it — folding it away
felt like removing a feature rather than improving one). `TransparentRelay`
now builds one list entry (`captured_items`) for every KEYX→CHUNK*→END run
on either direction, *whenever `capture_passive` is on* — independent of
the `listen_live` toggle, so the list is always complete even if the
operator never flipped live-listen on. A live call is one long run with no
intermediate END, so it naturally becomes exactly one entry (its chunks
concatenated into one clip), the same "one call = one playable item" idea
the Call tab's own history list already uses. Checking "include past
sessions (captures/*.jsonl)" also lists every message from every
`relay_capture_*.jsonl` file on disk (new `attacks.passive.list_capture_items`),
grouped the identical way, so a previous rehearsal's captures are browsable
too, not just the current run.

**Ask #3 — the same kind of list in the active section, plus a real
per-message substitution choice.** The "Active attack" box now has its own
Listbox, "Intercepted messages", backed by `ActiveKeySubRelay.intercepted_items`
— every message the relay has fully decrypted this run, always playable
on demand via "▶ Play original" (unlike the passive case, the active relay
*always* has the real keys, by design, in both modes). Three buttons —
"(a) Let it through unmodified", "(b) Record new now, then substitute",
"(c) Use a pre-recorded .wav, once" — arm `substitute_path`/the new
`substitute_once` flag for exactly the *next* intercepted message, then it
auto-reverts to passthrough; the original sticky "Replace every intercepted
message" checkbox is untouched and still applies to every message until
unchecked, for the original always-on demo behavior. Honest limitation,
stated plainly rather than hidden: substitution can only ever act on the
*next* message, never retroactively on one already forwarded — exactly the
real capability of a live MITM (a packet already relayed can't be unsent).

**The hardened-vs-insecure distinction, restated in the new list's context
(the likely instructor question: "can the MITM always browse/hear
everything?")** — still NO, and the new list makes this vivid instead of
hiding it: in the passive list, every entry that can't actually be
decrypted (hardened mode, or no key exposure) shows
"🔒 encrypted, no key recovered" instead of audio, and "▶ Play" on one of
those correctly refuses rather than faking playback. In the active list,
every entry is always decryptable in both modes, because the active relay
runs its own handshake and holds real session keys to both peers by
design — that is the whole point of a textbook active (not passive) MITM.

**Everything stays changeable live, no reconnect needed**, consistent with
`_sync_relay_options`: the Refresh buttons just re-read `list_items()` off
the already-running relay object, and the three substitution-choice buttons
write straight onto `self.relay.substitute_path`/`substitute_once` the same
way the existing checkbox already did.

**Verified** (`tests/test_attacks.py`, 5 new tests, real sockets + real
crypto + real on-disk capture files, no mocking):
- the passive list contains every relayed message (not just the latest),
  each one's `get_item_pcm` returns that exact item's correctly decrypted
  PCM in insecure mode, and is honestly locked with a reason string (never
  fake audio) in hardened mode;
- browsing a *past session's* `.jsonl` file (`list_capture_items`) recovers
  byte-for-byte the same audio `decrypt_captured_message` already proves
  correct for the old "latest capture" button;
- the active list grows with every intercepted message and
  `get_item_pcm`/`play_item` work on demand for any of them, not just the
  last one;
- arming `substitute_once` changes the receiver's *next* message to the
  substitute, automatically disarms itself afterward, the message after
  that goes through unmodified again, and the original (pre-substitution)
  audio stays listenable in the list the whole time — all without any new
  connection/handshake.

Full suite: **74/74 pass (was 69; +5)**.

**Still needs a human, and exactly why:** actually hearing the right audio
come out of real speakers for a chosen list entry — this sandboxed
environment has no real microphone/speaker hardware, so every assertion
above is about the PCM *bytes* being correct (byte-for-byte equality with
the real original), never about how it sounds; and a real 3-laptop demo
run of the full passive-list/active-list/substitution-choice flow together
in one sitting, which no automated test here can stand in for.

**Commits made this pass** (local only, not pushed — someone else reviews
and pushes): see `git log` for the exact incremental commits adding
`attacks.passive.list_capture_items`, the `TransparentRelay`/
`ActiveKeySubRelay` list+substitution-choice backend hooks, the GUI
Listboxes and handlers, the new tests, and this README section.
  so a question about it in the discussion isn't a surprise.
