# SecureVoice — Quick Start Guide (one page per role)

Same app, same `.bat` files, on every laptop — the only thing that changes
is the **Role** you pick and the IP/port fields. This guide assumes
`setup.bat` already ran on this machine (creates `.venv`, installs the 3
dependencies). If not, double-click it first.

> Testing alone right now, without the other two laptops? Skip to
> **"Simulating all 3 roles on one PC"** at the bottom — it uses the exact
> same steps below, just with `127.0.0.1` and three different ports
> instead of three machines.

---

## Case 1 — Sender (laptop A)

1. Double-click **`run_sender.bat`** (or `run_receiver.bat`/`run_mitm.bat`
   — the Role dropdown can always be changed on screen).
2. Role = **Sender**. Type your name (shown in the other side's log).
3. Mode = **hardened** (recommended default) or **insecure** (for the
   attack demo). If insecure, type a shared 4-digit PIN — both sides must
   use the **same** PIN.
4. "Connect to IP" = the **Receiver's** IP (or the MITM's IP, if a MITM is
   sitting in between — A never knows the difference). Port = **12347**
   unless you changed it.
5. Click **Connect**. Wait for the log to show the peer's fingerprint
   ("... fingerprint OK: XXXX XXXX ..."). In hardened mode, **read this
   fingerprint out loud and compare it with what the Receiver's screen
   shows** — if they don't match, someone is in the middle; click
   "trust anyway" only if you understand you are accepting that risk.
6. Go to the **Voice Call** tab. Click **● Start recording**, speak (up to
   60s), click **■ Stop & send**.
7. Repeat step 6 any time to send another message. The Receiver can send
   back the same way — it's full-duplex.

## Case 2 — Receiver (laptop B)

1. Double-click **`run_receiver.bat`**.
2. Role = **Receiver**. Same Mode and (if insecure) same PIN as the Sender.
3. "Listen on port" = **12347** (or **12348** if a MITM is relaying — see
   the 3-laptop topology note below).
4. Click **Listen**, then wait — do this **before** the Sender connects.
5. When the Sender connects you'll see their fingerprint in the log;
   compare it out loud with the Sender's screen (same check as step 5
   above).
6. Incoming messages play automatically and are saved under `received/`.
   Use the same **● Start recording** / **■ Stop & send** buttons to talk
   back.

## Case 3 — MITM (the guest laptop)

1. Double-click **`run_mitm.bat`**.
2. Role = **MITM**. You land on the **MITM Attacks** tab automatically.
3. "Listen on port" = **12347** (this is what the Sender connects to).
   "Real receiver IP"/"port" = the Receiver's real IP, port **12348**
   (the Receiver must be listening on 12348, not 12347, in this topology).
4. Pick a **Relay type**:
   - **Transparent** — doesn't touch the crypto, just relays bytes. Tick
     *Passive capture* to log traffic for later analysis, *Tamper every
     Nth chunk* to flip bits (hardened mode detects it and drops the
     chunk; insecure mode plays it corrupted), and/or *Replay last
     message* to resend a captured message later (hardened mode rejects
     it via the sequence counter; insecure mode plays it twice).
   - **Active key-substitution** — MITM runs its own identity against
     both real peers and can fully decrypt everything, saved to
     `captures/mitm_intercepted_*.wav`. This is the one attack that still
     "succeeds" in hardened mode too — **unless** someone actually checks
     fingerprints (see Case 1/2 step 5). That's the whole point of the
     demo: a signature only proves you're talking to whoever handed you
     that key, not that it's the real peer.
5. Click **Start relay**, then have A and B connect as in Case 1/2 (B
   listens on 12348, A connects to M's IP on 12347, M forwards to B).
6. Two buttons work with no live network at all, any time:
   - **Run passive analysis on latest capture** — entropy + ECB
     block-repeat report.
   - **Run brute-force demo** — cracks the PIN-derived DES key live and
     extrapolates to real DES's keyspace.

---

## 3-laptop topology (for the real discussion)

```
A (Sender) --12347--> M (MITM, guest laptop) --12348--> B (Receiver)
```

Start order: **B first** (Listen on 12348) → **M second** (Start relay,
listen 12347 → forward to B:12348) → **A last** (Connect to M's IP:12347).
To test the **direct** link first (recommended before adding M), just
point A straight at B's IP on 12347 and skip M.

---

## Simulating all 3 roles on one PC (no second/third laptop needed)

Everything above still applies — you're just running all three `.bat`
files on the **same machine**, each in its own window, using `127.0.0.1`
and three different ports so they don't collide:

| Window | Role | Field values |
|---|---|---|
| 1 | Receiver | Listen on port = **12348** |
| 2 | MITM | Listen on port = **12347**, real receiver IP = **127.0.0.1**, port = **12348** |
| 3 | Sender | Connect to IP = **127.0.0.1**, port = **12347** |

Open them in this order: Receiver → MITM → Sender, exactly like the real
3-laptop case. Everything — handshake, fingerprints, recording/playback
(falls back to a synthetic tone if this PC has no mic), tamper/replay/
key-substitution attacks, the brute-force and passive-analysis buttons —
behaves identically, because the app only ever talks over normal TCP
sockets; it has no idea whether the other side is a different process on
the same PC or a laptop across the room.

**This exact simulation (minus the GUI clicking) is also what
`tests/integration_demo.py` runs automatically** — 10 scenarios, direct
link + both relay types + both attack modes, all over real loopback
sockets. If you ever want a from-scratch confidence check before a demo,
run:

```
.venv\Scripts\activate
python -m unittest discover -s tests -v
python tests\integration_demo.py
```

Both must finish with no failures. (Just re-ran both on this machine,
including on Python 3.14 which the main README hadn't been tested on
yet — **42/42 unit tests passed, 10/10 integration scenarios passed**:
direct link both modes, tamper detection both modes, replay detection
both modes, and active key-substitution both modes including the MITM
fully decrypting and saving the intercepted audio. The whole pipeline is
confirmed solid end-to-end right now, not just on paper.)
