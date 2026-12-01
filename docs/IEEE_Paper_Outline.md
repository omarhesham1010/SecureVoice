# SecureVoice: A Three-Layer Sequential Cipher with Cryptanalysis for Peer-to-Peer Voice Messaging

> Port this into the Overleaf IEEE conference template
> (`General/Course Project Description.../Project_Documentation
> IEEE_Conference_Template.pdf`, link in `CS401 Project Documentation.pdf`).
> Section numbers below match that template's I/II/III/... structure.
> Everything in *italics* is a note to you, not text for the paper.

**Authors:** Omar Hesham (247469), Lekaa (student ID), Faculty of Computer
Science, MSA University, October City, Egypt. `{emails}`

**Abstract** — We present SecureVoice, a voice-messaging link protected by
three sequential cryptographic layers (DES, AES-256, and an RSA-2048 key
exchange with HMAC-SHA256 integrity) between two parties, and we evaluate
it against a resident man-in-the-middle (MITM) attacker on the same
network. The system is implemented twice: an *insecure* configuration
(ECB mode, no signatures, no integrity check, a password-derived DES key)
and a *hardened* configuration (CBC mode with random IVs, RSA-OAEP/RSA-PSS
key exchange with out-of-band fingerprint verification, encrypt-then-MAC
integrity, sequence-number replay protection). We mount four active
attacks (key substitution, replay, ciphertext tampering, and selective
packet-dropping denial of service) and three passive attacks (ciphertext
statistical analysis, session-key exposure, and traffic analysis) against
both configurations and report which succeed and which are detected --
together these cover all four classical active-attack categories and both
classical passive-attack categories from Stallings' taxonomy (masquerade,
replay, modification, denial of service; release of message contents,
traffic analysis). The active key-substitution relay additionally lets the
attacker operator listen live to intercepted audio through a dedicated GUI
button, not merely log that a .wav file was saved, to make the
confidentiality break tangible in a live demonstration. We additionally
brute-force the weak configuration's password-derived key and extrapolate
the measured search rate to the real DES keyspace to quantify, concretely,
why a 56-bit key is considered broken today. All results are reproducible:
46 automated unit tests and 16 end-to-end network scenarios accompany the
implementation.

**Index Terms** — DES, AES, RSA, HMAC, man-in-the-middle, cryptanalysis,
key exchange, authenticated encryption.

## I. Introduction

*Write 1 paragraph each:*
1. Motivation: secure voice messaging over an untrusted local network; why
   a layered design (defense in depth) rather than one algorithm.
2. What we built: name the 3 required algorithms (DES, AES, RSA) +
   HMAC-SHA256, the 3-laptop topology (Sender, Receiver, MITM), the two
   modes.
3. What we show: every rubric attack succeeds in the insecure mode and is
   caught (or requires a human check) in the hardened mode — this
   comparison *is* the contribution of the project, more than either
   mode alone.
4. Paper roadmap (one sentence per remaining section).

## II. Related Work / Background

**Related article [1].** Abdallah and Meshoul [7] propose multilayer
cryptosystems for encrypting audio communications, stacking three
distinct transformation stages — signal fusion (mixing the audio with a
concealing speech signal), substitution, and permutation — and show that
*increasing the number of stacked encryption layers measurably increases
security* (their best configuration drives signal-to-noise ratio for an
eavesdropper down to -25 dB). SecureVoice applies the same "more layers
= more security" principle at the cryptographic-primitive level instead
of the signal-processing level: rather than stacking fusion/substitution/
permutation transforms on the waveform itself, we stack three standard
block-cipher/MAC primitives (DES, AES-256, HMAC-SHA256) on top of the
already-digitized PCM audio, and our RSA-wrapped key exchange plays the
same role their preprocessing/fusion stage plays — getting the material
safely combined before the main cipher sees it. Where their paper
measures security via signal-distortion metrics (SNR, correlation
coefficient), our contribution (Section V) measures it operationally: we
show which of seven concrete attacker actions (three passive, four active
— the complete classical taxonomy of Stallings [5]) each layering choice
actually defeats, on a real network, rather than a simulated
signal-quality score.

**Hybrid encryption background.** RSA for the key, a fast symmetric
cipher for the bulk data, is the standard approach used by TLS, Signal,
and PGP (Stallings [5], Ch. 9; Forouzan [6], Ch. 10) — RSA is far too
slow to encrypt an audio stream directly, so it only ever wraps a few
dozen bytes of session-key material (Section III-C).

**Why ECB leaks patterns.** Electronic Codebook (ECB) mode encrypts each
plaintext block independently, so identical plaintext blocks always
produce identical ciphertext blocks (the textbook "ECB penguin" example).
Voice audio is an unusually favorable target for this weakness because
real speech contains long runs of near-silence, which repeat the same
all-zero PCM block many times in a row (Section V-A quantifies this
directly on our own captured traffic).

**Why DES's 56-bit key is considered broken.** The 1998 EFF "Deep Crack"
machine exhaustively searched DES's full 2^56 keyspace in an average of
about 56 hours using purpose-built hardware [4]; Section V-F reproduces
this argument quantitatively by brute-forcing our own (deliberately
weaker, PIN-derived) DES key and extrapolating the measured search rate
to the real keyspace.

**Trust-on-first-use fingerprint verification.** Signal's own "safety
number" feature is the production-system analogue of the fingerprint
scheme in Section III-C: it does not verify identity on first contact,
it only lets two parties confirm, over an independent channel, that they
share the same number — and it alerts on any later change [8]. This is
exactly the mechanism (and exactly the limitation) Section III-C and our
key-substitution attack (Section V-C) demonstrate: the check only works
if a human actually performs it out of band.

## III. System Architecture

*Figure: draw the data-flow diagram described below (use the GUI
screenshots + a hand-drawn/PowerPoint box diagram).*

### A. Topology
Three roles over TCP sockets (port 12347 by default, matching the
course's setup guide): **Sender (A)**, **Receiver (B)**, and a
**Man-in-the-Middle (M)** that A is configured to connect to instead of
B. Two relay strategies for M are implemented: a *transparent* relay that
never touches the cryptography (used for passive capture, replay, and
ciphertext tampering), and an *active* relay that terminates and
re-originates the cryptographic session on each side under its own
identity (the classical key-substitution MITM).

### B. The sequential cipher pipeline
One 200ms/6400-byte PCM audio chunk is encrypted as:

```
plaintext --[Layer 1: DES, 8-byte key]--> --[Layer 2: AES-256]--> --[Layer 3: HMAC-SHA256]--> wire
```

*Insert your own diagram here.* Layer 1 (legacy, 56-bit) is deliberately
kept as the inner layer: even though it is individually weak, it still
contributes to the "combination of 3 algorithms in sequential layers"
requirement and lets us demonstrate exactly *how* a legacy algorithm
fails (Section V-A) inside an otherwise modern pipeline. Layer 2 (AES-256)
is the outer, modern layer. Layer 3 (HMAC-SHA256, hardened mode only) is
computed over the sequence number, both IVs, and the AES ciphertext
("encrypt-then-MAC"), giving integrity and, combined with the sequence
number, replay protection.

### C. Key establishment (the RSA layer)
Each laptop has a long-term RSA-2048 identity keypair. In hardened mode,
one side generates a fresh 256-bit AES key, 56-bit DES key, and 256-bit
HMAC key per call, RSA-OAEP-encrypts the bundle for the peer's public
key, and RSA-PSS-signs the encrypted bundle. The receiving side verifies
the signature, then decrypts the bundle. This is the standard *hybrid
encryption* pattern: RSA only ever protects a few dozen bytes, never the
audio itself, because RSA is far too slow for bulk data.

Both sides also exchange a SHA-256 **fingerprint** of their public key
(8 groups of 4 hex characters) and pin it on first contact
(*trust-on-first-use*, the same idea as Signal's "safety numbers").
Critically: **a correct RSA signature alone does not prove you are
talking to the right person** — it only proves the message matches
*whichever* public key you were handed. If a MITM hands out its own key
instead of relaying the real one, every signature still verifies
correctly against that key. Only comparing the fingerprint through a
second, independent channel (in person, a phone call) can catch this.
Section V-C demonstrates exactly this failure mode and why it cannot be
fixed by "better crypto" alone. To make this break tangible in a live
demonstration rather than an abstract claim, the key-substitution relay's
GUI includes a **"Play Last Intercepted Message"** button: the attacker
operator can listen, on demand, to whatever the real sender just said,
through the relay laptop's own speakers, in addition to the plaintext
being saved to disk for the record.

In insecure mode (deliberately, for the cryptanalysis sections), the DES
key is `SHA1(4-digit PIN)[:8]` with no salt or iteration, and the AES key
is sent **unwrapped** inside the key-exchange message.

### D. Bonus: a classical-ciphers sandbox
*(Optional short subsection — keep it to one short paragraph; it is
explicitly extra breadth, not part of the required 3-layer pipeline.)*
Separately from the voice pipeline, the GUI includes a small sandbox
implementing five more ciphers from the rubric's example list: Affine,
Monoalphabetic Substitution, Playfair, Row Transposition, and Autokey
(`crypto/classical.py`). It exists mainly to demonstrate frequency
analysis — the classic statistical cryptanalysis technique — against the
monoalphabetic substitution cipher, and to show, hands-on, why Playfair
(digraph substitution) and Autokey (a non-repeating, plaintext-extended
key stream) were each historically introduced to fix a specific weakness
of the cipher before it.

### E. Implementation
Python 3; `pycryptodome` for DES/AES/RSA; stdlib `hmac`/`hashlib` for
HMAC-SHA256; `sounddevice` for microphone/speaker I/O; plain TCP sockets
with length-prefixed JSON framing (binary fields base64-encoded) so every
message can be logged and inspected in plain text while debugging. A
Tkinter GUI (one codebase, a Role dropdown) runs on all three laptops.
*(List file/module names if the rubric wants code structure documented;
see the README's directory tree.)*

## IV. Testing

*Rubric: Unit test [1 mark, ≥5 cases], Integration Test [2 marks], UAT [1 mark].*

**Unit tests (46 total, `tests/test_crypto.py`, `test_handshake.py`,
`test_attacks.py`, `test_classical_ciphers.py`):**
1. AES-128 matches the published FIPS-197 Appendix B known-answer vector.
2. DES matches the classic FIPS 46-3 textbook known-answer vector.
3. The full DES→AES(→HMAC) pipeline round-trips correctly in hardened mode.
4. The pipeline round-trips correctly in insecure mode.
5. A tampered hardened-mode chunk raises an integrity error and is rejected.
6. A replayed hardened-mode chunk (same sequence number) is rejected.
7. RSA-OAEP wrap/unwrap round-trips; RSA-PSS verify fails for a wrong
   signer or tampered data.
8. The weak PIN-derived DES key is deterministic per PIN and different
   for different PINs.
9. The brute-force tool recovers a known PIN and the entropy/ECB-leak
   passive-analysis tools correctly tell random ciphertext from
   ECB-repeated blocks.
10. Traffic analysis recovers the correct message count, per-message
    duration, and inter-message gap from framing metadata alone, with no
    ciphertext decryption.
11. The MITM's "Play Last Intercepted Message" button has nothing to play
    before any message is intercepted, and has the exact decrypted
    plaintext available immediately after one is.

*(List the remaining tests from the actual test files for the "≥5 cases"
table the rubric wants — there are in fact 46; pick the most illustrative
5-8 for the paper's table and reference the rest as "see repository".)*

**Integration tests (`tests/integration_demo.py`, 16 scenarios over real
loopback TCP):** direct Sender↔Receiver link (both modes); MITM
transparent relay with ciphertext tampering (both modes); MITM
transparent relay with message replay (both modes); MITM transparent
relay with selective packet-dropping/DoS (both modes); MITM active
key-substitution relay including a live "Play Last Intercepted Message"
check (both modes) — see Table I.

**User Acceptance Test:** performed on 3 physical laptops over Wi-Fi,
≈1-minute voice messages, both directions. Fill in `docs/UAT_Test_Plan.md`
with the real dates/IPs/results and paste the finished table here.

## V. Cryptanalysis Results

### A. Passive attack 1 — statistical analysis of the ciphertext
Using `attacks/passive.py` on a real capture taken by the MITM's
transparent relay (`capture_passive=True`) over an actual loopback TCP
call carrying a 1600-byte-silence / 1600-byte-"speech" repeating pattern
(generated by `tools_gen_real_capture_demo.py`, so both modes see the
*identical* payload shape):

| Mode | Mean ciphertext entropy (bits/byte, max 8.0) | ECB block-repeat ratio |
|---|---|---|
| Insecure (DES-ECB, then AES-ECB) | 6.66 | **97.46%** (3,908 / 4,010 blocks) |
| Hardened (AES-CBC, random IV) | 7.97 | **0.00%** (0 / 4,010 blocks) |

The repeat ratio is the real distinguishing test here, not the entropy:
both modes' ciphertext still "looks" high-entropy byte-for-byte, but ECB
mode's near-identical silence blocks map to near-identical ciphertext
blocks every time (97.46% of all 16-byte blocks recur), making the
silence/speech rhythm of the call visible to an eavesdropper who never
breaks the cipher at all. CBC mode's random per-message IV drives the
repeat ratio to exactly 0%.

### B. Passive attack 2 — session-key exposure
In insecure mode, the AES session key is sent unwrapped inside the KEYX
message; `attacks/passive.py`'s `key_exposure_scan` reads it directly out
of the same real capture with zero decryption effort — confirmed: the
scan returned the exposed key (base64, truncated for the paper:
`h4iBYIUQt6yWWUUMcTbaF1X+...`). In the matching hardened-mode capture the
equivalent field is RSA-OAEP ciphertext and the scan returns nothing.

### C. Passive attack 3 — traffic analysis
Real capture from `tools_gen_traffic_and_dos_demo.py`: two messages sent
back to back through a transparent relay (`capture_passive=True`) with a
known ~1.0 s message, a deliberate ~3.0 s silence, then a known ~3.0 s
message — nothing in this analysis ever touches the ciphertext field.
`attacks/passive.py`'s new `traffic_analysis_report` reconstructs this
purely from the CHUNK/END framing timestamps, which are never encrypted
(only payloads are):

| Quantity | Sent | Recovered (no decryption) |
|---|---|---|
| Messages | 2 | **2** |
| Message durations | ~1.0 s, ~3.0 s | **1.0 s, 3.0 s** |
| Inter-message gap | ~3.0 s | **3.03 s** |

This is Stallings' *other* classical passive attack (traffic analysis,
alongside release-of-message-contents in A/B above), and critically it is
the **one passive technique hardened mode does not fix**: CBC+HMAC
protects the audio's content, never the shape of the traffic. An
eavesdropper who never breaks a single bit of ciphertext still learns how
many messages were exchanged, roughly how long each one was, and the
rhythm of the conversation's turn-taking. This is reported as an honest,
explainable limitation (Section VI), not patched, since the standard fix
— constant-rate padding or cover traffic — is noted as future work
(Section VII) rather than implemented here.

### D. Active attack 1 — key substitution (full MITM)
Using `net/relay_active.py`: in **both** modes, M fully decrypts the
conversation and the plaintext is written to `captures/mitm_intercepted_*.wav`
(include a screenshot of the log line and, if possible, a transcript
excerpt). In hardened mode, each real peer's fingerprint panel shows M's
fingerprint instead of the real peer's — report the two (different)
fingerprint strings from A's and B's logs side by side as the evidence
that the attack is cryptographically detectable, even though the
*protocol* does not refuse to proceed on its own (see Section III-C). The
relay's **"Play Last Intercepted Message"** button was used live during
the demo to play the decrypted audio out loud through the attacker
laptop's speakers, immediately after interception — report this as
qualitative evidence alongside the log line and the saved .wav path.

### E. Active attack 2 — replay
Using `net/relay_transparent.py` with `replay_last_message` enabled:
hardened mode rejects the resent chunks ("ReplayError: seq <= last
accepted seq") and delivers the message exactly once; insecure mode has
no sequence check and delivers it a second time. Report the two log
excerpts.

### F. Active attack 3 — ciphertext tampering
Using `net/relay_transparent.py` with `tamper_every_nth` enabled:
hardened mode rejects every tampered chunk ("IntegrityError: HMAC
mismatch") before even attempting to decrypt it; insecure mode decrypts
to corrupted audio (or a padding error) with no warning at all. Report
the two log excerpts and, qualitatively, describe what the corrupted
audio sounded like.

### G. Active attack 4 — selective packet-dropping (denial of service)
Using `net/relay_transparent.py`'s new `drop_every_nth` hook (real run via
`tools_gen_traffic_and_dos_demo.py`, dropping 1 chunk in every 3, in both
modes):

| Mode | Chunks sent | Dropped | Delivered | Message reassembled intact |
|---|---|---|---|---|
| Hardened | 12 | **4** | 8 | **No** |
| Insecure | 12 | **4** | 8 | **No** |

This is Stallings' 4th classical active-attack category (alongside
masquerade/key-substitution, replay, and modification/tampering above),
and the identical outcome in both modes is the point: HMAC verifies
ciphertext that *arrives*; it has nothing to check on bytes that never
arrive at all. Confidentiality and integrity mechanisms do not address
*availability* — that requires an orthogonal mitigation (retransmission,
forward error correction, redundant paths), which this project does not
implement and reports honestly as a limitation, not a defeated attack.

### H. Brute force of the weak key
Running `python -m securevoice.attacks.bruteforce` on our own laptop
(known-plaintext attack against a DES-ECB block encrypted under PIN
`4821`): the correct PIN was recovered after 4,822 attempts in 0.0764 s,
a measured rate of **63,092 keys/sec** on a single CPU core.
Extrapolating that same rate to real DES's full 2^56 keyspace:

| Attacker | Time to exhaust 2^56 keys |
|---|---|
| This laptop, single core, 63,092 keys/sec | 1.142e12 s ≈ **36,200 years** |
| 1998 EFF "Deep Crack" hardware, ~9e10 keys/sec | **222.4 hours** (≈9.3 days) |

Our 4-digit PIN shrinks the *effective* search space from 2^56 to 10^4,
which is why it falls in well under a second on ordinary hardware; the
same code at a purpose-built DES-cracking rate would still take over a
week to exhaust the real keyspace, and a casual laptop would take tens of
thousands of years — this is the concrete, measured justification for
why 56-bit DES is considered broken only against a well-resourced
attacker, and why it is layered here only as the *inner*, legacy half of
the pipeline rather than relied on alone.

## VI. Discussion

Summarize, in your own words, the single biggest lesson: **cryptography
protects data in transit against someone who cannot fool you about who
they are talking to; it does not, by itself, protect you from choosing
the wrong "who", and it says nothing at all about whether your messages
arrive or how their shape looks from outside**. Every attack that uses
weak primitives (ECB, no MAC, no replay protection, a 4-digit key) is
fixed purely by switching to the hardened configuration's algorithms. Two
attacks keep working even in hardened mode, and for two structurally
different reasons: key substitution is fixed only by a human behavior
(checking the fingerprint out of band), exactly how real systems like
Signal handle first contact without a central certificate authority;
while traffic analysis and denial-of-service are not even addressed by
the *goal* of encryption — confidentiality and integrity say nothing
about metadata or availability, so no amount of "better crypto" inside
this threat model closes them. Reporting this honestly, rather than
silently excluding the two attacks the system does not stop, is itself
part of this project's contribution.

## VII. Conclusion and Future Work

One paragraph restating the contribution. Future work: a proper PKI/CA
instead of manual fingerprint pinning; forward secrecy via an
ephemeral-key (Diffie-Hellman) exchange per call instead of RSA directly
wrapping the session key; constant-rate padding or cover traffic to close
the traffic-analysis gap demonstrated in Section V-C; redundancy/forward
error correction so the denial-of-service gap in Section V-G degrades
gracefully instead of corrupting the message outright; UDP + FEC for
lower latency at the cost of reliable delivery; porting the steganography
track as an alternative payload-hiding layer.

## Acknowledgment

Thank Dr. Samir M Hassan and the teaching assistants.

## References

*(Use IEEE numbered style, [1], [2], ... matching in-text citations. At
minimum:)*
1. W. Stallings, *Cryptography and Network Security: Principles and
   Practice*, 5th/8th ed. (the PDF already in `CS401/General/`).
2. B. A. Forouzan, *Introduction to Cryptography and Network Security*
   (also already in `CS401/General/`).
3. NIST FIPS 197, *Advanced Encryption Standard (AES)*, 2001.
4. NIST FIPS 46-3, *Data Encryption Standard (DES)*, 1999 (withdrawn
   2005) — cite for the classic test vector and the 56-bit key size.
5. Electronic Frontier Foundation, *Cracking DES: Secrets of Encryption
   Research, Wiretap Politics, and Chip Design*, 1998 (the "Deep Crack"
   machine, cited for the brute-force extrapolation in Section V-F).
6. R. L. Rivest, A. Shamir, and L. Adleman, "A Method for Obtaining
   Digital Signatures and Public-Key Cryptosystems," *Communications of
   the ACM*, 21(2), 1978.
7. H. A. Abdallah and S. Meshoul, "A Multilayered Audio Signal Encryption
   Approach for Secure Voice Communication," *Electronics*, vol. 12,
   no. 1, p. 2, 2023, doi: 10.3390/electronics12010002. **(Related
   Article, Section II.)**
8. Signal Messenger LLC, "What is a safety number and why do I see that
   it changed?," Signal Support, [Online]. Available:
   https://support.signal.org/hc/en-us/articles/360007060632
