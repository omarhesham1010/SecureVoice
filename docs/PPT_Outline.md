# Slide outline (9 slides — inside the rubric's 5-10 range)

Build these in the MSA template or plain PowerPoint; keep each slide to
the bullets below, add one diagram/screenshot/GIF per slide where noted.
*(Rubric wants: title/authors/org/emails, problem ID, contents,
introduction, mathematical+architecture model, tests, results,
conclusion, future work, references, acknowledgement, plus graphics and
an animation/GIF — spread across these 9 slides, not all on one.)*

**Slide 1 — Title**
- SecureVoice: Three-Layer Sequential Cipher with Cryptanalysis
- Omar Hesham (247469), Lekaa (ID) — Faculty of Computer Science, MSA
  University — emails
- CS401 Computer Security, Dr. Samir M Hassan, Fall 2026

**Slide 2 — Problem & Contents**
- Problem: a voice link between two laptops on a shared/untrusted network
  can be eavesdropped or tampered with by a third machine on the same
  network (the "guest laptop" scenario).
- Our question: which classic attacks actually succeed, and does a
  textbook-correct combination of DES+AES+RSA+HMAC stop them?
- Contents: architecture → crypto layers → attacks → results → conclusion

**Slide 3 — Introduction**
- Why layered/hybrid encryption (RSA only wraps the small session key;
  AES/DES carry the bulk audio — same pattern as TLS/Signal/PGP)
- Two configurations compared throughout: *insecure* vs *hardened*
- 3-laptop topology diagram: Sender — MITM — Receiver

**Slide 4 — Mathematical & Architecture Model**
- Pipeline diagram: `plaintext -> DES -> AES-256 -> HMAC-SHA256 -> wire`
- Key exchange: `wrapped = RSA-OAEP(bundle, peer_pub)`,
  `sig = RSA-PSS-sign(wrapped, own_priv)`
- Fingerprint: `SHA-256(public_key)`, trust-on-first-use pinning
- Table: insecure vs hardened (mode, key exchange, integrity, replay
  protection) — reuse the table from `README.md` §6

**Slide 5 — Testing**
- 46 unit tests (KAT vectors for AES/DES, handshake, tamper/replay
  detection, brute force, passive analysis, traffic analysis, MITM-listen
  button) — all green
- 16 end-to-end network scenarios over real sockets, including the new DoS
  and live-listen checks — all green
- 3-laptop UAT: voice message both directions, screenshot of the GUI mid-call

**Slide 6 — Results: the complete attack taxonomy**
- We now cover BOTH of Stallings' passive-attack categories and ALL FOUR
  of his active-attack categories — frame this as the headline: "every
  classical network attack, tested end to end, in both modes."
- Table: attack × category (passive/active) × mode × outcome:
  | Attack | Category | Insecure | Hardened |
  |---|---|---|---|
  | Statistical/ECB-leak analysis | Passive | succeeds (97.46% repeat) | mitigated (0.00%) |
  | Session-key exposure | Passive | succeeds (key in cleartext) | mitigated (RSA-wrapped) |
  | **Traffic analysis (NEW)** | Passive | succeeds | **still succeeds — metadata not protected** |
  | Key substitution (full MITM) | Active | succeeds | succeeds* (needs human fingerprint check) |
  | Replay | Active | succeeds | mitigated (sequence check) |
  | Ciphertext tampering | Active | succeeds | mitigated (HMAC) |
  | **Packet-dropping DoS (NEW)** | Active | succeeds | **still succeeds — availability not addressed** |
- Brute force: measured keys/sec, time to crack the demo PIN, extrapolated
  time for real DES (quote the two numbers from the IEEE paper §V-H)
- *GIF here (`docs/ecb_leak_demo.gif`):* side-by-side animation of the
  real 97.46%-vs-0.00% ciphertext block-repeat pattern — not decorative,
  directly visualizes the measured numbers in the row above.

**Slide 7 — Results: key substitution, live listening, and the two gaps**
- The one attack that still works in hardened mode by DESIGN: key
  substitution. Side-by-side fingerprints from A's screen and B's screen
  (they differ!)
- NEW: the MITM GUI has a **"🔊 Play Last Intercepted Message"** button —
  demo this live: the attacker operator listens to the real sender's
  voice through the relay laptop's own speakers, on demand, not just a
  saved .wav path.
- The two gaps hardened mode does NOT close, and why that's expected, not
  a bug: traffic analysis (message count/length/rhythm is metadata, never
  encrypted) and DoS (HMAC checks data that arrives; dropped data never
  arrives to check).
- One-line takeaway: *"a signature only proves you're talking to whoever
  handed you that key — and no cipher, however strong, protects data that
  never arrives, or hides the fact that a conversation happened at all"*

**Bonus note for Slide 6 or 7** — if there's room, add one small callout:
"Bonus: Classical Ciphers Lab (Affine, Monoalphabetic, Playfair, Row
Transposition, Autokey) + live frequency-analysis demo" with a
screenshot of that tab. Keep it to a corner of an existing slide — it is
extra breadth, not the main story, so it should never crowd out the
DES/AES/RSA results above.

**Slide 8 — Discussion**
- Cryptography protects content and identity verification; it is silent
  on metadata (traffic analysis) and availability (DoS) by design — these
  require orthogonal mechanisms, not "more crypto."
- Reporting the two gaps honestly, instead of only showcasing the five
  attacks that are fixed, is itself part of the contribution.

**Slide 9 — Conclusion, Future Work, References, Acknowledgement**
- Conclusion: hardened mode defeats every attack whose goal overlaps
  confidentiality/integrity/authenticity; the remaining two gaps
  (fingerprint verification, traffic shape, availability) are human or
  architectural, not cryptographic
- Future work: real PKI/CA, forward secrecy (ephemeral DH per call),
  constant-rate padding/cover traffic (closes traffic analysis), forward
  error correction/redundancy (softens the DoS gap), UDP+FEC
- References: Stallings/Forouzan, FIPS-197, FIPS 46-3, EFF Deep Crack, RSA
  paper, Abdallah & Meshoul (Electronics 2023), Signal Safety Number
- Thanks to Dr. Samir M Hassan and the TAs
