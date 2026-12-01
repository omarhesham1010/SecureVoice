# Discussion prep: concepts + 30 likely questions, with answers

Read this out loud and answer before looking at the answer. If you can't
explain a line of code mentioned here, open that file and re-read it —
every design choice in this project has a reason written as a comment
right above the code that does it.

## Part 1 — concepts, in plain language

**Symmetric vs asymmetric encryption.** Symmetric (DES, AES): one key
encrypts and decrypts; fast; the hard problem is how two people who've
never met get the *same* key without anyone else seeing it. Asymmetric
(RSA): two mathematically linked keys, a public one anyone can have and a
private one only the owner has; what the public key encrypts, only the
matching private key can decrypt. Slow, and impractical for large data.

**Why we use both together (hybrid encryption).** RSA is ~1000x slower
than AES for the same data size, but AES needs a shared secret key.
Solution: generate a random AES key, encrypt the actual audio with AES,
and use RSA only to deliver that one small key safely. This is exactly
how TLS (every HTTPS website), Signal, and PGP email all work — we are
not inventing anything, we are applying the standard pattern.

**Block cipher modes: ECB vs CBC.** A block cipher only knows how to
scramble one fixed-size block (8 bytes for DES, 16 for AES). ECB
(Electronic Codebook) encrypts each block completely independently —
which means the *same* plaintext block always produces the *same*
ciphertext block, forever, with that key. CBC (Cipher Block Chaining)
XORs each plaintext block with the *previous* ciphertext block before
encrypting (the very first block is XORed with a random Initialization
Vector, the IV) — so identical plaintext blocks encrypt differently every
time, as long as the IV is fresh and random. This single difference is
the entire reason our insecure mode's ECB traffic leaks the silent parts
of a voice message and our hardened mode's CBC traffic does not.

**Why DES is "broken".** Not because anyone found a mathematical flaw in
the cipher's logic — the real algorithm has held up — but because its key
is only 56 bits, so there are only 2^56 (~72 quadrillion) possible keys,
and modern hardware can simply try all of them (brute force) in hours.
AES-256 has 2^256 possible keys — trying them all is not just "slower",
it is physically meaningless (more keys than atoms in the observable
universe, many times over) with any computer we could ever build.

**Integrity vs confidentiality.** Confidentiality = nobody else can read
it (encryption). Integrity = nobody tampered with it without us noticing
(HMAC). They are two different properties and you need a separate
mechanism for each — AES alone gives you confidentiality but says nothing
about whether the ciphertext you received is the one that was actually
sent. A good design (ours, in hardened mode) does encryption and a MAC
both, and always checks the MAC *first*, before even attempting to
decrypt ("encrypt-then-MAC") — otherwise you waste work decrypting
garbage and can leak timing information about *why* it failed.

**What a MITM actually is.** Not "someone who can read your Wi-Fi" in the
abstract — concretely, a third machine positioned so that your traffic
physically passes through it (a rogue access point, ARP spoofing, a
compromised router, or — our demo — simply telling the Sender to connect
to the wrong IP). From there it can read everything (passive) or actively
change/replay/originate messages (active).

**Why a digital signature doesn't stop a MITM by itself.** A signature
only proves "whoever has the private key matching *this* public key
produced this message." It never proves *whose* public key you actually
have. If the MITM hands you its own public key while pretending to be
your friend, every signature you check from "your friend" will verify
perfectly — because it really is a valid signature, just from the
attacker's key, not your friend's. The only fix is checking, through a
separate channel, that the public key (or its short fingerprint) really
belongs to the person you think it does. That is what our fingerprint
panel and the "trust on first use" pinning are for, and it is also
exactly what Signal's "safety numbers" are for in real life.

**Replay attacks and sequence numbers.** Even a correctly encrypted,
unmodified, perfectly authentic message can be abused if an attacker
simply records it and sends it again later. A strictly increasing
sequence number, checked by the receiver, defeats this: the second
delivery of the same seq number is rejected outright, regardless of how
"valid" its encryption/signature is.

## Part 2 — 30 questions

**On the algorithms**

1. *What are the three required cryptography algorithms in your project,
   and what does each one do?*
   DES and AES encrypt the actual audio data in two sequential layers.
   RSA does not touch the audio at all — it only wraps (encrypts) and
   signs the small one-time session key bundle (the AES/DES/HMAC keys),
   which is the standard hybrid-encryption pattern.

2. *Why put DES before AES rather than the other way around, or use only
   one of them?* The order doesn't change the security (anything an
   attacker without both keys would need to break both layers either
   way), but we deliberately keep DES as the inner, legacy layer to make
   the point that it is *individually* broken (Section V-F) while the
   overall pipeline still benefits from AES-256 on the outside — a
   concrete illustration of defense-in-depth and of why relying on one
   algorithm alone is risky.

3. *What is a block cipher mode, and which did you use?* ECB for the
   insecure mode, CBC with a random IV per chunk for the hardened mode.
   See Part 1.

4. *Why does ECB leak information?* Identical plaintext blocks always
   produce identical ciphertext blocks, so an eavesdropper can see
   *which parts of a message repeat* — for voice, that's mostly silence —
   without decrypting anything. Our passive-analysis ECB block-repeat
   scan measures exactly this.

5. *What is an Initialization Vector (IV), and why must it be random and
   not reused?* The IV is the "starting point" XORed into the first
   block of CBC mode. If the same IV is ever reused with the same key for
   two different messages, an attacker who knows one plaintext can
   recover information about the other. We generate a fresh random IV
   per chunk with `os.urandom()`.

6. *Why is RSA too slow to encrypt the audio directly?* RSA's security
   relies on modular exponentiation with huge numbers (2048-bit), which
   is computationally expensive per block compared to AES's bit
   operations; RSA is also limited in how much data it can encrypt in one
   operation (roughly the key size minus padding overhead). Using it per
   audio chunk would be orders of magnitude slower and is unnecessary
   when a symmetric cipher does the bulk job just as securely once it has
   the key.

7. *What is HMAC, and what does the "H" add over a plain hash?* HMAC
   combines a cryptographic hash (SHA-256 here) with a secret key in a
   specific nested construction, so that only someone who knows the key
   can produce a valid tag for a given message — a plain hash alone gives
   no secrecy, since anyone can compute SHA-256 of anything.

8. *What does "encrypt-then-MAC" mean, and why that order and not
   "MAC-then-encrypt"?* Compute the MAC over the ciphertext (plus the
   sequence number and IVs) after encrypting, and check the MAC *before*
   attempting to decrypt on the receiving side. This lets the receiver
   reject a tampered message immediately, without ever running the
   decryption algorithm on attacker-controlled bytes — generally
   considered the safest of the three possible orderings in the
   cryptographic literature.

**On the attacks**

9. *Walk me through your three active attacks.* (1) Key substitution: the
   MITM presents its own RSA public key to each side instead of relaying
   the real one, so it ends up sharing session keys with each peer
   separately and can decrypt/re-encrypt everything that passes through.
   (2) Replay: the MITM resends a previously captured, legitimate,
   correctly-encrypted message later. (3) Tampering: the MITM flips one
   bit of the ciphertext in transit.

10. *Why does key substitution still work even in hardened mode?* Because
    hardened mode's RSA-PSS signature only proves the message came from
    whoever's public key was presented in the HELLO step — it never
    proves that public key is the real peer's. See Part 1's "signature
    doesn't stop a MITM" explanation. The actual defense is the
    fingerprint check, which is a human/out-of-band step, not a
    cryptographic one.

11. *How does your hardened mode detect tampering, specifically?* Every
    chunk carries an HMAC-SHA256 computed over the sequence number, both
    IVs, and the AES ciphertext. The receiver recomputes it with the
    shared HMAC key and compares using a constant-time comparison
    (`hmac.compare_digest`) before decrypting; any single changed bit
    changes the MAC with overwhelming probability, so the chunk is
    rejected.

12. *Why constant-time comparison for the MAC?* A naive `==` comparison
    on bytes can return faster when an early byte already differs,
    which in principle leaks timing information an attacker could use to
    guess the correct MAC byte-by-byte ("timing attack"). `compare_digest`
    always takes the same time regardless of where the difference is.

13. *How does sequence-number replay protection work, exactly?* Each
    direction of the link has its own counter starting at 0; the
    receiver remembers the last accepted sequence number and rejects any
    chunk whose sequence number is not strictly greater than it.

14. *Why "strictly greater", not "not already seen"?* It's simpler and
    correct for our transport: we use TCP, which already guarantees
    in-order, duplicate-free delivery at the network level, so the only
    way a receiver ever sees a smaller/equal sequence number again is a
    replay injected by an attacker, not ordinary network jitter. (If we
    used UDP, we'd need a sliding window of recently-seen numbers instead,
    since UDP can reorder packets.)

15. *What exactly did the passive eavesdropper read off the wire in
    insecure mode, with zero decryption?* The AES session key itself —
    it is sent as plain base64 inside the key-exchange message, never
    wrapped by RSA. `attacks/passive.py`'s `key_exposure_scan` finds it
    automatically in a capture file.

16. *What two statistical properties does your passive-analysis tool
    check, and what does each one tell you?* (1) Shannon entropy of the
    ciphertext bytes — should be close to 8.0 bits/byte for *any* decent
    cipher's output, insecure or hardened, so a high entropy alone does
    NOT prove the traffic is safe. (2) The ECB block-repeat ratio — this
    is the one that actually tells the two modes apart, because it
    measures a structural property (repeated blocks), not randomness of
    individual bytes.

17. *Why is "high entropy" not enough to call something secure?* Because
    ECB-mode ciphertext of varied, non-repeating plaintext can also look
    high-entropy byte-by-byte while still leaking the *block-repeat
    structure* that entropy alone doesn't capture — which is exactly why
    we needed the second, structural test (#16).

18. *Explain your brute-force demo.* We deliberately derive the
    insecure-mode DES key from a short, 4-digit, numeric PIN with a
    single unsalted SHA-1 round — not from real DES's full 56-bit
    keyspace, which would take far too long to search live. We then try
    every one of the 10,000 possible PINs against a captured ciphertext
    block and a known plaintext prefix, and report how many keys/second
    we achieved.

19. *If your demo keyspace is only 10,000, how do you make a claim about
    real 56-bit DES?* We take the measured keys/second rate from the
    10,000-key search and multiply up: real_DES_time = 2^56 /
    keys_per_second. We report that number for a single CPU core (our
    own measured rate) and, for context, for the publicly documented
    1998 EFF "Deep Crack" hardware rate (~9×10^10 keys/sec, which cracks
    real DES in on the order of tens of hours) — we never claim to have
    cracked real DES ourselves, only to have measured our own rate and
    extrapolated honestly.

20. *Is a 4-digit PIN by itself already a bad idea, independent of DES?*
    Yes — regardless of cipher, a 4-digit PIN has only 10,000 possible
    values, which is trivially searchable in well under a second even on
    one laptop, which is exactly what the demo shows; a strong key must
    be both long *and* truly random, not a short, guessable, human-chosen
    value run through a weak, unsalted, single-round hash.

**On the bonus classical ciphers (Classical Ciphers Lab tab)**

31. *You implemented five more ciphers beyond DES/AES/RSA — why, and are
    they part of the "3 required algorithms"?* No — DES, AES and RSA
    remain the three required sequential-layer algorithms for the actual
    voice link (see `crypto/layered.py`'s docstring). The five extras
    (Affine, Monoalphabetic Substitution, Playfair, Row Transposition,
    Autokey) are from the rubric's own example list and are kept in a
    separate module/tab purely to show broader understanding of classical
    cryptography and to give a second, text-based cryptanalysis demo
    (frequency analysis).

32. *What is frequency analysis, and which of your five ciphers is it
    used against?* Every natural language has a characteristic letter
    frequency (in English, E is by far the most common letter). A
    monoalphabetic substitution cipher maps each plaintext letter to
    exactly one ciphertext letter, every time — so the *frequency ranking*
    of letters is preserved even though the letters themselves changed.
    An attacker just counts ciphertext letters and matches the most
    frequent one to 'E', the next to 'T', and so on, recovering the key
    without any brute-force search. Our `frequency_analysis()` function
    does exactly that counting step.

33. *Why does that same attack NOT work against Playfair or Autokey?*
    Playfair encrypts pairs of letters (digraphs) using positional rules
    on a 5x5 grid, not a fixed one-to-one letter substitution, so simple
    single-letter frequency counting doesn't directly reveal the key
    (digraph-frequency analysis can still attack it, just with more
    effort). Autokey is polyalphabetic — the same plaintext letter
    encrypts to a *different* ciphertext letter depending on the
    constantly-changing key stream (which, after the keyword runs out, is
    literally the plaintext itself), so single-letter ciphertext
    frequencies look much closer to flat/random, defeating basic
    frequency analysis. This progression (monoalphabetic -> Playfair ->
    polyalphabetic) is itself the historical story of why each was
    introduced to fix the previous one's weakness.

34. *What makes "Autokey" different from a normal Vigenère cipher?* A
    normal (repeating-key) Vigenère cipher reuses a short keyword over
    and over for the whole message, which eventually leaks a repeating
    pattern an attacker can exploit (Kasiski examination). Autokey uses
    the keyword only to start, then extends the key stream with the
    plaintext itself — so the key never repeats for the length of the
    message, removing that specific weakness (though autokey has its own
    known weaknesses, which is exactly why the field moved on to modern
    ciphers like DES/AES).

**On the system/engineering choices**

21. *Why TCP and not UDP?* TCP gives reliable, in-order, duplicate-free
    delivery for free, which simplifies both the audio reassembly logic
    and (as in Q14) the replay-protection design; the course's own setup
    guide also uses TCP for the basic case. UDP would be the better
    choice for lower latency in a real product, at the cost of needing
    to handle loss/reordering ourselves.

22. *Why length-prefixed JSON for your protocol, and what's the
    downside?* TCP is a byte stream, not a message stream, so we need a
    way to know where one message ends and the next begins — a 4-byte
    length prefix does that. JSON with base64 for binary fields keeps
    every message human-readable while debugging/logging, at the cost of
    roughly 33% size overhead from base64 and JSON's text format, which
    is irrelevant at our chunk sizes (a few KB every 200ms).

23. *Why 200ms audio chunks?* A balance: smaller chunks mean lower
    latency and finer-grained attack demonstration (you can tamper with
    exactly one 200ms slice and hear it), but too small wastes overhead
    on framing/crypto per chunk; 200ms (6400 bytes at 16kHz/16-bit mono)
    is a practical middle ground for a voice-message use case (not a
    live phone call).

24. *What happens on a machine with no microphone?* `audio_io.py` falls
    back to a short synthetic tone for recording and simply skips
    playback — the whole network/crypto/attack pipeline still runs and
    is testable without audio hardware, which is also how our automated
    tests exercise it.

25. *Where does your "fingerprint" number actually come from?* SHA-256 of
    the PEM-encoded RSA public key, formatted as 8 groups of 4 hex
    characters for readability — the same idea, at a smaller scale, as
    Signal's "safety numbers."

26. *What is "trust on first use" and what's its limitation?* The first
    time we see a given peer's fingerprint we simply accept and remember
    ("pin") it; only a later *change* triggers a warning. This means an
    attacker who is already in the middle of the very first contact
    (before any pin exists) is not caught — the warning only fires on a
    *change* from a previously trusted value. This is a known, accepted
    limitation of TOFU and the reason real systems still encourage an
    explicit out-of-band verification on first contact, not just relying
    on "it didn't change."

27. *Why does your GUI block with a popup on a fingerprint mismatch but
    not on a first-time ("new") fingerprint?* A first contact has nothing
    to compare against yet, so a popup there would just be noise every
    single time; a *change* from a previously trusted value is the
    specific, rare, high-signal event that matters, so that's where we
    interrupt the user.

28. *How did you verify your crypto implementation is actually correct,
    not just "it ran without crashing"?* `tests/test_crypto.py` checks
    our AES and DES calls against published, textbook known-answer test
    vectors (FIPS-197 for AES, the classic FIPS 46-3 vector for DES) —
    i.e. we check our output against the *official* expected ciphertext
    for a known key/plaintext pair, not just that decrypt(encrypt(x))
    happens to equal x (which a broken cipher could still satisfy).

29. *What would you change for a production system rather than a course
    project?* Use an ephemeral Diffie-Hellman exchange per session
    instead of RSA directly wrapping a key (gives forward secrecy — past
    calls stay safe even if a long-term key is later stolen), replace
    manual fingerprint pinning with a real PKI/certificate authority, and
    move from TCP+JSON to a binary protocol over UDP with its own
    loss/reorder handling for lower latency.

30. *In one sentence, what is the single most important thing this
    project demonstrates?* That a textbook-correct combination of strong
    algorithms (AES-256, RSA-2048+OAEP+PSS, HMAC-SHA256, random IVs,
    sequence numbers) defeats every attack we tried except one, and that
    one remaining attack — key substitution — is defeated by a human
    checking an identity fingerprint, not by any algorithm, which is
    exactly how real end-to-end encrypted systems like Signal actually
    work in practice.
