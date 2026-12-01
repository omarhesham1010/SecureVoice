"""SecureVoice - CS401 Computer Security course project.

Three-layer sequential encryption (DES -> AES -> RSA key exchange, HMAC-SHA256
integrity) for a two-way voice-message link between three laptops: a Sender,
a Receiver, and a Man-in-the-Middle (MITM) that sits on the network path
between them. Two operating modes are provided on purpose:

  - "insecure": ECB block mode, no signatures, no fingerprint check, no MAC,
    no sequence numbers, and a password-derived (brute-forceable) DES key.
    Every attack in the rubric succeeds against this mode.
  - "hardened": CBC block mode with random IVs, RSA-OAEP key wrap + RSA-PSS
    signatures, out-of-band fingerprint pinning, encrypt-then-MAC
    (HMAC-SHA256) integrity, and strictly increasing sequence numbers.
    Every attack in the rubric is caught and logged.

Comparing the same attack in both modes is the core "story" of the project.
"""

__version__ = "1.0.0"
