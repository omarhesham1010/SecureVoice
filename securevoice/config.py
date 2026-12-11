"""Shared constants. Kept in one place so the paper/slides can quote exact
numbers and the code can't drift from them."""
import os

# --- Network -----------------------------------------------------------
PORT = 12347                 # same port used in the course's setup guide
RECV_BUFFER = 65536           # socket recv() buffer size in bytes
CONNECT_TIMEOUT = 10.0        # seconds

# --- Audio ---------------------------------------------------------------
SAMPLE_RATE = 16000            # Hz, mono
SAMPLE_WIDTH = 2                # bytes/sample (16-bit PCM)
CHANNELS = 1
MAX_MESSAGE_SECONDS = 60       # rubric: "~one minute" voice messages
CHUNK_MS = 200                  # one network chunk = 200 ms of audio
CHUNK_BYTES = int(SAMPLE_RATE * SAMPLE_WIDTH * CHANNELS * CHUNK_MS / 1000)  # 6400 B

# --- Crypto ---------------------------------------------------------------
AES_KEY_BYTES = 32    # AES-256
DES_KEY_BYTES = 8     # DES-56 (8 bytes incl. parity bits, as per the standard)
HMAC_KEY_BYTES = 32   # for HMAC-SHA256
RSA_KEY_BITS = 2048

MODE_INSECURE = "insecure"
MODE_HARDENED = "hardened"

# Weak keyspace used ONLY for the classroom brute-force demo (insecure mode).
# Real DES has a 2^56 keyspace; shrinking it to a 4-digit PIN is what makes
# an exhaustive search finish in seconds on a laptop so it can be *shown*
# live. The report separately extrapolates to the real 2^56 search using the
# measured keys/second rate (see docs/IEEE_Paper_Outline.md, Section V).
WEAK_PIN_DIGITS = 4
WEAK_PIN_SPACE = 10 ** WEAK_PIN_DIGITS

# Weak "network password" used ONLY for the classroom Wi-Fi brute-force demo
# (rubric: attacker must join the sender's/receiver's network by guessing the
# password via brute force, without being told the devices' IPs beforehand).
# A real WPA2/WPA3 handshake crack is a completely different, out-of-scope
# attack (needs a captured 4-way handshake + GPU/dictionary cracking tools,
# e.g. hashcat/aircrack-ng) -- this models a classroom-simplified fixed-length
# numeric "network password" check so the brute force can actually finish and
# be *shown* live, same philosophy as WEAK_PIN_DIGITS above. The report must
# say "we brute-forced the demo's simulated numeric network password", never
# "we cracked WPA2".
WIFI_PASSWORD_DIGITS = 8
WIFI_PASSWORD_SPACE = 10 ** WIFI_PASSWORD_DIGITS
WIFI_PASSWORD = "10101010"

# --- Paths ---------------------------------------------------------------
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IDENTITY_DIR = os.path.join(ROOT_DIR, "identity")
LOG_DIR = os.path.join(ROOT_DIR, "logs")
CAPTURE_DIR = os.path.join(ROOT_DIR, "captures")
RECEIVED_DIR = os.path.join(ROOT_DIR, "received")
SENT_DIR = os.path.join(ROOT_DIR, "sent")
for _d in (IDENTITY_DIR, LOG_DIR, CAPTURE_DIR, RECEIVED_DIR, SENT_DIR):
    os.makedirs(_d, exist_ok=True)
