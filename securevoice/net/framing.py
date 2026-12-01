"""Application-layer message framing on top of a plain TCP socket
(socket.SOCK_STREAM, same as the course's setup guide).

TCP is a byte *stream*, not a sequence of messages, so every message is
sent as: [4-byte big-endian length][UTF-8 JSON payload]. Binary fields
(ciphertext, IVs, MAC, RSA blobs, PEM keys where convenient) are base64
inside the JSON so the whole thing stays one text blob -- simple and easy
to log/inspect while debugging, at the cost of ~33% size overhead, which
is irrelevant at 200ms/6.4KB audio chunks.
"""
import base64
import json
import socket
import struct

from securevoice.config import RECV_BUFFER


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def send_msg(sock: socket.socket, msg: dict) -> None:
    payload = json.dumps(msg).encode("utf-8")
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(RECV_BUFFER, n - len(buf)))
        if not chunk:
            raise ConnectionError("peer closed the connection")
        buf.extend(chunk)
    return bytes(buf)


def recv_msg(sock: socket.socket) -> dict:
    header = _recv_exact(sock, 4)
    (length,) = struct.unpack(">I", header)
    payload = _recv_exact(sock, length)
    return json.loads(payload.decode("utf-8"))
