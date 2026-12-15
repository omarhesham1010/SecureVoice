"""Basic Wi-Fi network scan for Windows -- the same list Windows' own
taskbar Wi-Fi icon shows (SSID, signal strength, security type), via the
OS's own `netsh wlan show networks` command.

This is intentionally NOT the same thing as attacks/real_wifi.py's scan:
Windows has no standard way to put a Wi-Fi adapter into monitor mode and
capture raw 802.11 frames the way Linux + aircrack-ng does, so there is no
handshake capture, deauth, or cracking here -- just "what networks are
visible right now", for teammates demoing on a Windows laptop instead of
Kali/Linux.
"""
from __future__ import annotations
import re
import subprocess

from securevoice.attacks.real_wifi import ApInfo

_SSID_RE = re.compile(r"^SSID\s+\d+\s*:\s*(.*)$")
_AUTH_RE = re.compile(r"^Authentication\s*:\s*(.*)$")
_BSSID_RE = re.compile(r"^BSSID\s+\d+\s*:\s*(.*)$")
_SIGNAL_RE = re.compile(r"^Signal\s*:\s*(\d+)%")
_CHANNEL_RE = re.compile(r"^Channel\s*:\s*(\d+)")


def list_windows_networks() -> tuple[list[ApInfo], str]:
    """Returns (networks, detail). `detail` carries netsh's own message when
    nothing was found (no adapter, Wi-Fi off, service not running, or a
    non-English Windows locale whose field names this parser doesn't
    recognize) so the caller can show *why*, not just an empty list.

    Returns the SAME ApInfo type real_wifi.py's Linux scan uses (signal %
    converted to an approximate dBm via the common percent/2 - 100
    formula) so the rest of the GUI -- target picker, _get_selected_ap(),
    .label() -- works unchanged regardless of which OS did the scanning."""
    try:
        out = subprocess.run(["netsh", "wlan", "show", "networks", "mode=bssid"],
                            capture_output=True, text=True, timeout=15).stdout
    except (OSError, subprocess.TimeoutExpired) as e:
        return [], f"couldn't run netsh: {e}"

    nets: list[ApInfo] = []
    ssid = auth = None
    # `cur` freezes ssid/auth INTO the record at the moment each BSSID line
    # is seen (netsh always prints Authentication before BSSID within a
    # block). Bug this avoids: a later "SSID N :" line for the NEXT network
    # overwrites the bare `ssid`/`auth` locals, so flushing a pending record
    # by re-reading those locals at that point tags it with the WRONG
    # (next) network's name/auth -- every record except the last one would
    # come out mislabeled.
    cur: dict | None = None

    def _flush():
        if cur is not None:
            power = cur["signal"] // 2 - 100
            nets.append(ApInfo(cur["bssid"], cur["channel"], cur["ssid"], cur["auth"], 0, power))

    for raw_line in out.splitlines():
        line = raw_line.strip()
        if m := _SSID_RE.match(line):
            _flush(); cur = None
            ssid, auth = m.group(1).strip(), None
            continue
        if m := _AUTH_RE.match(line):
            auth = m.group(1).strip()
            continue
        if m := _BSSID_RE.match(line):
            _flush()
            cur = {"bssid": m.group(1).strip(), "ssid": ssid or "", "auth": auth or "",
                   "signal": 0, "channel": 0}
            continue
        if m := _SIGNAL_RE.match(line):
            if cur is not None:
                cur["signal"] = int(m.group(1))
            continue
        if m := _CHANNEL_RE.match(line):
            if cur is not None:
                cur["channel"] = int(m.group(1))
            continue
    _flush()

    if not nets:
        detail = out.strip() or "no networks found"
        return [], detail
    return sorted(nets, key=lambda a: -a.power), f"found {len(nets)} networks"
