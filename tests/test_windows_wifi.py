"""Tests for the Windows netsh-based Wi-Fi scan (securevoice/attacks/windows_wifi.py).

Runs on any OS: subprocess.run is mocked with real-shaped netsh output, so
these don't need an actual Windows machine or wireless adapter.
"""
from unittest.mock import patch

from securevoice.attacks import windows_wifi as ww

SAMPLE_OUTPUT = """Interface name : Wi-Fi
There are 2 networks currently visible.

SSID 1 : MyHomeNet
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : aa:bb:cc:dd:ee:ff
         Signal             : 80%
         Radio type         : 802.11ac
         Channel            : 36
         Basic rates (Mbps) : 6 9

SSID 2 : OpenCafe
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : 11:22:33:44:55:66
         Signal             : 45%
         Radio type         : 802.11n
         Channel            : 6
"""

NO_ADAPTER_OUTPUT = "There is no wireless interface on the system.\n"


class _FakeCompletedProcess:
    def __init__(self, stdout):
        self.stdout = stdout


def test_parses_multiple_networks_with_correct_ssid_per_bssid():
    # Regression test: an earlier version of the parser flushed a pending
    # BSSID record using whatever `ssid`/`auth` were current AT FLUSH TIME
    # (the next "SSID N :" line) instead of freezing them when the BSSID
    # line was first seen -- so every record except the last ended up
    # tagged with the WRONG network's name and auth type.
    with patch("subprocess.run", return_value=_FakeCompletedProcess(SAMPLE_OUTPUT)):
        aps, detail = ww.list_windows_networks()
    assert "found 2 networks" == detail
    assert len(aps) == 2
    by_bssid = {a.bssid: a for a in aps}
    first = by_bssid["aa:bb:cc:dd:ee:ff"]
    assert first.essid == "MyHomeNet"
    assert first.privacy == "WPA2-Personal"
    assert first.channel == 36
    second = by_bssid["11:22:33:44:55:66"]
    assert second.essid == "OpenCafe"
    assert second.privacy == "Open"
    assert second.channel == 6


def test_sorted_strongest_signal_first():
    with patch("subprocess.run", return_value=_FakeCompletedProcess(SAMPLE_OUTPUT)):
        aps, _ = ww.list_windows_networks()
    assert aps[0].essid == "MyHomeNet"  # 80% signal, stronger than OpenCafe's 45%


def test_no_adapter_returns_empty_list_and_netsh_detail():
    with patch("subprocess.run", return_value=_FakeCompletedProcess(NO_ADAPTER_OUTPUT)):
        aps, detail = ww.list_windows_networks()
    assert aps == []
    assert "no wireless interface" in detail.lower()
