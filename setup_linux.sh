#!/usr/bin/env bash
# One-time setup for the REAL Wi-Fi attack laptop (Linux/Kali only).
# Windows laptops need nothing extra -- setup.bat stays as-is.
set -e
sudo apt update && sudo apt install -y aircrack-ng
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
gunzip -kf /usr/share/wordlists/rockyou.txt.gz 2>/dev/null || true
echo "Done. Run: sudo .venv/bin/python run_mitm.py   (sudo so the GUI can use the Wi-Fi adapter)"
