"""The single GUI used on all three laptops -- only the "Role" dropdown
changes which panel is meaningful. This is what the rubric's "GUI [2
marks] with check points" line is grading: a colored status chip tracks
the checkpoint the link is currently at (Idle -> Connecting -> Secure
link established -> Recording/Sending), every security event is logged
AND a fingerprint mismatch raises a blocking dialog, and the three attack
toggles on the MITM tab map 1:1 onto the rubric's passive/active hacking
bullets. A fourth tab is a small sandbox for the five bonus classical
ciphers (securevoice/crypto/classical.py), independent of any role.
"""
import os
import queue
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

from securevoice import audio_io
from securevoice.attacks import bruteforce, passive as passive_mod
from securevoice.config import (
    CAPTURE_DIR, MAX_MESSAGE_SECONDS, MODE_HARDENED, MODE_INSECURE, PORT, RECEIVED_DIR,
)
from securevoice.crypto import keys as keymod
from securevoice.crypto.classical import CLASSICAL_CIPHERS
from securevoice.net.relay_active import ActiveKeySubRelay
from securevoice.net.relay_transparent import TransparentRelay
from securevoice.net.voice_link import VoiceLink

ROLES = ("Sender", "Receiver", "MITM")

# -- palette (matches the project's other documents: navy / green) --------
NAVY = "#062B49"
DEEP_GREEN = "#2F5233"
GREEN = "#3F8F4F"
LIGHT_GREEN = "#EAF6EC"
AMBER = "#B9770E"
RED = "#B03A2E"
GREY = "#5D6D7E"
PANEL_BG = "#F4F7F6"

STATUS_COLORS = {
    "idle": (GREY, "#E5E8E8"),
    "connecting": (AMBER, "#FDEBD0"),
    "listening": (AMBER, "#FDEBD0"),
    "connected": (GREEN, LIGHT_GREEN),
    "recording": (RED, "#FDECEA"),
    "sending": (AMBER, "#FDEBD0"),
    "relay running": (GREEN, LIGHT_GREEN),
    "error": (RED, "#FDECEA"),
}


class SecureVoiceApp(tk.Tk):
    def __init__(self, default_role: str | None = None):
        super().__init__()
        self.title("SecureVoice — CS401 Computer Security course project")
        self.geometry("980x760")
        self.minsize(900, 680)
        self.configure(bg=PANEL_BG)

        self._setup_style()

        self.events: "queue.Queue[tuple[str, str]]" = queue.Queue()
        self.link: VoiceLink | None = None
        self.relay = None
        self.recording = False
        self._stop_record = threading.Event()
        self._record_started_at = 0.0

        self._build_header(default_role)
        self._build_body()
        self._build_log_panel()

        self.after(120, self._poll_events)
        self.after(200, self._tick_timer)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------------ styling
    def _setup_style(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(".", font=("Segoe UI", 10), background=PANEL_BG)
        style.configure("Header.TFrame", background=NAVY)
        style.configure("Header.TLabel", background=NAVY, foreground="white", font=("Segoe UI", 16, "bold"))
        style.configure("SubHeader.TLabel", background=NAVY, foreground="#CFE8D6", font=("Segoe UI", 9))
        style.configure("Card.TLabelframe", background=PANEL_BG, bordercolor="#B9C2C1")
        style.configure("Card.TLabelframe.Label", background=PANEL_BG, foreground=DEEP_GREEN, font=("Segoe UI", 10, "bold"))
        style.configure("TLabelframe", background=PANEL_BG)
        style.configure("TLabelframe.Label", background=PANEL_BG)
        style.configure("TFrame", background=PANEL_BG)
        style.configure("TLabel", background=PANEL_BG)
        style.configure("TCheckbutton", background=PANEL_BG)
        style.configure("TRadiobutton", background=PANEL_BG)
        style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"))
        style.configure("Chip.TLabel", font=("Segoe UI", 10, "bold"), padding=(10, 4))
        style.configure("TNotebook", background=PANEL_BG)
        style.configure("TNotebook.Tab", font=("Segoe UI", 10), padding=(12, 6))

    # ------------------------------------------------------------------ header
    def _build_header(self, default_role):
        header = ttk.Frame(self, style="Header.TFrame", padding=(16, 10))
        header.pack(fill="x")
        ttk.Label(header, text="\U0001F512 SecureVoice", style="Header.TLabel").pack(side="left")
        ttk.Label(header, text="  DES → AES-256 → HMAC-SHA256   |   RSA-2048 key exchange   |   CS401 course project",
                  style="SubHeader.TLabel").pack(side="left", padx=(12, 0), pady=(6, 0))

        right = ttk.Frame(header, style="Header.TFrame")
        right.pack(side="right")
        self.chip_var = tk.StringVar(value="checkpoint: idle")
        self.chip = tk.Label(right, textvariable=self.chip_var, font=("Segoe UI", 10, "bold"),
                              bg="#E5E8E8", fg=GREY, padx=12, pady=4, bd=0)
        self.chip.pack(side="right")

        controls = ttk.Frame(self, padding=(14, 8, 14, 4))
        controls.pack(fill="x")

        ttk.Label(controls, text="Role").grid(row=0, column=0, sticky="w")
        self.role_var = tk.StringVar(value=default_role or "Sender")
        role_box = ttk.Combobox(controls, textvariable=self.role_var, values=ROLES, state="readonly", width=10)
        role_box.grid(row=1, column=0, padx=(0, 14), sticky="w")
        role_box.bind("<<ComboboxSelected>>", lambda _e: self._on_role_change())

        ttk.Label(controls, text="My name").grid(row=0, column=1, sticky="w")
        self.name_var = tk.StringVar(value=(default_role or "sender").lower())
        ttk.Entry(controls, textvariable=self.name_var, width=14).grid(row=1, column=1, padx=(0, 14), sticky="w")

        ttk.Label(controls, text="Mode").grid(row=0, column=2, sticky="w")
        self.mode_var = tk.StringVar(value=MODE_HARDENED)
        mode_box = ttk.Combobox(controls, textvariable=self.mode_var, values=[MODE_HARDENED, MODE_INSECURE],
                                 state="readonly", width=11)
        mode_box.grid(row=1, column=2, padx=(0, 14), sticky="w")
        mode_box.bind("<<ComboboxSelected>>", lambda _e: self._update_mode_hint())

        ttk.Label(controls, text="Shared PIN (insecure mode)").grid(row=0, column=3, sticky="w")
        self.pin_var = tk.StringVar(value="4821")
        ttk.Entry(controls, textvariable=self.pin_var, width=8).grid(row=1, column=3, padx=(0, 14), sticky="w")

        self.mode_hint_var = tk.StringVar()
        ttk.Label(controls, textvariable=self.mode_hint_var, foreground=GREY).grid(row=1, column=4, sticky="w")
        self._update_mode_hint()

        self.net_fields_container = ttk.Frame(self, padding=(14, 0, 14, 4))
        self.net_fields_container.pack(fill="x")

    def _update_mode_hint(self):
        if self.mode_var.get() == MODE_HARDENED:
            self.mode_hint_var.set("✓ CBC + random IV, RSA-OAEP/PSS, fingerprint check, HMAC, replay protection")
        else:
            self.mode_hint_var.set("⚠ ECB mode, key sent in clear, PIN-derived DES key, no integrity/replay check")
        if hasattr(self, "decrypt_play_btn"):
            self._update_decrypt_play_hint()
        if hasattr(self, "pipeline_canvas"):
            self._draw_pipeline()

    def _set_status(self, text: str) -> None:
        fg, bg = STATUS_COLORS.get(text, (GREY, "#E5E8E8"))
        self.chip_var.set(f"checkpoint: {text}")
        self.chip.configure(fg=fg, bg=bg)

    # ------------------------------------------------------------------ body (tabs)
    def _build_body(self):
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=14, pady=(4, 4))

        self.call_tab = ttk.Frame(self.notebook, padding=10)
        self.mitm_tab = ttk.Frame(self.notebook, padding=10)
        self.lab_tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(self.call_tab, text="  \U0001F4DE  Voice Call  ")
        self.notebook.add(self.mitm_tab, text="  \U0001F575  MITM Attacks  ")
        self.notebook.add(self.lab_tab, text="  \U0001F9EA  Classical Ciphers Lab  ")

        self._build_call_tab()
        self._build_mitm_tab()
        self._build_lab_tab()
        self._on_role_change()

    # -- Call tab ---------------------------------------------------------
    def _build_call_tab(self):
        self.net_frame = ttk.LabelFrame(self.call_tab, text="Network", style="Card.TLabelframe", padding=10)
        self.net_frame.pack(fill="x", pady=(0, 10))

        audio_frame = ttk.LabelFrame(self.call_tab, text="Voice message / Live call", style="Card.TLabelframe", padding=10)
        audio_frame.pack(fill="x", pady=(0, 10))

        mode_row = ttk.Frame(audio_frame)
        mode_row.pack(fill="x", pady=(0, 6))
        self.call_mode_var = tk.StringVar(value="message")
        self.message_mode_radio = ttk.Radiobutton(
            mode_row, text="Voice message (record, then send)",
            variable=self.call_mode_var, value="message", command=self._on_call_mode_change)
        self.message_mode_radio.pack(side="left", padx=(0, 16))
        self.live_mode_radio = ttk.Radiobutton(
            mode_row, text="Live call (continuous, real-time -- near-instant playback on the other side)",
            variable=self.call_mode_var, value="live", command=self._on_call_mode_change)
        self.live_mode_radio.pack(side="left")
        ttk.Label(audio_frame, text="Both sides must pick the SAME mode before connecting -- this is a manual "
                                     "choice, not auto-negotiated.", foreground=GREY).pack(anchor="w", pady=(0, 6))

        btn_row = ttk.Frame(audio_frame)
        btn_row.pack(fill="x")
        self.record_btn = ttk.Button(btn_row, text="●  Start recording", style="Accent.TButton",
                                      command=self._toggle_record)
        self.record_btn.pack(side="left")
        self.timer_var = tk.StringVar(value="")
        ttk.Label(btn_row, textvariable=self.timer_var, font=("Consolas", 11)).pack(side="left", padx=14)
        self.audio_mode_hint_var = tk.StringVar(
            value=f"(max {MAX_MESSAGE_SECONDS}s per message, both directions work)")
        ttk.Label(btn_row, textvariable=self.audio_mode_hint_var, foreground=GREY).pack(side="left")

        self._live_speaker = None
        self._live_recv_buf = []

        history_frame = ttk.LabelFrame(self.call_tab, text="Received messages (play again anytime)",
                                        style="Card.TLabelframe", padding=10)
        history_frame.pack(fill="x", pady=(0, 10))
        self.history_list = tk.Listbox(history_frame, height=4, font=("Consolas", 9))
        self.history_list.pack(side="left", fill="x", expand=True)
        hist_btns = ttk.Frame(history_frame)
        hist_btns.pack(side="left", padx=(10, 0))
        ttk.Button(hist_btns, text="▶  Play", command=self._play_selected_history).pack(fill="x", pady=(0, 4))
        ttk.Button(hist_btns, text="Refresh", command=self._refresh_history).pack(fill="x")
        self._refresh_history()

        fp_frame = ttk.LabelFrame(self.call_tab, text="Peer identity fingerprint  (SHA-256 of their public key)",
                                   style="Card.TLabelframe", padding=10)
        fp_frame.pack(fill="x", pady=(0, 10))
        self.fp_var = tk.StringVar(value="(not connected yet)")
        tk.Label(fp_frame, textvariable=self.fp_var, font=("Consolas", 12, "bold"), bg=PANEL_BG, fg=NAVY).pack(side="left")

        hint = ("Compare this string with the other laptop's screen out loud (phone call / in person) before "
                "trusting it — a matching fingerprint the FIRST time is fine; a fingerprint that CHANGES later "
                "is a man-in-the-middle warning sign and will pop up a dialog automatically.")
        ttk.Label(self.call_tab, text=hint, foreground=GREY, wraplength=880, justify="left").pack(fill="x")

        diagram_frame = ttk.LabelFrame(self.call_tab, text="Live pipeline (updates with Mode)",
                                        style="Card.TLabelframe", padding=8)
        diagram_frame.pack(fill="both", expand=True, pady=(10, 0))
        self.pipeline_canvas = tk.Canvas(diagram_frame, bg="white", highlightthickness=0, height=140)
        self.pipeline_canvas.pack(fill="both", expand=True)
        self.pipeline_canvas.bind("<Configure>", lambda _e: self._draw_pipeline())

    def _draw_pipeline(self):
        c = self.pipeline_canvas
        c.delete("all")
        w = max(c.winfo_width(), 760)
        h = max(c.winfo_height(), 120)
        hardened = self.mode_var.get() == MODE_HARDENED
        steps = [("\U0001F3A4\nPCM audio\nchunk", "#DDE6E3", NAVY)]
        steps.append(("Layer 1\nDES\n(8-byte key)", "#FCE4D6" if not hardened else "#EAF6EC",
                      AMBER if not hardened else DEEP_GREEN))
        steps.append(("Layer 2\nAES-256\n(outer layer)", "#EAF6EC", DEEP_GREEN))
        if hardened:
            steps.append(("Layer 3\nHMAC-SHA256\n(integrity)", "#E8F0FE", NAVY))
        steps.append(("\U0001F4E1\nTCP\nsocket", "#DDE6E3", NAVY))

        n = len(steps)
        box_w = min(150, (w - 40) // n - 14)
        box_h = 70
        gap = (w - n * box_w) / (n + 1)
        y = h / 2 - box_h / 2
        cx = gap
        for i, (label, fill, fg) in enumerate(steps):
            c.create_rectangle(cx, y, cx + box_w, y + box_h, fill=fill, outline=fg, width=2)
            c.create_text(cx + box_w / 2, y + box_h / 2, text=label, fill=fg, font=("Segoe UI", 9, "bold"), justify="center")
            if i < n - 1:
                ax = cx + box_w
                c.create_line(ax + 2, y + box_h / 2, ax + gap - 4, y + box_h / 2, fill=GREY, width=2, arrow=tk.LAST)
            cx += box_w + gap
        mode_note = ("CBC + random IV, encrypt-then-MAC" if hardened else
                      "⚠ ECB mode: identical plaintext blocks look identical in the ciphertext")
        c.create_text(w / 2, h - 10, text=mode_note, fill=(DEEP_GREEN if hardened else RED), font=("Segoe UI", 9, "italic"))

    def _build_network_fields(self):
        for w in self.net_frame.winfo_children():
            w.destroy()
        role = self.role_var.get()
        pad = dict(padx=(0, 10), pady=4)

        if role == "Sender":
            ttk.Label(self.net_frame, text="Peer name:").grid(row=0, column=0, sticky="w", **pad)
            self.peer_name_var = tk.StringVar(value="receiver")
            ttk.Entry(self.net_frame, textvariable=self.peer_name_var, width=12).grid(row=0, column=1, **pad)
            ttk.Label(self.net_frame, text="Connect to IP:").grid(row=0, column=2, sticky="w", **pad)
            self.host_var = tk.StringVar(value="127.0.0.1")
            ttk.Entry(self.net_frame, textvariable=self.host_var, width=16).grid(row=0, column=3, **pad)
            ttk.Label(self.net_frame, text="Port:").grid(row=0, column=4, sticky="w", **pad)
            self.port_var = tk.StringVar(value=str(PORT))
            ttk.Entry(self.net_frame, textvariable=self.port_var, width=8).grid(row=0, column=5, **pad)
            self.connect_btn = ttk.Button(self.net_frame, text="Connect ▶", style="Accent.TButton",
                                           command=self._start_sender)
            self.connect_btn.grid(row=0, column=6, padx=12)
            self.disconnect_btn = ttk.Button(self.net_frame, text="Disconnect", command=self._disconnect)
            self.disconnect_btn.grid(row=0, column=7)
            self.disconnect_btn.state(["disabled"])

        elif role == "Receiver":
            ttk.Label(self.net_frame, text="Peer name:").grid(row=0, column=0, sticky="w", **pad)
            self.peer_name_var = tk.StringVar(value="sender")
            ttk.Entry(self.net_frame, textvariable=self.peer_name_var, width=12).grid(row=0, column=1, **pad)
            ttk.Label(self.net_frame, text="Listen on port:").grid(row=0, column=2, sticky="w", **pad)
            # Default to PORT+1, not PORT -- when the Receiver and the MITM
            # run on the SAME machine (first trial before real 3-laptop test),
            # PORT is also the MITM's default listen port; sharing one port
            # number makes whichever one binds second fail silently.
            self.port_var = tk.StringVar(value=str(PORT + 1))
            ttk.Entry(self.net_frame, textvariable=self.port_var, width=8).grid(row=0, column=3, **pad)
            self.connect_btn = ttk.Button(self.net_frame, text="Listen ▶", style="Accent.TButton",
                                           command=self._start_receiver)
            self.connect_btn.grid(row=0, column=4, padx=12)
            self.disconnect_btn = ttk.Button(self.net_frame, text="Disconnect", command=self._disconnect)
            self.disconnect_btn.grid(row=0, column=5)
            self.disconnect_btn.state(["disabled"])

        elif role == "MITM":
            ttk.Label(self.net_frame, text="See the \"MITM Attacks\" tab →", foreground=GREY).grid(row=0, column=0, sticky="w")

    # -- MITM tab -----------------------------------------------------------
    def _build_mitm_tab(self):
        step0 = ttk.LabelFrame(self.mitm_tab, text="Step 0: Join the target network "
                                                     "(required before relay settings unlock)",
                                style="Card.TLabelframe", padding=10)
        step0.pack(fill="x", pady=(0, 10))
        pad = dict(padx=(0, 10), pady=4)

        self.wifi_skip_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(step0, text="Skip (demo already knows the IP)", variable=self.wifi_skip_var,
                         command=self._on_wifi_skip_toggle).grid(row=0, column=0, columnspan=3, sticky="w")

        self.wifi_crack_btn = ttk.Button(step0, text="\U0001F513  Crack network password (brute-force)",
                                          command=self._run_wifi_bruteforce)
        self.wifi_crack_btn.grid(row=1, column=0, sticky="w", padx=(0, 10), pady=(6, 2))
        self.wifi_status_var = tk.StringVar(value="network not joined yet -- relay settings are locked")
        tk.Label(step0, textvariable=self.wifi_status_var, font=("Consolas", 9),
                 bg=PANEL_BG, fg=GREY).grid(row=1, column=1, columnspan=3, sticky="w")

        self.wifi_discover_btn = ttk.Button(step0, text="\U0001F4E1  Discover devices on network",
                                             command=self._run_discovery)
        self.wifi_discover_btn.grid(row=2, column=0, sticky="w", padx=(0, 10), pady=(2, 2))
        self.wifi_discover_btn.state(["disabled"])
        self.wifi_peers_var = tk.StringVar()
        self.wifi_peers_combo = ttk.Combobox(step0, textvariable=self.wifi_peers_var, state="disabled", width=24)
        self.wifi_peers_combo.grid(row=2, column=1, sticky="w")
        self.wifi_peers_combo.bind("<<ComboboxSelected>>", self._on_peer_selected)

        ttk.Label(step0, text="Classroom simplification: the simulated network password is an 8-digit numeric "
                               "string and \"joining\" is a plain string check (see "
                               "attacks/wifi_bruteforce.py) -- this is NOT a real WPA2/WPA3 handshake crack, "
                               "which needs different tooling/hardware entirely and is out of scope; report it "
                               "honestly as \"we brute-forced the demo's simulated network password\".",
                  foreground=GREY, wraplength=820, justify="left").grid(
            row=3, column=0, columnspan=4, sticky="w", pady=(4, 0))

        top = ttk.LabelFrame(self.mitm_tab, text="Relay network settings", style="Card.TLabelframe", padding=10)
        top.pack(fill="x", pady=(0, 10))
        ttk.Label(top, text="Listen on port (Sender connects here):").grid(row=0, column=0, sticky="w", **pad)
        self.mitm_listen_port_var = tk.StringVar(value=str(PORT))
        ttk.Entry(top, textvariable=self.mitm_listen_port_var, width=8).grid(row=0, column=1, **pad)
        ttk.Label(top, text="Real receiver IP:").grid(row=0, column=2, sticky="w", **pad)
        self.mitm_upstream_host_var = tk.StringVar(value="127.0.0.1")
        host_entry = ttk.Entry(top, textvariable=self.mitm_upstream_host_var, width=16)
        host_entry.grid(row=0, column=3, **pad)
        ttk.Label(top, text="port:").grid(row=0, column=4, sticky="w", **pad)
        self.mitm_upstream_port_var = tk.StringVar(value=str(PORT + 1))
        port_entry = ttk.Entry(top, textvariable=self.mitm_upstream_port_var, width=8)
        port_entry.grid(row=0, column=5, **pad)
        self.mitm_start_btn = ttk.Button(top, text="Start relay ▶", style="Accent.TButton", command=self._start_mitm)
        self.mitm_start_btn.grid(row=0, column=6, padx=12)
        self.mitm_stop_btn = ttk.Button(top, text="Stop relay", command=self._stop_mitm)
        self.mitm_stop_btn.grid(row=0, column=7)
        self.mitm_stop_btn.state(["disabled"])

        # Requirement 2 enforcement: the attacker must crack the network password
        # (Step 0) before it is allowed to type/use the real receiver's IP/port --
        # these widgets start locked and are unlocked only by _unlock_relay_settings().
        self._relay_settings_widgets = [host_entry, port_entry, self.mitm_start_btn]
        self._network_joined = False
        self._unlock_relay_settings(False)

        status = ttk.LabelFrame(self.mitm_tab, text="Live relay status (updates while running)",
                                 style="Card.TLabelframe", padding=10)
        status.pack(fill="x", pady=(0, 10))
        self.mitm_link_var = tk.StringVar(value="not started")
        tk.Label(status, textvariable=self.mitm_link_var, font=("Consolas", 11, "bold"),
                 bg=PANEL_BG, fg=GREY).pack(anchor="w")
        self.mitm_stats_var = tk.StringVar(value="")
        tk.Label(status, textvariable=self.mitm_stats_var, font=("Consolas", 10),
                 bg=PANEL_BG, fg=NAVY).pack(anchor="w")

        choice = ttk.LabelFrame(self.mitm_tab, text="Attack type", style="Card.TLabelframe", padding=10)
        choice.pack(fill="x", pady=(0, 10))
        self.relay_type_var = tk.StringVar(value="transparent")
        ttk.Radiobutton(choice, text="Transparent relay — never touches the crypto "
                                      "(use for passive capture / tamper / replay)",
                         variable=self.relay_type_var, value="transparent",
                         command=self._on_relay_type_change).pack(anchor="w")
        ttk.Radiobutton(choice, text="Active key-substitution — MITM presents its own identity to both sides "
                                      "(full decrypt; works in both modes)",
                         variable=self.relay_type_var, value="active",
                         command=self._on_relay_type_change).pack(anchor="w")

        self.transparent_opts = ttk.LabelFrame(self.mitm_tab, text="Passive + active hooks (transparent relay only)",
                                                style="Card.TLabelframe", padding=10)
        self.transparent_opts.pack(fill="x", pady=(0, 10))

        self.capture_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(self.transparent_opts, text="Passive capture (feeds entropy / ECB-leak / key-exposure analysis below)",
                         variable=self.capture_var).grid(row=0, column=0, columnspan=4, sticky="w", pady=2)

        self.tamper_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(self.transparent_opts, text="Active attack: tamper — flip a bit in every Nth chunk, N =",
                         variable=self.tamper_var).grid(row=1, column=0, sticky="w", pady=2)
        self.tamper_n_var = tk.StringVar(value="3")
        ttk.Entry(self.transparent_opts, textvariable=self.tamper_n_var, width=4).grid(row=1, column=1, sticky="w")

        self.replay_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(self.transparent_opts, text="Active attack: replay the last message after delay (s) =",
                         variable=self.replay_var).grid(row=2, column=0, sticky="w", pady=2)
        self.replay_delay_var = tk.StringVar(value="3.0")
        ttk.Entry(self.transparent_opts, textvariable=self.replay_delay_var, width=5).grid(row=2, column=1, sticky="w")

        self.drop_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(self.transparent_opts, text="Active attack (DoS): silently drop every Nth chunk, N =",
                         variable=self.drop_var).grid(row=3, column=0, sticky="w", pady=2)
        self.drop_n_var = tk.StringVar(value="4")
        ttk.Entry(self.transparent_opts, textvariable=self.drop_n_var, width=4).grid(row=3, column=1, sticky="w")
        ttk.Label(self.transparent_opts,
                  text="(dropped, not corrupted -- there is no ciphertext left for HMAC to reject, so this "
                       "attack succeeds in BOTH modes: confidentiality/integrity don't cover availability)",
                  foreground=GREY, wraplength=760, justify="left").grid(
            row=4, column=0, columnspan=4, sticky="w", pady=(0, 2))

        self.active_opts = ttk.LabelFrame(self.mitm_tab, text="Active attack (key-substitution relay only)",
                                           style="Card.TLabelframe", padding=10)
        self.active_opts.pack(fill="x", pady=(0, 10))

        self.substitute_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(self.active_opts,
                         text="Replace every intercepted message with a different .wav file before forwarding it on",
                         variable=self.substitute_var).grid(row=0, column=0, columnspan=3, sticky="w", pady=2)
        self.substitute_path_var = tk.StringVar(value="(no file chosen)")
        ttk.Label(self.active_opts, textvariable=self.substitute_path_var, foreground=GREY).grid(
            row=1, column=0, sticky="w", padx=(20, 10))
        ttk.Button(self.active_opts, text="Choose .wav …",
                   command=self._choose_substitute_file).grid(row=1, column=1, sticky="w")
        self.substitute_record_btn = ttk.Button(self.active_opts, text="\U0001F3A4  Record a substitute message",
                                                 command=self._toggle_substitute_recording)
        self.substitute_record_btn.grid(row=1, column=2, sticky="w", padx=(10, 0))
        self._substitute_recording = False
        self._stop_substitute_record = threading.Event()
        ttk.Label(self.active_opts,
                  text="Pick any received/*.wav (or your own) live during the demo -- the real peers never hear "
                       "the original, they hear this file instead.",
                  foreground=GREY, wraplength=760, justify="left").grid(
            row=2, column=0, columnspan=3, sticky="w", pady=(4, 0))

        self.play_intercepted_btn = ttk.Button(
            self.active_opts, text="\U0001F50A  Play Last Intercepted Message",
            command=self._play_last_intercepted)
        self.play_intercepted_btn.grid(row=3, column=0, columnspan=2, sticky="w", pady=(8, 0))
        ttk.Label(self.active_opts,
                  text="Listen live to whatever the real sender just said -- only possible here, because "
                       "only the full key-substitution relay ever holds a real session key.",
                  foreground=GREY, wraplength=760, justify="left").grid(
            row=4, column=0, columnspan=3, sticky="w")
        self._on_relay_type_change()

        # Push every toggle straight into the running relay object (if any) the
        # moment it changes, so switching an attack on/off mid-demo never needs
        # Stop relay -> Start relay -> both laptops reconnecting from scratch.
        def _safe_sync(*_a):
            try:
                self._sync_relay_options()
            except ValueError:
                pass  # user is mid-edit of the N / delay field; ignore until it's a valid number

        for var in (self.capture_var, self.tamper_var, self.tamper_n_var,
                    self.replay_var, self.replay_delay_var, self.drop_var, self.drop_n_var,
                    self.substitute_var):
            var.trace_add("write", _safe_sync)

        tools = ttk.LabelFrame(self.mitm_tab, text="Offline cryptanalysis tools", style="Card.TLabelframe", padding=10)
        tools.pack(fill="x", pady=(0, 10))
        row1 = ttk.Frame(tools)
        row1.pack(fill="x")
        ttk.Button(row1, text="\U0001F50E  Run passive analysis on latest capture",
                   command=self._run_passive_analysis).pack(side="left", padx=(0, 10))
        ttk.Button(row1, text="\U0001F511  Run brute-force demo (weak DES PIN)",
                   command=self._run_bruteforce_demo).pack(side="left")
        row2 = ttk.Frame(tools)
        row2.pack(fill="x", pady=(8, 0))
        self.decrypt_play_btn = ttk.Button(row2, text="\U0001F513  Decrypt & play last passive capture "
                                                        "(insecure mode only)",
                                            command=self._decrypt_and_play_passive_capture)
        self.decrypt_play_btn.pack(side="left")
        self.decrypt_play_hint_var = tk.StringVar()
        ttk.Label(row2, textvariable=self.decrypt_play_hint_var, foreground=GREY,
                  wraplength=600, justify="left").pack(side="left", padx=(10, 0))
        self._update_decrypt_play_hint()

        active_hint = ttk.LabelFrame(self.mitm_tab, text="What the receiver actually hears",
                                      style="Card.TLabelframe", padding=10)
        active_hint.pack(fill="x", pady=(10, 0))
        ttk.Label(active_hint,
                  text="By default (substitution checkbox above UNCHECKED), the active key-substitution relay "
                       "forwards the sender's REAL decrypted audio on to the receiver, unmodified -- only the "
                       "identity/key material was substituted, which is the whole point of a textbook active "
                       "MITM attack: the receiver still hears the sender's real voice, while the attacker sits "
                       "in the middle able to decrypt and listen too. The .wav substitution checkbox is an "
                       "OPTIONAL additional demo of a message-injection attack, not required behavior.",
                  foreground=GREY, wraplength=820, justify="left").pack(anchor="w")

    # -- Step 0: join the target network (requirement 2) -------------------
    def _unlock_relay_settings(self, unlocked: bool) -> None:
        state = ["!disabled"] if unlocked else ["disabled"]
        for w in self._relay_settings_widgets:
            try:
                w.state(state)
            except tk.TclError:
                pass

    def _on_wifi_skip_toggle(self) -> None:
        if self.wifi_skip_var.get():
            self._network_joined = True
            self.wifi_status_var.set("skipped -- relay settings unlocked manually")
            self._unlock_relay_settings(True)
        elif not self._network_joined:
            self._unlock_relay_settings(False)
            self.wifi_status_var.set("network not joined yet -- relay settings are locked")

    def _run_wifi_bruteforce(self) -> None:
        self.wifi_crack_btn.state(["disabled"])
        self.wifi_status_var.set("cracking network password ...")
        self._wifi_stop_event = threading.Event()

        def _on_progress(attempts, elapsed, candidate):
            self.after(0, lambda: self.wifi_status_var.set(
                f"trying ... {attempts:,} attempts, {elapsed:.1f}s elapsed, now trying {candidate}"))

        def _run():
            from securevoice.attacks.wifi_bruteforce import brute_force_wifi_password
            result = brute_force_wifi_password(on_progress=_on_progress, stop_event=self._wifi_stop_event)
            self.after(0, lambda: self._on_wifi_bruteforce_done(result))

        threading.Thread(target=_run, daemon=True).start()

    def _on_wifi_bruteforce_done(self, result) -> None:
        self.wifi_crack_btn.state(["!disabled"])
        if not result.found:
            self.wifi_status_var.set("brute force did not finish/find the password -- try again")
            self.log("WARNING", "Wi-Fi brute force did not find the simulated network password")
            return
        self._network_joined = True
        self.wifi_status_var.set(
            f"✓ network joined -- password={result.password!r}  "
            f"({result.attempts:,} attempts, {result.seconds:.2f}s, "
            f"{result.attempts_per_second:,.0f} attempts/sec)")
        self.log("WARNING", f"ACTIVE/PASSIVE PREP: brute-forced the simulated network password "
                             f"{result.password!r} in {result.seconds:.2f}s "
                             f"({result.attempts_per_second:,.0f} attempts/sec) -- classroom simplification, "
                             f"NOT a real WPA2/WPA3 crack (see attacks/wifi_bruteforce.py)")
        self.wifi_discover_btn.state(["!disabled"])

    def _run_discovery(self) -> None:
        self.wifi_discover_btn.state(["disabled"])

        def _run():
            from securevoice.attacks.network_discovery import discover_voice_peers
            peers = discover_voice_peers()
            self.after(0, lambda: self._on_discovery_done(peers))

        threading.Thread(target=_run, daemon=True).start()

    def _on_discovery_done(self, peers: list) -> None:
        self.wifi_discover_btn.state(["!disabled"])
        values = [f"{host}:{port}" for host, port in peers]
        self.wifi_peers_combo.configure(values=values, state="readonly" if values else "disabled")
        if values:
            self.log("INFO", f"discovered {len(values)} live SecureVoice listener(s) on the network: "
                              f"{', '.join(values)} (no IP/port was typed in beforehand)")
        else:
            self.log("INFO", "discovery scan found no live listeners yet -- start the Sender/Receiver first")

    def _on_peer_selected(self, _event=None) -> None:
        choice = self.wifi_peers_var.get()
        if not choice or ":" not in choice:
            return
        host, port = choice.rsplit(":", 1)
        self.mitm_upstream_host_var.set(host)
        self.mitm_upstream_port_var.set(port)
        self._unlock_relay_settings(True)
        self.log("INFO", f"selected discovered peer {choice} -> filled in as the real receiver IP/port")

    # -- Offline cryptanalysis: decrypt & play a passive capture (requirement 4)
    def _update_decrypt_play_hint(self) -> None:
        if self.mode_var.get() == MODE_HARDENED:
            self.decrypt_play_btn.state(["disabled"])
            self.decrypt_play_hint_var.set("disabled in HARDENED mode: the session key is RSA-OAEP-wrapped, "
                                            "so key_exposure_scan finds nothing to decrypt with -- an intentional, "
                                            "correct limitation, not a bug.")
        else:
            self.decrypt_play_btn.state(["!disabled"])
            self.decrypt_play_hint_var.set("INSECURE mode: actually decrypts and plays the real captured "
                                            "message, not just statistics about the ciphertext.")

    def _decrypt_and_play_passive_capture(self) -> None:
        files = sorted(
            (f for f in os.listdir(CAPTURE_DIR) if f.startswith("relay_capture_") and f.endswith(".jsonl")),
            reverse=True,
        )
        if not files:
            messagebox.showinfo("No captures yet", "Start a transparent relay with 'Passive capture' checked first.")
            return
        latest = os.path.join(CAPTURE_DIR, files[0])
        pcm = passive_mod.decrypt_captured_message(latest, direction="a2b")
        if pcm is None:
            pcm = passive_mod.decrypt_captured_message(latest, direction="b2a")
            direction = "b2a"
        else:
            direction = "a2b"
        if pcm is None:
            messagebox.showinfo("Could not decrypt", "No AES key was exposed in this capture (hardened mode), "
                                                       "or the weak DES PIN brute force did not find a match.")
            return
        path = os.path.join(CAPTURE_DIR, f"passive_decrypted_{direction}_{time.strftime('%Y%m%d_%H%M%S')}.wav")
        audio_io.save_wav(path, pcm)
        self.log("WARNING", f"PASSIVE ATTACK: fully decrypted a captured {direction} message "
                             f"({len(pcm)} bytes of real audio, not noise) -> saved to {path} and playing now "
                             f"-- this is the attacker actually HEARING the message, distinct from the "
                             f"statistical-only 'Run passive analysis' report above")
        audio_io.play_pcm(pcm)

    def _on_relay_type_change(self):
        is_transparent = self.relay_type_var.get() == "transparent"
        state = ["!disabled"] if is_transparent else ["disabled"]
        for child in self.transparent_opts.winfo_children():
            try:
                child.state(state)
            except tk.TclError:
                pass
        active_state = ["disabled"] if is_transparent else ["!disabled"]
        for child in self.active_opts.winfo_children():
            try:
                child.state(active_state)
            except tk.TclError:
                pass

    def _toggle_substitute_recording(self):
        if not self._substitute_recording:
            self._substitute_recording = True
            self._stop_substitute_record.clear()
            self.substitute_record_btn.configure(text="■  Stop recording")
            threading.Thread(target=self._record_substitute, daemon=True).start()
        else:
            self._stop_substitute_record.set()

    def _record_substitute(self):
        pcm = audio_io.record_pcm(MAX_MESSAGE_SECONDS, stop_event=self._stop_substitute_record)
        self._substitute_recording = False
        self.after(0, lambda: self.substitute_record_btn.configure(text="\U0001F3A4  Record a substitute message"))
        path = os.path.join(CAPTURE_DIR, f"substitute_{time.strftime('%Y%m%d_%H%M%S')}.wav")
        audio_io.save_wav(path, pcm)
        self.log("INFO", f"recorded substitute message ({len(pcm)} bytes) -> {path}")

        def _apply():
            self.substitute_path_var.set(path)
            self.substitute_var.set(True)   # triggers the trace -> _sync_relay_options
        self.after(0, _apply)

    def _choose_substitute_file(self):
        path = filedialog.askopenfilename(title="Choose replacement .wav", initialdir=RECEIVED_DIR,
                                           filetypes=[("WAV audio", "*.wav"), ("All files", "*.*")])
        if path:
            self.substitute_path_var.set(path)
            self._sync_relay_options()

    def _sync_relay_options(self) -> None:
        """Apply the current checkbox/entry values onto whatever relay is
        running right now (transparent or active), so toggling an attack
        mid-demo takes effect on the next chunk/message -- no restart."""
        r = self.relay
        if r is None:
            return
        if hasattr(r, "tamper_every_nth"):   # TransparentRelay
            r.capture_passive = self.capture_var.get()
            r.tamper_every_nth = int(self.tamper_n_var.get()) if self.tamper_var.get() else 0
            r.replay_last_message = self.replay_var.get()
            r.replay_delay = float(self.replay_delay_var.get())
            r.drop_every_nth = int(self.drop_n_var.get()) if self.drop_var.get() else 0
        if hasattr(r, "substitute_path"):    # ActiveKeySubRelay
            chosen = self.substitute_path_var.get()
            r.substitute_path = chosen if (self.substitute_var.get() and chosen != "(no file chosen)") else None

    # -- Classical ciphers lab -----------------------------------------------
    def _build_lab_tab(self):
        ttk.Label(self.lab_tab, text="Bonus: the five classical ciphers from the rubric's example list "
                                      "(DES/AES/RSA remain the three required algorithms for the voice link).",
                  foreground=GREY, wraplength=880, justify="left").pack(fill="x", pady=(0, 10))

        form = ttk.Frame(self.lab_tab)
        form.pack(fill="x", pady=(0, 10))
        ttk.Label(form, text="Cipher:").grid(row=0, column=0, sticky="w", padx=(0, 8))
        self.cipher_var = tk.StringVar(value=next(iter(CLASSICAL_CIPHERS)))
        cipher_box = ttk.Combobox(form, textvariable=self.cipher_var, values=list(CLASSICAL_CIPHERS),
                                   state="readonly", width=28)
        cipher_box.grid(row=0, column=1, sticky="w")
        cipher_box.bind("<<ComboboxSelected>>", lambda _e: self._update_cipher_hint(reset_key=True))

        ttk.Label(form, text="Key:").grid(row=1, column=0, sticky="w", padx=(0, 8), pady=(6, 0))
        self.cipher_key_var = tk.StringVar()
        ttk.Entry(form, textvariable=self.cipher_key_var, width=34).grid(row=1, column=1, sticky="w", pady=(6, 0))
        self.cipher_hint_var = tk.StringVar()
        ttk.Label(form, textvariable=self.cipher_hint_var, foreground=GREY).grid(row=1, column=2, sticky="w", padx=10, pady=(6, 0))
        self._update_cipher_hint()

        ttk.Label(self.lab_tab, text="Plaintext / ciphertext input:").pack(anchor="w")
        self.lab_input = tk.Text(self.lab_tab, height=4, font=("Consolas", 10))
        self.lab_input.pack(fill="x", pady=(2, 8))
        self.lab_input.insert("1.0", "ATTACKATDAWN")

        btns = ttk.Frame(self.lab_tab)
        btns.pack(fill="x", pady=(0, 8))
        ttk.Button(btns, text="Encrypt →", style="Accent.TButton", command=lambda: self._run_classical("encrypt")).pack(side="left", padx=(0, 8))
        ttk.Button(btns, text="← Decrypt", command=lambda: self._run_classical("decrypt")).pack(side="left", padx=(0, 8))
        ttk.Button(btns, text="Frequency analysis (on output below)", command=self._run_frequency_analysis).pack(side="left")

        ttk.Label(self.lab_tab, text="Result:").pack(anchor="w")
        self.lab_output = tk.Text(self.lab_tab, height=4, font=("Consolas", 10), state="disabled")
        self.lab_output.pack(fill="x", pady=(2, 10))

        info_frame = ttk.LabelFrame(self.lab_tab, text="About this cipher", style="Card.TLabelframe", padding=10)
        info_frame.pack(fill="both", expand=True)
        self.cipher_info_var = tk.StringVar()
        ttk.Label(info_frame, textvariable=self.cipher_info_var, foreground=NAVY,
                  wraplength=880, justify="left").pack(anchor="nw", fill="both", expand=True)
        self._update_cipher_info()

    def _update_cipher_info(self):
        notes = {
            "Affine": "A single linear formula E(x) = a·x + b (mod 26). 'a' must share no common "
                      "factor with 26 or the map is not reversible. Only 12 valid values of 'a' exist, "
                      "so with a known b it is trivially brute-forceable — a simple extension of Caesar's cipher.",
            "Monoalphabetic Substitution": "Each of the 26 letters is replaced by one fixed, different letter "
                      "(a permutation of the alphabet: 26! ≈ 4×10²⁶ possible keys). Looks unbreakable "
                      "by brute force, but letter FREQUENCY is preserved one-to-one, so it falls instantly to "
                      "frequency analysis (button above) once there is enough ciphertext.",
            "Playfair": "Encrypts pairs of letters (digraphs), not single letters, using a 5×5 key grid "
                      "and three geometric rules (same row / same column / rectangle). Defeats basic single-"
                      "letter frequency analysis, which is exactly why it replaced monoalphabetic substitution "
                      "historically (used by the British Army as late as WWI/WWII for field communications).",
            "Row Transposition": "Does not substitute letters at all — it only rearranges their ORDER, writing "
                      "the message into rows under a numeric key and reading the columns back out in key order. "
                      "Ciphertext has the exact same letter frequencies as the plaintext (just shuffled), which "
                      "is the clue that tells a cryptanalyst \"this is a transposition, not a substitution\".",
            "Autokey (polyalphabetic)": "A polyalphabetic cipher: the key changes every letter, so the same "
                      "plaintext letter can encrypt differently each time, flattening ciphertext letter "
                      "frequencies. Unlike a repeating-key Vigenère, the key never cycles — after the short "
                      "keyword is used up, the key stream continues with the plaintext itself.",
        }
        self.cipher_info_var.set(notes.get(self.cipher_var.get(), ""))

    def _update_cipher_hint(self, reset_key: bool = False):
        cipher = CLASSICAL_CIPHERS[self.cipher_var.get()]
        self.cipher_hint_var.set(cipher.key_label)
        if reset_key or not self.cipher_key_var.get():
            self.cipher_key_var.set(cipher.example_key)
        if hasattr(self, "cipher_info_var"):
            self._update_cipher_info()

    def _run_classical(self, direction: str):
        cipher = CLASSICAL_CIPHERS[self.cipher_var.get()]
        text = self.lab_input.get("1.0", "end").strip()
        key = self.cipher_key_var.get().strip()
        try:
            fn = cipher.encrypt if direction == "encrypt" else cipher.decrypt
            result = fn(text, key)
        except Exception as e:
            messagebox.showerror("Cipher error", str(e))
            return
        self.lab_output.configure(state="normal")
        self.lab_output.delete("1.0", "end")
        self.lab_output.insert("1.0", result)
        self.lab_output.configure(state="disabled")

    def _run_frequency_analysis(self):
        from securevoice.crypto.classical import frequency_analysis
        text = self.lab_output.get("1.0", "end").strip() or self.lab_input.get("1.0", "end").strip()
        ranked = frequency_analysis(text)
        report = "letter : count  (most frequent first — compare with E T A O I N S H R D L ...)\n\n"
        report += "\n".join(f"  {letter}     : {count}" for letter, count in ranked)
        self._show_text_popup("Frequency analysis (passive cryptanalysis)", report)

    # ------------------------------------------------------------------ log panel
    def _build_log_panel(self):
        log_frame = ttk.LabelFrame(self, text="Event log  (also written to logs\\*.log)", style="Card.TLabelframe", padding=6)
        log_frame.pack(fill="both", expand=False, padx=14, pady=(0, 10))
        self.log_text = scrolledtext.ScrolledText(log_frame, height=10, state="disabled", font=("Consolas", 9), bg="white")
        self.log_text.pack(fill="both", expand=True)
        self.log_text.tag_config("WARNING", foreground=RED, font=("Consolas", 9, "bold"))
        self.log_text.tag_config("INFO", foreground=NAVY)

    def _on_role_change(self):
        # Switching role mid-demo must not leave a stale connection/relay
        # running on the port the new role wants to use.
        if self.link is not None:
            self._disconnect()
        if self.relay is not None:
            self._stop_mitm()

        self._build_network_fields()
        if self.role_var.get() == "MITM":
            self.notebook.select(self.mitm_tab)
            self.record_btn.state(["disabled"])
        else:
            self.notebook.select(self.call_tab)
            self.record_btn.state(["!disabled"])

    # ------------------------------------------------------------------ logging
    def log(self, level: str, msg: str) -> None:
        self.events.put((level, msg))

    def _poll_events(self):
        try:
            while True:
                level, msg = self.events.get_nowait()
                self.log_text.configure(state="normal")
                self.log_text.insert("end", f"[{time.strftime('%H:%M:%S')}] {msg}\n", level)
                self.log_text.see("end")
                self.log_text.configure(state="disabled")
        except queue.Empty:
            pass
        self.after(120, self._poll_events)

    def _tick_timer(self):
        if self.recording:
            elapsed = time.time() - self._record_started_at
            if self.call_mode_var.get() == "live":
                self.timer_var.set(f"\U0001F4DE LIVE  {elapsed:05.1f}s")
            else:
                self.timer_var.set(f"⏺ REC  {elapsed:05.1f}s / {MAX_MESSAGE_SECONDS}s")
        else:
            self.timer_var.set("")
        self.after(200, self._tick_timer)

    # ------------------------------------------------------------------ fingerprint UI
    def _on_fingerprint(self, peer_name: str, fingerprint: str) -> bool:
        status, prev = keymod.check_and_pin(peer_name, fingerprint)
        self.after(0, lambda: self.fp_var.set(f"{peer_name}: {fingerprint}   [{status}]"))
        if status != "MISMATCH":
            self.log("INFO", f"{peer_name} fingerprint {status}: {fingerprint}")
            return True

        self.log("WARNING", f"*** FINGERPRINT MISMATCH for {peer_name}: was {prev}, now {fingerprint} ***")
        result = {}
        done = threading.Event()

        def _ask():
            trust = messagebox.askyesno(
                "Fingerprint changed!",
                f"{peer_name}'s identity fingerprint is DIFFERENT from last time.\n\n"
                f"Previously pinned: {prev}\nNow presented:      {fingerprint}\n\n"
                "This is exactly what a man-in-the-middle key-substitution attack looks "
                "like. Only continue if you verified the new fingerprint with the other "
                "person out of band (in person / phone call).\n\nTrust it anyway?",
                icon="warning")
            result["trust"] = trust
            done.set()

        self.after(0, _ask)
        done.wait(timeout=120)
        return result.get("trust", False)

    # ------------------------------------------------------------------ Sender / Receiver
    def _lock_connection_controls(self, locked: bool) -> None:
        state = ["disabled"] if locked else ["!disabled"]
        for w in (self.connect_btn,):
            w.state(state)
        self.disconnect_btn.state(["!disabled"] if locked else ["disabled"])
        self.message_mode_radio.state(state)
        self.live_mode_radio.state(state)

    def _on_call_mode_change(self) -> None:
        if self.call_mode_var.get() == "live":
            self.audio_mode_hint_var.set("(live call -- no fixed duration cap, runs until \"End call\" is pressed)")
            if not self.recording:
                self.record_btn.configure(text="\U0001F4DE  Start call")
        else:
            self.audio_mode_hint_var.set(f"(max {MAX_MESSAGE_SECONDS}s per message, both directions work)")
            if not self.recording:
                self.record_btn.configure(text="●  Start recording")

    def _parse_port(self, raw: str) -> int:
        try:
            port = int(raw)
            if not (1 <= port <= 65535):
                raise ValueError
            return port
        except ValueError:
            raise ValueError(f"'{raw}' is not a valid port number (1-65535)")

    def _start_sender(self):
        try:
            port = self._parse_port(self.port_var.get())
        except ValueError as e:
            messagebox.showerror("Invalid port", str(e))
            return
        self._set_status("connecting")
        self._lock_connection_controls(True)
        try:
            self.link = VoiceLink(self.name_var.get(), self.peer_name_var.get(), self.mode_var.get(),
                                   pin=self.pin_var.get(), on_fingerprint=self._on_fingerprint, on_event=self.log)
        except Exception as e:
            messagebox.showerror("Could not initialize link", str(e))
            self._set_status("error")
            self._lock_connection_controls(False)
            return
        host = self.host_var.get()

        def _go():
            try:
                self.link.connect_out(host, port)
                self.link.start_receiving(self._on_message_received, on_live_chunk=self._on_live_chunk_received)
                self.after(0, lambda: self._set_status("connected"))
            except Exception as e:
                self.log("WARNING", f"connect failed: {e}")
                self.after(0, lambda: self._set_status("error"))
                self.after(0, lambda: self._lock_connection_controls(False))

        threading.Thread(target=_go, daemon=True).start()

    def _start_receiver(self):
        try:
            port = self._parse_port(self.port_var.get())
        except ValueError as e:
            messagebox.showerror("Invalid port", str(e))
            return
        self._set_status("listening")
        self._lock_connection_controls(True)
        try:
            self.link = VoiceLink(self.name_var.get(), self.peer_name_var.get(), self.mode_var.get(),
                                   pin=self.pin_var.get(), on_fingerprint=self._on_fingerprint, on_event=self.log)
        except Exception as e:
            messagebox.showerror("Could not initialize link", str(e))
            self._set_status("error")
            self._lock_connection_controls(False)
            return

        def _go():
            try:
                self.link.listen_and_accept("0.0.0.0", port)
                self.link.start_receiving(self._on_message_received, on_live_chunk=self._on_live_chunk_received)
                self.after(0, lambda: self._set_status("connected"))
            except Exception as e:
                self.log("WARNING", f"listen failed: {e}")
                self.after(0, lambda: self._set_status("error"))
                self.after(0, lambda: self._lock_connection_controls(False))

        threading.Thread(target=_go, daemon=True).start()

    def _disconnect(self):
        if self.link is not None:
            self.link.close()
            self.link = None
        self._stop_live_speaker(save_history=True)
        self._set_status("idle")
        self._lock_connection_controls(False)
        self.fp_var.set("(not connected yet)")
        self.log("INFO", "disconnected")

    def _on_message_received(self, pcm: bytes) -> None:
        path = os.path.join(RECEIVED_DIR, f"received_{time.strftime('%Y%m%d_%H%M%S')}.wav")
        audio_io.save_wav(path, pcm)
        self.log("INFO", f"received a voice message ({len(pcm)} bytes) -> saved to {path}, playing...")
        audio_io.play_pcm(pcm)
        self.after(0, self._refresh_history)

    def _on_live_chunk_received(self, pcm_chunk: bytes) -> None:
        # Live-call mode only: never log/save per-chunk (would flood the
        # log during a call) -- just play it immediately and buffer it for
        # an optional single history .wav once the call ends.
        if self._live_speaker is None:
            self._live_speaker = audio_io.LiveSpeakerStreamer()
            self._live_speaker.start()
            self._live_recv_buf = []
            self.log("INFO", "live call: receiving started")
        self._live_speaker.push(pcm_chunk)
        self._live_recv_buf.append(pcm_chunk)

    def _stop_live_speaker(self, save_history: bool = False) -> None:
        if self._live_speaker is None:
            return
        self._live_speaker.stop()
        self._live_speaker = None
        buf = self._live_recv_buf
        self._live_recv_buf = []
        self.log("INFO", "live call: receiving ended")
        if save_history and buf:
            full = b"".join(buf)
            path = os.path.join(RECEIVED_DIR, f"livecall_{time.strftime('%Y%m%d_%H%M%S')}.wav")
            audio_io.save_wav(path, full)
            self.log("INFO", f"saved live call audio ({len(full)} bytes) -> {path}")
            self.after(0, self._refresh_history)

    def _refresh_history(self) -> None:
        self.history_list.delete(0, "end")
        try:
            files = sorted(os.listdir(RECEIVED_DIR), reverse=True)
        except OSError:
            files = []
        for name in files:
            if name.lower().endswith(".wav"):
                self.history_list.insert("end", name)

    def _play_selected_history(self) -> None:
        sel = self.history_list.curselection()
        if not sel:
            messagebox.showinfo("No message selected", "Pick a message from the list first.")
            return
        name = self.history_list.get(sel[0])
        path = os.path.join(RECEIVED_DIR, name)
        try:
            pcm = audio_io.load_wav_pcm(path)
        except OSError as e:
            self.log("WARNING", f"could not load {name}: {e}")
            return
        self.log("INFO", f"replaying {name} ...")
        audio_io.play_pcm(pcm)

    # ------------------------------------------------------------------ recording
    def _toggle_record(self):
        if not self.recording:
            if self.link is None:
                messagebox.showinfo("Not connected", "Connect/listen first (see the Voice Call tab).")
                return
            self.recording = True
            self._record_started_at = time.time()
            self._stop_record.clear()
            if self.call_mode_var.get() == "live":
                self.record_btn.configure(text="☎  End call")
                self._set_status("recording")
                self._start_live_call()
            else:
                self.record_btn.configure(text="■  Stop && send")
                self._set_status("recording")
                threading.Thread(target=self._record_and_send, daemon=True).start()
        else:
            self._stop_record.set()

    def _record_and_send(self):
        pcm = audio_io.record_pcm(MAX_MESSAGE_SECONDS, stop_event=self._stop_record)
        self.recording = False
        self.after(0, lambda: self.record_btn.configure(text="●  Start recording"))
        self.after(0, lambda: self._set_status("sending"))
        self.log("INFO", f"recorded {len(pcm)} bytes, sending to {self.link.peer_name} ...")
        try:
            self.link.send_message(pcm)
        except Exception as e:
            self.log("WARNING", f"send failed: {e}")
        self.after(0, lambda: self._set_status("connected"))

    def _start_live_call(self):
        self.log("INFO", f"live call: sending started to {self.link.peer_name} ...")

        def _run():
            thread = self.link.start_live_call_send(self._stop_record)
            thread.join()
            self.recording = False
            self.after(0, lambda: self.record_btn.configure(
                text="\U0001F4DE  Start call" if self.call_mode_var.get() == "live" else "●  Start recording"))
            self.after(0, lambda: self._set_status("connected"))

        threading.Thread(target=_run, daemon=True).start()

    # ------------------------------------------------------------------ MITM
    def _start_mitm(self):
        try:
            listen_port = self._parse_port(self.mitm_listen_port_var.get())
            upstream_port = self._parse_port(self.mitm_upstream_port_var.get())
        except ValueError as e:
            messagebox.showerror("Invalid port", str(e))
            return
        mode = self.mode_var.get()
        upstream_host = self.mitm_upstream_host_var.get()

        self.mitm_start_btn.state(["disabled"])
        self.mitm_stop_btn.state(["!disabled"])

        try:
            if self.relay_type_var.get() == "active":
                self._set_status("relay running")
                self.relay = ActiveKeySubRelay(upstream_host, upstream_port, listen_port, mode,
                                                pin=self.pin_var.get(), on_event=self.log,
                                                on_fingerprint=lambda *_: True)  # attacker doesn't care about mismatches
                self._sync_relay_options()

                def _run_active():
                    try:
                        self.relay.run()
                    except OSError as e:
                        self.log("WARNING", f"relay crashed: {e} "
                                             f"(very likely: this port is already in use by another role on this "
                                             f"machine -- give each role a different port number)")
                        self.after(0, lambda: self.mitm_link_var.set(f"FAILED to start: {e}"))
                        self.after(0, lambda: self.mitm_start_btn.state(["!disabled"]))
                        self.after(0, lambda: self.mitm_stop_btn.state(["disabled"]))
                    except Exception as e:
                        self.log("WARNING", f"relay crashed: {e}")
                        self.after(0, lambda: self.mitm_link_var.set(f"FAILED: {e}"))

                threading.Thread(target=_run_active, daemon=True).start()
                self.mitm_link_var.set("waiting for Sender to connect ...")
                self._poll_mitm_stats()
                return

            self._set_status("relay running")
            self.relay = TransparentRelay(listen_port, upstream_host, upstream_port, on_event=self.log)
            self._sync_relay_options()
        except ValueError:
            messagebox.showerror("Invalid value", "Tamper N must be an integer and replay delay must be a number.")
            self.relay = None
            self.mitm_start_btn.state(["!disabled"])
            self.mitm_stop_btn.state(["disabled"])
            return
        except Exception as e:
            messagebox.showerror("Could not start relay", str(e))
            self.relay = None
            self._set_status("error")
            self.mitm_start_btn.state(["!disabled"])
            self.mitm_stop_btn.state(["disabled"])
            return

        def _run():
            try:
                self.relay.run_forever()
            except OSError as e:
                self.log("WARNING", f"relay crashed: {e} "
                                     f"(very likely: this port is already in use by another role on this "
                                     f"machine -- give the Receiver and the MITM different port numbers)")
                self.after(0, lambda: self.mitm_link_var.set(f"FAILED to start: {e}"))
                self.after(0, lambda: self.mitm_start_btn.state(["!disabled"]))
                self.after(0, lambda: self.mitm_stop_btn.state(["disabled"]))
            except Exception as e:
                self.log("WARNING", f"relay crashed: {e}")
                self.after(0, lambda: self.mitm_link_var.set(f"FAILED: {e}"))

        threading.Thread(target=_run, daemon=True).start()
        self.mitm_link_var.set("waiting for Sender to connect ...")
        self._poll_mitm_stats()

    def _stop_mitm(self):
        if self.relay is not None:
            self.relay.close() if hasattr(self.relay, "close") else self.relay.stop()
            self.relay = None
        self._set_status("idle")
        self.mitm_start_btn.state(["!disabled"])
        self.mitm_stop_btn.state(["disabled"])
        self.mitm_link_var.set("not started")
        self.mitm_stats_var.set("")
        self.log("INFO", "relay stopped")

    def _poll_mitm_stats(self):
        r = self.relay
        if r is None:
            return
        if getattr(r, "connected", False):
            self.mitm_link_var.set("● both real peers linked -- relay is actively forwarding")
            if hasattr(r, "chunks_relayed"):
                self.mitm_stats_var.set(
                    f"chunks relayed: {r.chunks_relayed}   |   tampered: {r.tampered_count}   |   "
                    f"replayed: {r.replayed_count}   |   dropped (DoS): {r.dropped_count}")
            else:
                self.mitm_stats_var.set(f"messages fully decrypted and re-encrypted: {r.intercepted_count}"
                                         + (f"   |   last heard: {r.last_label}" if r.last_label else ""))
        else:
            self.mitm_link_var.set("waiting for Sender to connect ...")
        self.after(400, self._poll_mitm_stats)

    def _play_last_intercepted(self):
        r = self.relay
        if r is None or not hasattr(r, "play_last"):
            messagebox.showinfo("No active relay", "Start the active key-substitution relay first -- "
                                                     "the transparent relay never decrypts anything, so it "
                                                     "has nothing to play.")
            return
        if r.play_last():
            self.log("WARNING", f"ACTIVE ATTACK: played back last intercepted {r.last_label} message live")
        else:
            messagebox.showinfo("Nothing intercepted yet", "No message has been intercepted yet.")

    def _run_passive_analysis(self):
        files = sorted(
            (f for f in os.listdir(CAPTURE_DIR) if f.startswith("relay_capture_") and f.endswith(".jsonl")),
            reverse=True,
        )
        if not files:
            messagebox.showinfo("No captures yet", "Start a transparent relay with 'Passive capture' checked first.")
            return
        latest = os.path.join(CAPTURE_DIR, files[0])
        report = passive_mod.format_report(latest)
        self._show_text_popup("Passive analysis", report)

    def _run_bruteforce_demo(self):
        pin = self.pin_var.get()
        from Crypto.Cipher import DES
        from securevoice.crypto.kdf import derive_weak_des_key
        from securevoice.config import WEAK_PIN_SPACE
        key = derive_weak_des_key(pin)
        ct = DES.new(key, DES.MODE_ECB).encrypt(b"VOICEMSG")
        result = bruteforce.brute_force_weak_pin(ct, b"VOICE")
        extrap = bruteforce.estimate_real_des_time(result.keys_per_second)
        report = (
            f"Simulated capture: one DES-ECB block encrypted with PIN={pin!r}\n"
            f"Brute force over all {WEAK_PIN_SPACE} PINs:\n"
            f"  found={result.found}  recovered PIN={result.pin!r}\n"
            f"  attempts={result.attempts}  time={result.seconds:.4f} s  "
            f"rate={result.keys_per_second:,.0f} keys/sec\n\n"
            f"Extrapolated to real DES's 2**56 keyspace at this measured rate:\n"
            f"  single CPU core: ~{extrap['single_core_years']:.2e} years\n"
            f"  1998 EFF 'Deep Crack' hardware (9e10 keys/s): {extrap['deep_crack_hours']:.2f} hours\n"
        )
        self._show_text_popup("Brute-force demo", report)

    def _show_text_popup(self, title: str, text: str) -> None:
        top = tk.Toplevel(self)
        top.title(title)
        top.geometry("640x420")
        box = scrolledtext.ScrolledText(top, font=("Consolas", 9))
        box.pack(fill="both", expand=True)
        box.insert("end", text)
        box.configure(state="disabled")

    # ------------------------------------------------------------------ shutdown
    def _on_close(self):
        try:
            if self.link is not None:
                self.link.close()
        except Exception:
            pass
        try:
            if self.relay is not None:
                (self.relay.close if hasattr(self.relay, "close") else self.relay.stop)()
        except Exception:
            pass
        self.destroy()


def launch(default_role: str | None = None) -> None:
    app = SecureVoiceApp(default_role)
    app.mainloop()


if __name__ == "__main__":
    launch()
