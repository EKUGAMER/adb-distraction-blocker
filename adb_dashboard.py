# -*- coding: utf-8 -*-
"""
ADB Distraction Blocker Dashboard
----------------------------------
A Tkinter desktop app to lock/unlock distracting Android apps via ADB.
The local dashboard password gates app restoration and is never transmitted.
"""

import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
import subprocess
import threading
import json
import hashlib
import hmac
import os
import re
from queue import Empty, Queue
import sys
import time
from pathlib import Path

# ── Configuration ────────────────────────────────────────────────────────────

APP_DIR = (
    Path(sys.executable).resolve().parent
    if getattr(sys, "frozen", False)
    else Path(__file__).resolve().parent
)
RESOURCE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
CONFIG_FILE = APP_DIR / "config.json"
ADB_EXECUTABLE = (
    RESOURCE_DIR
    / "platform-tools-latest-windows"
    / "platform-tools"
    / "adb.exe"
)

APP_CATALOG = {
    "com.google.android.youtube": "YouTube",
    "com.android.chrome": "Chrome",
    "com.android.vending": "Play Store",
    "com.discord": "Discord",
    "com.instagram.android": "Instagram",
    "com.zhiliaoapp.musically": "TikTok",
    "com.snapchat.android": "Snapchat",
    "com.twitter.android": "X",
    "com.reddit.frontpage": "Reddit",
    "com.instagram.barcelona": "Threads",
    "com.facebook.katana": "Facebook",
    "tv.twitch.android.app": "Twitch",
    "com.kick.mobile": "Kick",
    "com.netflix.mediaclient": "Netflix",
    "org.telegram.messenger": "Telegram",
    "com.brave.browser": "Brave",
    "com.opera.browser": "Opera",
    "com.opera.gx": "Opera GX",
    "org.mozilla.firefox": "Firefox",
    "com.sec.android.app.sbrowser": "Samsung Internet",
    "com.microsoft.emmx": "Microsoft Edge",
    "com.duckduckgo.mobile.android": "DuckDuckGo",
    "com.whatsapp": "WhatsApp",
    "com.facebook.orca": "Messenger",
    "com.spotify.music": "Spotify",
    "com.roblox.client": "Roblox",
    "com.pinterest": "Pinterest",
    "com.linkedin.android": "LinkedIn",
}
DISTRACTION_APPS = tuple(APP_CATALOG)
APP_LABELS = APP_CATALOG
DEFAULT_SELECTED_APPS = tuple(DISTRACTION_APPS[:5])

POLL_INTERVAL_MS = 3000   # ADB connection check every 3 s
PASSWORD_ITERATIONS = 600_000
PASSWORD_ALGORITHM = "pbkdf2_sha256"

# ── Color palette (dark theme) ───────────────────────────────────────────────

BG        = "#1a1a2e"
PANEL     = "#16213e"
ACCENT    = "#0f3460"
LOCKED    = "#e94560"
UNLOCKED  = "#4ecca3"
TEXT      = "#eaeaea"
SUBTEXT   = "#a0a0b0"
BTN_LOCK  = "#c0392b"
BTN_UNLOCK= "#27ae60"
BTN_HOVER = "#2ecc71"
WARNING   = "#f39c12"

# ── Helpers ──────────────────────────────────────────────────────────────────

def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def create_password_record(password: str) -> dict:
    salt = os.urandom(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    return {
        "password_algorithm": PASSWORD_ALGORITHM,
        "password_iterations": PASSWORD_ITERATIONS,
        "password_salt": salt.hex(),
        "password_hash": password_hash.hex(),
    }


def verify_password(password: str, config: dict) -> bool:
    stored_hash = config.get("password_hash")
    if not isinstance(stored_hash, str):
        return False

    if config.get("password_algorithm") == PASSWORD_ALGORITHM:
        try:
            salt = bytes.fromhex(config["password_salt"])
            iterations = int(config["password_iterations"])
        except (KeyError, TypeError, ValueError):
            return False
        if not 100_000 <= iterations <= 2_000_000:
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, iterations
        ).hex()
        return hmac.compare_digest(candidate, stored_hash)

    if "password_salt" not in config:
        return hmac.compare_digest(sha256(password), stored_hash)
    return False


def is_valid_package_name(package_id: str) -> bool:
    return isinstance(package_id, str) and re.fullmatch(
        r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+",
        package_id,
    ) is not None


def normalize_package_ids(values, allowed=None) -> list[str]:
    if not isinstance(values, (list, tuple, set)):
        return []
    normalized = []
    seen = set()
    for package_id in values:
        if (
            is_valid_package_name(package_id)
            and (allowed is None or package_id in allowed)
            and package_id not in seen
        ):
            normalized.append(package_id)
            seen.add(package_id)
    return normalized


def parse_package_list(output: str) -> set[str]:
    return {
        package_id
        for line in output.splitlines()
        if line.startswith("package:")
        for package_id in [line[len("package:"):].strip()]
        if is_valid_package_name(package_id)
    }


def load_config() -> dict:
    if CONFIG_FILE.exists():
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_config(data: dict):
    temporary_file = CONFIG_FILE.with_suffix(".tmp")
    with open(temporary_file, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(temporary_file, CONFIG_FILE)


def run_adb(*args, timeout=8, serial: str | None = None) -> tuple[bool, str]:
    """Run an adb command. Returns (success, output)."""
    adb = str(ADB_EXECUTABLE) if ADB_EXECUTABLE.is_file() else "adb"
    cmd = [adb]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0,
        )
        output = (result.stdout + result.stderr).strip()
        return result.returncode == 0, output
    except FileNotFoundError:
        return False, "Bundled ADB was not found and no 'adb' command is available on PATH"
    except subprocess.TimeoutExpired:
        return False, "adb command timed out"
    except OSError as e:
        return False, str(e)


def parse_adb_devices(output: str) -> tuple[bool, str]:
    """Accept exactly one authorized device and return its serial."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    entries = []
    for line in lines[1:]:
        fields = line.split()
        if len(fields) >= 2:
            entries.append(fields)
    if len(entries) > 1:
        return False, "Multiple devices found. Disconnect all but one device."
    if not entries:
        return False, "No device connected"

    serial, state = entries[0][0], entries[0][1]
    if state == "device":
        return True, serial
    if state == "unauthorized":
        return False, "Device is unauthorized. Accept the USB debugging prompt on the phone."
    if state == "offline":
        return False, "Device is offline. Reconnect it and refresh the status."
    return False, f"ADB reports device state '{state}'."


def check_device_connected() -> tuple[bool, str]:
    """Returns (connected, device_id_or_message)."""
    ok, out = run_adb("devices")
    if not ok:
        return False, out
    return parse_adb_devices(out)


# ── Password setup dialog (first run) ────────────────────────────────────────

class PasswordSetupDialog(tk.Toplevel):
    def __init__(self, parent):
        super().__init__(parent)
        self.title("Set Dashboard Password")
        self.configure(bg=BG)
        self.resizable(False, False)
        self.grab_set()

        self.result = None

        tk.Label(self, text="🔐 Create Your Dashboard Password",
                 font=("Segoe UI", 13, "bold"), bg=BG, fg=TEXT).pack(pady=(20, 4))
        tk.Label(
            self,
            text="This local password unlocks apps and selections; it is never sent anywhere.",
            font=("Segoe UI", 9), bg=BG, fg=SUBTEXT,
        ).pack(pady=(0, 16))

        frame = tk.Frame(self, bg=BG)
        frame.pack(padx=30, fill="x")

        tk.Label(frame, text="New Password:", bg=BG, fg=TEXT,
                 font=("Segoe UI", 10)).grid(row=0, column=0, sticky="w", pady=4)
        self.pw1 = tk.Entry(frame, show="●", bg=PANEL, fg=TEXT, insertbackground=TEXT,
                            relief="flat", font=("Segoe UI", 10), width=28)
        self.pw1.grid(row=0, column=1, padx=(8, 0), pady=4)

        tk.Label(frame, text="Confirm Password:", bg=BG, fg=TEXT,
                 font=("Segoe UI", 10)).grid(row=1, column=0, sticky="w", pady=4)
        self.pw2 = tk.Entry(frame, show="●", bg=PANEL, fg=TEXT, insertbackground=TEXT,
                            relief="flat", font=("Segoe UI", 10), width=28)
        self.pw2.grid(row=1, column=1, padx=(8, 0), pady=4)

        self.error_label = tk.Label(self, text="", bg=BG, fg=LOCKED,
                                    font=("Segoe UI", 9))
        self.error_label.pack(pady=(4, 0))

        tk.Button(self, text="Save Password", command=self._save,
                  bg=BTN_UNLOCK, fg="white", font=("Segoe UI", 10, "bold"),
                  relief="flat", padx=20, pady=8, cursor="hand2").pack(pady=16)

        self.pw1.focus()
        self.bind("<Return>", lambda e: self._save())

    def _save(self):
        p1, p2 = self.pw1.get(), self.pw2.get()
        if len(p1) < 8:
            self.error_label.config(text="Password must be at least 8 characters.")
            return
        if p1 != p2:
            self.error_label.config(text="Passwords do not match.")
            return
        self.result = create_password_record(p1)
        self.destroy()


# ── Main Application ──────────────────────────────────────────────────────────

class ADBDashboard(tk.Tk):
    def __init__(self):
        super().__init__()

        self.title("ADB Distraction Blocker")
        self.configure(bg=BG)
        self.resizable(True, True)
        self.minsize(620, 650)
        self._center_window(700, 780)

        self.config_data = load_config()

        # First-run: set a password
        if "password_hash" not in self.config_data:
            self._first_run_setup()
            if "password_hash" not in self.config_data:
                self.destroy()
                return

        # State
        self._device_connected = False
        self._device_id = ""
        self._unlock_authenticated = False
        self._lock_in_progress = False
        self._unlock_in_progress = False
        self._app_states: dict[str, dict[str, bool]] = {}
        self._ui_events = Queue()
        self._status_check_running = False
        self._last_app_refresh_error = ""
        self._custom_app_ids = set(
            normalize_package_ids(self.config_data.get("custom_apps"))
        ) - set(APP_CATALOG)
        self.app_labels = dict(APP_CATALOG)
        for package_id in sorted(self._custom_app_ids):
            self.app_labels[package_id] = package_id
        self._locked_apps = normalize_package_ids(
            self.config_data.get("locked_apps")
        )
        for package_id in self._locked_apps:
            self.app_labels.setdefault(package_id, package_id)
        self._app_packages = list(self.app_labels)
        saved_selection = self.config_data.get("selected_apps")
        if isinstance(saved_selection, (list, tuple, set)):
            self._selected_apps = set(
                normalize_package_ids(saved_selection, self.app_labels)
            )
        else:
            self._selected_apps = set(DEFAULT_SELECTED_APPS)
        self._selected_apps.update(self._locked_apps)
        self._selection_vars: dict[str, tk.BooleanVar] = {}
        self._selection_buttons: dict[str, tk.Checkbutton] = {}

        self._build_ui()
        self.after(100, self._process_ui_events)
        self._start_status_polling()

    # ── First-run ────────────────────────────────────────────────────────────

    def _first_run_setup(self):
        dialog = PasswordSetupDialog(self)
        self.wait_window(dialog)
        if dialog.result:
            self.config_data.update(dialog.result)
            save_config(self.config_data)

    # ── Window helpers ────────────────────────────────────────────────────────

    def _center_window(self, w, h):
        self.update_idletasks()
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        x = (sw - w) // 2
        y = (sh - h) // 2
        self.geometry(f"{w}x{h}+{x}+{y}")

    # ── UI ────────────────────────────────────────────────────────────────────

    def _build_ui(self):
        # Header
        header = tk.Frame(self, bg=ACCENT, pady=16)
        header.pack(fill="x")
        tk.Label(header, text="📱  ADB Distraction Blocker",
                 font=("Segoe UI", 16, "bold"), bg=ACCENT, fg=TEXT).pack()
        tk.Label(header, text="Lock distracting apps on your Android phone",
                 font=("Segoe UI", 9), bg=ACCENT, fg=SUBTEXT).pack()

        # Status bar
        status_frame = tk.Frame(self, bg=PANEL, pady=10)
        status_frame.pack(fill="x", padx=0)

        tk.Label(status_frame, text="ADB Status:", font=("Segoe UI", 10, "bold"),
                 bg=PANEL, fg=TEXT).pack(side="left", padx=(16, 6))

        self._status_dot = tk.Label(status_frame, text="●", font=("Segoe UI", 14),
                                    bg=PANEL, fg=WARNING)
        self._status_dot.pack(side="left")

        self._status_label = tk.Label(status_frame, text="Checking…",
                                      font=("Segoe UI", 10), bg=PANEL, fg=SUBTEXT)
        self._status_label.pack(side="left", padx=(4, 0))

        self._refresh_btn = tk.Button(status_frame, text="⟳ Refresh",
                                      command=self._check_status_now,
                                      bg=ACCENT, fg=TEXT, font=("Segoe UI", 9),
                                      relief="flat", padx=10, pady=3, cursor="hand2")
        self._refresh_btn.pack(side="right", padx=16)

        # Selectable app catalog
        apps_outer = tk.Frame(self, bg=BG, pady=8)
        apps_outer.pack(fill="both", expand=True, padx=20)

        apps_heading = tk.Frame(apps_outer, bg=BG)
        apps_heading.pack(fill="x", pady=(2, 6))
        tk.Label(apps_heading, text="Choose apps to block",
                 font=("Segoe UI", 11, "bold"), bg=BG, fg=TEXT).pack(side="left")
        self._add_app_btn = tk.Button(
            apps_heading, text="Add package ID", command=self._add_custom_app,
            bg=PANEL, fg=TEXT, font=("Segoe UI", 9), relief="flat",
            padx=10, pady=4, cursor="hand2",
        )
        self._add_app_btn.pack(side="right")

        tk.Label(
            apps_outer,
            text="Select installed apps. Reels and Shorts are part of Instagram and YouTube.",
            font=("Segoe UI", 8), bg=BG, fg=SUBTEXT, anchor="w",
        ).pack(fill="x", pady=(0, 5))

        list_frame = tk.Frame(apps_outer, bg=BG)
        list_frame.pack(fill="both", expand=True)
        app_scroll = ttk.Scrollbar(list_frame, orient="vertical")
        app_scroll.pack(side="right", fill="y")
        self._app_canvas = tk.Canvas(
            list_frame, bg=BG, highlightthickness=0, height=230,
            yscrollcommand=app_scroll.set,
        )
        self._app_canvas.pack(side="left", fill="both", expand=True)
        app_scroll.config(command=self._app_canvas.yview)
        self._app_rows_frame = tk.Frame(self._app_canvas, bg=BG)
        self._app_canvas_window = self._app_canvas.create_window(
            (0, 0), window=self._app_rows_frame, anchor="nw"
        )
        self._app_rows_frame.bind(
            "<Configure>",
            lambda _event: self._app_canvas.configure(
                scrollregion=self._app_canvas.bbox("all")
            ),
        )
        self._app_canvas.bind(
            "<Configure>",
            lambda event: self._app_canvas.itemconfigure(
                self._app_canvas_window, width=event.width
            ),
        )
        self._app_state_labels: dict[str, tk.Label] = {}
        for package_id in self._app_packages:
            self._add_app_row(package_id)

        # Separator
        ttk.Separator(self, orient="horizontal").pack(fill="x", padx=20, pady=14)

        # Action buttons
        btn_frame = tk.Frame(self, bg=BG)
        btn_frame.pack(fill="x", padx=20)

        self._lock_btn = tk.Button(
            btn_frame,
            text="🔒  Lock Distractions",
            command=self._lock_apps,
            bg=BTN_LOCK, fg="white",
            font=("Segoe UI", 12, "bold"),
            relief="flat", padx=20, pady=14,
            cursor="hand2", width=20,
        )
        self._lock_btn.pack(side="left", expand=True, fill="x", padx=(0, 8))

        self._unlock_btn = tk.Button(
            btn_frame,
            text="🔓  Unlock Apps",
            command=self._unlock_apps,
            bg=ACCENT, fg=SUBTEXT,
            font=("Segoe UI", 12, "bold"),
            relief="flat", padx=20, pady=14,
            cursor="hand2", width=20,
            state="disabled",
        )
        self._unlock_btn.pack(side="right", expand=True, fill="x", padx=(8, 0))

        # Auth row
        auth_frame = tk.Frame(self, bg=BG, pady=4)
        auth_frame.pack(fill="x", padx=20)

        self._auth_label = tk.Label(
            auth_frame,
            text="🔑 Authenticate to unlock apps or edit a locked selection",
            font=("Segoe UI", 9), bg=BG, fg=SUBTEXT,
        )
        self._auth_label.pack(side="left")

        self._auth_btn = tk.Button(
            auth_frame, text="Authenticate",
            command=self._authenticate,
            bg=PANEL, fg=TEXT,
            font=("Segoe UI", 9), relief="flat",
            padx=10, pady=4, cursor="hand2",
        )
        self._auth_btn.pack(side="right")

        # Log box
        ttk.Separator(self, orient="horizontal").pack(fill="x", padx=20, pady=(12, 0))

        log_frame = tk.Frame(self, bg=BG, pady=8)
        log_frame.pack(fill="both", expand=True, padx=20, pady=(0, 10))

        tk.Label(log_frame, text="Activity Log", font=("Segoe UI", 10, "bold"),
                 bg=BG, fg=TEXT).pack(anchor="w")

        log_scroll = tk.Scrollbar(log_frame)
        log_scroll.pack(side="right", fill="y")

        self._log_box = tk.Text(
            log_frame, height=7, bg=PANEL, fg=UNLOCKED,
            font=("Consolas", 9), relief="flat",
            yscrollcommand=log_scroll.set,
            state="disabled", wrap="word",
        )
        self._log_box.pack(fill="both", expand=True)
        log_scroll.config(command=self._log_box.yview)

        # Footer
        footer = tk.Frame(self, bg=ACCENT, pady=6)
        footer.pack(fill="x", side="bottom")
        chg_pw_lbl = tk.Label(footer, text="⚙  Change Password",
                              font=("Segoe UI", 9, "underline"), bg=ACCENT, fg=SUBTEXT,
                              cursor="hand2")
        chg_pw_lbl.pack(side="left", padx=12)
        chg_pw_lbl.bind("<Button-1>", lambda e: self._change_password())
        tk.Label(footer, text="Requires USB Debugging enabled",
                 font=("Segoe UI", 9), bg=ACCENT, fg=SUBTEXT).pack(side="right", padx=12)

        self._update_selection_controls()
        self._refresh_action_buttons()

    def _add_app_row(self, package_id: str):
        row = tk.Frame(self._app_rows_frame, bg=PANEL, pady=5, padx=8)
        row.pack(fill="x", pady=2)

        selected = tk.BooleanVar(value=package_id in self._selected_apps)
        self._selection_vars[package_id] = selected
        checkbox = tk.Checkbutton(
            row,
            text=self.app_labels[package_id],
            variable=selected,
            command=lambda pkg=package_id: self._on_app_selection_changed(pkg),
            font=("Segoe UI", 9, "bold"),
            bg=PANEL, fg=TEXT, activebackground=PANEL, activeforeground=TEXT,
            selectcolor=ACCENT, anchor="w", width=16, relief="flat",
            highlightthickness=0, cursor="hand2",
        )
        checkbox.pack(side="left")
        self._selection_buttons[package_id] = checkbox

        tk.Label(
            row, text=package_id, font=("Segoe UI", 8),
            bg=PANEL, fg=SUBTEXT, anchor="w",
        ).pack(side="left", fill="x", expand=True, padx=(4, 8))
        status = tk.Label(
            row, text="Connect device", font=("Segoe UI", 8, "bold"),
            bg=PANEL, fg=WARNING, anchor="e",
        )
        status.pack(side="right")
        self._app_state_labels[package_id] = status

    def _save_app_configuration(self) -> bool:
        self.config_data["selected_apps"] = sorted(self._selected_apps)
        self.config_data["custom_apps"] = sorted(self._custom_app_ids)
        self.config_data["locked_apps"] = list(self._locked_apps)
        try:
            save_config(self.config_data)
        except OSError as error:
            self._log(f"Could not save app settings: {error}", color=LOCKED)
            messagebox.showerror(
                "Settings Not Saved",
                f"Could not save the app selections to config.json:\n{error}",
                parent=self,
            )
            return False
        return True

    def _on_app_selection_changed(self, package_id: str):
        if self._lock_in_progress or self._unlock_in_progress or (
            self._locked_apps and not self._unlock_authenticated
        ):
            self._selection_vars[package_id].set(
                package_id in self._selected_apps
            )
            return

        was_selected = package_id in self._selected_apps
        if self._selection_vars[package_id].get():
            self._selected_apps.add(package_id)
        else:
            self._selected_apps.discard(package_id)

        if not self._save_app_configuration():
            if was_selected:
                self._selected_apps.add(package_id)
            else:
                self._selected_apps.discard(package_id)
            self._selection_vars[package_id].set(was_selected)
        self._update_selection_controls()
        self._refresh_action_buttons()

    def _add_custom_app(self):
        package_id = simpledialog.askstring(
            "Add Android app",
            "Enter the installed app's Android package ID (not a website address):",
            parent=self,
        )
        if package_id is None:
            return
        package_id = package_id.strip()
        if not is_valid_package_name(package_id):
            messagebox.showerror(
                "Invalid Package ID",
                "Enter a package ID such as com.example.app.",
                parent=self,
            )
            return
        if package_id in self.app_labels:
            messagebox.showinfo(
                "Already Added",
                f"{self.app_labels[package_id]} is already in the app list.",
                parent=self,
            )
            return

        self._custom_app_ids.add(package_id)
        self.app_labels[package_id] = package_id
        self._app_packages.append(package_id)
        if not self._save_app_configuration():
            self._custom_app_ids.discard(package_id)
            self.app_labels.pop(package_id, None)
            self._app_packages.remove(package_id)
            return

        self._add_app_row(package_id)
        self._update_selection_controls()
        self._log(f"Added custom app package: {package_id}")

    def _update_selection_controls(self):
        locked_without_auth = bool(self._locked_apps) and not self._unlock_authenticated
        controls_locked = (
            self._lock_in_progress or self._unlock_in_progress or locked_without_auth
        )
        for package_id, checkbox in self._selection_buttons.items():
            installed = self._app_states.get(package_id, {}).get("installed")
            unavailable = (
                self._device_connected
                and installed is False
                and package_id not in self._selected_apps
            )
            checkbox.config(
                state="disabled" if controls_locked or unavailable else "normal"
            )
        self._add_app_btn.config(
            state="disabled" if controls_locked else "normal"
        )

    def _refresh_action_buttons(self):
        if not hasattr(self, "_lock_btn"):
            return
        lock_enabled = (
            self._device_connected
            and not self._locked_apps
            and not self._lock_in_progress
            and not self._unlock_in_progress
        )
        unlock_enabled = (
            self._device_connected
            and self._unlock_authenticated
            and bool(self._locked_apps or self._selected_apps)
            and not self._lock_in_progress
            and not self._unlock_in_progress
        )
        self._lock_btn.config(
            state="normal" if lock_enabled else "disabled"
        )
        self._unlock_btn.config(
            state="normal" if unlock_enabled else "disabled",
            bg=BTN_UNLOCK if unlock_enabled else ACCENT,
            fg="white" if unlock_enabled else SUBTEXT,
        )

    # ── Logging ───────────────────────────────────────────────────────────────

    def _log(self, msg: str, color: str = UNLOCKED):
        timestamp = time.strftime("%H:%M:%S")
        self._log_box.config(state="normal")
        self._log_box.insert("end", f"[{timestamp}] {msg}\n")
        self._log_box.tag_add(f"col_{time.time()}", "end-2l", "end-1l")
        self._log_box.see("end")
        self._log_box.config(state="disabled")

    # ── ADB status polling ────────────────────────────────────────────────────

    def _start_status_polling(self):
        self._check_status_now()

    def _check_status_now(self):
        if self._status_check_running:
            return
        self._status_check_running = True
        self._status_label.config(text="Checking…", fg=SUBTEXT)
        self._status_dot.config(fg=WARNING)
        threading.Thread(target=self._do_status_check, daemon=True).start()

    def _do_status_check(self):
        connected, info = check_device_connected()
        self._ui_events.put((self._complete_status_check, (connected, info)))

    def _complete_status_check(self, connected: bool, info: str):
        self._status_check_running = False
        self._update_status_ui(connected, info)
        self.after(POLL_INTERVAL_MS, self._check_status_now)

    def _process_ui_events(self):
        while True:
            try:
                callback, args = self._ui_events.get_nowait()
            except Empty:
                break
            callback(*args)
        self.after(100, self._process_ui_events)

    def _update_status_ui(self, connected: bool, info: str):
        self._device_connected = connected
        if connected:
            if self._device_id and self._device_id != info:
                self._reset_unlock_authentication()
            self._device_id = info
            self._status_dot.config(fg=UNLOCKED)
            self._status_label.config(
                text=f"Connected · {info}", fg=UNLOCKED
            )
            self._refresh_action_buttons()
            self._update_selection_controls()
            self._refresh_app_states()
        else:
            self._device_id = ""
            self._reset_unlock_authentication()
            self._status_dot.config(fg=LOCKED)
            self._status_label.config(text=info, fg=LOCKED)
            self._refresh_action_buttons()
            for lbl in self._app_state_labels.values():
                lbl.config(text="Connect device", fg=WARNING)
            self._update_selection_controls()

    # ── App state refresh ─────────────────────────────────────────────────────

    def _refresh_app_states(self):
        threading.Thread(
            target=self._do_refresh_app_states,
            args=(self._device_id,),
            daemon=True,
        ).start()

    def _do_refresh_app_states(self, device_serial: str):
        ok_installed, installed_output = run_adb(
            "shell", "pm", "list", "packages", serial=device_serial
        )
        if not ok_installed:
            self._ui_events.put(
                (self._show_app_refresh_error, (installed_output,))
            )
            return

        ok_disabled, disabled_output = run_adb(
            "shell", "pm", "list", "packages", "-d", serial=device_serial
        )
        if not ok_disabled:
            self._ui_events.put(
                (self._show_app_refresh_error, (disabled_output,))
            )
            return

        installed = parse_package_list(installed_output)
        disabled = parse_package_list(disabled_output)
        states = {
            package_id: {
                "installed": package_id in installed,
                "enabled": package_id in installed and package_id not in disabled,
                "suspended": False,
            }
            for package_id in self._app_packages
        }
        self._ui_events.put((self._update_app_state_labels, (states,)))

    def _show_app_refresh_error(self, error: str):
        if error != self._last_app_refresh_error:
            self._log(f"Could not refresh app states: {error}", color=WARNING)
            self._last_app_refresh_error = error
        for lbl in self._app_state_labels.values():
            lbl.config(text="Check failed", fg=WARNING)

    def _update_app_state_labels(self, states: dict):
        self._last_app_refresh_error = ""
        self._app_states = states
        for pkg, info in states.items():
            lbl = self._app_state_labels[pkg]
            enabled   = info.get("enabled", True)
            installed = info.get("installed", False)
            if not installed:
                lbl.config(text="Not installed", fg=SUBTEXT)
            elif not enabled:
                lbl.config(text="● Disabled", fg=WARNING)
            else:
                lbl.config(text="● Enabled", fg=UNLOCKED)
        self._update_selection_controls()

    # ── Lock ──────────────────────────────────────────────────────────────────

    def _lock_apps(self):
        if not self._device_connected:
            messagebox.showwarning("No Device", "Connect and authorize one Android device.")
            return
        if self._locked_apps:
            messagebox.showwarning(
                "Apps Already Restricted",
                "Authenticate and unlock the current app set before starting another lock.",
                parent=self,
            )
            return
        selected_apps = sorted(self._selected_apps)
        if not selected_apps:
            messagebox.showwarning(
                "No Apps Selected",
                "Select at least one installed app before locking.",
                parent=self,
            )
            return
        missing_apps = [
            package_id for package_id in selected_apps
            if self._app_states.get(package_id, {}).get("installed") is False
        ]
        if missing_apps:
            messagebox.showwarning(
                "App Not Installed",
                "Unselect packages not installed on this device or add the correct "
                "package ID:\n\n" + "\n".join(missing_apps),
                parent=self,
            )
            return
        if not messagebox.askyesno(
            "Confirm App Lock",
            "Attempt to disable, suspend, and restrict background activity for "
            f"{', '.join(self.app_labels[pkg] for pkg in selected_apps)} "
            "on the connected device?\n\n"
            "Android versions differ; check the activity log for partial failures. "
            "You can also manage apps with Android or ADB outside this dashboard.",
            parent=self,
        ):
            return

        self._locked_apps = selected_apps
        if not self._save_app_configuration():
            self._locked_apps = []
            self.config_data["locked_apps"] = []
            return

        self._lock_in_progress = True
        self._update_selection_controls()
        self._refresh_action_buttons()
        self._lock_btn.config(state="disabled", text="Locking…")
        self._log("Applying app restrictions…")
        threading.Thread(
            target=self._do_lock,
            args=(self._device_id, selected_apps),
            daemon=True,
        ).start()

    def _do_lock(self, device_serial: str, packages: list[str]):
        results = []
        for pkg in packages:
            pkg_results = []

            # Layer 1 — disable-user
            ok1, out1 = run_adb(
                "shell", "pm", "disable-user", "--user", "0", pkg,
                serial=device_serial,
            )
            pkg_results.append(("disable-user", ok1 or "disabled" in out1.lower(), out1))

            # Layer 2 — suspend
            ok2, out2 = run_adb(
                "shell", "pm", "suspend", "--user", "0", pkg,
                serial=device_serial,
            )
            pkg_results.append(("suspend", ok2 or "suspended" in out2.lower(), out2))

            # Layer 3 — deny background execution via appops
            ok3, out3 = run_adb("shell", "appops", "set", "--user", "0",
                                 pkg, "RUN_ANY_IN_BACKGROUND", "deny",
                                 serial=device_serial)
            pkg_results.append(("appops", ok3, out3))

            results.append((pkg, pkg_results))

        self._ui_events.put((self._finish_lock, (results,)))

    def _finish_lock(self, results):
        any_failed = False
        requested_apps = list(self._locked_apps)
        restricted_apps = []
        for pkg, pkg_results in results:
            label = self.app_labels.get(pkg, pkg)
            successes = [name for name, ok, _ in pkg_results if ok]
            failures  = [(name, out) for name, ok, out in pkg_results if not ok]
            if successes:
                restricted_apps.append(pkg)

            for name, out in failures:
                self._log(f"✗ {label} [{name}]: {out}", color=LOCKED)

            if len(successes) == len(pkg_results):
                self._log(f"✓ {label} restricted ({', '.join(successes)})")
                self._app_state_labels[pkg].config(text="Restricted", fg=LOCKED)
                self._app_states[pkg] = {"enabled": False, "suspended": True}
            else:
                any_failed = True
                state = "Partial" if successes else "Lock failed"
                color = WARNING if successes else LOCKED
                self._app_state_labels[pkg].config(text=state, fg=color)

        self._lock_in_progress = False
        self._locked_apps = restricted_apps
        if not self._save_app_configuration():
            self._locked_apps = requested_apps
            self.config_data["locked_apps"] = requested_apps
        self._update_selection_controls()
        self._refresh_action_buttons()
        self._lock_btn.config(text="🔒  Lock Distractions")

        if any_failed:
            messagebox.showwarning("Partial Lock", "Some layers failed. Check the activity log.")
        else:
            messagebox.showinfo(
                "Apps Restricted",
                "All requested restrictions succeeded. Enter your password to "
                "change the selection or restore the apps.",
                parent=self,
            )



    # ── Authentication ────────────────────────────────────────────────────────

    def _authenticate(self):
        pw = simpledialog.askstring(
            "Authentication",
            "Enter your dashboard password to unlock apps or edit the locked selection:",
            show="●",
            parent=self,
        )
        if pw is None:
            return
        if verify_password(pw, self.config_data):
            if self.config_data.get("password_algorithm") != PASSWORD_ALGORITHM:
                self.config_data.update(create_password_record(pw))
                save_config(self.config_data)
            self._unlock_authenticated = True
            self._auth_label.config(
                text="✅ Authenticated – you can unlock apps and change selections",
                fg=UNLOCKED,
            )
            self._update_selection_controls()
            self._refresh_action_buttons()
            self._log("Authentication successful.")
        else:
            messagebox.showerror("Wrong Password", "Incorrect password. Try again.")
            self._log("Authentication failed – wrong password.", color=LOCKED)

    # ── Unlock ────────────────────────────────────────────────────────────────

    def _unlock_apps(self):
        if not self._device_connected:
            messagebox.showwarning("No Device", "No Android device connected.")
            return
        if not self._unlock_authenticated:
            messagebox.showwarning("Not Authenticated", "Please authenticate first.")
            return
        packages = list(self._locked_apps)
        if not packages:
            packages = [
                package_id for package_id in sorted(self._selected_apps)
                if self._app_states.get(package_id, {}).get("installed") is not False
            ]
        if not packages:
            messagebox.showwarning(
                "No Apps Selected",
                "Select at least one app to restore.",
                parent=self,
            )
            return
        if not self._locked_apps:
            self._locked_apps = packages
            if not self._save_app_configuration():
                self._locked_apps = []
                self.config_data["locked_apps"] = []
                return

        self._unlock_in_progress = True
        self._update_selection_controls()
        self._refresh_action_buttons()
        self._unlock_btn.config(state="disabled", text="Unlocking…")
        self._log("Unlocking distraction apps…")
        threading.Thread(
            target=self._do_unlock,
            args=(self._device_id, packages),
            daemon=True,
        ).start()

    def _do_unlock(self, device_serial: str, packages: list[str]):
        results = []
        for pkg in packages:
            pkg_results = []

            # Reverse Layer 2 — unsuspend first so pm enable can work
            ok1, out1 = run_adb(
                "shell", "pm", "unsuspend", "--user", "0", pkg,
                serial=device_serial,
            )
            pkg_results.append(("unsuspend", ok1 or "unsuspended" in out1.lower(), out1))

            # Reverse Layer 1 — re-enable
            ok2, out2 = run_adb(
                "shell", "pm", "enable", "--user", "0", pkg,
                serial=device_serial,
            )
            pkg_results.append(("enable", ok2 or "enabled" in out2.lower(), out2))

            # Reverse Layer 3 — restore background appops
            ok3, out3 = run_adb("shell", "appops", "set", "--user", "0",
                                 pkg, "RUN_ANY_IN_BACKGROUND", "allow",
                                 serial=device_serial)
            pkg_results.append(("appops-restore", ok3, out3))

            results.append((pkg, pkg_results))

        self._ui_events.put((self._finish_unlock, (results,)))

    def _finish_unlock(self, results):
        any_failed = False
        for pkg, pkg_results in results:
            label = self.app_labels.get(pkg, pkg)
            successes = [name for name, ok, _ in pkg_results if ok]
            failures  = [(name, out) for name, ok, out in pkg_results if not ok]

            for name, out in failures:
                self._log(f"✗ {label} [{name}]: {out}", color=LOCKED)

            if len(successes) == len(pkg_results):
                self._log(f"✓ {label} fully unlocked ({', '.join(successes)})")
                self._app_state_labels[pkg].config(text="● Enabled", fg=UNLOCKED)
                self._app_states[pkg] = {"enabled": True, "suspended": False}
            else:
                any_failed = True
                state = "Partial" if successes else "Unlock failed"
                color = WARNING if successes else LOCKED
                self._app_state_labels[pkg].config(text=state, fg=color)

        self._unlock_in_progress = False
        if not any_failed:
            restored_apps = list(self._locked_apps)
            self._locked_apps = []
            if not self._save_app_configuration():
                self._locked_apps = restored_apps
                self.config_data["locked_apps"] = restored_apps

        # Reset auth after unlock
        self._reset_unlock_authentication()

        if any_failed:
            messagebox.showwarning("Partial Unlock", "Some operations failed. Check the activity log.")
        else:
            messagebox.showinfo("Apps Restored", "All requested restore operations succeeded.")

    def _reset_unlock_authentication(self):
        self._unlock_authenticated = False
        self._unlock_btn.config(text="🔓  Unlock Apps")
        self._auth_label.config(
            text="🔑 Authenticate to unlock apps or edit a locked selection",
            fg=SUBTEXT,
        )
        self._update_selection_controls()
        self._refresh_action_buttons()

    # ── Change password ───────────────────────────────────────────────────────

    def _change_password(self):
        # Verify old password first
        old_pw = simpledialog.askstring(
            "Change Password",
            "Enter your CURRENT password:",
            show="●", parent=self,
        )
        if old_pw is None:
            return
        if not verify_password(old_pw, self.config_data):
            messagebox.showerror("Wrong Password", "Current password is incorrect.")
            return

        dialog = PasswordSetupDialog(self)
        self.wait_window(dialog)
        if dialog.result:
            self.config_data.update(dialog.result)
            save_config(self.config_data)
            messagebox.showinfo("Password Changed", "Your password has been updated.")
            self._log("Password changed successfully.")


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    app = ADBDashboard()
    app.mainloop()
